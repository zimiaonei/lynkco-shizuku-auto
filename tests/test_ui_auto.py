# -*- coding: utf-8 -*-
"""
`src/ui_auto/` 全离线单元测试：
全量 Mock uiautomator2 / adbutils（零真实设备与网络调用），覆盖：
- 配置加载与 `ANDROID_SERIAL` 强制校验（多设备不串线）
- XML 控件树匹配优先级（resource_id > description > text > text_regex > xpath）与节点摘要提取
- 实体机息屏/安全锁屏检测与零点击安全中止
- `dump_ui` 零点击导出 XML + 截图 + meta + nodes_summary
- 状态机流转（占位规则拒跑、弹窗关闭、已签幂等、签到+分享、返回键兜底、通知复用）
- `--dry-run` 红框高亮预览图生成与严格零点击行为
- `--check-device` 只读连接校验
"""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from loguru import logger
from PIL import Image

from src.lynkco import common
from src.ui_auto import config, daily_state, device, dump_ui, mdns_adb, runner, selectors, unlock, workflow

SAMPLE_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.example.demo" content-desc="" clickable="false" enabled="true" bounds="[0,0][1080,2400]">
    <node index="0" text="关闭广告" resource-id="com.example.demo:id/btn_close_ad" class="android.widget.ImageView" package="com.example.demo" content-desc="关闭弹窗" clickable="true" enabled="true" bounds="[920,120][1020,220]" />
    <node index="1" text="去签到" resource-id="com.example.demo:id/btn_sign" class="android.widget.Button" package="com.example.demo" content-desc="每日签到按钮" clickable="true" enabled="true" bounds="[100,400][500,520]" />
    <node index="2" text="今日已签到" resource-id="" class="android.widget.TextView" package="com.example.demo" content-desc="" clickable="false" enabled="true" bounds="[100,600][400,660]" />
    <node index="3" text="" resource-id="" class="android.widget.ImageButton" package="com.example.demo" content-desc="分享此帖子" clickable="true" enabled="true" bounds="[900,1800][1020,1920]" />
    <node index="4" text="分享成功 +5" resource-id="com.example.demo:id/tv_toast" class="android.widget.TextView" package="com.example.demo" content-desc="" clickable="false" enabled="true" bounds="[200,2000][880,2100]" />
  </node>
</hierarchy>
"""


def _make_fake_image(width: int = 1080, height: int = 2400) -> Image.Image:
    return Image.new("RGB", (width, height), color=(240, 240, 240))


def _make_mock_raw_device(
    *,
    xml_sequence: list[str] | None = None,
    screen_on: bool = True,
    window_policy: str = "mShowingLockscreen=false isStatusBarKeyguard=false",
    trust_output: str = "User 0: deviceLocked=0",
    current_app: dict | None = None,
) -> mock.MagicMock:
    raw = mock.MagicMock()
    raw.info = {"screenOn": screen_on, "productName": "Pixel_9_Pro_XL", "sdkInt": 35}
    raw.window_size.return_value = (1080, 2400)
    raw.app_current.return_value = current_app or {
        "package": "com.example.demo",
        "activity": ".MainActivity",
    }

    def fake_shell(cmd: str) -> str:
        if "dumpsys window policy" in cmd:
            return window_policy
        if "dumpsys trust" in cmd:
            return trust_output
        if "getprop ro.product.model" in cmd:
            return "Pixel 9 Pro XL\n"
        return ""

    raw.shell.side_effect = fake_shell
    if xml_sequence is not None:
        seq = list(xml_sequence)
        last = seq[-1] if seq else SAMPLE_XML

        def next_xml(compressed: bool = False) -> str:
            return seq.pop(0) if seq else last

        raw.dump_hierarchy.side_effect = next_xml
    else:
        raw.dump_hierarchy.return_value = SAMPLE_XML

    raw.screenshot.return_value = _make_fake_image()
    return raw


class TestConfigAndSerialGuard(unittest.TestCase):
    def test_missing_android_serial_raises_config_error(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(config.UIAutoConfigError):
                config.load_ui_config()

    def test_assert_serial_online_rejects_absent_or_offline_among_multiple_devices(self) -> None:
        fake_adb = mock.MagicMock()
        dev_emu = mock.MagicMock(serial="127.0.0.1:16384", state="device")
        dev_phone_offline = mock.MagicMock(serial="TESTSERIAL0001", state="offline")
        fake_adb.list.return_value = [dev_emu, dev_phone_offline]

        # 目标实体机 offline 时绝不回退连接模拟器
        with self.assertRaises(device.DeviceNotConnectedError) as ctx:
            device.assert_serial_online("TESTSERIAL0001", adb_client=fake_adb)
        self.assertIn("offline", str(ctx.exception))

        # 目标序列号不存在时明确报错
        with self.assertRaises(device.DeviceNotConnectedError) as ctx2:
            device.assert_serial_online("UNKNOWN_SERIAL", adb_client=fake_adb)
        self.assertIn("127.0.0.1:16384", str(ctx2.exception))

    def test_connect_passes_explicit_serial_to_u2(self) -> None:
        fake_adb = mock.MagicMock()
        fake_adb.list.return_value = [
            mock.MagicMock(serial="127.0.0.1:16384", state="device"),
            mock.MagicMock(serial="TESTSERIAL0001", state="device"),
        ]
        fake_u2 = mock.MagicMock()
        fake_u2.connect.return_value = _make_mock_raw_device()

        ctrl = device.DeviceController.connect(
            "TESTSERIAL0001", u2_module=fake_u2, adb_client=fake_adb
        )
        fake_u2.connect.assert_called_once_with("TESTSERIAL0001")
        self.assertEqual(ctrl.serial, "TESTSERIAL0001")


class TestSelectorEngine(unittest.TestCase):
    def test_matching_priority_and_bounds_parsing(self) -> None:
        # 1) resource_id 优先于 text
        rule_id = selectors.SelectorRule(
            name="sign_btn",
            resource_id="com.example.demo:id/btn_sign",
            text="今日已签到",
        )
        hit = selectors.match_rule_in_xml(SAMPLE_XML, rule_id)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit.matched_by, "resource_id")
        self.assertEqual(hit.center, (300, 460))

        # 2) content-desc (description) 匹配
        rule_desc = selectors.SelectorRule(name="share_btn", description="分享此帖子")
        hit_desc = selectors.match_rule_in_xml(SAMPLE_XML, rule_desc)
        self.assertIsNotNone(hit_desc)
        assert hit_desc is not None
        self.assertEqual(hit_desc.matched_by, "description")
        self.assertEqual(hit_desc.center, (960, 1860))

        # 3) text_regex 匹配
        rule_re = selectors.SelectorRule(name="share_ok", text_regex=r"分享成功.*\+\d+")
        hit_re = selectors.match_rule_in_xml(SAMPLE_XML, rule_re)
        self.assertIsNotNone(hit_re)
        assert hit_re is not None
        self.assertEqual(hit_re.matched_by, "text_regex")

        # 4) XPath 匹配
        rule_xp = selectors.SelectorRule(
            name="xpath_close", xpath='//node[@clickable="true" and @text="关闭广告"]'
        )
        hit_xp = selectors.match_rule_in_xml(SAMPLE_XML, rule_xp)
        self.assertIsNotNone(hit_xp)
        assert hit_xp is not None
        self.assertEqual(hit_xp.matched_by, "xpath")

        # 5) 占位空规则自动跳过
        self.assertEqual(
            selectors.match_rules_in_xml(SAMPLE_XML, [selectors.SelectorRule(name="empty")]),
            [],
        )

    def test_extract_nodes_summary_and_invalid_xml(self) -> None:
        summary = selectors.extract_nodes_summary(SAMPLE_XML)
        self.assertEqual(len(summary), 5)
        self.assertEqual(summary[0]["resource_id"], "com.example.demo:id/btn_close_ad")
        self.assertEqual(selectors.extract_nodes_summary("<broken"), [])


class TestLockScreenSafetyGuard(unittest.TestCase):
    def test_parse_lock_status_detects_all_locked_conditions(self) -> None:
        self.assertTrue(
            device.parse_lock_status(screen_on=False)["is_locked"]
        )
        self.assertTrue(
            device.parse_lock_status(
                screen_on=True, window_policy_output="mShowingLockscreen=true"
            )["is_locked"]
        )
        self.assertTrue(
            device.parse_lock_status(
                screen_on=True, trust_output="User 0: deviceLocked=1"
            )["is_locked"]
        )
        self.assertTrue(
            device.parse_lock_status(
                screen_on=True,
                current_app={"package": "com.android.systemui", "activity": ".KeyguardActivity"},
            )["is_locked"]
        )
        self.assertFalse(
            device.parse_lock_status(
                screen_on=True,
                window_policy_output="mShowingLockscreen=false",
                trust_output="deviceLocked=0",
                current_app={"package": "com.example.demo", "activity": ".Main"},
            )["is_locked"]
        )

    def test_parse_lock_status_ignores_secondary_user_and_trailing_trust_locked(self) -> None:
        self.assertFalse(
            device.parse_lock_status(
                screen_on=True,
                trust_output=(
                    'User "Owner" (id=0, flags=0x13): (current)\n'
                    "  deviceLocked=0\n"
                    'User "DualApp" (id=999):\n'
                    "  deviceLocked=1"
                ),
            )["is_locked"]
        )
        primary_locked = device.parse_lock_status(
            screen_on=True,
            trust_output=(
                'User "Owner" (id=0): (current)\n'
                "  deviceLocked=1\n"
                'User "DualApp" (id=999):\n'
                "  deviceLocked=0"
            ),
        )
        self.assertTrue(primary_locked["is_locked"])
        self.assertEqual(primary_locked["reason"], "trust_device_locked")
        self.assertFalse(
            device.parse_lock_status(
                screen_on=True,
                trust_output="User 999: deviceLocked=1",
            )["is_locked"]
        )
        self.assertFalse(
            device.parse_lock_status(
                screen_on=True,
                trust_output="deviceLocked=0\ndeviceLocked=1",
            )["is_locked"]
        )

    def test_workflow_aborts_safely_on_locked_device_with_zero_clicks(self) -> None:
        raw = _make_mock_raw_device(
            screen_on=True,
            window_policy="isStatusBarKeyguard=true",
        )
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.example.demo",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=1.0,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
                unlock_mode="abort",
            )
            runner_obj = workflow.UIWorkflowRunner(
                ctrl,
                cfg,
                {"app_package": "com.example.demo", "popups": [], "steps": {}},
                poll_interval=0.0,
                sleep_fn=lambda _: None,
                notify_fn=lambda **kw: {"skipped": True},
            )
            res = runner_obj.run(do_share=True, do_notify=False)

        self.assertEqual(res["status"], "aborted_locked")
        raw.click.assert_not_called()
        raw.press.assert_not_called()
        raw.app_start.assert_not_called()


class TestDumpDryRunAndWorkflow(unittest.TestCase):
    def tearDown(self) -> None:
        logger.remove()
        common._LOGGING_CONFIGURED = False

    def test_dump_current_ui_exports_all_artifacts_with_zero_clicks(self) -> None:
        raw = _make_mock_raw_device()
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        with tempfile.TemporaryDirectory() as tmp:
            res = dump_ui.dump_current_ui(ctrl, tag="home page!", dumps_dir=Path(tmp))
            self.assertTrue(Path(res["xml_path"]).is_file())
            self.assertTrue(Path(res["screenshot_path"]).is_file())
            self.assertTrue(Path(res["summary_path"]).is_file())
            self.assertTrue(Path(res["meta_path"]).is_file())
            self.assertEqual(res["summary_node_count"], 5)
            meta = json.loads(Path(res["meta_path"]).read_text(encoding="utf-8"))
            self.assertEqual(meta["tag"], "home_page")
            self.assertEqual(meta["snapshot"]["serial"], "TESTSERIAL0001")

        raw.click.assert_not_called()
        raw.app_start.assert_not_called()

    def test_dry_run_draws_preview_and_performs_zero_clicks(self) -> None:
        raw = _make_mock_raw_device()
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        rules_doc = {
            "schema_version": 1,
            "app_package": "com.example.demo",
            "popups": [{"name": "ad_close", "resource_id": "com.example.demo:id/btn_close_ad"}],
            "pages": {"home": {"markers": [{"name": "sign_entry", "text": "去签到"}]}},
            "steps": {
                "open_share": [{"name": "share_icon", "description": "分享此帖子"}],
                "empty_slot": [{"name": "placeholder_only"}],
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            rep = workflow.run_dry_run(ctrl, rules_doc, runs_dir=Path(tmp))
            self.assertEqual(rep["clicks_performed"], 0)
            self.assertEqual(rep["configured_rule_count"], 3)
            self.assertEqual(rep["matched_count"], 3)
            self.assertTrue(Path(rep["files"]["preview"]).is_file())
            self.assertTrue(Path(rep["files"]["matched_nodes"]).is_file())

        raw.click.assert_not_called()
        raw.press.assert_not_called()
        raw.app_start.assert_not_called()

    def test_workflow_placeholder_rules_fail_safely_without_clicking(self) -> None:
        raw = _make_mock_raw_device()
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        empty_placeholder_rules = {
            "schema_version": 1,
            "app_package": "",
            "popups": [],
            "pages": {},
            "steps": {},
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.1,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(
                ctrl,
                cfg,
                empty_placeholder_rules,
                poll_interval=0.0,
                sleep_fn=lambda _: None,
            )
            res = wf.run(do_share=True, do_notify=False)
            self.assertEqual(res["status"], "failed")
            self.assertIn("src.ui_auto.dump_ui", res["error"])
        raw.click.assert_not_called()
        raw.app_start.assert_not_called()

    def test_required_package_blocks_ratio_tap_when_wrong_app_in_foreground(self) -> None:
        raw = _make_mock_raw_device(xml_sequence=[SAMPLE_XML])
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        rules_doc = {
            "schema_version": 1,
            "app_package": "com.example.demo",
            "popups": [],
            "pages": {},
            "steps": {
                "open_sign": [{"name": "enter_sign", "resource_id": "com.example.demo:id/btn_sign"}],
                "already_signed_markers": [{"name": "signed", "text": "今日已签到"}],
                "open_post": [{"name": "p", "resource_id": "com.example.demo:id/btn_sign"}],
                "open_share": [{"name": "s", "description": "分享此帖子"}],
                "complete_share": [
                    {
                        "name": "wx_tap_guarded",
                        "required_package": "com.tencent.mm",
                        "fallback_action": "ratio_tap",
                        "fallback_ratio": [0.5, 0.5],
                    }
                ],
                "share_success_markers": [],
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.example.demo",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.05,
                max_popup_dismiss=1,
                max_fallback_retries=0,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(
                ctrl,
                cfg,
                rules_doc,
                poll_interval=0.0,
                sleep_fn=lambda _: None,
            )
            res = wf.run(do_share=True, do_notify=False)
        self.assertEqual(res["status"], "failed")
        self.assertIn("com.tencent.mm", res["error"])

    def test_real_rules_json_matches_captured_schema_and_foreground_extraction(self) -> None:
        loaded = config.load_rules(config.DEFAULT_RULES_FILE)
        self.assertEqual(loaded["app_package"], "com.lynkco.customer")
        all_rules = selectors.collect_all_rules(loaded)
        self.assertGreaterEqual(len(all_rules), 10)
        self.assertEqual(selectors.extract_foreground_package(SAMPLE_XML), "com.example.demo")

    def test_same_day_rerun_already_signed_skips_sign_and_continues_share(self) -> None:
        # 模拟签到页已直接呈现“已签到”且不存在“立即签到”按钮的场景（同日重跑）
        signed_only_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="sign_task" text="" bounds="[0,1425][1344,2814]" clickable="false" />'
            '<node resource-id="" text="已签到" bounds="[69,2709][1269,2853]" clickable="false" />'
            "</node></hierarchy>"
        )
        home_and_post_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="com.lynkco.customer:id/ly_tab_explore" bounds="[0,2751][269,2920]" clickable="true" />'
            '<node resource-id="com.lynkco.customer:id/ll_parent" bounds="[69,1068][1275,2751]" clickable="true" />'
            '<node content-desc="\ue61b" bounds="[1077,2734][1142,2799]" clickable="false" />'
            '<node content-desc="微信好友" bounds="[441,2315][613,2387]" clickable="false" />'
            "</node></hierarchy>"
        )
        wx_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.tencent.mm" bounds="[0,0][1344,2992]" /></hierarchy>'
        )
        raw = _make_mock_raw_device(
            xml_sequence=[
                signed_only_xml,    # LAUNCH_APP foreground check -> already com.lynkco.customer
                signed_only_xml,    # CLEAR_POPUPS -> excluded by sign_task whitelist
                signed_only_xml,    # _run_daily_sign check already_on_sign -> True
                signed_only_xml,    # idempotent poll -> hits sign_page_signed_confirmed ("已签到")
                signed_only_xml,    # _run_post_share detects still on sign -> press_back
                home_and_post_xml,  # pre tap_tab_explore popup check
                home_and_post_xml,  # tap_tab_explore
                home_and_post_xml,  # pre tap_first_post_card popup check
                home_and_post_xml,  # tap_first_post_card
                home_and_post_xml,  # pre tap_post_share_icon popup check
                home_and_post_xml,  # tap_post_share_icon
                home_and_post_xml,  # pre tap_share_wechat_friend popup check (excluded by 微信好友)
                home_and_post_xml,  # tap_share_wechat_friend
                wx_xml,             # wx_select_first_recent_chat
                wx_xml,             # wx_confirm_send_btn
                wx_xml,             # wx_stay_in_wechat_btn
                wx_xml,             # wx_open_shared_card
                wx_xml,             # return to lynkco foreground check -> calls app_start
                home_and_post_xml,  # _read_mine_metrics
            ],
            current_app={"package": "com.lynkco.customer", "activity": ".Main"},
        )
        # 故意把 already_signed_markers 置空，验证仅靠 sign_success_markers（sign_page_signed_confirmed）也能幂等跳过
        rules_doc = config.load_rules(config.DEFAULT_RULES_FILE)
        rules_doc["steps"]["already_signed_markers"] = []
        ctrl = device.DeviceController("TESTSERIAL0001", raw)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.5,
                max_popup_dismiss=1,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(
                ctrl,
                cfg,
                rules_doc,
                poll_interval=0.0,
                sleep_fn=lambda _: None,
            )
            res = wf.run(do_share=True, do_notify=False)

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["sign"]["status"], "already_signed")
        self.assertIn("今日已签到", res["sign"]["detail"])
        self.assertEqual(res["share"]["status"], "shared")
        raw.press.assert_called_once_with("back")

    def test_android17_device_info_rpc_error_falls_back_cleanly(self) -> None:
        class BrokenInfoRawDevice:
            @property
            def info(self):
                raise RuntimeError("ApplicationSharedMemory not initialized")

            def window_size(self):
                return (1344, 2992)

            def app_current(self):
                return {"package": "com.android.settings", "activity": ".SubSettings"}

            def shell(self, cmd: str) -> str:
                if "dumpsys power" in cmd:
                    return "  mWakefulness=Awake\n"
                if "dumpsys window policy" in cmd:
                    return "mShowingLockscreen=false\n"
                if "dumpsys trust" in cmd:
                    return "deviceLocked=0\n"
                if "ro.product.model" in cmd:
                    return "Pixel 9 Pro XL\n"
                if "ro.build.version.release" in cmd:
                    return "17\n"
                if "ro.build.version.sdk" in cmd:
                    return "37\n"
                return ""

        ctrl = device.DeviceController("TESTSERIAL0001", BrokenInfoRawDevice())
        snap = ctrl.get_device_snapshot()
        self.assertEqual(snap["model"], "Pixel 9 Pro XL")
        self.assertEqual(snap["android_release"], "17")
        self.assertEqual(snap["sdk_int"], 37)
        self.assertEqual(snap["window_size"], {"width": 1344, "height": 2992})
        self.assertTrue(snap["lock_status"]["screen_on"])
        self.assertFalse(snap["lock_status"]["is_locked"])

    def test_workflow_full_flow_popup_sign_share_and_notify(self) -> None:
        launcher_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.other.launcher" bounds="[0,0][1080,2400]" /></hierarchy>'
        )
        no_popup_xml = SAMPLE_XML.replace(
            'text="关闭广告" resource-id="com.example.demo:id/btn_close_ad"',
            'text="" resource-id=""',
        )
        unsigned_xml = no_popup_xml.replace('text="今日已签到"', 'text=""')
        # 顺序：launcher(触发 app_start) -> CLEAR_POPUPS(命中1次 -> 第2次无弹窗)
        # -> pre open_sign -> open_sign -> post_open_sign -> 幂等轮询(命中去签到直点)
        # -> sign_success(已签) -> pre/exec share steps -> 前台检查 -> share_success -> metrics
        raw = _make_mock_raw_device(
            xml_sequence=[
                launcher_xml,  # launch check -> triggers app_start
                SAMPLE_XML,    # clear_popups #1 -> hit ad_close
                unsigned_xml,  # clear_popups #2 -> none
                unsigned_xml,  # pre open_sign popup check
                unsigned_xml,  # open_sign
                unsigned_xml,  # post_open_sign popup check
                unsigned_xml,  # idempotent poll -> sees "去签到" (not signed yet) -> direct tap
                no_popup_xml,  # sign_success -> sees "今日已签到"
                no_popup_xml,  # pre open_post
                no_popup_xml,  # open_post
                no_popup_xml,  # pre open_share
                no_popup_xml,  # open_share
                no_popup_xml,  # pre complete_share
                no_popup_xml,  # complete_share
                no_popup_xml,  # foreground check after share
                no_popup_xml,  # share_success
                no_popup_xml,  # _read_mine_metrics
            ],
            current_app={"package": "com.other.launcher", "activity": ".Home"},
        )
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        rules_doc = {
            "schema_version": 1,
            "app_package": "com.example.demo",
            "popups": [{"name": "ad_close", "resource_id": "com.example.demo:id/btn_close_ad"}],
            "pages": {},
            "steps": {
                "open_sign": [{"name": "enter_sign", "resource_id": "com.example.demo:id/btn_sign"}],
                "already_signed_markers": [],
                "do_sign": [{"name": "tap_sign", "text": "去签到"}],
                "sign_success_markers": [{"name": "signed_ok", "text": "今日已签到"}],
                "open_post": [{"name": "pick_post", "resource_id": "com.example.demo:id/btn_sign"}],
                "open_share": [{"name": "tap_share", "description": "分享此帖子"}],
                "complete_share": [{"name": "confirm_share", "description": "分享此帖子"}],
                "share_success_markers": [{"name": "share_ok", "text_regex": r"分享成功"}],
            },
        }
        notify_calls: list[dict] = []

        def fake_notify(**kwargs):
            notify_calls.append(kwargs)
            return {"bark": {"code": 200}}

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.example.demo",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.5,
                max_popup_dismiss=3,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(
                ctrl,
                cfg,
                rules_doc,
                poll_interval=0.0,
                sleep_fn=lambda _: None,
                notify_fn=fake_notify,
            )
            res = wf.run(do_share=True, do_notify=True)
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["popups_dismissed"], 1)
            self.assertEqual(res["sign"]["status"], "signed")
            self.assertEqual(res["share"]["status"], "shared")
            self.assertEqual(len(notify_calls), 1)
            self.assertTrue((Path(res["run_dir"]) / "final_screen.png").is_file())
            self.assertTrue((Path(res["run_dir"]) / "result.json").is_file())

        raw.app_start.assert_called_once_with("com.example.demo", stop=False)

    def test_runner_check_device_cli_is_strictly_read_only(self) -> None:
        raw = _make_mock_raw_device()
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        with (
            mock.patch.dict(os.environ, {"ANDROID_SERIAL": "TESTSERIAL0001"}, clear=True),
            mock.patch("src.ui_auto.runner.load_project_env"),
            mock.patch("src.ui_auto.runner.DeviceController.connect", return_value=ctrl) as m_conn,
        ):
            rc = runner.main(["--check-device", "--no-file-log"])

        self.assertEqual(rc, 0)
        m_conn.assert_called_once_with("TESTSERIAL0001")
        raw.click.assert_not_called()
        raw.press.assert_not_called()
        raw.app_start.assert_not_called()

    def test_runner_test_bark_cli_skips_device_and_sends_bark(self) -> None:
        with (
            mock.patch("src.ui_auto.runner.load_project_env"),
            mock.patch(
                "src.ui_auto.runner.DeviceController.connect",
                side_effect=AssertionError("--test-bark 不应连接手机"),
            ),
            mock.patch(
                "src.ui_auto.runner.send_bark_notification",
                return_value={"code": 200, "message": "success"},
            ) as m_bark,
        ):
            rc = runner.main(["--test-bark", "--no-file-log"])

        self.assertEqual(rc, 0)
        m_bark.assert_called_once()
        self.assertIn("/", m_bark.call_args.kwargs["title"])
        self.assertIn("\n", m_bark.call_args.kwargs["markdown_body"])


class TestPopupInterceptor(unittest.TestCase):
    def tearDown(self) -> None:
        logger.remove()
        common._LOGGING_CONFIGURED = False

    def test_whitelist_protects_share_sheet_sign_page_and_wechat_while_clearing_promo(self) -> None:
        real_rules = config.load_rules(config.DEFAULT_RULES_FILE)
        share_sheet_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node text="分享到" content-desc="" bounds="[50,2000][300,2060]" clickable="false" />'
            '<node text="" content-desc="微信好友" bounds="[441,2315][613,2387]" clickable="true" />'
            '<node text="关闭" content-desc="关闭" bounds="[1200,2000][1300,2080]" clickable="true" />'
            "</node></hierarchy>"
        )
        sign_page_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="sign_task" text="" bounds="[0,1425][1344,2814]" clickable="false" />'
            '<node text="跳过 3s" bounds="[1100,120][1300,200]" clickable="true" />'
            "</node></hierarchy>"
        )
        wechat_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.tencent.mm" bounds="[0,0][1344,2992]">'
            '<node text="关闭" content-desc="关闭弹窗" bounds="[900,100][1000,200]" clickable="true" />'
            "</node></hierarchy>"
        )
        promo_popup_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node text="发现新版本" bounds="[300,1000][900,1100]" clickable="false" />'
            '<node text="以后再说" bounds="[300,1600][600,1700]" clickable="true" />'
            "</node></hierarchy>"
        )
        clean_home_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="com.lynkco.customer:id/ly_tab_my" bounds="[1000,2750][1200,2900]" clickable="true" />'
            "</node></hierarchy>"
        )
        raw = _make_mock_raw_device(xml_sequence=[clean_home_xml])
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.5,
                max_popup_dismiss=5,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            run_dir = tmp_path / "run"
            run_dir.mkdir()
            interceptor = workflow.PopupInterceptor(ctrl, cfg, real_rules, sleep_fn=lambda _: None)

            # 1) 分享弹窗、签到页、微信前台均不得触发清理
            self.assertEqual(interceptor.intercept(run_dir, stage="share", xml_text=share_sheet_xml), [])
            self.assertEqual(interceptor.intercept(run_dir, stage="sign", xml_text=sign_page_xml), [])
            self.assertEqual(interceptor.intercept(run_dir, stage="wx", xml_text=wechat_xml), [])
            raw.click.assert_not_called()

            # 2) 版本更新弹窗命中清理、点击中心并归档弹窗截图
            events = interceptor.intercept(run_dir, stage="promo", xml_text=promo_popup_xml)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["rule"], "version_update_later")
            self.assertTrue(Path(events[0]["screenshot"]).is_file())
            raw.click.assert_called_once_with(450, 1650)

            # 3) 冷启动隐私政策更新须知弹窗命中 com.lynkco.customer:id/agree_text 自动同意
            privacy_xml = (
                "<?xml version='1.0' encoding='UTF-8'?>"
                '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
                '<node resource-id="com.lynkco.customer:id/title_text" text="隐私政策更新须知" bounds="[452,938][892,1012]" clickable="false" />'
                '<node resource-id="com.lynkco.customer:id/disagree_text" text="不同意" bounds="[176,2141][671,2293]" clickable="true" />'
                '<node resource-id="com.lynkco.customer:id/agree_text" text="同意" bounds="[673,2141][1168,2293]" clickable="true" />'
                "</node></hierarchy>"
            )
            events_priv = interceptor.intercept(run_dir, stage="privacy", xml_text=privacy_xml)
            self.assertEqual(len(events_priv), 1)
            self.assertEqual(events_priv[0]["rule"], "privacy_policy_agree")
            self.assertEqual(raw.click.call_args.args, (920, 2217))

    def test_timeout_dismisses_late_popup_and_retries_without_press_back(self) -> None:
        clean_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="com.lynkco.customer:id/target_btn" text="目标" bounds="[100,200][300,300]" clickable="true" />'
            "</node></hierarchy>"
        )
        blocked_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node text="跳过 3s" bounds="[1100,100][1300,200]" clickable="true" />'
            "</node></hierarchy>"
        )
        # pre-step 尚无弹窗 -> 等待目标时弹窗突然覆盖(超时) -> timeout清障命中跳过 -> 重查命中目标
        raw = _make_mock_raw_device(
            xml_sequence=[
                clean_xml,    # pre-step (no popup)
                blocked_xml,  # wait target (timeout=0.0 -> misses)
                blocked_xml,  # timeout interceptor -> hits splash_skip_countdown
                clean_xml,    # interceptor 2nd round -> no more popups
                clean_xml,    # retry wait target -> hits target_btn!
            ]
        )
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        rules_doc = {
            "schema_version": 2,
            "app_package": "com.lynkco.customer",
            "popup_exclude_markers": [],
            "popup_dismiss_rules": [
                {
                    "name": "splash_skip",
                    "category": "splash",
                    "allowed_packages": ["com.lynkco.customer"],
                    "text_regex": r"^跳过",
                }
            ],
            "steps": {
                "demo_step": [{"name": "tap_target", "resource_id": "com.lynkco.customer:id/target_btn"}]
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.0,
                max_popup_dismiss=3,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(ctrl, cfg, rules_doc, poll_interval=0.0, sleep_fn=lambda _: None)
            wf._active_run_dir = tmp_path / "run"
            wf._active_run_dir.mkdir()
            actions = wf._execute_step_sequence("demo_step")

        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["action"], "tap_node_after_popup")
        self.assertEqual(wf.popup_interceptor.total_dismissed, 1)
        raw.press.assert_not_called()

    def test_unknown_blocking_popup_auto_dumps_xml_and_screenshot(self) -> None:
        unknown_popup_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node text="神秘新活动弹窗" bounds="[200,500][1100,1500]" clickable="false" />'
            "</node></hierarchy>"
        )
        raw = _make_mock_raw_device(xml_sequence=[unknown_popup_xml])
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        rules_doc = {
            "schema_version": 2,
            "app_package": "com.lynkco.customer",
            "popup_exclude_markers": [],
            "popup_dismiss_rules": [
                {"name": "skip", "text": "跳过", "allowed_packages": ["com.lynkco.customer"]}
            ],
            "steps": {
                "demo_step": [{"name": "missing_btn", "resource_id": "com.lynkco.customer:id/never_here"}]
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.0,
                max_popup_dismiss=2,
                max_fallback_retries=0,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(ctrl, cfg, rules_doc, poll_interval=0.0, sleep_fn=lambda _: None)
            wf._active_run_dir = tmp_path / "run"
            wf._active_run_dir.mkdir()
            with self.assertRaises(RuntimeError):
                wf._execute_step_sequence("demo_step")

            dump_dirs = list((tmp_path / "ui_dumps").glob("*unknown_blocker_demo_step_missing_btn"))
            self.assertEqual(len(dump_dirs), 1)
            self.assertTrue((dump_dirs[0] / "hierarchy.xml").is_file())
            self.assertTrue((dump_dirs[0] / "screen.png").is_file())
            self.assertTrue((dump_dirs[0] / "nodes_summary.json").is_file())


class TestAutoUnlockAndSleep(unittest.TestCase):
    def tearDown(self) -> None:
        logger.remove()
        common._LOGGING_CONFIGURED = False

    def _make_stateful_lock_device(self, *, unlock_on: str | None) -> tuple[mock.MagicMock, list[str]]:
        state = {"locked": True, "screen_on": False, "bouncer_open": False}
        shell_cmds: list[str] = []

        raw = mock.MagicMock()
        raw.window_size.return_value = (1344, 2992)
        raw.app_current.return_value = {"package": "com.lynkco.customer", "activity": ".Main"}
        raw.screenshot.return_value = _make_fake_image(1344, 2992)
        raw.dump_hierarchy.return_value = SAMPLE_XML

        def fake_shell(cmd: str) -> str:
            shell_cmds.append(cmd)
            if cmd == "input keyevent 224":
                state["screen_on"] = True
                return ""
            if cmd == "input keyevent 223":
                state["screen_on"] = False
                state["locked"] = True
                state["bouncer_open"] = False
                return ""
            if cmd == "input keyevent 66" and state["screen_on"]:
                state["bouncer_open"] = True
                return ""
            if unlock_on == "swipe" and cmd.startswith("input swipe "):
                state["locked"] = False
                return ""
            if (
                unlock_on == "pin"
                and state["bouncer_open"]
                and cmd == "input keyevent 8; input keyevent 9; input keyevent 8; input keyevent 13; input keyevent 66"
            ):
                state["locked"] = False
                return ""
            if "dumpsys power" in cmd:
                return "mWakefulness=Awake\n" if state["screen_on"] else "mWakefulness=Asleep\n"
            if "dumpsys window policy" in cmd:
                return "mShowingLockscreen=true\n" if state["locked"] else "mShowingLockscreen=false\n"
            if "dumpsys trust" in cmd:
                return "deviceLocked=1\n" if state["locked"] else "deviceLocked=0\n"
            return ""

        raw.shell.side_effect = fake_shell
        return raw, shell_cmds

    def test_already_unlocked_skips_unlock_and_never_sleeps(self) -> None:
        raw = _make_mock_raw_device(screen_on=True)
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=1.0,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=Path(tmp) / "d",
                runs_dir=Path(tmp) / "r",
                unlock_mode="pin",
                unlock_pin="1216",
                lock_after_run=True,
            )
            outcome = unlock.unlock_device_if_needed(ctrl, cfg, sleep_fn=lambda _: None)
            self.assertFalse(outcome.attempted)
            self.assertFalse(outcome.unlocked_by_script)
            self.assertFalse(unlock.lock_screen_if_needed(ctrl, cfg, outcome))

    def test_pin_unlock_success_and_auto_sleep(self) -> None:
        raw, cmds = self._make_stateful_lock_device(unlock_on="pin")
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=1.0,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=Path(tmp) / "d",
                runs_dir=Path(tmp) / "r",
                unlock_mode="pin",
                unlock_pin="1216",
                lock_after_run=True,
            )
            outcome = unlock.unlock_device_if_needed(ctrl, cfg, sleep_fn=lambda _: None)
            self.assertTrue(outcome.attempted)
            self.assertTrue(outcome.unlocked_by_script)
            self.assertIn("input keyevent 224", cmds)
            self.assertIn("input keyevent 66", cmds)
            self.assertEqual(
                cmds.count(
                    "input keyevent 8; input keyevent 9; input keyevent 8; input keyevent 13; input keyevent 66"
                ),
                1,
            )
            self.assertTrue(unlock.lock_screen_if_needed(ctrl, cfg, outcome))
            self.assertIn("input keyevent 223", cmds)

    def test_pin_unlock_failure_strictly_once_aborts_and_triggers_bark_alert(self) -> None:
        raw, cmds = self._make_stateful_lock_device(unlock_on=None)  # 始终锁屏，模拟 PIN 解锁失败
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        notify_calls: list[dict] = []

        def fake_notify(**kwargs):
            notify_calls.append(kwargs)
            return {"bark": {"code": 200}}

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=1.0,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
                unlock_mode="pin",
                unlock_pin="1216",
                lock_after_run=True,
            )
            wf = workflow.UIWorkflowRunner(
                ctrl,
                cfg,
                {"app_package": "com.lynkco.customer", "steps": {}},
                poll_interval=0.0,
                sleep_fn=lambda _: None,
                notify_fn=fake_notify,
            )
            res = wf.run(do_share=True, do_notify=True)

        self.assertEqual(res["status"], "unlock_failed")
        self.assertFalse(res["locked_after_run"])
        # 硬性单次限制：PIN 注入命令严禁超过 1 次
        pin_cmd = "input keyevent 8; input keyevent 9; input keyevent 8; input keyevent 13; input keyevent 66"
        self.assertEqual(cmds.count(pin_cmd), 1)
        self.assertNotIn("input keyevent 223", cmds)
        raw.click.assert_not_called()
        raw.app_start.assert_not_called()
        # 触发 Bark 告警，且不泄露明文 PIN
        self.assertEqual(len(notify_calls), 1)
        self.assertIn("自动解锁失败告警", notify_calls[0]["title"])
        self.assertNotIn("1216", notify_calls[0]["markdown_body"])
        self.assertNotIn("1216", res["error"])

    def test_swipe_mode_success_and_failure(self) -> None:
        raw_ok, cmds_ok = self._make_stateful_lock_device(unlock_on="swipe")
        ctrl_ok = device.DeviceController("TESTSERIAL0001", raw_ok)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=1.0,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=Path(tmp) / "d",
                runs_dir=Path(tmp) / "r",
                unlock_mode="swipe",
                lock_after_run=True,
            )
            outcome = unlock.unlock_device_if_needed(ctrl_ok, cfg, sleep_fn=lambda _: None)
            self.assertTrue(outcome.unlocked_by_script)
            self.assertEqual(outcome.mode, "swipe")
            self.assertFalse(any("input keyevent 8" in c for c in cmds_ok))

            raw_fail, cmds_fail = self._make_stateful_lock_device(unlock_on=None)
            ctrl_fail = device.DeviceController("TESTSERIAL0001", raw_fail)
            with self.assertRaises(unlock.DeviceUnlockFailedError):
                unlock.unlock_device_if_needed(ctrl_fail, cfg, sleep_fn=lambda _: None)
            self.assertEqual(sum(1 for c in cmds_fail if c.startswith("input swipe ")), 1)


class TestLoopbackAndTermuxCompat(unittest.TestCase):
    def tearDown(self) -> None:
        logger.remove()
        common._LOGGING_CONFIGURED = False

    def test_auto_loopback_resolves_online_loopback_and_preserves_exact_serial(self) -> None:
        fake_adb = mock.MagicMock()
        fake_adb.list.return_value = [
            mock.MagicMock(serial="TESTSERIAL0001", state="device"),
            mock.MagicMock(serial="127.0.0.1:5555", state="offline"),
            mock.MagicMock(serial="127.0.0.1:41235", state="device"),
        ]
        # 1) auto-loopback 仅匹配在线 127.0.0.1:*，忽略 USB 与 offline
        self.assertEqual(
            device.resolve_target_serial("auto-loopback", adb_client=fake_adb),
            "127.0.0.1:41235",
        )

        # 2) 多个在线回环端口时，优先 Android 无线调试高端口 (>=30000)
        fake_adb.list.return_value = [
            mock.MagicMock(serial="127.0.0.1:5555", state="device"),
            mock.MagicMock(serial="127.0.0.1:38899", state="device"),
        ]
        self.assertEqual(
            device.resolve_target_serial("auto-loopback", adb_client=fake_adb),
            "127.0.0.1:38899",
        )

        # 3) DeviceController.connect 显式传递解析后的回环地址给 u2.connect
        fake_u2 = mock.MagicMock()
        fake_u2.connect.return_value = _make_mock_raw_device()
        ctrl = device.DeviceController.connect(
            "auto-loopback", u2_module=fake_u2, adb_client=fake_adb
        )
        fake_u2.connect.assert_called_once_with("127.0.0.1:38899")
        self.assertEqual(ctrl.serial, "127.0.0.1:38899")

        # 4) 无在线回环设备时绝不回退连接 USB 设备
        fake_adb.list.return_value = [
            mock.MagicMock(serial="TESTSERIAL0001", state="device"),
            mock.MagicMock(serial="127.0.0.1:41235", state="offline"),
        ]
        with self.assertRaises(device.DeviceNotConnectedError) as ctx:
            device.resolve_target_serial("auto-loopback", adb_client=fake_adb)
        self.assertIn("127.0.0.1", str(ctx.exception))

        # 5) 精确序列号模式保持原有强绑定，不受影响
        self.assertEqual(
            device.resolve_target_serial("TESTSERIAL0001", adb_client=fake_adb),
            "TESTSERIAL0001",
        )

    def test_daily_done_lock_skip_if_done_and_force_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_file = tmp_path / "daily_done.json"

            # 1) 仅当 sign 与 share 均成功时才允许写入
            self.assertFalse(
                daily_state.should_record_daily_done(
                    {
                        "status": "success",
                        "sign": {"status": "signed"},
                        "share": {"status": "skipped"},
                    }
                )
            )
            self.assertTrue(
                daily_state.should_record_daily_done(
                    {
                        "status": "success",
                        "sign": {"status": "already_signed"},
                        "share": {"status": "shared"},
                    }
                )
            )

            # 2) 未写入前 --check-done-only 返回 3
            env = {"ANDROID_SERIAL": "auto-loopback", "WORKSPACE_DIR": str(tmp_path)}
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch("src.ui_auto.runner.load_project_env"),
                mock.patch(
                    "src.ui_auto.runner.DeviceController.connect",
                    side_effect=AssertionError("检查状态锁不应连接设备"),
                ),
            ):
                self.assertEqual(runner.main(["--check-done-only", "--no-file-log"]), 3)

            # 3) 写入昨日记录：不算今日完成
            daily_state.record_daily_done(
                state_file,
                {
                    "serial": "127.0.0.1:41235",
                    "run_id": "old_run",
                    "sign": {"status": "signed"},
                    "share": {"status": "shared"},
                },
                today="2000-01-01",
            )
            done_old, _ = daily_state.is_done_today(state_file)
            self.assertFalse(done_old)

            # 4) 写入今日记录：--check-done-only 返回 0，--skip-if-done 零连接直接退出
            daily_state.record_daily_done(
                state_file,
                {
                    "serial": "127.0.0.1:41235",
                    "run_id": "today_run",
                    "sign": {"status": "already_signed"},
                    "share": {"status": "shared"},
                },
            )
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch("src.ui_auto.runner.load_project_env"),
                mock.patch(
                    "src.ui_auto.runner.DeviceController.connect",
                    side_effect=AssertionError("--skip-if-done 命中时绝不应连接设备或亮屏解锁"),
                ),
                mock.patch("src.ui_auto.runner.send_notifications") as m_skip_notify_off,
            ):
                self.assertEqual(runner.main(["--check-done-only", "--no-file-log"]), 0)
                self.assertEqual(runner.main(["--skip-if-done", "--no-file-log"]), 0)
                m_skip_notify_off.assert_not_called()

            # 4b) 开启 UI_NOTIFY_ON_SKIP=true 时，--skip-if-done 与 --check-done-only --notify-on-skip 发送轻量跳过通知且仍不连设备
            env_notify = {**env, "UI_NOTIFY_ON_SKIP": "true"}
            with (
                mock.patch.dict(os.environ, env_notify, clear=True),
                mock.patch("src.ui_auto.runner.load_project_env"),
                mock.patch(
                    "src.ui_auto.runner.DeviceController.connect",
                    side_effect=AssertionError("命中跳过通知时仍绝不应连接设备"),
                ),
                mock.patch(
                    "src.ui_auto.runner.send_notifications",
                    return_value={"bark": {"code": 200}},
                ) as m_skip_notify_on,
            ):
                self.assertEqual(
                    runner.main(["--check-done-only", "--notify-on-skip", "--no-file-log"]), 0
                )
                self.assertEqual(runner.main(["--skip-if-done", "--no-file-log"]), 0)
                self.assertEqual(m_skip_notify_on.call_count, 2)
                self.assertIn("今日任务已跳过", m_skip_notify_on.call_args.kwargs["title"])
                # --no-notify 强制静默
                self.assertEqual(
                    runner.main(["--skip-if-done", "--no-notify", "--no-file-log"]), 0
                )
                self.assertEqual(m_skip_notify_on.call_count, 2)

            # 5) 传 --force 时忽略当日状态锁并正常连接执行
            fake_ctrl = mock.MagicMock()
            fake_wf_instance = mock.MagicMock()
            fake_wf_instance.run.return_value = {"status": "success"}
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch("src.ui_auto.runner.load_project_env"),
                mock.patch("src.ui_auto.runner.DeviceController.connect", return_value=fake_ctrl) as m_conn,
                mock.patch("src.ui_auto.runner.UIWorkflowRunner", return_value=fake_wf_instance),
            ):
                rc = runner.main(["--skip-if-done", "--force", "--no-notify", "--no-file-log"])
            self.assertEqual(rc, 0)
            m_conn.assert_called_once_with("auto-loopback")
            fake_wf_instance.run.assert_called_once_with(do_share=True, do_notify=False)

    def test_adb_offline_alert_cli_and_loopback_connect_failure_notifies_bark(self) -> None:
        with (
            mock.patch("src.ui_auto.runner.load_project_env"),
            mock.patch(
                "src.ui_auto.runner.DeviceController.connect",
                side_effect=AssertionError("--notify-adb-offline 不应连接手机"),
            ),
            mock.patch(
                "src.ui_auto.runner.send_notifications",
                return_value={"bark": {"code": 200}},
            ) as m_notify,
        ):
            rc = runner.main(["--notify-adb-offline", "无线调试断开", "--no-file-log"])
        self.assertEqual(rc, 0)
        m_notify.assert_called_once()
        self.assertIn("回环ADB断连告警", m_notify.call_args.kwargs["title"])
        self.assertIn("无线调试断开", m_notify.call_args.kwargs["markdown_body"])

        # auto-loopback 连接失败时自动发送 Bark 离线告警
        with (
            mock.patch.dict(os.environ, {"ANDROID_SERIAL": "auto-loopback"}, clear=True),
            mock.patch("src.ui_auto.runner.load_project_env"),
            mock.patch(
                "src.ui_auto.runner.DeviceController.connect",
                side_effect=device.DeviceNotConnectedError("未发现 127.0.0.1 在线设备"),
            ),
            mock.patch(
                "src.ui_auto.runner.send_notifications",
                return_value={"bark": {"code": 200}},
            ) as m_notify2,
        ):
            rc2 = runner.main(["--no-file-log"])
        self.assertEqual(rc2, 1)
        m_notify2.assert_called_once()
        self.assertIn("127.0.0.1", m_notify2.call_args.kwargs["markdown_body"])

    def test_no_pillow_environment_allows_regular_workflow_and_guards_dry_run(self) -> None:
        # 1) 静态 AST 校验：src/ui_auto/ 所有模块均不允许顶层导入 PIL（防止无 Pillow 环境 import 崩溃）
        ui_auto_dir = Path(config.__file__).parent
        for py_file in sorted(ui_auto_dir.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(
                            alias.name == "PIL" or alias.name.startswith("PIL."),
                            f"{py_file.name} 不应顶层导入 PIL",
                        )
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    self.assertFalse(
                        mod == "PIL" or mod.startswith("PIL."),
                        f"{py_file.name} 不应顶层 from PIL 导入",
                    )

        # 2) 无 Pillow 环境下：常规签到+分享流程截屏自动降级跳过，主任务成功并落盘 daily_done.json
        no_popup_xml = SAMPLE_XML.replace(
            'text="关闭广告" resource-id="com.example.demo:id/btn_close_ad"',
            'text="" resource-id=""',
        )
        raw = _make_mock_raw_device(xml_sequence=[no_popup_xml])

        def no_pil_screenshot(*args, **kwargs):
            if kwargs.get("format") == "raw":
                raise RuntimeError("raw unsupported in mock")
            raise ModuleNotFoundError("No module named 'PIL'")

        raw.screenshot.side_effect = no_pil_screenshot
        ctrl = device.DeviceController("127.0.0.1:41235", raw)
        rules_doc = {
            "schema_version": 2,
            "app_package": "com.example.demo",
            "popup_dismiss_rules": [],
            "steps": {
                "open_sign": [{"name": "enter_sign", "resource_id": "com.example.demo:id/btn_sign"}],
                "already_signed_markers": [{"name": "signed", "text": "今日已签到"}],
                "open_post": [{"name": "pick_post", "resource_id": "com.example.demo:id/btn_sign"}],
                "open_share": [{"name": "tap_share", "description": "分享此帖子"}],
                "complete_share": [{"name": "confirm_share", "description": "分享此帖子"}],
                "share_success_markers": [{"name": "share_ok", "text_regex": r"分享成功"}],
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_file = tmp_path / "daily_done.json"
            cfg = config.UIAutoConfig(
                serial="127.0.0.1:41235",
                app_package="com.example.demo",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.5,
                max_popup_dismiss=2,
                max_fallback_retries=0,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
                daily_state_file=state_file,
            )
            wf = workflow.UIWorkflowRunner(
                ctrl,
                cfg,
                rules_doc,
                poll_interval=0.0,
                sleep_fn=lambda _: None,
            )
            res = wf.run(do_share=True, do_notify=False)
            self.assertEqual(res["status"], "success")
            self.assertTrue(res.get("daily_done_recorded"))
            self.assertTrue(state_file.is_file())
            done_flag, _ = daily_state.is_done_today(state_file)
            self.assertTrue(done_flag)

            # 3) --dry-run 绘红框缺少 Pillow 时给出清晰可操作提示
            with mock.patch.dict(sys.modules, {"PIL": None, "PIL.ImageDraw": None}):
                with self.assertRaises(RuntimeError) as ctx:
                    selectors.render_dry_run_preview(
                        mock.MagicMock(), [], tmp_path / "preview.png"
                    )
                self.assertIn("Pillow", str(ctx.exception))

    def test_mdns_adb_parses_compressed_srv_packet_and_discovers_ports(self) -> None:
        import struct

        # 构造含 DNS 名称压缩指针的真实风格 mDNS 响应包：
        # PTR: _adb-tls-connect._tcp.local -> adb-TESTSERIAL0001-3JjKSq._adb-tls-connect._tcp.local
        # SRV: adb-TESTSERIAL0001-3JjKSq._adb-tls-connect._tcp.local -> port 41961
        svc_name = mdns_adb.encode_dns_name("_adb-tls-connect._tcp.local")
        inst_prefix = b"\x19adb-TESTSERIAL0001-3JjKSq"
        header = struct.pack("!HHHHHH", 0, 0x8400, 0, 2, 0, 0)
        # RR1 (PTR) at offset 12 -> service name starts at offset 12
        ptr_rdata = inst_prefix + struct.pack("!H", 0xC000 | 12)
        rr1 = svc_name + struct.pack("!HHIH", mdns_adb.DNS_TYPE_PTR, 1, 120, len(ptr_rdata)) + ptr_rdata
        inst_offset = 12 + len(svc_name) + 10
        # RR2 (SRV) referencing inst_offset via pointer
        target_name = mdns_adb.encode_dns_name("Android_A7D0XNBS.local")
        srv_rdata = struct.pack("!HHH", 0, 0, 41961) + target_name
        rr2 = struct.pack("!H", 0xC000 | inst_offset) + struct.pack(
            "!HHIH", mdns_adb.DNS_TYPE_SRV, 1, 120, len(srv_rdata)
        ) + srv_rdata
        pkt = header + rr1 + rr2

        hits = mdns_adb.parse_adb_srv_ports(pkt)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][1], 41961)
        self.assertIn("TESTSERIAL0001", hits[0][0])

        # 畸形/循环指针报文不崩溃、返回空
        bad_ptr_pkt = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c" + b"\x00" * 12
        self.assertEqual(mdns_adb.parse_adb_srv_ports(bad_ptr_pkt), [])

        # discover_adb_tls_ports 走 Mock socket 返回去重排序端口
        import socket as _sock

        fake_sock = mock.MagicMock()
        fake_sock.recvfrom.side_effect = [
            (pkt, ("192.168.1.254", 5353)),
            _sock.timeout(),
        ]
        ports = mdns_adb.discover_adb_tls_ports(
            timeout=1.0, attempts=1, socket_factory=lambda *a, **kw: fake_sock
        )
        self.assertEqual(ports, [41961])
        fake_sock.sendto.assert_called_once()
        fake_sock.close.assert_called_once()


class TestOpenShareRecoveryAndGuards(unittest.TestCase):
    def tearDown(self) -> None:
        logger.remove()
        common._LOGGING_CONFIGURED = False

    def test_open_share_failure_dumps_before_back_and_recovers_on_next_post_card(self) -> None:
        sign_only_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="sign_task" text="" bounds="[0,1425][1344,2814]" clickable="false" />'
            '<node resource-id="" text="已签到" bounds="[69,2709][1269,2853]" clickable="false" />'
            "</node></hierarchy>"
        )
        explore_card0_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="com.lynkco.customer:id/ly_tab_explore" bounds="[0,2751][269,2920]" clickable="true" />'
            '<node resource-id="com.lynkco.customer:id/ll_parent" bounds="[69,1735][1275,2751]" clickable="true">'
            '<node resource-id="com.lynkco.customer:id/tv_title" text="视频活动卡片A" bounds="[69,2039][1275,2122]" />'
            "</node>"
            "</node></hierarchy>"
        )
        non_shareable_detail_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node text="视频详情无分享图标" bounds="[100,400][800,500]" clickable="false" />'
            "</node></hierarchy>"
        )
        explore_scrolled_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="com.lynkco.customer:id/ly_tab_explore" bounds="[0,2751][269,2920]" clickable="true" />'
            '<node resource-id="com.lynkco.customer:id/ll_parent" bounds="[69,480][1275,1400]" clickable="true">'
            '<node resource-id="com.lynkco.customer:id/tv_title" text="视频活动卡片A" bounds="[69,700][1275,800]" />'
            "</node>"
            '<node resource-id="com.lynkco.customer:id/ll_parent" bounds="[69,1450][1275,2350]" clickable="true">'
            '<node resource-id="com.lynkco.customer:id/tv_title" text="正常文章卡片B" bounds="[69,1650][1275,1750]" />'
            "</node>"
            "</node></hierarchy>"
        )
        shareable_post_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node content-desc="\ue61b" bounds="[1101,2734][1166,2799]" clickable="false" />'
            '<node content-desc="微信好友" bounds="[441,2315][613,2387]" clickable="false" />'
            "</node></hierarchy>"
        )
        wx_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.tencent.mm" bounds="[0,0][1344,2992]" /></hierarchy>'
        )

        raw = _make_mock_raw_device(
            xml_sequence=[
                sign_only_xml,             # LAUNCH_APP foreground check
                sign_only_xml,             # CLEAR_POPUPS
                sign_only_xml,             # _run_daily_sign already_on_sign
                sign_only_xml,             # _run_daily_sign idempotent check
                sign_only_xml,             # _run_post_share still_on_sign -> press_back
                explore_card0_xml,         # pre open_post tap_tab_explore
                explore_card0_xml,         # wait tap_tab_explore
                explore_card0_xml,         # pre open_post tap_first_post_card
                explore_card0_xml,         # wait tap_first_post_card (Card A)
                non_shareable_detail_xml,  # pre open_share (Card A)
                non_shareable_detail_xml,  # wait open_share (Card A -> misses)
                non_shareable_detail_xml,  # timeout popup check (Card A)
                non_shareable_detail_xml,  # dump_unknown_blocker(open_share_card_0) BEFORE back
                non_shareable_detail_xml,  # _return_to_explore_feed initial check -> press_back
                explore_card0_xml,         # _return_to_explore_feed popup check
                explore_card0_xml,         # _return_to_explore_feed re-dump -> sees ll_parent
                explore_scrolled_xml,      # _scroll_and_tap_next_post_card popup check
                explore_scrolled_xml,      # _scroll_and_tap_next_post_card -> skips Card A, taps Card B
                shareable_post_xml,        # pre open_share (Card B)
                shareable_post_xml,        # wait open_share (Card B -> hits \ue61b)
                shareable_post_xml,        # pre complete_share
                shareable_post_xml,        # wait tap_share_wechat_friend
                wx_xml,                    # wx_select_first_recent_chat
                wx_xml,                    # wx_confirm_send_btn
                wx_xml,                    # wx_stay_in_wechat_btn
                wx_xml,                    # wx_open_shared_card
                wx_xml,                    # return to lynkco foreground check -> app_start
                explore_scrolled_xml,      # _read_mine_metrics
            ],
            current_app={"package": "com.lynkco.customer", "activity": ".Main"},
        )
        raw.window_size.return_value = (1344, 2992)
        shell_cmds: list[str] = []
        orig_shell = raw.shell.side_effect

        def tracking_shell(cmd: str) -> str:
            shell_cmds.append(cmd)
            return orig_shell(cmd)

        raw.shell.side_effect = tracking_shell

        rules_doc = config.load_rules(config.DEFAULT_RULES_FILE)
        ctrl = device.DeviceController("TESTSERIAL0001", raw)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.0,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(
                ctrl,
                cfg,
                rules_doc,
                poll_interval=0.0,
                sleep_fn=lambda _: None,
            )
            res = wf.run(do_share=True, do_notify=False)

            dump_dirs = list(
                (tmp_path / "ui_dumps").glob("*unknown_blocker_open_share_card_0_tap_post_share_icon")
            )
            self.assertEqual(len(dump_dirs), 1)
            dumped_xml = (dump_dirs[0] / "hierarchy.xml").read_text(encoding="utf-8")
            self.assertIn("视频详情无分享图标", dumped_xml)
            self.assertNotIn("ll_parent", dumped_xml)

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["share"]["status"], "shared")
        self.assertTrue(any(c.startswith("input swipe ") for c in shell_cmds))
        click_coords = [c.args for c in raw.click.call_args_list]
        self.assertIn((672, 2243), click_coords)  # Card A
        self.assertIn((672, 1900), click_coords)  # Card B (Card A skipped by fingerprint)
        self.assertIn((1133, 2766), click_coords)  # \ue61b on Card B

    def test_execute_step_sequence_dumps_first_timeout_before_press_back(self) -> None:
        blocked_detail_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node text="首次超时页面现场" bounds="[100,400][800,500]" clickable="false" />'
            "</node></hierarchy>"
        )
        recovered_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="com.lynkco.customer:id/target" text="恢复目标" bounds="[100,500][400,600]" clickable="true" />'
            "</node></hierarchy>"
        )
        raw = _make_mock_raw_device(
            xml_sequence=[
                blocked_detail_xml,  # attempt 0 wait -> misses (popup_dismiss_rules=[] skips intercept dump)
                blocked_detail_xml,  # first_timeout dump BEFORE press_back
                recovered_xml,       # attempt 1 wait -> hits target
            ]
        )
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        rules_doc = {
            "schema_version": 1,
            "app_package": "com.lynkco.customer",
            "popup_dismiss_rules": [],
            "steps": {
                "demo_step": [{"name": "target", "resource_id": "com.lynkco.customer:id/target"}]
            },
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dumps_dir = tmp_path / "ui_dumps"
            saw_dump_before_back: list[bool] = []

            def check_dump_on_press(key: str) -> None:
                dirs = list(dumps_dir.glob("*unknown_blocker_demo_step_first_timeout_target"))
                saw_dump_before_back.append(len(dirs) == 1)

            raw.press.side_effect = check_dump_on_press
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.0,
                max_popup_dismiss=1,
                max_fallback_retries=1,
                dumps_dir=dumps_dir,
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(
                ctrl, cfg, rules_doc, poll_interval=0.0, sleep_fn=lambda _: None
            )
            wf._active_run_dir = tmp_path / "run"
            wf._active_run_dir.mkdir()
            actions = wf._execute_step_sequence("demo_step")

            self.assertEqual(saw_dump_before_back, [True])
            dirs = list(dumps_dir.glob("*unknown_blocker_demo_step_first_timeout_target"))
            self.assertEqual(len(dirs), 1)
            self.assertIn("首次超时页面现场", (dirs[0] / "hierarchy.xml").read_text(encoding="utf-8"))

        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["action"], "tap_node")
        raw.click.assert_called_once_with(250, 550)

    def test_daily_sign_dismisses_sign_guide_overlay_before_signing(self) -> None:
        guide_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="sign_task" text="" bounds="[0,1416][1344,1500]" clickable="false" />'
            '<node text="签到按钮放在这里哦~" bounds="[657,2118][1203,2214]" clickable="false" />'
            '<node text="sign_guide_i_know_btn_dark" bounds="[660,2268][969,2382]" clickable="false" />'
            '<node text="立即签到" bounds="[69,2709][1269,2853]" clickable="false" />'
            "</node></hierarchy>"
        )
        unsigned_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="sign_task" text="" bounds="[0,1416][1344,1500]" clickable="false" />'
            '<node text="立即签到" bounds="[69,2709][1269,2853]" clickable="false" />'
            "</node></hierarchy>"
        )
        signed_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
            '<node resource-id="sign_task" text="" bounds="[0,1416][1344,1500]" clickable="false" />'
            '<node text="已签到" bounds="[69,2709][1269,2853]" clickable="false" />'
            "</node></hierarchy>"
        )
        raw = _make_mock_raw_device(
            xml_sequence=[
                guide_xml,     # already_on_sign check -> True
                guide_xml,     # idempotent loop iter 1 -> dismisses guide
                unsigned_xml,  # idempotent loop iter 2 -> matches 立即签到
                signed_xml,    # sign_success_markers -> 已签到
            ]
        )
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        rules_doc = config.load_rules(config.DEFAULT_RULES_FILE)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=1.0,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(
                ctrl, cfg, rules_doc, poll_interval=0.0, sleep_fn=lambda _: None
            )
            sign_res = wf._run_daily_sign()

        self.assertEqual(sign_res["status"], "signed")
        self.assertEqual(
            [c.args for c in raw.click.call_args_list],
            [(814, 2325), (669, 2781)],
        )

    def test_swipe_ratio_enforces_lock_guard_and_sends_input_swipe(self) -> None:
        raw_unlocked = _make_mock_raw_device(screen_on=True)
        raw_unlocked.window_size.return_value = (1344, 2992)
        cmds_unlocked: list[str] = []
        orig_shell = raw_unlocked.shell.side_effect

        def capture_shell(cmd: str) -> str:
            cmds_unlocked.append(cmd)
            return orig_shell(cmd)

        raw_unlocked.shell.side_effect = capture_shell
        ctrl_unlocked = device.DeviceController("TESTSERIAL0001", raw_unlocked)
        ctrl_unlocked.swipe_ratio(0.5, 0.78, 0.5, 0.24, duration_ms=350, reason="next_card")
        self.assertIn("input swipe 672 2333 672 718 350", cmds_unlocked)

        raw_locked = _make_mock_raw_device(screen_on=False)
        cmds_locked: list[str] = []
        orig_locked_shell = raw_locked.shell.side_effect

        def capture_locked_shell(cmd: str) -> str:
            cmds_locked.append(cmd)
            return orig_locked_shell(cmd)

        raw_locked.shell.side_effect = capture_locked_shell
        ctrl_locked = device.DeviceController("TESTSERIAL0001", raw_locked)
        with self.assertRaises(device.DeviceLockedError):
            ctrl_locked.swipe_ratio(0.5, 0.78, 0.5, 0.24, duration_ms=350, reason="locked")
        self.assertFalse(any(c.startswith("input swipe ") for c in cmds_locked))

    def test_settlement_metrics_navigates_to_my_and_pulls_to_refresh_delayed_rewards(self) -> None:
        state = {"screen": "home", "signed": False, "my_pulls": 0}
        pull_swipes: list[str] = []

        def render_xml(compressed: bool = False) -> str:
            scr = state["screen"]
            if scr == "home":
                return (
                    "<?xml version='1.0' encoding='UTF-8'?>"
                    '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
                    '<node resource-id="com.lynkco.customer:id/ly_tab_explore" bounds="[0,2751][269,2920]" clickable="true" />'
                    '<node resource-id="com.lynkco.customer:id/ly_tab_my" bounds="[1075,2751][1344,2920]" clickable="true" />'
                    '<node resource-id="com.lynkco.customer:id/ll_parent" bounds="[69,1068][1275,2400]" clickable="true">'
                    '<node resource-id="com.lynkco.customer:id/tv_title" text="测试文章" bounds="[69,1200][1200,1300]" />'
                    "</node></node></hierarchy>"
                )
            if scr == "my":
                pulls = state["my_pulls"]
                if pulls == 0:
                    co_val, en_val = "501", "1502"
                elif pulls == 1:
                    co_val, en_val = "506", "1502"
                else:
                    co_val, en_val = "511", "1512"
                return (
                    "<?xml version='1.0' encoding='UTF-8'?>"
                    '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
                    '<node resource-id="com.lynkco.customer:id/mine_root_ly" bounds="[0,0][1344,2920]" clickable="false" />'
                    '<node resource-id="com.lynkco.customer:id/signIn" text="签到" bounds="[1049,453][1275,543]" clickable="true" />'
                    f'<node resource-id="com.lynkco.customer:id/points_score" text="{co_val}" bounds="[148,1047][252,1119]" clickable="true" />'
                    f'<node resource-id="com.lynkco.customer:id/energy_body_value" text="{en_val}" bounds="[445,1047][585,1119]" clickable="true" />'
                    '<node resource-id="com.lynkco.customer:id/ly_tab_explore" bounds="[0,2751][269,2920]" clickable="true" />'
                    '<node resource-id="com.lynkco.customer:id/ly_tab_my" bounds="[1075,2751][1344,2920]" clickable="true" />'
                    "</node></hierarchy>"
                )
            if scr == "sign":
                sign_txt = "已签到" if state["signed"] else "立即签到"
                return (
                    "<?xml version='1.0' encoding='UTF-8'?>"
                    '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
                    '<node resource-id="sign_task" text="" bounds="[0,1425][1344,2814]" clickable="false" />'
                    f'<node text="{sign_txt}" bounds="[69,2709][1269,2853]" clickable="false" />'
                    "</node></hierarchy>"
                )
            if scr == "post":
                return (
                    "<?xml version='1.0' encoding='UTF-8'?>"
                    '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
                    '<node resource-id="articleContent" bounds="[0,200][1344,2600]" clickable="false" />'
                    '<node content-desc="\ue61b" bounds="[1077,2734][1142,2799]" clickable="false" />'
                    "</node></hierarchy>"
                )
            if scr == "share_sheet":
                return (
                    "<?xml version='1.0' encoding='UTF-8'?>"
                    '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
                    '<node content-desc="分享到" bounds="[100,2000][300,2060]" clickable="false" />'
                    '<node content-desc="微信好友" bounds="[441,2315][613,2387]" clickable="false" />'
                    "</node></hierarchy>"
                )
            return (
                "<?xml version='1.0' encoding='UTF-8'?>"
                '<hierarchy><node package="com.tencent.mm" bounds="[0,0][1344,2992]" /></hierarchy>'
            )

        raw = _make_mock_raw_device(current_app={"package": "com.lynkco.customer", "activity": ".Main"})
        raw.window_size.return_value = (1344, 2992)
        raw.dump_hierarchy.side_effect = render_xml

        def fake_click(x: int, y: int) -> None:
            scr = state["screen"]
            if scr in ("home", "my") and x >= 1000 and y >= 2700:
                state["screen"] = "my"
            elif scr in ("home", "my") and x <= 300 and y >= 2700:
                state["screen"] = "home"
            elif scr == "my" and y <= 600:
                state["screen"] = "sign"
            elif scr == "sign" and y >= 2600:
                state["signed"] = True
            elif scr == "home" and 1000 <= y <= 2500:
                state["screen"] = "post"
            elif scr == "post" and x >= 1000 and y >= 2700:
                state["screen"] = "share_sheet"
            elif scr == "share_sheet":
                state["screen"] = "wechat"

        def fake_press(key: str) -> None:
            if key == "back":
                if state["screen"] == "sign":
                    state["screen"] = "my"
                elif state["screen"] in ("post", "share_sheet"):
                    state["screen"] = "home"

        def fake_app_start(pkg: str, stop: bool = False) -> None:
            if pkg == "com.lynkco.customer" and state["screen"] == "wechat":
                state["screen"] = "post"

        orig_shell = raw.shell.side_effect

        def fake_shell(cmd: str) -> str:
            if cmd.startswith("input swipe ") and state["screen"] == "my":
                parts = cmd.split()
                if len(parts) >= 6 and int(parts[5]) > int(parts[3]):
                    pull_swipes.append(cmd)
                    state["my_pulls"] += 1
                return ""
            return orig_shell(cmd)

        raw.click.side_effect = fake_click
        raw.press.side_effect = fake_press
        raw.app_start.side_effect = fake_app_start
        raw.shell.side_effect = fake_shell

        rules_doc = config.load_rules(config.DEFAULT_RULES_FILE)
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.5,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(
                ctrl, cfg, rules_doc, poll_interval=0.0, sleep_fn=lambda _: None
            )
            res = wf.run(do_share=True, do_notify=False)

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["metrics_after"], {"co_points": "511", "energy": "1512"})
        self.assertGreaterEqual(len(pull_swipes), 2)
        for cmd in pull_swipes:
            parts = cmd.split()
            self.assertGreaterEqual(int(parts[3]), int(2992 * 0.20))
            self.assertGreater(int(parts[5]), int(parts[3]))
        report = workflow.build_ui_markdown_report(res)
        self.assertIn("511", report)
        self.assertIn("1512", report)

    def test_settlement_metrics_taps_my_tab_even_when_explore_caches_offscreen_mine(self) -> None:
        state = {"screen": "explore_with_cached_mine", "my_pulls": 0}
        swiped_screens: list[str] = []

        def render_xml(compressed: bool = False) -> str:
            if state["screen"] == "explore_with_cached_mine":
                return (
                    "<?xml version='1.0' encoding='UTF-8'?>"
                    '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
                    '<node resource-id="com.lynkco.customer:id/mine_root_ly" bounds="[1344,0][2688,2751]" clickable="false" />'
                    '<node resource-id="com.lynkco.customer:id/points_score" text="501" bounds="[1492,1047][1596,1119]" clickable="true" />'
                    '<node resource-id="com.lynkco.customer:id/energy_body_value" text="1502" bounds="[1789,1047][1929,1119]" clickable="true" />'
                    '<node resource-id="com.lynkco.customer:id/ly_tab_explore" bounds="[0,2751][269,2920]" clickable="true" />'
                    '<node resource-id="com.lynkco.customer:id/ly_tab_my" bounds="[1075,2751][1344,2920]" clickable="true" />'
                    "</node></hierarchy>"
                )
            co_val, en_val = ("501", "1502") if state["my_pulls"] == 0 else ("511", "1512")
            return (
                "<?xml version='1.0' encoding='UTF-8'?>"
                '<hierarchy><node package="com.lynkco.customer" bounds="[0,0][1344,2992]">'
                '<node resource-id="com.lynkco.customer:id/mine_root_ly" bounds="[0,0][1344,2751]" clickable="false" />'
                f'<node resource-id="com.lynkco.customer:id/points_score" text="{co_val}" bounds="[148,1047][252,1119]" clickable="true" />'
                f'<node resource-id="com.lynkco.customer:id/energy_body_value" text="{en_val}" bounds="[445,1047][585,1119]" clickable="true" />'
                '<node resource-id="com.lynkco.customer:id/ly_tab_explore" bounds="[0,2751][269,2920]" clickable="true" />'
                '<node resource-id="com.lynkco.customer:id/ly_tab_my" bounds="[1075,2751][1344,2920]" clickable="true" />'
                "</node></hierarchy>"
            )

        raw = _make_mock_raw_device(current_app={"package": "com.lynkco.customer", "activity": ".Main"})
        raw.window_size.return_value = (1344, 2992)
        raw.dump_hierarchy.side_effect = render_xml

        def fake_click(x: int, y: int) -> None:
            if x >= 1000 and y >= 2700:
                state["screen"] = "my"

        orig_shell = raw.shell.side_effect

        def fake_shell(cmd: str) -> str:
            if cmd.startswith("input swipe "):
                swiped_screens.append(state["screen"])
                if state["screen"] == "my":
                    state["my_pulls"] += 1
                return ""
            return orig_shell(cmd)

        raw.click.side_effect = fake_click
        raw.shell.side_effect = fake_shell

        rules_doc = config.load_rules(config.DEFAULT_RULES_FILE)
        ctrl = device.DeviceController("TESTSERIAL0001", raw)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = config.UIAutoConfig(
                serial="TESTSERIAL0001",
                app_package="com.lynkco.customer",
                rules_file=config.DEFAULT_RULES_FILE,
                step_timeout=0.5,
                max_popup_dismiss=2,
                max_fallback_retries=1,
                dumps_dir=tmp_path / "ui_dumps",
                runs_dir=tmp_path / "ui_runs",
            )
            wf = workflow.UIWorkflowRunner(
                ctrl, cfg, rules_doc, poll_interval=0.0, sleep_fn=lambda _: None
            )
            metrics = wf._refresh_settlement_metrics(
                baseline={"co_points": "501", "energy": "1502"},
                expect_reward=True,
            )

        self.assertEqual(swiped_screens, ["my", "my"])
        self.assertEqual(metrics, {"co_points": "511", "energy": "1512"})


if __name__ == "__main__":
    unittest.main()
