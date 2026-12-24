# -*- coding: utf-8 -*-
"""领券中心「售后服务」固定入口常驻免费券离线单元测试。"""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from src.lynkco import common, coupon
from src.lynkco.notify import build_aftersale_coupon_markdown_report

_TEST_SECRETS = {
    "nativeAppKey": "204644386",
    "nativeAppSecret": "OfflineTestAppSecret_Coupon_0001",
    "nativeAppCode": "OfflineTestAppCode_Coupon_0001",
}


def _mock_json_resp(payload: dict, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {}
    resp.json.return_value = payload
    resp.text = json.dumps(payload, ensure_ascii=False)
    resp.raise_for_status.return_value = None
    return resp


def _free_item(
    cid: int,
    code: str,
    name: str,
    *,
    value: str = "100元",
    flag_already_get: bool = False,
    button_type: int = 1,
    button_enabled: bool = True,
    button_text: str = "立即领取",
    badge_type: int = 0,
    display_status: int = 2,
    remain_count: int = 100,
    real_rece_flag: bool = True,
    get_type: int = 1,
    integral: int = 0,
    effective_day: int | None = None,
    valid_start: int | None = 1798732800000,
    valid_end: int | None = 1830268799000,
    already_rece_count: int = 0,
    status_of_get: int = 2,
    flag_of_get: bool = True,
    count_of_get: int = 100,
) -> dict:
    return {
        "id": cid,
        "couponCode": code,
        "couponProductName": name,
        "showInterestsDesc": value,
        "couponGetType": get_type,
        "integralNumber": integral,
        "realReceFlag": real_rece_flag,
        "alreadyReceCount": already_rece_count,
        "effectiveDay": effective_day,
        "validStartAt": valid_start,
        "validEndAt": valid_end,
        "couponStatusModel": {
            "flagOfAlreadyGet": flag_already_get,
            "flagOfGet": flag_of_get,
            "statusOfGet": status_of_get,
            "countOfGet": count_of_get,
        },
        "couponDisplayModel": {
            "buttonType": button_type,
            "buttonEnabled": button_enabled,
            "buttonText": button_text,
            "badgeType": badge_type,
            "displayStatus": display_status,
            "remainCount": remain_count,
        },
    }


class TestAftersaleCouponClientAndRules(unittest.TestCase):
    def setUp(self) -> None:
        common.clear_registered_secrets()
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        common.clear_registered_secrets()
        self._tmpdir.cleanup()

    def test_signed_headers_and_query_params(self) -> None:
        captured: list[dict] = []

        def fake_request(method, url, headers=None, params=None, data=None, timeout=None):
            captured.append(
                {
                    "method": method,
                    "url": url,
                    "headers": dict(headers or {}),
                    "params": dict(params or {}),
                    "data": data,
                }
            )
            return _mock_json_resp({"code": "success", "data": []})

        sess = MagicMock()
        sess.request.side_effect = fake_request
        client = coupon.LynkCoAftersaleCouponClient(
            "TEST_RAW_TOKEN_VALUE_12345",
            session=sess,
            device_id="DEV-TEST-001",
            secrets=_TEST_SECRETS,
        )
        client.get_coupon_types()
        client.get_coupon_list(186, page_no=2, page_size=20, next_cursor="CUR1")
        client.receive_coupon(999, "CODE999")

        self.assertEqual(len(captured), 3)
        self.assertEqual(captured[0]["method"], "POST")
        self.assertTrue(captured[0]["url"].endswith("/app/coupon/type/list"))
        self.assertEqual(captured[0]["headers"]["ca_version"], "1")
        self.assertEqual(captured[0]["headers"]["x-requiretoken"], "false")
        self.assertEqual(captured[0]["headers"]["acl-app"], "BUYER")
        self.assertEqual(captured[0]["headers"]["token"], "bearerTEST_RAW_TOKEN_VALUE_12345")
        self.assertEqual(captured[0]["headers"]["svcsid"], "bearerTEST_RAW_TOKEN_VALUE_12345")
        self.assertTrue(captured[0]["headers"]["x-ca-signature"])
        self.assertEqual(captured[1]["params"]["couponType"], "186")
        self.assertEqual(captured[1]["params"]["nextCursor"], "CUR1")
        self.assertEqual(captured[2]["params"]["couponId"], "999")
        self.assertEqual(captured[2]["params"]["couponCode"], "CODE999")

    def test_exact_category_match_and_zero_count_skip(self) -> None:
        list_calls: list[dict] = []

        def fake_request(method, url, **kwargs):
            if url.endswith(coupon.EP_COUPON_TYPE_LIST):
                return _mock_json_resp(
                    {
                        "code": "success",
                        "data": [
                            {"id": 187, "categoryName": "精选惠购", "couponCount": 5, "isDelete": 0},
                            {"id": 999, "categoryName": "售后服务", "couponCount": 3, "isDelete": 1},
                            {"id": 186, "categoryName": "售后服务", "couponCount": 0, "isDelete": 0},
                            {"id": 184, "categoryName": "保养服务", "couponCount": 2, "isDelete": 0},
                        ],
                    }
                )
            list_calls.append(kwargs)
            return _mock_json_resp({"code": "success", "data": {"total": "0", "data": []}})

        sess = MagicMock()
        sess.request.side_effect = fake_request
        client = coupon.LynkCoAftersaleCouponClient("bearerTOK_1", session=sess, secrets=_TEST_SECRETS)
        res = coupon.scan_aftersale_coupons(client)
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["categories"]), 1)
        self.assertEqual(res["categories"][0]["id"], 186)
        self.assertEqual(len(list_calls), 0)

    def test_evaluate_strict_free_only_and_state_guards(self) -> None:
        # 积分兑换券 -> skipped_paid
        self.assertEqual(
            coupon.evaluate_coupon_item(
                _free_item(1, "C1", "积分券", get_type=2, integral=1000, button_text="1000Co积分兑换")
            )["decision"],
            "skipped_paid",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(_free_item(2, "C2", "非零积分券", integral=50))["decision"],
            "skipped_paid",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(_free_item(3, "C3", "购买券", button_text="立即购买"))["decision"],
            "skipped_paid",
        )
        # 已领防重（标记 / 按钮 / 本地缓存）
        self.assertEqual(
            coupon.evaluate_coupon_item(_free_item(4, "C4", "已领1", flag_already_get=True))["decision"],
            "already_claimed",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(_free_item(5, "C5", "已领2", button_text="再次领取"))["decision"],
            "already_claimed",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(_free_item(6, "C6", "已领3", button_type=2))["decision"],
            "already_claimed",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(
                _free_item(7, "C7", "缓存已领"),
                seen_ids={"7": {"status": "claimed", "ts": 100}},
            )["decision"],
            "already_claimed",
        )
        # 不符合资格 30 天 TTL 缓存 + 过期/强刷重试
        now_ts = 1_800_000_000.0
        self.assertEqual(
            coupon.evaluate_coupon_item(
                _free_item(8, "C8", "资格不符"),
                seen_ids={"8": {"status": "ineligible", "ts": int(now_ts - 100)}},
                now_ts=now_ts,
            )["decision"],
            "ineligible_cached",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(
                _free_item(8, "C8", "资格不符过期"),
                seen_ids={"8": {"status": "ineligible", "ts": int(now_ts - coupon.INELIGIBLE_CACHE_TTL_SEC - 10)}},
                now_ts=now_ts,
            )["decision"],
            "claimable_free",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(
                _free_item(8, "C8", "资格不符重试"),
                seen_ids={"8": {"status": "ineligible", "ts": int(now_ts - 100)}},
                retry_ineligible=True,
                now_ts=now_ts,
            )["decision"],
            "claimable_free",
        )
        # 售罄 / 未开始 / 已结束 / realReceFlag=False
        self.assertEqual(
            coupon.evaluate_coupon_item(_free_item(9, "C9", "抢光", badge_type=1, button_enabled=False))["decision"],
            "sold_out",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(_free_item(10, "C10", "未开始", display_status=1, button_enabled=False))["decision"],
            "not_started",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(_free_item(11, "C11", "已结束", display_status=3, button_enabled=False))["decision"],
            "ended",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(_free_item(12, "C12", "不可领", real_rece_flag=False))["decision"],
            "unavailable",
        )
        # 旧版 displayModelSwitch=False 回退
        self.assertEqual(
            coupon.evaluate_coupon_item(
                _free_item(13, "C13", "旧版可领", status_of_get=2, flag_of_get=True, count_of_get=5),
                display_model_switch=False,
            )["decision"],
            "claimable_free",
        )
        self.assertEqual(
            coupon.evaluate_coupon_item(
                _free_item(14, "C14", "旧版已结束", status_of_get=3),
                display_model_switch=False,
            )["decision"],
            "ended",
        )

    def test_string_total_pagination_cursor_dedup_and_dry_run(self) -> None:
        calls: list[tuple[str, dict]] = []
        page1_items = [_free_item(100 + i, f"C{100+i}", f"售后券{i}") for i in range(20)]
        # 第 2 页包含 1 条重复 id=100 和 1 条新券 id=200
        page2_items = [
            _free_item(100, "C100", "重复券"),
            _free_item(200, "C200", "27年轮胎券", value="200元", effective_day=30),
        ]

        def fake_request(method, url, params=None, **kwargs):
            calls.append((url, dict(params or {})))
            if url.endswith(coupon.EP_COUPON_TYPE_LIST):
                return _mock_json_resp(
                    {"code": "success", "data": [{"id": 186, "categoryName": "售后服务", "couponCount": 21, "isDelete": 0}]}
                )
            if url.endswith(coupon.EP_COUPON_LIST):
                pno = (params or {}).get("pageNo")
                if pno == "1":
                    return _mock_json_resp(
                        {
                            "code": "success",
                            "data": {
                                "total": "21",
                                "displayModelSwitch": True,
                                "nextCursor": "NEXT_CUR_2",
                                "data": page1_items,
                            },
                        }
                    )
                self.assertEqual((params or {}).get("nextCursor"), "NEXT_CUR_2")
                return _mock_json_resp(
                    {
                        "code": "success",
                        "data": {
                            "total": "21",
                            "displayModelSwitch": True,
                            "data": page2_items,
                        },
                    }
                )
            raise AssertionError(f"Unexpected call in dry_run: {url}")

        sess = MagicMock()
        sess.request.side_effect = fake_request
        client = coupon.LynkCoAftersaleCouponClient("bearerTOK_PG", session=sess, secrets=_TEST_SECRETS)
        res = coupon.scan_and_claim_aftersale_coupons(client, dry_run=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["write_calls"], 0)
        self.assertEqual(res["counts"]["total"], 21)
        self.assertEqual(res["counts"]["claimable_free"], 21)
        self.assertFalse(any(u.endswith(coupon.EP_COUPON_RECEIVE) for u, _ in calls))
        self.assertEqual(res["items"][-1]["validity"], "领取30天内有效")

    def test_partial_claim_risk_stop_and_auth_error(self) -> None:
        # 场景 1：第 1 张不符合资格继续，第 2 张领取成功，第 3 张触发风控立即中止（第 4 张不提交）
        receive_order: list[str] = []

        def fake_risk_flow(method, url, params=None, **kwargs):
            if url.endswith(coupon.EP_COUPON_TYPE_LIST):
                return _mock_json_resp(
                    {"code": "success", "data": [{"id": 186, "categoryName": "售后服务", "couponCount": 4, "isDelete": 0}]}
                )
            if url.endswith(coupon.EP_COUPON_LIST):
                return _mock_json_resp(
                    {
                        "code": "success",
                        "data": {
                            "total": "4",
                            "displayModelSwitch": True,
                            "data": [
                                _free_item(1, "C1", "纯电续保券"),
                                _free_item(2, "C2", "主蓄电池券"),
                                _free_item(3, "C3", "雨刮券"),
                                _free_item(4, "C4", "轮胎券"),
                            ],
                        },
                    }
                )
            cid = str((params or {}).get("couponId"))
            receive_order.append(cid)
            if cid == "1":
                return _mock_json_resp({"code": "fail", "message": "不符合领取资格（非纯电车型）"})
            if cid == "2":
                return _mock_json_resp({"code": "success", "message": "OK"})
            if cid == "3":
                return _mock_json_resp({"code": "need.validate.check", "message": "请完成安全验证"})
            raise AssertionError("Should stop on risk before calling #4")

        sess = MagicMock()
        sess.request.side_effect = fake_risk_flow
        client = coupon.LynkCoAftersaleCouponClient("bearerTOK_RSK", session=sess, secrets=_TEST_SECRETS)
        res = coupon.scan_and_claim_aftersale_coupons(client, dry_run=False, sleep_fn=lambda _: None)
        self.assertEqual(receive_order, ["1", "2", "3"])
        self.assertTrue(res["risk_stopped"])
        self.assertEqual(len(res["ineligible"]), 1)
        self.assertEqual(len(res["claimed"]), 1)
        self.assertEqual(res["updated_seen"]["1"]["status"], "ineligible")
        self.assertEqual(res["updated_seen"]["2"]["status"], "claimed")

        md = build_aftersale_coupon_markdown_report(res)
        self.assertIn("主蓄电池券", md)
        self.assertIn("中止", md)

        # 场景 2：H5 短横线鉴权失效码 user-login-invalid-expired
        sess_auth = MagicMock()
        sess_auth.request.return_value = _mock_json_resp(
            {"code": "user-login-invalid-expired", "message": "登录已过期"}
        )
        client_auth = coupon.LynkCoAftersaleCouponClient("bearerTOK_EXP", session=sess_auth, secrets=_TEST_SECRETS)
        auth_res = coupon.scan_and_claim_aftersale_coupons(client_auth)
        self.assertFalse(auth_res["ok"])
        self.assertTrue(auth_res["auth_error"])
        self.assertEqual(auth_res["error_kind"], "auth_invalid")

    def test_cli_dry_run_zero_network(self) -> None:
        env = {
            "WORKSPACE_DIR": str(self.tmp_path / "ws"),
            "LYNKCO_STATE_FILE": str(self.tmp_path / "ws" / "state.json"),
            "LYNKCO_LOG_DIR": str(self.tmp_path / "ws" / "logs"),
        }
        with patch.dict(os.environ, env, clear=True):
            with patch("requests.Session.request", side_effect=AssertionError("No network allowed")):
                rc = coupon.main(["--dry-run", "--no-file-log"])
        self.assertEqual(rc, 0)
