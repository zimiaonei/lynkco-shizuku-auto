# -*- coding: utf-8 -*-
"""
ADB 设备强绑定连接与安全控制层：
- 强制校验 `ANDROID_SERIAL` 非空且处于在线 `device` 状态，杜绝多设备/模拟器串线；
- 实体机安全护栏：所有交互操作前检测屏幕与安全锁屏态，锁屏或息屏时立即安全中止，绝不盲点盲滑；
- 只读快照 `get_device_snapshot()` 不触发任何点击、亮屏或启动 App 行为。
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from loguru import logger

from .selectors import MatchedNode, extract_foreground_package

AUTO_LOOPBACK_SERIAL = "auto-loopback"
_LOOPBACK_PREFIXES = ("127.0.0.1:", "localhost:")


class DeviceError(RuntimeError):
    """安卓设备控制基础异常。"""


class DeviceNotConnectedError(DeviceError):
    """目标序列号未配置、不在线或未授权。"""


class DeviceLockedError(DeviceError):
    """目标设备处于息屏或安全锁屏界面，为保护实体机已安全中止。"""


_KEYGUARD_TRUE_PATTERNS = (
    re.compile(r"\bmShowingLockscreen\s*=\s*true\b", re.IGNORECASE),
    re.compile(r"\bisStatusBarKeyguard\s*=\s*true\b", re.IGNORECASE),
    re.compile(r"\bmDreamingLockscreen\s*=\s*true\b", re.IGNORECASE),
    re.compile(r"\bKeyguardServiceDelegate\b.*?\bshowing\s*=\s*true\b", re.IGNORECASE | re.DOTALL),
)
_TRUST_LOCKED_RE = re.compile(r"\bdeviceLocked\s*=\s*1\b", re.IGNORECASE)
_TRUST_USER_HEADER_RE = re.compile(
    r"\b(?:User\b[^\r\n]*?\bid\s*=\s*(\d+)|User\s+(\d+)|user\s*=\s*(\d+))",
    re.IGNORECASE,
)
_TRUST_LOCKED_VALUE_RE = re.compile(r"\bdeviceLocked\s*=\s*([01])\b", re.IGNORECASE)
_WAKEFULNESS_RE = re.compile(r"\bmWakefulness\s*=\s*([A-Za-z]+)\b")


def is_primary_user_trust_locked(trust_output: str) -> bool:
    """仅采信当前/主用户（(current) 或 id=0）的 deviceLocked 状态，过滤副用户与历史日志干扰。"""
    text = trust_output or ""
    has_current_marker = "(current)" in text.lower()
    seen_user_header = False
    in_target_user = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        header_match = _TRUST_USER_HEADER_RE.search(line)
        if header_match:
            seen_user_header = True
            uid = next((g for g in header_match.groups() if g), "")
            in_target_user = (
                ("(current)" in line.lower()) if has_current_marker else (uid == "0")
            )
        lock_match = _TRUST_LOCKED_VALUE_RE.search(line)
        if lock_match:
            locked = lock_match.group(1) == "1"
            if seen_user_header:
                if in_target_user:
                    return locked
            else:
                return locked
    return False


def parse_wakefulness(power_output: str) -> bool | None:
    """从 `dumpsys power` 解析屏幕亮灭态（Awake -> True；Asleep/Dozing/Dreaming -> False）。"""
    match = _WAKEFULNESS_RE.search(power_output or "")
    if not match:
        return None
    state = match.group(1).lower()
    if state == "awake":
        return True
    if state in ("asleep", "dozing", "dreaming"):
        return False
    return None


def list_adb_devices(adb_client: Any = None) -> list[dict[str, str]]:
    """列出当前 ADB 看到的所有设备及其状态（支持注入 mock adb_client）。"""
    client = adb_client
    if client is None:
        import adbutils

        client = adbutils.adb

    devices: list[dict[str, str]] = []
    if hasattr(client, "list"):
        for item in client.list():
            serial = str(getattr(item, "serial", "") or "").strip()
            state = str(getattr(item, "state", "device") or "device").strip()
            if serial:
                devices.append({"serial": serial, "state": state})
        return devices

    for dev in client.device_list():
        serial = str(getattr(dev, "serial", "") or "").strip()
        if serial:
            devices.append({"serial": serial, "state": "device"})
    return devices


def _loopback_port_sort_key(serial: str) -> tuple[int, int, str]:
    """优先选择 Android 无线调试常见高端口（>=30000），其次按端口号升序稳定排序。"""
    port_str = serial.rsplit(":", 1)[-1]
    port = int(port_str) if port_str.isdigit() else 0
    return (0 if port >= 30000 else 1, port, serial)


def resolve_target_serial(serial: str, *, adb_client: Any = None) -> str:
    """
    解析目标设备序列号：
    - `auto-loopback`：自动扫描当前在线（state=='device'）的 `127.0.0.1:*` / `localhost:*` 回环设备，
      绝不误连非回环 USB 设备；找不到在线回环设备时抛出 `DeviceNotConnectedError`；
    - 其他值：走精确序列号强制校验 `assert_serial_online`，保持 PC 端防串线护栏零退化。
    """
    target = (serial or "").strip()
    if not target:
        raise DeviceNotConnectedError("未提供 ANDROID_SERIAL，拒绝盲连默认设备。")

    if target.lower() != AUTO_LOOPBACK_SERIAL:
        assert_serial_online(target, adb_client=adb_client)
        return target

    devices = list_adb_devices(adb_client=adb_client)
    online_loopbacks = [
        d["serial"]
        for d in devices
        if d["state"] == "device" and d["serial"].startswith(_LOOPBACK_PREFIXES)
    ]
    if not online_loopbacks:
        available = ", ".join(f"{d['serial']}({d['state']})" for d in devices) or "无"
        raise DeviceNotConnectedError(
            f"ANDROID_SERIAL=auto-loopback 未找到在线的本机回环 ADB 设备（127.0.0.1:*）。"
            f"当前 ADB 可见设备: {available}。"
            "请在手机「开发者选项 -> 无线调试」确认开启并执行 adb connect 127.0.0.1:<端口>。"
        )

    online_loopbacks.sort(key=_loopback_port_sort_key)
    chosen = online_loopbacks[0]
    if len(online_loopbacks) > 1:
        logger.warning(
            "检测到多个在线回环 ADB 设备 {}，已优先选择 {}",
            online_loopbacks,
            chosen,
        )
    else:
        logger.info("auto-loopback 自动解析到在线本机回环设备: {}", chosen)
    return chosen


def assert_serial_online(serial: str, *, adb_client: Any = None) -> None:
    """
    强制校验目标序列号在线且状态为 `device`。
    若目标不在列表中或状态异常，直接报错并打印当前可见设备，严禁回退连接其他设备。
    """
    target = (serial or "").strip()
    if not target:
        raise DeviceNotConnectedError("未提供 ANDROID_SERIAL，拒绝盲连默认设备。")

    devices = list_adb_devices(adb_client=adb_client)
    matched = next((d for d in devices if d["serial"] == target), None)
    if matched is None:
        available = ", ".join(f"{d['serial']}({d['state']})" for d in devices) or "无"
        raise DeviceNotConnectedError(
            f"目标设备 '{target}' 未连接。当前 ADB 可见设备: {available}。"
            "请确认数据线/USB调试已就绪且 ANDROID_SERIAL 配置正确。"
        )
    if matched["state"] != "device":
        raise DeviceNotConnectedError(
            f"目标设备 '{target}' 当前状态为 '{matched['state']}'（非 online 'device'），"
            "请在手机上允许 USB 调试授权或重新插拔连接。"
        )


def parse_lock_status(
    *,
    screen_on: bool | None,
    window_policy_output: str = "",
    trust_output: str = "",
    current_app: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """综合屏幕状态、Window Policy Keyguard 与 TrustManager 状态判定是否锁屏。"""
    if screen_on is False:
        return {"screen_on": False, "is_locked": True, "reason": "screen_off"}

    for pattern in _KEYGUARD_TRUE_PATTERNS:
        if pattern.search(window_policy_output or ""):
            return {"screen_on": screen_on, "is_locked": True, "reason": "keyguard_showing"}

    if is_primary_user_trust_locked(trust_output or ""):
        return {"screen_on": screen_on, "is_locked": True, "reason": "trust_device_locked"}

    app = current_app or {}
    pkg = str(app.get("package") or "").lower()
    act = str(app.get("activity") or "").lower()
    if pkg == "com.android.systemui" and any(k in act for k in ("keyguard", "bouncer", "lock")):
        return {"screen_on": screen_on, "is_locked": True, "reason": "systemui_keyguard"}

    return {"screen_on": screen_on, "is_locked": False, "reason": "unlocked"}


class DeviceController:
    """对单台已绑定 `ANDROID_SERIAL` 设备的 uiautomator2 安全封装。"""

    def __init__(self, serial: str, raw_device: Any) -> None:
        self.serial = serial
        self._d = raw_device

    @classmethod
    def connect(
        cls,
        serial: str,
        *,
        u2_module: Any = None,
        adb_client: Any = None,
    ) -> "DeviceController":
        resolved_serial = resolve_target_serial(serial, adb_client=adb_client)
        mod = u2_module
        if mod is None:
            import uiautomator2 as u2

            mod = u2
        # 显式传入序列号，绝不调用无参 connect()
        raw_device = mod.connect(resolved_serial)
        logger.info("已连接绑定设备 ANDROID_SERIAL={}", resolved_serial)
        return cls(serial=resolved_serial, raw_device=raw_device)

    def shell(self, cmd: str) -> str:
        """执行只读或查询类 adb shell 命令，兼容 uiautomator2 3.x ShellResponse 与纯字符串返回。"""
        res = self._d.shell(cmd)
        if isinstance(res, str):
            return res
        if hasattr(res, "output"):
            return str(res.output or "")
        if isinstance(res, tuple) and res:
            return str(res[0] or "")
        return str(res or "")

    def window_size(self) -> tuple[int, int]:
        width, height = self._d.window_size()
        return (int(width), int(height))

    def app_current(self) -> dict[str, Any]:
        info = self._d.app_current()
        return dict(info) if isinstance(info, dict) else {}

    def get_foreground_package(self, xml_text: str | None = None) -> str:
        """
        优先从实时 XML 控件树解析真实前台应用包名（Android 17 下最可靠），
        XML 无非系统节点时回退到 `app_current()`。
        """
        text = xml_text if xml_text is not None else self.dump_hierarchy(compressed=False)
        pkg = extract_foreground_package(text)
        if pkg:
            return pkg
        return str(self.app_current().get("package") or "").strip()

    def _safe_u2_info(self) -> dict[str, Any]:
        """安全读取 uiautomator2 `d.info`（兼容 Android 17 等系统上 `deviceInfo` RPC 抛异常的场景）。"""
        try:
            raw = getattr(self._d, "info", None)
            return raw if isinstance(raw, dict) else {}
        except Exception as exc:
            logger.debug("uiautomator2 deviceInfo RPC 不可用，已自动降级为 adb/getprop: {}", exc)
            return {}

    def _read_screen_on(self) -> bool | None:
        """优先通过 `dumpsys power` 的 `mWakefulness` 判定亮屏态，未命中时再安全回退 `d.info`。"""
        try:
            power_out = self.shell("dumpsys power")
            wake = parse_wakefulness(power_out)
            if wake is not None:
                return wake
        except Exception as exc:
            logger.debug("读取 dumpsys power 失败（将尝试回退 d.info）: {}", exc)
        raw_info = self._safe_u2_info()
        val = raw_info.get("screenOn")
        return val if isinstance(val, bool) else None

    def check_lock_status(self) -> dict[str, Any]:
        """只读检测设备亮屏与安全锁屏状态（优先走毫秒级 dumpsys，避免高频调用耗时 app_current）。"""
        screen_on = self._read_screen_on()
        window_policy = ""
        trust_out = ""
        try:
            window_policy = self.shell("dumpsys window policy")
        except Exception as exc:
            logger.debug("读取 dumpsys window policy 失败（忽略）: {}", exc)
        try:
            trust_out = self.shell("dumpsys trust")
        except Exception as exc:
            logger.debug("读取 dumpsys trust 失败（忽略）: {}", exc)
        current_app = {}
        if not window_policy and not trust_out:
            try:
                current_app = self.app_current()
            except Exception as exc:
                logger.debug("读取 app_current 失败（忽略）: {}", exc)

        return parse_lock_status(
            screen_on=screen_on,
            window_policy_output=window_policy,
            trust_output=trust_out,
            current_app=current_app,
        )

    def ensure_unlocked_or_abort(self) -> None:
        """实体机护栏：息屏或处于安全锁屏界面时立即抛出 DeviceLockedError 中止操作。"""
        status = self.check_lock_status()
        if status.get("is_locked"):
            reason = status.get("reason", "unknown")
            raise DeviceLockedError(
                f"设备 '{self.serial}' 当前处于不可操作的息屏/锁屏状态（reason={reason}），"
                "已安全中止且未执行任何点击或滑动。请手动解锁屏幕后重试。"
            )

    def get_device_snapshot(self) -> dict[str, Any]:
        """严格只读地采集设备基础信息、分辨率、前台应用与锁屏态（零点击、不亮屏、不启动 App）。"""
        width, height = self.window_size()
        current_app = self.app_current()
        lock_status = self.check_lock_status()

        model = ""
        android_release = ""
        sdk_int: int | None = None
        try:
            model = self.shell("getprop ro.product.model").strip()
        except Exception:
            pass
        try:
            android_release = self.shell("getprop ro.build.version.release").strip()
        except Exception:
            pass
        try:
            sdk_raw = self.shell("getprop ro.build.version.sdk").strip()
            if sdk_raw.isdigit():
                sdk_int = int(sdk_raw)
        except Exception:
            pass

        if not model or sdk_int is None:
            raw_info = self._safe_u2_info()
            if not model:
                model = str(raw_info.get("productName") or "")
            if sdk_int is None and raw_info.get("sdkInt") is not None:
                sdk_int = raw_info.get("sdkInt")

        return {
            "serial": self.serial,
            "model": model or "unknown",
            "android_release": android_release or "unknown",
            "sdk_int": sdk_int,
            "window_size": {"width": width, "height": height},
            "current_app": {
                "package": current_app.get("package", ""),
                "activity": current_app.get("activity", ""),
            },
            "lock_status": lock_status,
        }

    def dump_hierarchy(self, compressed: bool = False) -> str:
        return str(self._d.dump_hierarchy(compressed=compressed) or "")

    def screenshot(self) -> Any:
        img = self._d.screenshot()
        if hasattr(img, "save") and callable(img.save):
            return img
        if isinstance(img, (bytes, bytearray)):
            return bytes(img)
        raise DeviceError(f"设备截屏返回了非图像对象: {type(img).__name__}")

    def save_screenshot(self, output_path: Path | str) -> bool:
        """
        保存截屏至指定路径：
        - 优先使用返回对象的 `.save()`（兼容 PIL.Image 与单测 Mock）；
        - 若运行环境未安装 Pillow（ImportError / ModuleNotFoundError），自动降级尝试原始字节流或安全跳过，
          确保常规签到/分享任务绝不因缺少 Pillow 中断。
        """
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            img = self.screenshot()
            if hasattr(img, "save") and callable(img.save):
                img.save(target, format="PNG")
                return True
            if isinstance(img, (bytes, bytearray)) and img:
                target.write_bytes(bytes(img))
                return True
            return False
        except (ImportError, ModuleNotFoundError) as exc:
            logger.warning("当前环境未安装 Pillow，常规截屏不可用，尝试原始字节降级: {}", exc)
        except Exception as exc:
            logger.debug("常规截屏保存失败（忽略）: {}", exc)
            return False

        try:
            raw_bytes = self._d.screenshot(format="raw")
            if isinstance(raw_bytes, (bytes, bytearray)) and raw_bytes:
                target.write_bytes(bytes(raw_bytes))
                return True
        except Exception as exc:
            logger.debug("原始截屏降级不可用，已跳过保存截屏: {}", exc)
        return False

    def app_start(self, package: str, *, stop: bool = False) -> None:
        if not package or not package.strip():
            raise ValueError("app_package 不能为空")
        self.ensure_unlocked_or_abort()
        logger.info("启动目标应用: package={} (stop={})", package, stop)
        self._d.app_start(package.strip(), stop=stop)

    def tap_node(self, node: MatchedNode) -> None:
        self.ensure_unlocked_or_abort()
        cx, cy = node.center
        logger.info(
            "点击控件节点: rule={} matched_by={} center=({}, {})",
            node.rule_name,
            node.matched_by,
            cx,
            cy,
        )
        self._d.click(cx, cy)

    def tap_ratio(self, rx: float, ry: float, *, reason: str = "") -> None:
        self.ensure_unlocked_or_abort()
        width, height = self.window_size()
        cx = int(width * rx)
        cy = int(height * ry)
        logger.warning(
            "触发受控比例坐标兜底点击: ratio=({:.3f}, {:.3f}) -> ({}, {}) reason={}",
            rx,
            ry,
            cx,
            cy,
            reason,
        )
        self._d.click(cx, cy)

    def press_back(self, *, reason: str = "") -> None:
        self.ensure_unlocked_or_abort()
        logger.warning("触发返回键兜底操作: reason={}", reason)
        self._d.press("back")

    def swipe_ratio(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        *,
        duration_ms: int = 350,
        reason: str = "",
    ) -> None:
        self.ensure_unlocked_or_abort()
        width, height = self.window_size()
        sx, sy = int(width * x1), int(height * y1)
        ex, ey = int(width * x2), int(height * y2)
        dur = max(50, int(duration_ms))
        logger.info(
            "按比例滑动屏幕: ({:.3f}, {:.3f})->({:.3f}, {:.3f}) [({}, {})->({}, {}) {}ms] reason={}",
            x1,
            y1,
            x2,
            y2,
            sx,
            sy,
            ex,
            ey,
            dur,
            reason,
        )
        self.shell(f"input swipe {sx} {sy} {ex} {ey} {dur}")

    def wake_screen(self) -> None:
        """通过 KEYCODE_WAKEUP (224) 幂等唤醒屏幕（已亮屏时不会误息屏）。"""
        self.shell("input keyevent 224")

    def sleep_screen(self) -> None:
        """通过 KEYCODE_SLEEP (223) 幂等息屏锁屏（已息屏时不会误亮屏）。"""
        self.shell("input keyevent 223")

    def open_pin_bouncer(self) -> None:
        """
        通过 KEYCODE_ENTER (66, Confirm key) 直接呼出锁屏密码输入层，
        避开 Pixel 屏下指纹区域（UdfpsControllerOverlay）拦截上滑手势。
        """
        self.shell("input keyevent 66")

    def swipe_up_to_unlock(self) -> None:
        """从屏幕左下偏离屏下指纹区的位置上滑解锁（避开居中 UDFPS 传感器拦截）。"""
        width, height = self.window_size()
        x = int(width * 0.22)
        y_start = int(height * 0.82)
        y_end = int(height * 0.25)
        self.shell(f"input swipe {x} {y_start} {x} {y_end} 300")

    def input_pin_keyevents(self, pin: str) -> None:
        """
        逐位注入数字按键码（KEYCODE_0=7..KEYCODE_9=16）与回车（KEYCODE_ENTER=66），
        严禁在日志中输出明文 PIN。
        """
        if not pin or not pin.isdigit():
            raise ValueError("PIN 必须为非空纯数字字符串")
        cmds = [f"input keyevent {7 + int(ch)}" for ch in pin]
        cmds.append("input keyevent 66")
        self.shell("; ".join(cmds))
