# -*- coding: utf-8 -*-
"""领克车辆档案、账户扩展、GRIC 全量只读车联与远程车控引擎全离线单元测试。"""
from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import MagicMock, patch

from src.lynkco import common
from src.lynkco import vehicle


def _make_fake_jwt(exp: int) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pld = base64.urlsafe_b64encode(json.dumps({"exp": exp, "sub": "test"}).encode()).decode().rstrip("=")
    return f"{hdr}.{pld}.sig_placeholder"


def _mock_resp(payload: dict | str, status_code: int = 200) -> MagicMock:
    r = MagicMock()
    r.status_code = status_code
    r.headers = {}
    if isinstance(payload, dict):
        r.json.return_value = payload
        r.text = json.dumps(payload, ensure_ascii=False)
    else:
        r.json.side_effect = ValueError("not json")
        r.text = str(payload)
    r.raise_for_status.return_value = None
    return r


class TestVehicleModule(unittest.TestCase):
    def setUp(self) -> None:
        common.clear_registered_secrets()
        self.secrets = {
            "nativeAppKey": "123456789",
            "nativeAppSecret": "TestNativeSecretValue_0123456789",
        }
        self.token = "bearerTEST_VEHICLE_RAW_TOKEN_987654"
        self.device_id = "TEST_DEV_001"
        self.gric_secret = "0123456789abcdef0123456789abcdef"

    def tearDown(self) -> None:
        common.clear_registered_secrets()

    def test_no_top_level_pil_import_for_termux_compatibility(self) -> None:
        src_path = Path(vehicle.__file__).resolve()
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(alias.name == "PIL" or alias.name.startswith("PIL."))
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                self.assertFalse(mod == "PIL" or mod.startswith("PIL."))

    def test_aes128_cbc_pure_python_matches_cryptography_or_known_vector(self) -> None:
        vin = "L6T79999X9P000001"
        pure_ct = vehicle._aes128_cbc_encrypt_pure_python(
            vin.encode("utf-8"),
            vehicle.DEFAULT_VEH_AES_KEY.encode("utf-8"),
            vehicle.DEFAULT_VEH_AES_IV.encode("utf-8"),
        )
        pure_b64 = base64.b64encode(pure_ct).decode("ascii")
        actual_b64 = vehicle.encrypt_vehicle_identifier(vin)
        self.assertEqual(actual_b64, pure_b64)
        self.assertEqual(len(pure_ct), 32)
        with patch.dict(sys.modules, {"cryptography": None, "cryptography.hazmat": None}):
            fallback_b64 = vehicle.encrypt_vehicle_identifier(vin)
        self.assertEqual(fallback_b64, pure_b64)

        rk = vehicle._aes128_expand_key(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
        ct_block = vehicle._aes128_encrypt_block(bytes.fromhex("3243f6a8885a308d313198a2e0370734"), rk)
        self.assertEqual(ct_block.hex(), "3925841d02dc09fbdc118597196a0b32")

    def test_masking_and_gric_signature_v21(self) -> None:
        self.assertEqual(vehicle.mask_vin("L6T79999X9P000001"), "L6T7*********0001")
        self.assertEqual(vehicle.mask_plate("浙A12345"), "浙A****5")
        self.assertEqual(vehicle.mask_vin("SHORT"), "*****")

        hdrs = {
            "accept-language": "zh_CN",
            "authorization": "Bearer TESTJWT",
            "x-api-signature-nonce": "nonce-1",
            "x-timestamp": "1700000000000",
            "x-app-id": "GEELYCNCH001M0001",
            "x-signature": "SHOULD_BE_EXCLUDED",
        }
        body = '{"authCode":"abc","identityType":"1"}'
        query = "os=1"
        sig = vehicle.build_gric_signature(
            "post", "/ms-test/api", hdrs, body=body, query=query, secret=self.gric_secret
        )
        body_md5 = base64.b64encode(hashlib.md5(body.encode("utf-8")).digest()).decode("ascii")
        expected_sts = "\n".join(
            [
                "accept-language:zh_CN",
                "authorization:Bearer TESTJWT",
                "x-api-signature-nonce:nonce-1",
                "x-app-id:GEELYCNCH001M0001",
                "x-timestamp:1700000000000",
                body_md5,
                query,
                "POST",
                "/ms-test/api",
            ]
        )
        expected_sig = base64.b64encode(
            hmac.new(self.gric_secret.encode("utf-8"), expected_sts.encode("utf-8"), hashlib.sha256).digest()
        ).decode("ascii")
        self.assertEqual(sig, expected_sig)

    def test_parse_gric_vehicle_status_default_keeps_gps_and_expanded_fields_and_strip_gps_mode(self) -> None:
        raw_status = {
            "code": "0",
            "data": {
                "vehicleStatus": {
                    "updateTime": 1798113600000,
                    "basicVehicleStatus": {
                        "distanceToEmpty": 412,
                        "distanceToEmptyOnBattery100Soc": 245,
                        "distanceToEmptyOnBattery20Soc": 48,
                        "fuelLevelPct": 58,
                        "engineStatus": 0,
                    },
                    "bigdataVehicleStatus": {
                        "soh": 98.5,
                        "batteryTempOfSmart": 21.5,
                    },
                    "additionalVehicleStatus": {
                        "electricVehicleStatus": {
                            "chargeLevel": 82,
                            "distanceToEmptyOnBatteryOnly": 165,
                            "distanceToEmptyTotal": 577,
                            "chargerState": 0,
                            "chargeMode": "AC_SLOW",
                            "chargeLidStatus": "closed",
                            "discharging": False,
                        },
                        "drivingSafetyStatus": {
                            "centralLockingStatus": 1,
                            "doorOpenStatusDriver": 0,
                            "doorOpenStatusPassenger": 1,
                            "doorOpenStatusDriverRear": 0,
                            "doorOpenStatusPassengerRear": 0,
                            "doorLockStatusDriver": 1,
                            "doorLockStatusPassenger": 0,
                            "doorLockStatusDriverRear": 1,
                            "doorLockStatusPassengerRear": 1,
                            "doorPosDriver": 0,
                            "doorPosPassenger": 45,
                            "doorPosDriverRear": 0,
                            "doorPosPassengerRear": 0,
                            "slideDoorLeft": "0",
                            "slideDoorRight": "0",
                            "trunkOpenStatus": 0,
                            "trunkLockStatus": 1,
                            "engineHoodOpenStatus": 0,
                        },
                        "climateStatus": {
                            "interiorTemp": 22.5,
                            "exteriorTemp": 11.0,
                            "airBlowerActive": False,
                            "pm25": 14,
                            "airQualityIndex": 32,
                            "preClimateActive": True,
                            "defrostActive": False,
                            "seatHeatActive": True,
                            "seatHeatLevel": "2",
                            "seatVentilationActive": False,
                            "seatVentilateLevel": "0",
                            "steeringWheelHeatActive": True,
                            "sunroofOpenStatus": 0,
                            "sunroofPos": "0",
                            "sunshade": "closed",
                            "fragranceLevel": "2",
                            "winStatusDriver": 0,
                            "winStatusPassenger": 0,
                            "winStatusDriverRear": 0,
                            "winStatusPassengerRear": 0,
                            "winPosDriver": "0",
                            "winPosPassenger": "10",
                            "winPosDriverRear": "0",
                            "winPosPassengerRear": "0",
                        },
                        "maintenanceStatus": {
                            "odometer": 18234.5,
                            "distanceToService": 6500,
                            "daysToService": 180,
                            "engineOilLevelStatus": "normal",
                            "engineOilPressureStatus": "ok",
                            "engineOilTemperature": 86.4,
                            "brakeFluidLevelStatus": "ok",
                            "washerFluidLevelStatus": "low",
                            "coolant_level": "normal",
                            "coolant_temperature": 78.2,
                            "serviceWarningStatus": "0",
                            "highBeam": False,
                            "lowBeam": True,
                            "tyreStatusDriver": 2.4,
                            "tyreStatusPassenger": 2.4,
                            "tyreStatusDriverRear": 2.5,
                            "tyreStatusPassengerRear": 2.5,
                            "tyreTempDriver": 23.0,
                            "tyrePreWarningDriver": "0",
                            "tyreTempWarningDriver": "1",
                        },
                    },
                    "position": {
                        "latitude": 30.274123,
                        "longitude": 120.155189,
                        "altitude": 18.6,
                        "direction": 142.5,
                        "timestamp": 1798113590000,
                    },
                }
            },
        }
        # 默认不剥离 GPS
        parsed = vehicle.parse_gric_vehicle_status(raw_status)
        self.assertEqual(parsed["energy"]["soc_pct"], 82.0)
        self.assertEqual(parsed["energy"]["soh_pct"], 98.5)
        self.assertEqual(parsed["energy"]["battery_temp_smart_c"], 21.5)
        self.assertEqual(parsed["energy"]["charge_mode"], "AC_SLOW")
        self.assertEqual(parsed["energy"]["charge_lid_status"], "closed")
        self.assertIs(parsed["energy"]["discharging"], False)
        self.assertEqual(parsed["energy"]["ev_range_100_km"], 245.0)
        self.assertEqual(parsed["energy"]["ev_range_20_km"], 48.0)

        self.assertEqual(parsed["security"]["central_locked"], True)
        self.assertEqual(parsed["security"]["trunk_locked"], True)
        self.assertEqual(parsed["security"]["doors_open_count"], 1)
        self.assertEqual(parsed["security"]["door_locks"]["passenger"], "0")
        self.assertEqual(parsed["security"]["door_positions"]["passenger"], "45")
        self.assertEqual(parsed["security"]["slide_door_left"], "0")
        self.assertEqual(parsed["security"]["slide_door_right"], "0")

        self.assertEqual(parsed["climate"]["pm25"], 14.0)
        self.assertEqual(parsed["climate"]["aqi"], 32.0)
        self.assertIs(parsed["climate"]["pre_climate_active"], True)
        self.assertIs(parsed["climate"]["defrost_active"], False)
        self.assertIs(parsed["climate"]["seat_heat_active"], True)
        self.assertEqual(parsed["climate"]["seat_heat_level"], "2")
        self.assertIs(parsed["climate"]["seat_vent_active"], False)
        self.assertEqual(parsed["climate"]["seat_vent_level"], "0")
        self.assertIs(parsed["climate"]["steering_heat_active"], True)
        self.assertEqual(parsed["climate"]["sunroof_pos"], "0")
        self.assertEqual(parsed["climate"]["sunshade"], "closed")
        self.assertEqual(parsed["climate"]["fragrance_level"], "2")
        self.assertEqual(parsed["climate"]["window_positions"]["passenger"], "10")

        self.assertEqual(parsed["maintenance"]["oil_level_status"], "normal")
        self.assertEqual(parsed["maintenance"]["oil_pressure_status"], "ok")
        self.assertEqual(parsed["maintenance"]["oil_temp_c"], 86.4)
        self.assertEqual(parsed["maintenance"]["brake_fluid_status"], "ok")
        self.assertEqual(parsed["maintenance"]["washer_fluid_status"], "low")
        self.assertEqual(parsed["maintenance"]["coolant_level"], "normal")
        self.assertEqual(parsed["maintenance"]["coolant_temp_c"], 78.2)
        self.assertEqual(parsed["maintenance"]["service_warning"], "0")
        self.assertIs(parsed["maintenance"]["high_beam"], False)
        self.assertIs(parsed["maintenance"]["low_beam"], True)

        self.assertEqual(parsed["tires"]["fl"]["pressure_bar"], 2.4)
        self.assertEqual(parsed["tires"]["fl"]["temp_warning"], "1")
        self.assertIsNone(parsed["tires"]["fr"]["temp_warning"])

        self.assertTrue(parsed["position"]["located"])
        self.assertEqual(parsed["position"]["latitude"], 30.274123)
        self.assertEqual(parsed["position"]["longitude"], 120.155189)
        self.assertEqual(parsed["position"]["altitude"], 18.6)
        self.assertEqual(parsed["position"]["direction"], 142.5)
        self.assertTrue(parsed["position"]["updated_at"])

        # 显式 strip_gps=True 剥离坐标
        stripped = vehicle.parse_gric_vehicle_status(raw_status, strip_gps=True)
        self.assertTrue(stripped["position"]["located"])
        serialized = json.dumps(stripped, ensure_ascii=False)
        for forbidden in ("30.274123", "120.155189", "18.6", "142.5", "latitude", "longitude", "altitude", "direction"):
            self.assertNotIn(forbidden, serialized)

    def test_fetch_snapshot_unmasked_personal_default_vs_masked_mode(self) -> None:
        raw_vin = "L6T78888X9P123456"
        session = MagicMock()

        def _req(method, url, **kwargs):
            if url.endswith("/auth/user/info"):
                return _mock_resp({
                    "code": "success",
                    "data": {
                        "displayName": "TestOwner",
                        "brandCode": "LYNKCO",
                        "channelName": "APP",
                        "mobile": "13800138000",
                        "idCode": "330101199001011234",
                        "email": "owner@example.com",
                        "loginIp": "198.51.100.7",
                    },
                })
            if url.endswith("/app/member/service/memberInFo"):
                return _mock_resp({
                    "code": "success",
                    "data": {
                        "accountLevelVo": {"name": "V3", "num": 3, "expiredAt": "2027-01-01", "growth": "520"},
                        "vehicleIdentify": "认证车主",
                        "communityIdentify": ["达人"],
                        "realName": "张三车主",
                        "email": "real@example.com",
                        "hasMedals": [{"medalName": "领克之友", "levelName": "Lv1", "expiredDate": "", "wearFlag": 1}],
                    },
                })
            if url.endswith("/app/energy/expire"):
                return _mock_resp({"code": "success", "data": {"point": 120, "expriedDate": "2026-12-31"}})
            if url.endswith("/app/setUp/all/count"):
                return _mock_resp({
                    "code": "success",
                    "data": {"pointBalance": "3450", "growth": 520, "couponCount": "7", "medalCount": 2},
                })
            if url.endswith("/app/setUp/check/car/owner"):
                return _mock_resp({"code": "success", "data": True})
            if url.endswith("/app/car/afterSale/vehicleFile"):
                return _mock_resp({
                    "code": "success",
                    "data": [{"vin": raw_vin, "plateNo": "浙A66888", "vehicleType": "08EMP", "vehicleTypeName": "领克08 EM-P"}],
                })
            if url.endswith("/app/car/vehicleFile"):
                return _mock_resp({
                    "code": "success",
                    "data": [{"vin": raw_vin, "colorName": "暮光紫", "colorCode": "P12", "itemName": "120长续航Pro"}],
                })
            if url.endswith("/app/car/sim/cert/record"):
                return _mock_resp({
                    "code": "success",
                    "data": [{
                        "vin": raw_vin,
                        "iccid": "89860000111122223333",
                        "imsi": "460001111222233",
                        "msisdn": "1440000111122",
                        "tboxId": "TBOX_PERSONAL_01",
                        "authStatus": "1",
                        "authResult": "已实名",
                        "authDate": "2026-06-01",
                        "ownerType": "个人",
                        "ownerInfo": {"name": "车主真名", "idNo": "330101199001019999"},
                        "agentInfo": {"name": "经办真名", "idNo": "330101199001018888"},
                    }],
                })
            if url.endswith("/app/car/sim/cert/record/detail"):
                return _mock_resp({"code": "success", "data": {"vin": raw_vin, "status": "ok"}})
            if url.endswith("/app/mall/v2/message/paging"):
                return _mock_resp({"code": "success", "data": {"list": [{"title": "商城通知"}]}})
            if url.endswith("/app/mall/message/unread/count"):
                return _mock_resp({"code": "success", "data": 4})
            if url.endswith("/app/member/service/birthday/reminder"):
                return _mock_resp({"code": "success", "data": {"remind": False}})
            if url.endswith("/app/order/dealer/list/v1"):
                return _mock_resp({"code": "success", "data": {"total": 1, "list": [{"dealerName": "领克中心"}]}})
            raise AssertionError(f"Unexpected request: {method} {url}")

        session.request.side_effect = _req

        # 1) 默认 mask_personal_data=False：保留完整个人数据且不把 VIN/ICCID/TBOX 登记为密文
        res_full = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            session=session,
        )
        self.assertTrue(res_full["ok"])
        self.assertEqual(res_full["gric"]["status"], "not_configured")
        v0 = res_full["vehicles"][0]
        self.assertEqual(v0["vin"], raw_vin)
        self.assertEqual(v0["vin_masked"], vehicle.mask_vin(raw_vin))
        self.assertEqual(v0["plate_no"], "浙A66888")
        self.assertEqual(v0["plate_masked"], vehicle.mask_plate("浙A66888"))
        self.assertEqual(v0["iccid"], "89860000111122223333")
        self.assertEqual(v0["imsi"], "460001111222233")
        self.assertEqual(v0["msisdn"], "1440000111122")
        self.assertEqual(v0["tbox_id"], "TBOX_PERSONAL_01")
        self.assertEqual(v0["sim_cert"]["owner_info"]["name"], "车主真名")
        self.assertEqual(v0["sim_cert"]["agent_info"]["name"], "经办真名")
        self.assertEqual(res_full["profile"]["mobile"], "13800138000")
        self.assertEqual(res_full["profile"]["email"], "owner@example.com")
        self.assertEqual(res_full["profile"]["real_name"], "张三车主")
        self.assertEqual(res_full["profile"]["id_code"], "330101199001011234")
        self.assertEqual(res_full["profile"]["login_ip"], "198.51.100.7")
        self.assertEqual(res_full["extended_direct"]["mall_unread_count"], 4)
        self.assertEqual(res_full["extended_direct"]["order_dealers"]["total"], 1)
        # VIN 不应被加入日志脱敏表，而 token 必须仍在脱敏表中
        self.assertIn(raw_vin, common.redact_text(f"VIN={raw_vin}"))
        self.assertNotIn("TEST_VEHICLE_RAW_TOKEN_987654", common.redact_text(f"tok={self.token}"))

        # 2) 显式 mask_personal_data=True：严格脱敏且剥离所有 PII
        common.clear_registered_secrets()
        res_masked = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            session=session,
            mask_personal_data=True,
        )
        self.assertTrue(res_masked["ok"])
        dumped = json.dumps(res_masked, ensure_ascii=False)
        for pii in (
            raw_vin,
            "浙A66888",
            "89860000111122223333",
            "460001111222233",
            "1440000111122",
            "TBOX_PERSONAL_01",
            "13800138000",
            "330101199001011234",
            "owner@example.com",
            "198.51.100.7",
            "张三车主",
            "车主真名",
            "330101199001019999",
            "经办真名",
        ):
            self.assertNotIn(pii, dumped)
        # 脱敏模式下 VIN 应登记到全局脱敏表
        self.assertNotIn(raw_vin, common.redact_text(f"VIN={raw_vin}"))

    def test_fetch_snapshot_gric_full_extended_fallbacks_and_partial_degradation(self) -> None:
        raw_vin = "L6T78888X9P654321"
        future_exp = int(time.time()) + 86400 * 5
        fresh_jwt = _make_fake_jwt(future_exp)
        calls: list[tuple[str, str]] = []
        session = MagicMock()

        def _req(method, url, **kwargs):
            calls.append((method, url))
            # Core direct
            if url.endswith("/auth/user/info"):
                return _mock_resp({"code": "success", "data": {"displayName": "U"}})
            if url.endswith("/app/member/service/memberInFo"):
                return _mock_resp({"code": "success", "data": {"accountLevelVo": {"name": "V2"}}})
            if url.endswith("/app/energy/expire"):
                return _mock_resp({"code": "success", "data": {"point": 0, "expriedDate": ""}})
            if url.endswith("/app/setUp/all/count"):
                return _mock_resp({"code": "success", "data": {"couponCount": "3"}})
            if url.endswith("/app/setUp/check/car/owner"):
                return _mock_resp({"code": "success", "data": True})
            if url.endswith("/app/car/afterSale/vehicleFile"):
                return _mock_resp({"code": "success", "data": [{"vin": raw_vin, "vehicleTypeName": "领克08"}]})
            if url.endswith("/app/car/vehicleFile"):
                return _mock_resp({"code": "success", "data": []})
            if url.endswith("/app/car/sim/cert/record"):
                return _mock_resp({"code": "success", "data": []})
            # Extended direct (simulate 405 GET->POST fallback on dealer list, failure on birthday)
            if url.endswith("/app/car/sim/cert/record/detail"):
                return _mock_resp({"code": "success", "data": {"detail": "ok"}})
            if url.endswith("/app/mall/v2/message/paging"):
                return _mock_resp({"code": "success", "data": {"list": []}})
            if url.endswith("/app/mall/message/unread/count"):
                return _mock_resp({"code": "success", "data": 2})
            if url.endswith("/app/member/service/birthday/reminder"):
                return _mock_resp({"code": "500", "message": "not supported"})
            if url.endswith("/app/order/dealer/list/v1"):
                if method == "GET":
                    return _mock_resp("Method Not Allowed", status_code=405)
                return _mock_resp({"code": "success", "data": {"total": 3}})
            # GRIC auth + core
            if url.endswith("/auth/oauth2/access-code"):
                return _mock_resp({"code": "success", "data": {"accessCode": "AC_ONCE_123"}})
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{
                        "vin": raw_vin,
                        "plateNo": "浙A88888",
                        "seriesCode": "DCY11-A2",
                        "modelName": "领克08",
                        "tspHost": "https://gric-g-api.geely.com",
                        "tspPlatform": 3,
                        "defaultCarFlag": True,
                    }],
                })
            if "/ms-vehicle-account/api/v1.0/vehicle-detail" in url:
                return _mock_resp({
                    "code": "0",
                    "data": {
                        "modelName": "领克08",
                        "plateNo": "浙A88888",
                        "iccid": "89869999000011112222",
                        "imsi": "460009999888777",
                        "msisdn": "1440099998888",
                        "tboxId": "TBOX_G_99",
                    },
                })
            if url.endswith("/ms-vehicle-status/api/v2.0/vehicle/status/latest"):
                return _mock_resp({
                    "code": "0",
                    "data": {
                        "vehicleStatus": {
                            "basicVehicleStatus": {"distanceToEmpty": 300},
                            "additionalVehicleStatus": {"electricVehicleStatus": {"chargeLevel": 76}},
                            "position": {"latitude": 31.230416, "longitude": 121.473701},
                        }
                    },
                })
            # messageCount v2.0 non-ok -> v1.0 fallback
            if url.endswith("/ms-app-message-center/api/v2.0/car/message/messageCount"):
                return _mock_resp({"code": "404", "msg": "v2 unavailable"})
            if url.endswith("/ms-app-message-center/api/v1.0/car/message/messageCount"):
                return _mock_resp({"code": "0", "data": {"unreadCount": 5}})
            # Extended GRIC endpoints (test 405 flip, fallbacks, and partial failures)
            if url.endswith("/ms-vehicle-status/api/v1.0/vehicle/status/powerMode"):
                if method == "GET":
                    return _mock_resp("Method Not Allowed", status_code=405)
                return _mock_resp({"code": "0", "data": {"powerMode": "READY"}})
            if url.endswith("/ms-vehicle-status/api/v2.0/vehicle/status/widget"):
                return _mock_resp({"code": "0", "data": {"soc": 76}})
            if url.endswith("/ms-vehicle-capability-set/api/app/v1/vehicle/capability/available"):
                return _mock_resp({"code": "0", "data": ["RDL_2", "RCE_2"]})
            if url.endswith("/ms-app-bff/api/1.0/permissions"):
                return _mock_resp({"code": "0", "data": {"remoteControl": True}})
            if url.endswith("/ms-vehicle-trail/api/v1.0/journalLog/onOff"):
                raise AssertionError("read-only snapshot must NOT call write toggle journalLog/onOff")
            if url.endswith("/ms-charge-manage/api/v1.0/charge/getLatestSoc"):
                return _mock_resp({"code": "0", "data": {"targetSoc": 90}})
            if url.endswith("/ms-charge-manage/api/v1.0/charge/getLatestDischargeSoc"):
                return _mock_resp({"code": "0", "data": {"dischargeSoc": 30}})
            if "/ms-charge-manage/api/v1.0/charge/getChargingPlanNew" in url:
                return _mock_resp({"code": "0", "data": {"bizType": 1, "active": True}})
            if url.endswith("/ms-charge-manage/api/v1.0/charge/getOnceChargingPlan"):
                return _mock_resp({"code": "0", "data": {"once": []}})
            if url.endswith("/ms-charge-manage/api/v2.0/charge/getBookingCharge"):
                return _mock_resp({"code": "0", "data": {"priorityToSoc": 80}})
            # travel plan v2 -> v1 fallback
            if url.endswith("/ms-charge-manage/api/v2.0/charge/getTravelPlan"):
                return _mock_resp({"code": "404", "msg": "not found"})
            if url.endswith("/ms-charge-manage/api/v1.0/charge/getLatestTravelPlanNew"):
                return _mock_resp({"code": "0", "data": {"btId": "BT1"}})
            if url.endswith("/ms-charge-manage/api/v1.0/charge/getBookingVtm"):
                return _mock_resp({"code": "0", "data": {"enabled": False}})
            # flow query fallback
            if url.endswith("/ms-mno-service/api/v1.0/vehicle-mno/flow/query"):
                return _mock_resp({"code": "500", "msg": "unsupported"})
            if url.endswith("/ms-mno-service/api/v1.0/ban/ma/flow/query"):
                return _mock_resp({"code": "0", "data": {"remainMb": 2048}})
            # OTA
            if url.endswith("/ms-ota-server/api/v1.0/ota/version/query"):
                return _mock_resp({"code": "0", "data": {"currentVersion": "OS 1.6.0"}})
            if url.endswith("/ms-ota-server/api/v1.0/ota/check/app"):
                return _mock_resp({"code": "0", "data": {"hasNew": False}})
            if url.endswith("/ms-ota-server/api/v1.0/ota/setting/query"):
                return _mock_resp({"code": "0", "data": {"autoDownload": True}})
            # car message list v2 -> v1 fallback
            if "/ms-app-message-center/api/v2.0/car/message/list" in url:
                return _mock_resp({"code": "500", "msg": "v2 error"})
            if "/ms-app-message-center/api/v1.0/car/message/list/indexMessage" in url:
                return _mock_resp({"code": "0", "data": [{"title": "车机提醒"}]})
            # Parking photos v2 + sentinel alarm events v2 -> v1 fallback
            if url.endswith(vehicle.EP_GRIC_SENTINEL_PIC_LIST_V2):
                return _mock_resp({"code": "0", "data": {"pics": [{"picName": "park_1.jpg", "picUrl": "https://cdn.example.com/park_1.jpg"}]}})
            if vehicle.EP_GRIC_SENTINEL_ALARM_EVENTS_V2 in url:
                return _mock_resp({"code": "00A01", "message": "404 Not Found"})
            if vehicle.EP_GRIC_SENTINEL_ALARM_EVENTS_V1 in url:
                return _mock_resp({"code": "0", "data": {"items": [{"id": 101, "alarmImageUrl": "https://cdn.example.com/a1.jpg"}]}})
            # Sentinel (simulate partial failure: photos unsupported 401/079001, files ok)
            if "/ms-vehicle-guard/api/v1.0/sentinel/queryPhotoList" in url:
                return _mock_resp({"code": "079001", "msg": "unauthorized interface"}, status_code=401)
            if "/ms-vehicle-guard/api/v1.0/sentinel/getFileList" in url:
                return _mock_resp({"code": "0", "data": []})
            # Fences
            if "/ms-vehicle-defence/api/v1.0/fence/page" in url:
                return _mock_resp({"code": "0", "data": {"list": [{"centerName": "家"}]}})
            # Cabin (simulate fridge unsupported non-0)
            if url.endswith("/ms-app-bff/api/v1.0/climate/getScheduleList"):
                return _mock_resp({"code": "0", "data": []})
            if url.endswith("/ms-app-bff/api/v1.0/remoteControl/getSmartTemp"):
                return _mock_resp({"code": "0", "data": {"temp": 22}})
            if url.endswith("/ms-remote-control/api/v1.0/remoteControl/temperature/get/pattern"):
                return _mock_resp({"code": "0", "data": {"pattern": "comfort"}})
            if url.endswith("/ms-app-bff/api/v1.0/remoteControl/queryVehicleFragrance"):
                return _mock_resp({"code": "0", "data": {"vehFragranceStatus": 1}})
            if url.endswith("/ms-app-bff/api/v1.0/remoteControl/queryFridgeData"):
                return _mock_resp({"code": "9001", "msg": "no fridge hardware"})
            if url.endswith("/ms-app-bff/api/v1.0/remoteControl/queryFreezerData"):
                return _mock_resp({"code": "9001", "msg": "no freezer hardware"})
            if url.endswith("/ms-remote-control/api/v1.0/remoteControl/getOxygenSupply"):
                return _mock_resp({"code": "0", "data": {"oxBookingActive": False}})
            if url.endswith("/ms-remote-control/api/v1.0/remoteControl/queryAiClimate"):
                return _mock_resp({"code": "0", "data": {"enabled": True}})
            # Digital keys & shares
            if url.endswith("/ms-tsp-dkbs-geely/api/v2.0/app/digital-key-center/key-list"):
                return _mock_resp({"code": "0", "data": [{"keyId": "DK1"}]})
            if url.endswith("/ms-tsp-dkbs-geely/api/v2.0/app/digital-key-center/get-ccc-key-list"):
                return _mock_resp({"code": "0", "data": {"shareDigitalKeyList": []}})
            if url.endswith("/ms-tsp-dkbs-geely/api/v1.0/app/digital-key-center/get-remaining-slot-quantity"):
                return _mock_resp({"code": "0", "data": {"remaining": 4}})
            if url.endswith("/ms-tsp-bks-geely/api/v1.5/digital-key-center/key-list"):
                return _mock_resp({"code": "0", "data": [{"bksId": "B1"}]})
            if url.endswith("/ms-tsp-user-vehicle/api/v1.0/vehicle-shares/owner/share-count"):
                return _mock_resp({"code": "0", "data": 1})
            if "/ms-tsp-user-vehicle/api/v1.0/vehicle-shares/owner/share-list" in url:
                return _mock_resp({"code": "0", "data": {"list": [{"shareId": "S1"}]}})
            if "/ms-tsp-user-vehicle/api/v1.0/vehicle-shares/owner/share-histories" in url:
                return _mock_resp({"code": "0", "data": {"list": []}})
            # Rankings
            if url.endswith("/ms-vehicle-trail/api/v1.0/rank/getMileage"):
                return _mock_resp({"code": "0", "data": {"rank": 12}})
            if url.endswith("/ms-vehicle-trail/api/v1.0/rank/getFuelConsumption"):
                return _mock_resp({"code": "0", "data": {"rank": 8}})
            if url.endswith("/ms-vehicle-trail/api/v1.0/rank/getElectricityConsumption"):
                return _mock_resp({"code": "0", "data": {"rank": 5}})
            raise AssertionError(f"Unexpected: {method} {url}")

        session.request.side_effect = _req
        session.post.side_effect = lambda url, **kwargs: _mock_resp({"code": "0", "data": {"accessToken": fresh_jwt}})

        res = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            session=session,
            include_extended=True,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["gric_jwt_updated"])
        self.assertEqual(res["new_gric_jwt"], fresh_jwt)
        self.assertEqual(res["gric"]["status"], "ok")
        self.assertEqual(res["gric"]["unread_car_messages"], 5)
        # Unmasked GRIC detail + GPS preserved
        vd = res["gric"]["vehicle_detail"]
        self.assertEqual(vd["vin"], raw_vin)
        self.assertEqual(vd["plate_no"], "浙A88888")
        self.assertEqual(vd["iccid"], "89869999000011112222")
        self.assertEqual(vd["imsi"], "460009999888777")
        self.assertEqual(vd["msisdn"], "1440099998888")
        self.assertEqual(vd["tbox_id"], "TBOX_G_99")
        self.assertEqual(res["gric"]["vehicle_status"]["position"]["latitude"], 31.230416)
        self.assertEqual(res["gric"]["vehicle_status"]["position"]["longitude"], 121.473701)

        # Extended GRIC structure verified
        ext = res["gric"]["extended"]
        self.assertEqual(ext["power_mode"], {"powerMode": "READY"})
        self.assertEqual(ext["widget_status"], {"soc": 76})
        self.assertEqual(ext["capabilities"], ["RDL_2", "RCE_2"])
        self.assertEqual(ext["permissions"], {"remoteControl": True})
        self.assertIsNone(ext["journal_log_status"])
        self.assertNotIn("gric_journal_log_on_off", res["endpoint_statuses"])
        self.assertEqual(ext["charging"]["latest_soc"], {"targetSoc": 90})
        self.assertEqual(ext["charging"]["travel_plan"], {"btId": "BT1"})
        self.assertEqual(ext["flow"], {"remainMb": 2048})
        self.assertEqual(ext["ota"]["version"], {"currentVersion": "OS 1.6.0"})
        self.assertEqual(ext["car_messages"], [{"title": "车机提醒"}])
        self.assertEqual(ext["sentinel"]["parking_pics"]["pics"][0]["picName"], "park_1.jpg")
        self.assertEqual(ext["sentinel"]["alarm_events"]["items"][0]["id"], 101)
        self.assertIsNone(ext["sentinel"]["photos"])
        self.assertEqual(ext["sentinel"]["files"], [])
        self.assertEqual(ext["fences"]["list"][0]["centerName"], "家")
        self.assertEqual(ext["cabin"]["fragrance"], {"vehFragranceStatus": 1})
        self.assertIsNone(ext["cabin"]["fridge"])
        self.assertIsNone(ext["cabin"]["freezer"])
        self.assertEqual(ext["digital_keys"]["dkbs_keys"], [{"keyId": "DK1"}])
        self.assertEqual(ext["vehicle_shares"]["share_count"], 1)
        self.assertEqual(ext["rankings"]["mileage"], {"rank": 12})

        # Partial failures recorded without failing snapshot
        self.assertFalse(res["endpoint_statuses"]["member_birthday_reminder"]["ok"])
        self.assertTrue(res["endpoint_statuses"]["gric_parking_pics"]["ok"])
        self.assertTrue(res["endpoint_statuses"]["gric_sentinel_events"]["ok"])
        self.assertFalse(res["endpoint_statuses"]["gric_sentinel_photos"]["ok"])
        self.assertFalse(res["endpoint_statuses"]["gric_fridge_data"]["ok"])
        self.assertTrue(res["endpoint_statuses"]["gric_power_mode"]["ok"])
        self.assertTrue(res["endpoint_statuses"]["order_dealer_list"]["ok"])

        # Secrets check: active_jwt & access_code & gric_secret MUST be redacted, VIN/ICCID must NOT
        self.assertNotIn(fresh_jwt, common.redact_text(f"jwt={fresh_jwt}"))
        self.assertNotIn("AC_ONCE_123", common.redact_text("code=AC_ONCE_123"))
        self.assertNotIn(self.gric_secret, common.redact_text(f"sec={self.gric_secret}"))
        self.assertIn(raw_vin, common.redact_text(f"vin={raw_vin}"))
        self.assertIn("89869999000011112222", common.redact_text("iccid=89869999000011112222"))

        # Cached JWT reuse with include_extended=False
        calls.clear()
        session.post.reset_mock()
        res2 = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=fresh_jwt,
            cached_gric_jwt_exp=future_exp,
            include_extended=False,
            session=session,
        )
        self.assertTrue(res2["ok"])
        self.assertFalse(res2["gric_jwt_updated"])
        self.assertEqual(res2["extended_direct"], {})
        self.assertEqual(res2["gric"]["extended"], {})
        self.assertEqual(session.post.call_count, 0)
        self.assertFalse(any("access-code" in u for _, u in calls))

    def test_on_demand_driving_trips_trackpoints_and_charging_records(self) -> None:
        raw_vin = "L6T79999X9P111222"
        ref_ts = 1798200000.0
        end_ms = int(ref_ts * 1000)
        start_ms = end_ms - 90 * 86400 * 1000
        future_exp = int(ref_ts) + 86400 * 4
        cached_jwt = _make_fake_jwt(future_exp)
        seen_trip_body: dict = {}
        session = MagicMock()

        def _req(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{"vin": raw_vin, "seriesCode": "L743", "tspHost": "https://gric-g-api.geely.com", "tspPlatform": 3, "defaultCarFlag": True}],
                })
            if "/ms-vehicle-trail/api/v1.0/journalLog/trip/listForPage" in url:
                if method == "POST":
                    seen_trip_body.update(json.loads((kwargs.get("data") or b"{}").decode("utf-8")))
                    return _mock_resp("Method Not Allowed", status_code=405)
                return _mock_resp({"code": "0", "data": {"total": 2, "list": [{"tripId": "TRIP_01", "distanceKm": 18.6}]}})
            if "/ms-vehicle-trail/api/v1.0/journalLog/trackpoint/list" in url:
                return _mock_resp({
                    "code": "0",
                    "data": [
                        {"lat": 31.2301, "lng": 121.4701, "speed": 42},
                        {"lat": 31.2355, "lng": 121.4799, "speed": 60},
                    ],
                })
            if "/ms-charge-manage/api/v1.0/charge/record/query" in url:
                return _mock_resp({
                    "code": "0",
                    "data": {"total": 1, "records": [{"recordId": "CHG_01", "energyKwh": 24.5}]},
                })
            raise AssertionError(f"Unexpected: {method} {url}")

        session.request.side_effect = _req

        trips_res = vehicle.fetch_gric_driving_trips(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            page_num=2,
            page_size=10,
            session=session,
            now_ts=ref_ts,
        )
        self.assertTrue(trips_res["ok"])
        self.assertEqual(trips_res["vin"], raw_vin)
        self.assertEqual(trips_res["total"], 2)
        self.assertEqual(trips_res["trips"][0]["tripId"], "TRIP_01")
        self.assertFalse(trips_res["gric_jwt_updated"])
        self.assertEqual(
            seen_trip_body,
            {"current": 2, "pageSize": 10, "startTime": start_ms, "endTime": end_ms, "lastId": -1},
        )
        custom_items, custom_total = vehicle._extract_paged_items(
            {"total": 1, "customRows": [{"tripId": "T9"}]}
        )
        self.assertEqual(custom_total, 1)
        self.assertEqual(custom_items, [{"tripId": "T9"}])

        tp_res = vehicle.fetch_gric_trip_trackpoints(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            trip_id="TRIP_01",
            trip_report_time="1798123456000",
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=session,
        )
        self.assertTrue(tp_res["ok"])
        self.assertEqual(len(tp_res["trackpoints"]), 2)
        self.assertEqual(tp_res["trackpoints"][0]["lat"], 31.2301)
        tp_urls = [c.args[1] for c in session.request.call_args_list if "trackpoint/list" in c.args[1]]
        self.assertTrue(tp_urls and "tripReportTime=1798123456000" in tp_urls[-1] and "tripId=TRIP_01" in tp_urls[-1])

        with self.assertRaises(ValueError):
            vehicle.fetch_gric_trip_trackpoints(
                token=self.token,
                gric_secret=self.gric_secret,
                trip_id="   ",
                session=session,
            )

        chg_res = vehicle.fetch_gric_charging_records(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=session,
        )
        self.assertTrue(chg_res["ok"])
        self.assertEqual(chg_res["total"], 1)
        self.assertEqual(chg_res["records"][0]["energyKwh"], 24.5)

    def test_remote_control_catalog_and_all_14_actions_platform_2_vs_3(self) -> None:
        actions = vehicle.list_remote_control_actions()
        expected_names = {
            "lock_doors",
            "unlock_doors",
            "find_car_horn_flash",
            "find_car_flash",
            "close_windows",
            "vent_windows",
            "open_windows",
            "unlock_trunk",
            "lock_trunk",
            "climate_start",
            "climate_stop",
            "seat_heat",
            "seat_ventilation",
            "steering_heat",
            "cabin_ventilation",
            "defrost",
            "rapid_warm",
            "rapid_cool",
            "charge_start",
            "charge_stop",
        }
        self.assertEqual(len(actions), 20)
        self.assertEqual({a["action"] for a in actions}, expected_names)
        for item in actions:
            for key in ("action", "label", "category", "risk_level", "confirm_warning", "params_schema"):
                self.assertIn(key, item)
            self.assertIn(item["category"], ("lock", "find", "window", "climate", "charge"))
            self.assertIn(item["risk_level"], ("low", "medium", "high"))
            self.assertTrue(item["confirm_warning"])
        # Deep copy check
        actions[0]["label"] = "MUTATED"
        self.assertNotEqual(vehicle.REMOTE_CONTROL_ACTIONS[actions[0]["action"]]["label"], "MUTATED")

        expected_specs = {
            "lock_doors": (("RDL", "start"), ("RDL", "start"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "unlock_doors": (("RDU", "stop"), ("RDU", "stop"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "find_car_horn_flash": (("RHL", "start"), ("RHL", "start"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "find_car_flash": (("RHL", "start"), ("RHL", "start"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "close_windows": (("RWS", "stop"), ("RWS", "stop"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "vent_windows": (("RWS", "start"), ("RWS", "start"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "open_windows": (("RWS", "start"), ("RWS", "start"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "unlock_trunk": (("RTU", "start"), ("RDU", "start"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "lock_trunk": (("RTL", "start"), ("RDL", "start"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "climate_start": (("RCE", "start"), ("ZAF", "S0"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "climate_stop": (("RCE", "stop"), ("ZAF", "S0"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "seat_heat": (("RSH", "start"), ("ZAF", "S0"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "seat_ventilation": (("RCE", "start"), ("ZAF", "S0"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "steering_heat": (("RCC", "start"), ("ZAF", "S0"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "cabin_ventilation": (("RCE", "start"), ("ZAF", "S0"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "defrost": (("RCE", "start"), ("ZAF", "S0"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "rapid_warm": (("ZAF", "S0"), ("ZAF", "S0"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "rapid_cool": (("ZAF", "S0"), ("ZAF", "S0"), vehicle.EP_GRIC_REMOTE_CONTROL),
            "charge_start": (("RCS", "start"), ("RCS", "start"), vehicle.EP_GRIC_CHARGE_CONTROL),
            "charge_stop": (("RCS", "stop"), ("RCS", "stop"), vehicle.EP_GRIC_CHARGE_CONTROL),
        }

        raw_vin = "L6T79999X9P777888"
        future_exp = int(time.time()) + 86400 * 3
        cached_jwt = _make_fake_jwt(future_exp)

        for tsp_platform in ("2", "3"):
            for action_name, (v2_spec, v3_spec, expected_ep) in expected_specs.items():
                expected_sid, expected_cmd = v3_spec if tsp_platform == "3" else v2_spec
                sent_requests: list[tuple[str, str, dict]] = []
                session = MagicMock()

                def _req(method, url, **kwargs):
                    if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                        return _mock_resp({
                            "code": "0",
                            "data": [{"vin": raw_vin, "seriesCode": "L743", "tspPlatform": tsp_platform, "defaultCarFlag": True}],
                        })
                    if url.endswith(expected_ep):
                        raw_body = kwargs.get("data") or b"{}"
                        parsed_body = json.loads(raw_body.decode("utf-8"))
                        sent_requests.append((method, url, parsed_body))
                        return _mock_resp({"code": "0", "data": {"sessionId": f"SID_{action_name}_{tsp_platform}"}})
                    raise AssertionError(f"Unexpected: {method} {url}")

                session.request.side_effect = _req
                res = vehicle.execute_gric_remote_control(
                    token=self.token,
                    device_id=self.device_id,
                    secrets=self.secrets,
                    gric_secret=self.gric_secret,
                    action=action_name,
                    cached_gric_jwt=cached_jwt,
                    cached_gric_jwt_exp=future_exp,
                    poll_result=False,
                    session=session,
                )
                self.assertTrue(res["ok"], msg=f"action={action_name} platform={tsp_platform} res={res}")
                self.assertEqual(res["service_id"], expected_sid)
                self.assertEqual(res["command_status"], "submitted")
                self.assertEqual(res["vin"], raw_vin)
                self.assertEqual(len(sent_requests), 1)
                req_method, req_url, req_body = sent_requests[0]
                self.assertEqual(req_method, "POST")
                self.assertTrue(req_url.endswith(expected_ep))
                self.assertEqual(req_body["serviceId"], expected_sid)
                self.assertEqual(req_body["command"], expected_cmd)
                self.assertNotIn("operationScheduling", req_body)
                self.assertIn("serviceParameters", req_body["setting"])

                # 特定参数值校验
                param_map = {p["key"]: p["value"] for p in req_body["setting"]["serviceParameters"]}
                if action_name == "lock_doors":
                    self.assertEqual(param_map, {"door": "all"})
                elif action_name == "unlock_doors":
                    self.assertEqual(param_map, {"door": "all"})
                elif action_name == "find_car_horn_flash":
                    self.assertEqual(param_map, {"rhl": "horn-light-flash"})
                elif action_name == "find_car_flash":
                    self.assertEqual(param_map, {"rhl": "light-flash"})
                elif action_name == "close_windows":
                    self.assertEqual(param_map, {"target": "window"})
                elif action_name == "vent_windows":
                    self.assertEqual(param_map, {"target": "ventilate"})
                elif action_name == "open_windows":
                    self.assertEqual(param_map, {"target": "window"})
                elif action_name == "unlock_trunk":
                    self.assertEqual(param_map, {"target": "trunk"})
                elif action_name == "lock_trunk":
                    self.assertEqual(param_map, {"door": "all"} if tsp_platform == "3" else {"target": "trunk"})
                elif action_name == "climate_start":
                    if tsp_platform == "3":
                        self.assertEqual(param_map, {"AC": True, "AC.temp": "22.0", "AC.duration": 15})
                        self.assertIs(param_map["AC"], True)
                        self.assertIs(type(param_map["AC.duration"]), int)
                        self.assertNotIn("operationScheduling", req_body["setting"])
                    else:
                        self.assertEqual(param_map, {"rce.conditioner": "1", "rce.temp": "22.0"})
                        self.assertEqual(req_body["setting"]["operationScheduling"]["duration"], 15)
                elif action_name == "climate_stop":
                    if tsp_platform == "3":
                        self.assertEqual(param_map, {"AC": False})
                        self.assertIs(param_map["AC"], False)
                    else:
                        self.assertEqual(param_map, {"rce.conditioner": "1"})
                elif action_name == "seat_heat":
                    if tsp_platform == "3":
                        self.assertEqual(param_map, {"SH.11": True, "SH.11.level": "2", "SH.11.duration": 15})
                        self.assertIs(param_map["SH.11"], True)
                        self.assertIs(type(param_map["SH.11.duration"]), int)
                    else:
                        self.assertEqual(param_map, {"rsh.seat": "driver", "rsh.level": "2"})
                        self.assertEqual(req_body["setting"]["operationScheduling"]["duration"], 15)
                elif action_name == "steering_heat":
                    if tsp_platform == "3":
                        self.assertEqual(param_map, {"SW": True, "SW.duration": 15})
                        self.assertIs(param_map["SW"], True)
                        self.assertIs(type(param_map["SW.duration"]), int)
                    else:
                        self.assertEqual(param_map, {"rcc.target": "steering", "rcc.heat": "1"})
                        self.assertEqual(req_body["setting"]["operationScheduling"]["duration"], 15)
                elif action_name == "seat_ventilation":
                    if tsp_platform == "3":
                        self.assertEqual(param_map, {"SV.11": True, "SV.11.level": "2", "SV.11.duration": 15})
                        self.assertIs(param_map["SV.11"], True)
                        self.assertIs(type(param_map["SV.11.duration"]), int)
                    else:
                        self.assertEqual(param_map, {"rce.conditioner": "4", "rce.level": "2", "rce.ventilation": "front-left"})
                        self.assertEqual(req_body["setting"]["operationScheduling"]["duration"], 15)
                elif action_name == "cabin_ventilation":
                    if tsp_platform == "3":
                        self.assertEqual(param_map, {"CV": True, "CV.duration": 15})
                        self.assertIs(param_map["CV"], True)
                        self.assertIs(type(param_map["CV.duration"]), int)
                    else:
                        self.assertEqual(param_map, {"rce.conditioner": "50", "rce.ventilation": "cabin"})
                        self.assertEqual(req_body["setting"]["operationScheduling"]["duration"], 15)
                elif action_name == "defrost":
                    if tsp_platform == "3":
                        self.assertEqual(param_map, {"DF": True, "DF.level": "2", "DF.duration": 15})
                        self.assertIs(param_map["DF"], True)
                        self.assertIs(type(param_map["DF.duration"]), int)
                    else:
                        self.assertEqual(param_map, {"rce.conditioner": "2"})
                        self.assertEqual(req_body["setting"]["operationScheduling"]["duration"], 15)
                elif action_name == "rapid_warm":
                    self.assertEqual(param_map, {"RW": True, "RW.duration": 15})
                    self.assertIs(param_map["RW"], True)
                    self.assertIs(type(param_map["RW.duration"]), int)
                elif action_name == "rapid_cool":
                    self.assertEqual(param_map, {"RC": True, "RC.duration": 15})
                    self.assertIs(param_map["RC"], True)
                    self.assertIs(type(param_map["RC.duration"]), int)
                elif action_name == "charge_start":
                    self.assertEqual(param_map, {"rcs.restart": "1"})
                elif action_name == "charge_stop":
                    self.assertEqual(param_map, {"rcs.terminate": "1"})

        # 额外校验 v3 副驾座椅加热、座椅加热关闭（level=0）、方向盘加热带档位候选与方向盘加热关闭
        _, sid_p, body_p = vehicle._build_remote_control_request(
            "seat_heat", {"seat": "passenger", "level": 3, "duration_min": 20}, tsp_platform="3"
        )
        self.assertEqual(sid_p, "ZAF")
        self.assertEqual(body_p["command"], "S0")
        self.assertNotIn("operationScheduling", body_p)
        pm_p = {p["key"]: p["value"] for p in body_p["setting"]["serviceParameters"]}
        self.assertEqual(pm_p, {"SH.19": True, "SH.19.level": "3", "SH.19.duration": 20})
        self.assertIs(pm_p["SH.19"], True)
        self.assertIs(type(pm_p["SH.19.duration"]), int)
        _, sid_off, body_off = vehicle._build_remote_control_request(
            "seat_heat", {"seat": "driver", "level": 0, "duration_min": 15}, tsp_platform="3"
        )
        self.assertEqual(sid_off, "ZAF")
        self.assertEqual(body_off["command"], "S0")
        self.assertEqual(body_off["setting"]["serviceParameters"], [{"key": "SH.11", "value": False}])
        sw_cands = vehicle._build_remote_control_candidates(
            "steering_heat", {"enable": True, "duration_min": 15}, tsp_platform="3"
        )
        self.assertEqual(sw_cands[1][1], "ZAF")
        self.assertEqual(sw_cands[1][2]["command"], "S0")
        self.assertEqual(
            sw_cands[1][2]["setting"]["serviceParameters"],
            [{"key": "SW", "value": True}, {"key": "SW.level", "value": "3"}, {"key": "SW.duration", "value": 15}],
        )
        _, sid_sw, body_sw = vehicle._build_remote_control_request(
            "steering_heat", {"enable": False, "duration_min": 15}, tsp_platform="3"
        )
        self.assertEqual(sid_sw, "ZAF")
        self.assertEqual(body_sw["command"], "S0")
        self.assertEqual(body_sw["setting"]["serviceParameters"], [{"key": "SW", "value": False}])
        _, sid_sv_p, body_sv_p = vehicle._build_remote_control_request(
            "seat_ventilation", {"seat": "passenger", "level": 3, "duration_min": 20}, tsp_platform="3"
        )
        self.assertEqual(sid_sv_p, "ZAF")
        self.assertEqual(
            body_sv_p["setting"]["serviceParameters"],
            [{"key": "SV.19", "value": True}, {"key": "SV.19.level", "value": "3"}, {"key": "SV.19.duration", "value": 20}],
        )
        _, sid_sv_off, body_sv_off = vehicle._build_remote_control_request(
            "seat_ventilation", {"seat": "driver", "level": 0, "duration_min": 15}, tsp_platform="3"
        )
        self.assertEqual(sid_sv_off, "ZAF")
        self.assertEqual(body_sv_off["setting"]["serviceParameters"], [{"key": "SV.11", "value": False}])

    def test_remote_control_param_validation_and_pin_code_redaction(self) -> None:
        session = MagicMock()
        session.request.side_effect = AssertionError("invalid params must not touch network")

        # 15.5°C 对齐 07 EM-P C_ZAF_9="15.5,28.5"，应为合法下限
        norm_min = vehicle._validate_remote_control_params("climate_start", {"temperature": 15.5})
        self.assertEqual(norm_min["temperature"], 15.5)

        # 未知动作与越界参数均直接抛出 ValueError
        invalid_cases = [
            ("self_destruct", None),
            ("climate_start", {"temperature": 15.4}),
            ("climate_start", {"temperature": 30.1}),
            ("climate_start", {"temperature": True}),
            ("climate_start", {"duration_min": 4}),
            ("climate_start", {"duration_min": 31}),
            ("climate_start", {"duration_min": 15.5}),
            ("seat_heat", {"seat": "rear_left"}),
            ("seat_heat", {"level": -1}),
            ("seat_heat", {"level": 4}),
            ("seat_heat", {"level": True}),
            ("seat_ventilation", {"seat": "rear_right"}),
            ("seat_ventilation", {"level": -1}),
            ("seat_ventilation", {"level": 4}),
            ("seat_ventilation", {"duration_min": 31}),
            ("steering_heat", {"enable": "yes"}),
            ("cabin_ventilation", {"enable": 1}),
            ("defrost", {"enable": "on"}),
            ("rapid_warm", {"duration_min": 2}),
            ("rapid_cool", {"enable": "false"}),
            ("lock_doors", "not_a_dict"),
        ]
        for action_name, bad_params in invalid_cases:
            with self.assertRaises(ValueError, msg=f"action={action_name} params={bad_params!r}"):
                vehicle.execute_gric_remote_control(
                    token=self.token,
                    gric_secret=self.gric_secret,
                    action=action_name,
                    params=bad_params,
                    session=session,
                )

        # pin_code 脱敏与不回传验证（包含短 PIN 与长 PIN）
        raw_vin = "L6T79999X9P333444"
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)
        captured_body: dict = {}

        def _req(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}]})
            if url.endswith(vehicle.EP_GRIC_REMOTE_CONTROL):
                captured_body.update(json.loads((kwargs.get("data") or b"{}").decode("utf-8")))
                # 故意在错误消息中回显 pin_code，验证脱敏护栏
                return _mock_resp({"code": "403", "msg": "invalid pinCode 849201 rejected"})
            raise AssertionError(f"Unexpected: {method} {url}")

        session.request.side_effect = _req
        res = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="unlock_doors",
            pin_code="849201",
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=session,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(captured_body.get("pinCode"), "849201")
        self.assertNotIn("849201", json.dumps(res, ensure_ascii=False))
        self.assertNotIn("849201", common.redact_text("leak 849201 here"))

    def test_remote_control_async_polling_all_states(self) -> None:
        raw_vin = "L6T79999X9P555666"
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)

        scenarios = [
            (
                "processing_then_success",
                [
                    {"code": "0", "data": {"serviceStatus": "serviceProcessingStarted"}},
                    {"code": "0", "data": {"serviceStatus": "serviceProcessingFinished", "serviceResult": "CMD_SUCCESS"}},
                ],
                True,
                "success",
                2,
                1,
            ),
            (
                "still_processing",
                [
                    {"code": "0", "data": {"serviceStatus": "serviceProcessingStarted"}},
                    {"code": "0", "data": {"serviceStatus": "processing"}},
                    {"code": "0", "data": {"serviceStatus": "pending"}},
                ],
                True,
                "processing",
                3,
                2,
            ),
            (
                "failed_result",
                [
                    {"code": "0", "data": {"serviceStatus": "serviceProcessingFinished", "serviceResult": "CMD_FAILED", "msg": "车门未关"}},
                ],
                False,
                "failed",
                1,
                0,
            ),
            (
                "timeout_result",
                [
                    {"code": "0", "data": {"serviceStatus": "CMD_TIMEOUT"}},
                ],
                False,
                "timeout",
                1,
                0,
            ),
        ]

        for name, poll_responses, expect_ok, expect_status, expect_hist_len, expect_sleeps in scenarios:
            poll_iter = iter(poll_responses)
            sleeps: list[float] = []
            session = MagicMock()

            def _req(method, url, **kwargs):
                if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                    return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}]})
                if url.endswith(vehicle.EP_GRIC_REMOTE_CONTROL):
                    return _mock_resp({"code": "0", "data": {"sessionId": f"SID_{name}"}})
                if vehicle.EP_GRIC_REMOTE_CONTROL_QUERY in url:
                    return _mock_resp(next(poll_iter))
                raise AssertionError(f"Unexpected: {method} {url}")

            session.request.side_effect = _req
            res = vehicle.execute_gric_remote_control(
                token=self.token,
                device_id=self.device_id,
                secrets=self.secrets,
                gric_secret=self.gric_secret,
                action="climate_start",
                params={"temperature": 24.5, "duration_min": 20},
                cached_gric_jwt=cached_jwt,
                cached_gric_jwt_exp=future_exp,
                poll_result=True,
                poll_attempts=3,
                poll_interval_sec=1.5,
                sleep_fn=sleeps.append,
                session=session,
            )
            self.assertEqual(res["ok"], expect_ok, msg=name)
            self.assertEqual(res["command_status"], expect_status, msg=name)
            self.assertEqual(len(res["poll_history"]), expect_hist_len, msg=name)
            self.assertEqual(len(sleeps), expect_sleeps, msg=name)

        # 单独 poll_gric_remote_control_result（验证 405 GET->POST 回退）
        session_poll = MagicMock()

        def _req_poll(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}]})
            if vehicle.EP_GRIC_REMOTE_CONTROL_QUERY in url:
                if method == "GET":
                    return _mock_resp("Method Not Allowed", status_code=405)
                return _mock_resp({"code": "0", "data": {"serviceResult": "CMD_SUCCESS"}})
            raise AssertionError(f"Unexpected: {method} {url}")

        session_poll.request.side_effect = _req_poll
        polled = vehicle.poll_gric_remote_control_result(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            session_id="SID_STANDALONE_1",
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=session_poll,
        )
        self.assertTrue(polled["ok"])
        self.assertEqual(polled["command_status"], "success")
        self.assertEqual(polled["session_id"], "SID_STANDALONE_1")

        with self.assertRaises(ValueError):
            vehicle.poll_gric_remote_control_result(
                token=self.token,
                gric_secret=self.gric_secret,
                session_id="",
                session=session_poll,
            )

    def test_auth_invalid_aborts_immediately_and_cli_dry_run_zero_network(self) -> None:
        session = MagicMock()
        session.request.return_value = _mock_resp({"code": "user-login-invalid-expired", "message": "登录已失效"})
        res = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            session=session,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_kind"], "auth_invalid")
        self.assertEqual(session.request.call_count, 1)

        with patch("requests.Session.request", side_effect=AssertionError("must not call network")):
            rc = vehicle.main(["--dry-run"])
        self.assertEqual(rc, 0)

    def test_resolve_safe_tsp_host_allowlist_and_ssrf_blocking(self) -> None:
        self.assertEqual(
            vehicle._resolve_safe_tsp_host("https://gric-g-api.geely.com"),
            "https://gric-g-api.geely.com",
        )
        self.assertEqual(
            vehicle._resolve_safe_tsp_host("gric-g-api.geely.com/"),
            "https://gric-g-api.geely.com",
        )
        self.assertEqual(
            vehicle._resolve_safe_tsp_host("https://tsp.lynkco.com.cn"),
            "https://tsp.lynkco.com.cn",
        )
        for bad in (
            "",
            None,
            "http://gric-g-api.geely.com",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://gric-g-api.geely.com:8443",
            "https://user:pass@gric-g-api.geely.com",
            "https://gric-g-api.geely.com/api",
            "https://gric-g-api.geely.com?x=1",
            "https://evilgeely.com",
            "https://geely.com",
            "https://attacker.example.com",
            "https://gric-g-api.geely.com\r\nX-Inject: 1",
        ):
            self.assertEqual(vehicle._resolve_safe_tsp_host(bad), vehicle.GRIC_BASE_URL, msg=f"bad={bad!r}")

    def test_parse_gric_v3_flat_schema_normalizes_tires_charging_and_gps_modes(self) -> None:
        v3_payload = {
            "code": "0",
            "msg": "success",
            "data": {
                "updateTime": 1798124462029,
                "basic": {
                    "combinedDistanceToEmpty": "321",
                    "distanceToEmpty": "222",
                    "engineStatus": "1",
                    "position": {
                        "latitude": "31.234567",
                        "longitude": "121.456789",
                        "altitude": "18.2",
                        "direction": "309",
                    },
                },
                "bigdataVehicleStatus": {
                    "batteryTemperature": "18.0",
                    "distanceToEmptyOnBatteryOnly": "99",
                    "meterDisplaySoc": "96.4",
                    "voltage": "384",
                },
                "electricVehicleStatus": {
                    "averPowerConsumption": "13.5",
                    "chargeIAct": "25.2",
                    "chargeLevel": "96.4",
                    "chargeUAct": "214.0",
                    "chargerState": "2",
                    "distanceToEmptyOnBatteryOnly": "99",
                    "odometerOnBatteryOnly": "16852.0",
                    "timeToFullyCharged": "7",
                },
                "runningStatus": {
                    "engineEnableRunning": "false",
                    "fuelLevel": "13.8",
                    "fuelLevelPct": "20",
                },
                "drivingSafetyStatus": {
                    "centralLockingStatus": "1",
                    "electricParkBrakeStatus": "1",
                    "doorOpenStatusDriver": "0",
                    "doorOpenStatusPassenger": "0",
                    "doorOpenStatusDriverRear": "0",
                    "doorOpenStatusPassengerRear": "0",
                    "trunkOpenStatus": "0",
                    "engineHoodOpenStatus": "0",
                },
                "climateStatus": {
                    "airBlowerActive": "false",
                    "exteriorTemp": "8.0",
                    "interiorTemp": "12.1",
                    "winStatusDriver": "2",
                    "winStatusPassenger": "2",
                    "winStatusDriverRear": "2",
                    "winStatusPassengerRear": "2",
                },
                "pollutionStatus": {
                    "relHumSts": "40.0",
                },
                "additionalMaintenanceStatus": {
                    "daysToService": "25",
                    "distanceToService": "0",
                    "engineOilHealthLevel": "100",
                    "odometer": "17527.0",
                    "tyreStatusDriver": "254.005",
                    "tyreStatusPassenger": "251.259",
                    "tyreStatusDriverRear": "249.886",
                    "tyreStatusPassengerRear": "249.886",
                    "tyreTempDriver": "15.0",
                    "tyreTempPassenger": "14.0",
                    "tyreTempDriverRear": "13.0",
                    "tyreTempPassengerRear": "13.0",
                    "voltage": "14.3",
                },
            },
        }
        parsed = vehicle.parse_gric_vehicle_status(v3_payload)
        self.assertEqual(parsed["energy"]["soc_pct"], 96.4)
        self.assertEqual(parsed["energy"]["ev_range_km"], 99.0)
        self.assertEqual(parsed["energy"]["fuel_level_pct"], 20.0)
        self.assertEqual(parsed["energy"]["fuel_level_l"], 13.8)
        self.assertEqual(parsed["energy"]["fuel_range_km"], 222.0)
        self.assertEqual(parsed["energy"]["total_range_km"], 321.0)
        self.assertEqual(parsed["energy"]["odometer_km"], 17527.0)
        self.assertEqual(parsed["energy"]["ev_odometer_km"], 16852.0)
        self.assertEqual(parsed["energy"]["avg_power_consumption"], 13.5)
        self.assertEqual(parsed["energy"]["battery_12v"], 14.3)
        self.assertEqual(parsed["energy"]["hv_battery_temp_c"], 18.0)
        self.assertEqual(parsed["energy"]["hv_battery_voltage"], 384.0)
        self.assertIs(parsed["charging"]["is_charging"], True)
        self.assertEqual(parsed["charging"]["power_kw"], 5.39)
        self.assertEqual(parsed["charging"]["time_to_full_min"], 7)
        self.assertIs(parsed["security"]["central_locked"], True)
        self.assertIs(parsed["security"]["engine_running"], False)
        self.assertIs(parsed["security"]["electric_park_brake"], True)
        self.assertEqual(parsed["security"]["doors_open_count"], 0)
        self.assertEqual(parsed["security"]["windows_open_count"], 0)
        self.assertEqual(parsed["tires"]["fl"]["pressure_bar"], 2.54)
        self.assertEqual(parsed["tires"]["fl"]["pressure_kpa"], 254.0)
        self.assertEqual(parsed["tires"]["fr"]["pressure_bar"], 2.51)
        self.assertEqual(parsed["tires"]["rl"]["pressure_bar"], 2.5)
        self.assertEqual(parsed["climate"]["interior_temp_c"], 12.1)
        self.assertEqual(parsed["climate"]["exterior_temp_c"], 8.0)
        self.assertEqual(parsed["climate"]["interior_humidity_pct"], 40.0)
        self.assertEqual(parsed["maintenance"]["days_to_service"], 25)
        self.assertEqual(parsed["maintenance"]["oil_health_pct"], 100.0)
        self.assertIs(parsed["position"]["located"], True)
        self.assertEqual(parsed["position"]["latitude"], 31.234567)
        self.assertEqual(parsed["position"]["longitude"], 121.456789)
        self.assertEqual(parsed["position"]["altitude"], 18.2)
        self.assertEqual(parsed["position"]["direction"], 309.0)
        self.assertTrue(parsed["updated_at"])

        # strip_gps=True 剥离坐标
        stripped = vehicle.parse_gric_vehicle_status(v3_payload, strip_gps=True)
        dumped = json.dumps(stripped, ensure_ascii=False)
        for forbidden in ("31.234567", "121.456789", "18.2", "309", "latitude", "longitude", "altitude", "direction"):
            self.assertNotIn(forbidden, dumped)

        # 验证 timeToFullyCharged 哨兵值 2047 归一化为 None
        v3_sentinel = json.loads(json.dumps(v3_payload))
        v3_sentinel["data"]["electricVehicleStatus"]["timeToFullyCharged"] = "2047"
        self.assertIsNone(vehicle.parse_gric_vehicle_status(v3_sentinel)["charging"]["time_to_full_min"])

    def test_fetch_snapshot_routes_dynamic_tsp_host_formats_sim_date_and_supports_mask_mode(self) -> None:
        raw_vin = "L6T79999X9P555183"
        future_exp = int(time.time()) + 86400 * 5
        cached_jwt = _make_fake_jwt(future_exp)
        captured: list[tuple[str, dict]] = []
        session = MagicMock()

        def _req(method, url, **kwargs):
            hdrs = kwargs.get("headers") or {}
            captured.append((url, dict(hdrs)))
            if url.endswith("/auth/user/info"):
                return _mock_resp({"code": "success", "data": {"displayName": "Owner"}})
            if url.endswith("/app/member/service/memberInFo"):
                return _mock_resp({"code": "success", "data": {"accountLevelVo": {"name": "V2"}}})
            if url.endswith("/app/energy/expire"):
                return _mock_resp({"code": "success", "data": {"point": 0, "expriedDate": ""}})
            if url.endswith("/app/setUp/all/count"):
                return _mock_resp({"code": "success", "data": {"couponCount": "17"}})
            if url.endswith("/app/setUp/check/car/owner"):
                return _mock_resp({"code": "success", "data": True})
            if url.endswith("/app/car/afterSale/vehicleFile"):
                return _mock_resp({"code": "success", "data": [{"vin": raw_vin, "vehicleTypeName": "07"}]})
            if url.endswith("/app/car/vehicleFile"):
                return _mock_resp({"code": "success", "data": []})
            if url.endswith("/app/car/sim/cert/record"):
                return _mock_resp({
                    "code": "success",
                    "data": [{"vin": raw_vin, "authStatus": "5", "authResult": "实名已解绑", "authDate": "1776042019220"}],
                })
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{
                        "vin": raw_vin,
                        "plateNo": "苏F12345",
                        "seriesCode": "L743",
                        "modelName": "DS11-A1",
                        "itemName": "全新07EM-P 126长续航Ultra",
                        "colorName": "极光银黑",
                        "tspHost": "https://gric-g-api.geely.com",
                        "tspPlatform": 3,
                        "tenantId": "LYNKCO",
                        "brandCode": "LYNKCO",
                        "defaultCarFlag": True,
                    }],
                })
            if url.startswith("https://gric-g-api.geely.com/ms-vehicle-account/api/v1.0/vehicle-detail"):
                return _mock_resp({
                    "code": "0",
                    "data": {
                        "iccid": "89860000111122223333",
                        "imsi": "460001111222233",
                        "msisdn": "1440000111122",
                        "tboxId": "TBOX_SECRET_001",
                        "vin": raw_vin,
                    },
                })
            if url == "https://gric-g-api.geely.com/ms-vehicle-status/api/v2.0/vehicle/status/latest":
                return _mock_resp({
                    "code": "0",
                    "data": {
                        "updateTime": 1798124462029,
                        "basic": {"combinedDistanceToEmpty": "321", "distanceToEmpty": "222"},
                        "electricVehicleStatus": {"chargeLevel": "96.4", "distanceToEmptyOnBatteryOnly": "99", "chargerState": "0"},
                        "additionalMaintenanceStatus": {"odometer": "17527.0", "tyreStatusDriver": "254.0"},
                    },
                })
            if url == "https://gric-g-api.geely.com/ms-app-message-center/api/v2.0/car/message/messageCount":
                return _mock_resp({"code": "0", "data": {"unreadTotal": 130}})
            raise AssertionError(f"Unexpected route: {method} {url}")

        session.request.side_effect = _req
        res = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            include_extended=False,
            mask_personal_data=True,
            session=session,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["gric"]["status"], "ok")
        self.assertEqual(res["gric"]["unread_car_messages"], 130)
        self.assertEqual(res["gric"]["vehicle_detail"]["color_name"], "极光银黑")
        self.assertEqual(res["gric"]["vehicle_detail"]["item_name"], "全新07EM-P 126长续航Ultra")
        self.assertEqual(res["gric"]["vehicle_detail"]["tsp_platform"], "3")
        self.assertEqual(res["gric"]["vehicle_status"]["energy"]["soc_pct"], 96.4)
        self.assertEqual(res["gric"]["vehicle_status"]["tires"]["fl"]["pressure_bar"], 2.54)
        self.assertTrue(res["vehicles"][0]["sim_cert"]["auth_date"].startswith("2026-04-13"))

        g_calls = [(u, h) for u, h in captured if u.startswith("https://gric-g-api.geely.com")]
        self.assertEqual(len(g_calls), 3)
        for _, h in g_calls:
            self.assertEqual(h.get("x-tsp-platform"), "3")
            self.assertEqual(h.get("x-tenant-id"), "LYNKCO")

        dumped = json.dumps(res, ensure_ascii=False)
        for hw_pii in ("89860000111122223333", "460001111222233", "1440000111122", "TBOX_SECRET_001", raw_vin, "苏F12345"):
            self.assertNotIn(hw_pii, dumped)

    def test_fetch_snapshot_reports_error_when_gric_status_endpoint_fails(self) -> None:
        raw_vin = "L6T79999X9P555184"
        future_exp = int(time.time()) + 86400 * 5
        cached_jwt = _make_fake_jwt(future_exp)
        session = MagicMock()

        def _req(method, url, **kwargs):
            if url.endswith("/auth/user/info"):
                return _mock_resp({"code": "success", "data": {"displayName": "Owner"}})
            if url.endswith("/app/member/service/memberInFo"):
                return _mock_resp({"code": "success", "data": {"accountLevelVo": {"name": "V2"}}})
            if url.endswith("/app/energy/expire"):
                return _mock_resp({"code": "success", "data": {"point": 0, "expriedDate": ""}})
            if url.endswith("/app/setUp/all/count"):
                return _mock_resp({"code": "success", "data": {"couponCount": "1"}})
            if url.endswith("/app/setUp/check/car/owner"):
                return _mock_resp({"code": "success", "data": True})
            if url.endswith("/app/car/afterSale/vehicleFile"):
                return _mock_resp({"code": "success", "data": [{"vin": raw_vin, "vehicleTypeName": "07"}]})
            if url.endswith("/app/car/vehicleFile"):
                return _mock_resp({"code": "success", "data": []})
            if url.endswith("/app/car/sim/cert/record"):
                return _mock_resp({"code": "success", "data": []})
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}],
                })
            if "/ms-vehicle-account/api/v1.0/vehicle-detail" in url:
                return _mock_resp({"code": "8040", "msg": "不存在该vin码"})
            if url.endswith("/ms-vehicle-status/api/v2.0/vehicle/status/latest"):
                return _mock_resp({"code": "1051B020", "msg": "刷新令牌无效"})
            if url.endswith("/ms-app-message-center/api/v2.0/car/message/messageCount"):
                return _mock_resp({"code": "079001", "msg": "unauthorized interface"})
            if url.endswith("/ms-app-message-center/api/v1.0/car/message/messageCount"):
                return _mock_resp({"code": "079001", "msg": "unauthorized interface"})
            raise AssertionError(f"Unexpected: {method} {url}")

        session.request.side_effect = _req
        res = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            include_extended=False,
            session=session,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["gric"]["status"], "error")
        self.assertIsNone(res["gric"]["vehicle_status"])
        self.assertIn("1051B020", res["gric"]["message"])
        self.assertFalse(res["endpoint_statuses"]["gric_vehicle_detail"]["ok"])
        self.assertFalse(res["endpoint_statuses"]["gric_vehicle_status"]["ok"])
        self.assertFalse(res["endpoint_statuses"]["gric_message_count"]["ok"])

    def test_request_read_flexible_flips_on_json_method_not_supported_200_and_500(self) -> None:
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)

        # HTTP 200 wrapped GRIC 500 JSON (GET -> POST)
        seen_get_to_post: list[tuple[str, str, str]] = []
        sess1 = MagicMock()

        def _req1(method, url, **kwargs):
            body_txt = (kwargs.get("data") or b"").decode("utf-8") if kwargs.get("data") else ""
            seen_get_to_post.append((method, url, body_txt))
            if method == "GET":
                return _mock_resp({"code": "500", "message": "Http Method Not Supported"}, status_code=200)
            return _mock_resp({"code": "0", "data": {"flipped": "post"}})

        sess1.request.side_effect = _req1
        c1 = vehicle.GricTelematicsClient(
            authorization=cached_jwt,
            gric_secret=self.gric_secret,
            device_id=self.device_id,
            session=sess1,
        )
        r1 = c1.request_read_flexible(
            "/ms-test/api/v1.0/a",
            preferred_method="GET",
            query="current=1&size=10",
            fallback_body='{"current":1,"size":10}',
        )
        self.assertEqual(r1["data"], {"flipped": "post"})
        self.assertEqual([x[0] for x in seen_get_to_post], ["GET", "POST"])
        self.assertEqual(seen_get_to_post[1][2], '{"current":1,"size":10}')

        # HTTP 500 wrapped GRIC 500 JSON (POST -> GET)
        seen_post_to_get: list[tuple[str, str, str]] = []
        sess2 = MagicMock()

        def _req2(method, url, **kwargs):
            body_txt = (kwargs.get("data") or b"").decode("utf-8") if kwargs.get("data") else ""
            seen_post_to_get.append((method, url, body_txt))
            if method == "POST":
                return _mock_resp({"code": "500", "msg": "Http Method Not Supported"}, status_code=500)
            return _mock_resp({"code": "0", "data": {"flipped": "get"}})

        sess2.request.side_effect = _req2
        c2 = vehicle.GricTelematicsClient(
            authorization=cached_jwt,
            gric_secret=self.gric_secret,
            device_id=self.device_id,
            session=sess2,
        )
        r2 = c2.request_read_flexible(
            "/ms-test/api/v1.0/b",
            preferred_method="POST",
            body='{"current":2,"size":5}',
            fallback_query="current=2&size=5",
        )
        self.assertEqual(r2["data"], {"flipped": "get"})
        self.assertEqual([x[0] for x in seen_post_to_get], ["POST", "GET"])
        self.assertTrue(seen_post_to_get[1][1].endswith("?current=2&size=5"))
        self.assertEqual(seen_post_to_get[1][2], "")

        # Native client _read_signed_flexible also flips on JSON Method Not Allowed
        native_methods: list[str] = []
        sess3 = MagicMock()

        def _req3(method, url, **kwargs):
            native_methods.append(method)
            if method == "POST":
                return _mock_resp({"code": "500", "message": "Http Method Not Supported"}, status_code=200)
            return _mock_resp({"code": "success", "data": {"ok": True}})

        sess3.request.side_effect = _req3
        nc = vehicle.LynkCoProfileVehicleClient(
            self.token, session=sess3, device_id=self.device_id, secrets=self.secrets
        )
        r3 = nc.get_hcharger_records(page_num=1, page_size=10)
        self.assertTrue(vehicle.is_api_ok(r3))
        self.assertEqual(native_methods, ["POST", "GET"])

    def test_corrected_gric_methods_and_mybatis_plus_pagination(self) -> None:
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)
        captured: list[tuple[str, str, dict | None]] = []
        sess = MagicMock()

        def _req(method, url, **kwargs):
            raw = kwargs.get("data")
            parsed = json.loads(raw.decode("utf-8")) if raw else None
            captured.append((method, url, parsed))
            return _mock_resp({"code": "0", "data": {}})

        sess.request.side_effect = _req
        client = vehicle.GricTelematicsClient(
            authorization=cached_jwt,
            gric_secret=self.gric_secret,
            device_id=self.device_id,
            session=sess,
        )
        expected_dev = vehicle._normalize_gric_device_id(self.device_id)

        ref_ts = 1798200000.0
        end_ms = int(ref_ts * 1000)
        start_90_ms = end_ms - 90 * 86400 * 1000
        start_30_ms = end_ms - 30 * 86400 * 1000
        client.get_journal_log_on_off()
        client.get_driving_trips(page_num=3, page_size=15, now_ts=ref_ts)
        client.get_sentinel_photos(page_num=2, page_size=10)
        client.get_sentinel_files(page_num=2, page_size=10, now_ts=ref_ts)
        client.get_fences(page_num=1, page_size=25)
        client.get_dkbs_key_list()
        client.get_dkbs_ccc_key_list()
        client.get_vehicle_share_count()
        client.get_vehicle_share_list(page_num=2, page_size=12)
        client.get_vehicle_share_histories(page_num=4, page_size=8)

        by_idx = captured
        self.assertEqual(len(by_idx), 10)
        self.assertEqual(by_idx[0][0], "POST")
        self.assertTrue(by_idx[0][1].endswith(vehicle.EP_GRIC_JOURNAL_LOG_ON_OFF))
        self.assertEqual(by_idx[0][2], {})

        self.assertEqual(by_idx[1][0], "POST")
        self.assertTrue(by_idx[1][1].endswith(vehicle.EP_GRIC_TRIP_LIST))
        self.assertEqual(
            by_idx[1][2],
            {"current": 3, "pageSize": 15, "startTime": start_90_ms, "endTime": end_ms, "lastId": -1},
        )

        self.assertEqual(by_idx[2][0], "POST")
        self.assertTrue(by_idx[2][1].endswith(vehicle.EP_GRIC_SENTINEL_PHOTOS))
        self.assertEqual(
            by_idx[2][2],
            {"current": 2, "size": 10, "pageNum": 2, "pageSize": 10, "fileType": ["PARKING_PHOTO"]},
        )

        self.assertEqual(by_idx[3][0], "POST")
        self.assertTrue(by_idx[3][1].endswith(vehicle.EP_GRIC_SENTINEL_FILES))
        self.assertEqual(
            by_idx[3][2],
            {
                "current": 2,
                "size": 10,
                "pageNo": 2,
                "pageNum": 2,
                "pageSize": 10,
                "startTime": start_30_ms,
                "endTime": end_ms,
            },
        )

        self.assertEqual(by_idx[4][0], "POST")
        self.assertTrue(by_idx[4][1].endswith(vehicle.EP_GRIC_FENCE_PAGE))
        self.assertEqual(by_idx[4][2], {"current": 1, "size": 25, "pageNum": 1, "pageSize": 25})

        for idx, ep in ((5, vehicle.EP_GRIC_DKBS_KEY_LIST), (6, vehicle.EP_GRIC_DKBS_CCC_KEY_LIST)):
            self.assertEqual(by_idx[idx][0], "POST")
            self.assertTrue(by_idx[idx][1].endswith(ep))
            self.assertEqual(by_idx[idx][2], {"deviceId": expected_dev})

        self.assertEqual(by_idx[7][0], "POST")
        self.assertTrue(by_idx[7][1].endswith(vehicle.EP_GRIC_SHARE_COUNT))
        self.assertEqual(by_idx[7][2], {})

        self.assertEqual(by_idx[8][0], "GET")
        self.assertTrue(by_idx[8][1].endswith(f"{vehicle.EP_GRIC_SHARE_LIST}?current=2&size=12"))
        self.assertIsNone(by_idx[8][2])

        self.assertEqual(by_idx[9][0], "GET")
        self.assertTrue(by_idx[9][1].endswith(f"{vehicle.EP_GRIC_SHARE_HISTORIES}?current=4&size=8"))
        self.assertIsNone(by_idx[9][2])

        # Verify GET fallback for get_driving_trips uses current & pageSize
        fallback_calls: list[tuple[str, str]] = []
        sess_fb = MagicMock()

        def _req_fb(method, url, **kwargs):
            fallback_calls.append((method, url))
            if method == "POST":
                return _mock_resp({"code": "500", "message": "Http Method Not Supported"}, status_code=200)
            return _mock_resp({"code": "0", "data": {"list": []}})

        sess_fb.request.side_effect = _req_fb
        c_fb = vehicle.GricTelematicsClient(
            authorization=cached_jwt,
            gric_secret=self.gric_secret,
            device_id=self.device_id,
            session=sess_fb,
        )
        c_fb.get_driving_trips(page_num=2, page_size=7, now_ts=ref_ts)
        self.assertEqual(fallback_calls[0][0], "POST")
        self.assertEqual(fallback_calls[1][0], "GET")
        self.assertTrue(
            fallback_calls[1][1].endswith(
                f"?current=2&endTime={end_ms}&lastId=-1&pageSize=7&startTime={start_90_ms}"
            )
        )

    def test_fetch_charging_records_hub_fallback_and_clean_404(self) -> None:
        raw_vin = "L6T79999X9P222333"
        ref_ts = 1798200000.0
        future_exp = int(ref_ts) + 86400 * 5
        cached_jwt = _make_fake_jwt(future_exp)
        seen_gric_body: dict = {}
        seen_urls: list[str] = []
        sess = MagicMock()

        def _req(method, url, **kwargs):
            seen_urls.append(url)
            if vehicle.EP_HCHARGER_MY_RECORDS in url:
                raise AssertionError("must NOT fall back to BASE_URL hcharger HTML 404 endpoint")
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{
                        "vin": raw_vin,
                        "seriesCode": "L743",
                        "tspHost": "https://gric-g-api.geely.com",
                        "defaultCarFlag": True,
                    }],
                })
            if vehicle.EP_GRIC_CHARGE_RECORD_QUERY in url:
                seen_gric_body.update(json.loads((kwargs.get("data") or b"{}").decode("utf-8")))
                if url.startswith("https://gric-g-api.geely.com"):
                    return _mock_resp({"code": "00A01", "message": "404 Not Found"})
                if url.startswith(vehicle.GRIC_API_BASE_URL):
                    return _mock_resp({
                        "code": "0",
                        "data": {"total": 1, "records": [{"orderId": "HUB_01", "chargePower": 31.2}]},
                    })
            raise AssertionError(f"Unexpected: {method} {url}")

        sess.request.side_effect = _req
        res = vehicle.fetch_gric_charging_records(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            page_num=2,
            page_size=15,
            session=sess,
            now_ts=ref_ts,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["records"][0]["orderId"], "HUB_01")
        expected_end = int(ref_ts * 1000)
        expected_start = expected_end - 180 * 86400 * 1000
        self.assertEqual(seen_gric_body["startTimeStart"], expected_start)
        self.assertEqual(seen_gric_body["startTimeEnd"], expected_end)
        self.assertEqual(seen_gric_body["current"], 2)
        self.assertEqual(seen_gric_body["size"], 15)
        self.assertEqual(seen_gric_body["pageNum"], 2)
        self.assertEqual(seen_gric_body["pageSize"], 15)
        self.assertFalse(any(vehicle.EP_HCHARGER_MY_RECORDS in u for u in seen_urls))

        # Both tspHost and GRIC_API_BASE_URL return 00A01 404 -> clean Chinese message, no HTML
        sess_fail = MagicMock()

        def _req_fail(method, url, **kwargs):
            if vehicle.EP_HCHARGER_MY_RECORDS in url:
                raise AssertionError("must NOT call hcharger endpoint on BASE_URL")
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{
                        "vin": raw_vin,
                        "seriesCode": "L743",
                        "tspHost": "https://gric-g-api.geely.com",
                        "defaultCarFlag": True,
                    }],
                })
            if vehicle.EP_GRIC_CHARGE_RECORD_QUERY in url:
                return _mock_resp({"code": "00A01", "message": "404 Not Found"})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_fail.request.side_effect = _req_fail
        res_fail = vehicle.fetch_gric_charging_records(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=sess_fail,
            now_ts=ref_ts,
        )
        self.assertFalse(res_fail["ok"])
        self.assertIn("00A01", res_fail["message"])
        self.assertIn("浩瀚能源", res_fail["message"])
        self.assertNotIn("<h1", res_fail["message"].lower())
        self.assertNotIn("hcharger", res_fail["message"].lower())
        self.assertEqual(res_fail["records"], [])

    def test_remote_ac_sync_1000n001_fallback_and_no_retry_on_business_error(self) -> None:
        raw_vin = "L6T79999X9P333444"
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)

        # Case 1: tspPlatform=3, tboxPlatform=0 -> ZAF(S0) fails (1000N001) -> RCE_2 succeeds
        sent_1: list[dict] = []
        sess_1 = MagicMock()

        def _req_1(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{
                        "vin": raw_vin,
                        "seriesCode": "L743",
                        "tspPlatform": 3,
                        "tboxPlatform": "0",
                        "defaultCarFlag": True,
                    }],
                })
            if url.endswith(vehicle.EP_GRIC_REMOTE_CONTROL):
                body = json.loads((kwargs.get("data") or b"{}").decode("utf-8"))
                sent_1.append(body)
                if body["serviceId"] == "ZAF":
                    return _mock_resp({"code": "1000N001", "message": "内部错误"})
                return _mock_resp({"code": "0", "data": {"sessionId": "SID_RCE2"}})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_1.request.side_effect = _req_1
        res_1 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="climate_start",
            params={"temperature": 22, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=sess_1,
        )
        self.assertTrue(res_1["ok"])
        self.assertEqual(res_1["service_id"], "RCE_2")
        self.assertEqual(len(sent_1), 2)
        self.assertEqual(sent_1[0]["serviceId"], "ZAF")
        self.assertEqual(sent_1[0]["command"], "S0")
        win = sent_1[1]
        self.assertEqual(win["serviceId"], "RCE_2")
        self.assertNotIn("operationScheduling", win)
        self.assertEqual(win["setting"]["operationScheduling"], {"duration": 15})
        win_pm = {p["key"]: p["value"] for p in win["setting"]["serviceParameters"]}
        self.assertEqual(win_pm, {"rce.conditioner": "1", "rce.temp": "22.0"})

        # Case 2: tspPlatform=3, tboxPlatform=1 -> climate_stop tries RCE before RCE_2
        sent_2: list[dict] = []
        sess_2 = MagicMock()

        def _req_2(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{
                        "vin": raw_vin,
                        "seriesCode": "L743",
                        "tspPlatform": 3,
                        "tboxPlatform": "1",
                        "defaultCarFlag": True,
                    }],
                })
            if url.endswith(vehicle.EP_GRIC_REMOTE_CONTROL):
                body = json.loads((kwargs.get("data") or b"{}").decode("utf-8"))
                sent_2.append(body)
                if body["serviceId"] == "ZAF":
                    return _mock_resp({"code": "1000N001", "message": "内部错误"})
                return _mock_resp({"code": "0", "data": {"sessionId": "SID_RCE_STOP"}})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_2.request.side_effect = _req_2
        res_2 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="climate_stop",
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=sess_2,
        )
        self.assertTrue(res_2["ok"])
        self.assertEqual(res_2["service_id"], "RCE")
        self.assertEqual([b["serviceId"] for b in sent_2], ["ZAF", "RCE"])
        self.assertEqual(sent_2[0]["command"], "S0")
        self.assertEqual(sent_2[1]["command"], "stop")
        self.assertEqual(sent_2[1]["setting"]["serviceParameters"], [{"key": "rce.conditioner", "value": "1"}])

        # Case 3: business rejection stops after 1 call
        rc_calls_3: list[dict] = []
        sess_3 = MagicMock()

        def _req_3(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{"vin": raw_vin, "seriesCode": "L743", "tspPlatform": 3, "defaultCarFlag": True}],
                })
            if url.endswith(vehicle.EP_GRIC_REMOTE_CONTROL):
                rc_calls_3.append(json.loads((kwargs.get("data") or b"{}").decode("utf-8")))
                return _mock_resp({"code": "20001", "message": "车门未关"})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_3.request.side_effect = _req_3
        res_3 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="climate_start",
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=sess_3,
        )
        self.assertFalse(res_3["ok"])
        self.assertEqual(len(rc_calls_3), 1)
        self.assertIn("车门未关", res_3["message"])

        # Case 4: network timeout stops after 1 call
        rc_calls_4 = 0
        sess_4 = MagicMock()

        def _req_4(method, url, **kwargs):
            nonlocal rc_calls_4
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{"vin": raw_vin, "seriesCode": "L743", "tspPlatform": 3, "defaultCarFlag": True}],
                })
            if url.endswith(vehicle.EP_GRIC_REMOTE_CONTROL):
                rc_calls_4 += 1
                raise vehicle.requests.Timeout("read timed out")
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_4.request.side_effect = _req_4
        res_4 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="climate_start",
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=sess_4,
        )
        self.assertFalse(res_4["ok"])
        self.assertEqual(rc_calls_4, 1)

        # Case 5: all candidates return 1000N001 -> lists tried serviceIds
        sess_5 = MagicMock()

        def _req_5(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{
                        "vin": raw_vin,
                        "seriesCode": "L743",
                        "tspPlatform": 3,
                        "tboxPlatform": "0",
                        "defaultCarFlag": True,
                    }],
                })
            if url.endswith(vehicle.EP_GRIC_REMOTE_CONTROL):
                return _mock_resp({"code": "1000N001", "message": "内部错误"})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_5.request.side_effect = _req_5
        res_5 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="climate_start",
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=sess_5,
        )
        self.assertFalse(res_5["ok"])
        self.assertIn("ZAF", res_5["message"])
        self.assertIn("RCE_2", res_5["message"])
        self.assertIn("RCE", res_5["message"])
        self.assertIn("RCC", res_5["message"])

    def test_parking_photos_v2_to_v1_fallback_and_alarm_event_query_params(self) -> None:
        raw_vin = "L6T79999X9P555666"
        ref_ts = 1798200000.0
        end_ms = int(ref_ts * 1000)
        start_ms = end_ms - 30 * 86400 * 1000
        future_exp = int(ref_ts) + 86400
        cached_jwt = _make_fake_jwt(future_exp)
        seen: list[tuple[str, str]] = []
        sess = MagicMock()

        def _req(method, url, **kwargs):
            seen.append((method, url))
            if url.endswith(vehicle.EP_GRIC_SENTINEL_PIC_LIST_V2):
                return _mock_resp({"code": "00A01", "message": "404 Not Found"})
            if url.endswith(vehicle.EP_GRIC_SENTINEL_PIC_LIST_V1):
                return _mock_resp({"code": "0", "data": {"pics": [{"picName": "v1_park.jpg"}]}})
            if vehicle.EP_GRIC_SENTINEL_ALARM_EVENTS_V2 in url:
                return _mock_resp({"code": "00A01", "message": "404 Not Found"})
            if vehicle.EP_GRIC_SENTINEL_ALARM_EVENTS_V1 in url:
                return _mock_resp({"code": "0", "data": {"items": [{"id": 77}]}})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess.request.side_effect = _req
        client = vehicle.GricTelematicsClient(
            authorization=cached_jwt,
            gric_secret=self.gric_secret,
            device_id=self.device_id,
            session=sess,
        )
        pics = client.get_parking_photos()
        self.assertTrue(vehicle.is_api_ok(pics))
        self.assertEqual(pics["data"]["pics"][0]["picName"], "v1_park.jpg")

        events = client.get_sentinel_alarm_events(vin=raw_vin, page_num=1, page_size=20, now_ts=ref_ts)
        self.assertTrue(vehicle.is_api_ok(events))
        self.assertEqual(events["data"]["items"][0]["id"], 77)

        expected_q = (
            f"alarmEndTime={end_ms}&alarmStartTime={start_ms}&alarmVin={raw_vin}&pageNo=1&pageSize=20"
        )
        self.assertEqual(seen[0][0], "GET")
        self.assertTrue(seen[0][1].endswith(vehicle.EP_GRIC_SENTINEL_PIC_LIST_V2))
        self.assertEqual(seen[1][0], "GET")
        self.assertTrue(seen[1][1].endswith(vehicle.EP_GRIC_SENTINEL_PIC_LIST_V1))
        self.assertEqual(seen[2][0], "GET")
        self.assertTrue(seen[2][1].endswith(f"{vehicle.EP_GRIC_SENTINEL_ALARM_EVENTS_V2}?{expected_q}"))
        self.assertEqual(seen[3][0], "GET")
        self.assertTrue(seen[3][1].endswith(f"{vehicle.EP_GRIC_SENTINEL_ALARM_EVENTS_V1}?{expected_q}"))

    def test_climate_stop_1000p004_and_seat_steering_heat_rce_fallbacks(self) -> None:
        raw_vin = "L6T79999X9P888999"
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)

        def _make_session(handler, *, tbox_platform: str = "1"):
            sess = MagicMock()

            def _req(method, url, **kwargs):
                if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                    return _mock_resp({
                        "code": "0",
                        "data": [{
                            "vin": raw_vin,
                            "seriesCode": "L743",
                            "tspPlatform": 3,
                            "tboxPlatform": tbox_platform,
                            "defaultCarFlag": True,
                        }],
                    })
                if url.endswith(vehicle.EP_GRIC_REMOTE_CONTROL):
                    return handler(json.loads((kwargs.get("data") or b"{}").decode("utf-8")))
                raise AssertionError(f"Unexpected: {method} {url}")

            sess.request.side_effect = _req
            return sess

        # Case A: climate_stop ZAF(1000N001) -> RCE minimal stop(1000P004) -> RCE full stop(duration=0) OK
        seen_a: list[dict] = []

        def _handler_a(body: dict):
            seen_a.append(body)
            if body["serviceId"] == "ZAF":
                return _mock_resp({"code": "1000N001", "message": "内部错误"})
            pm = {p["key"]: p["value"] for p in body["setting"]["serviceParameters"]}
            if body["serviceId"] == "RCE" and "rce.temp" not in pm:
                return _mock_resp({"code": "1000P004", "message": "参数不正确"})
            return _mock_resp({"code": "0", "data": {"sessionId": "SID_STOP_FULL"}})

        res_a = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="climate_stop",
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_handler_a),
        )
        self.assertTrue(res_a["ok"])
        self.assertEqual(res_a["service_id"], "RCE")
        self.assertEqual(len(seen_a), 3)
        self.assertNotIn("operationScheduling", seen_a[2])
        self.assertEqual(seen_a[2]["command"], "stop")
        self.assertEqual(seen_a[2]["setting"]["operationScheduling"], {"duration": 0})
        self.assertEqual(
            {p["key"]: p["value"] for p in seen_a[2]["setting"]["serviceParameters"]},
            {"rce.conditioner": "1", "rce.temp": "22.0"},
        )

        # Case B1: seat_heat ZAF(S0, 1000N001) -> RCE official SeatReqParams (rce.conditioner=3, rce.heat.11=2) OK
        seen_b1: list[dict] = []

        def _handler_b1(body: dict):
            seen_b1.append(body)
            if body["serviceId"] == "ZAF":
                return _mock_resp({"code": "1000N001", "message": "内部错误"})
            return _mock_resp({"code": "0", "data": {"sessionId": "SID_SEAT_CODE"}})

        res_b1 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="seat_heat",
            params={"seat": "driver", "level": 2, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_handler_b1),
        )
        self.assertTrue(res_b1["ok"])
        self.assertEqual(res_b1["service_id"], "RCE")
        self.assertEqual(len(seen_b1), 2)
        self.assertEqual(seen_b1[0]["command"], "S0")
        self.assertNotIn("operationScheduling", seen_b1[1])
        self.assertEqual(seen_b1[1]["setting"]["operationScheduling"], {"duration": 15})
        self.assertEqual(
            {p["key"]: p["value"] for p in seen_b1[1]["setting"]["serviceParameters"]},
            {"rce.conditioner": "3", "rce.heat.11": "2"},
        )

        # Case B2: seat_heat rce.heat.11(1000P004) -> RCE official getSeatHeatParams (rce.conditioner=3, rce.level=2, rce.heat=front-left) OK
        seen_b2: list[dict] = []

        def _handler_b2(body: dict):
            seen_b2.append(body)
            if body["serviceId"] == "ZAF":
                return _mock_resp({"code": "1000N001", "message": "内部错误"})
            pm = {p["key"]: p["value"] for p in body["setting"]["serviceParameters"]}
            if "rce.heat.11" in pm:
                return _mock_resp({"code": "1000P004", "message": "参数不正确"})
            return _mock_resp({"code": "0", "data": {"sessionId": "SID_SEAT_POS"}})

        res_b2 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="seat_heat",
            params={"seat": "driver", "level": 2, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_handler_b2),
        )
        self.assertTrue(res_b2["ok"])
        self.assertEqual(res_b2["service_id"], "RCE")
        self.assertEqual(len(seen_b2), 3)
        self.assertEqual(
            {p["key"]: p["value"] for p in seen_b2[2]["setting"]["serviceParameters"]},
            {"rce.conditioner": "3", "rce.level": "2", "rce.heat": "front-left"},
        )

        # Case C1: steering_heat both ZAF(S0) fail -> RCE official getStreelWheelParams (rce.conditioner=5, rce.heat=steering_wheel) OK
        seen_c1: list[dict] = []

        def _handler_c1(body: dict):
            seen_c1.append(body)
            if body["serviceId"] == "ZAF":
                return _mock_resp({"code": "1000N001", "message": "内部错误"})
            return _mock_resp({"code": "0", "data": {"sessionId": "SID_SW_OFFICIAL"}})

        res_c1 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="steering_heat",
            params={"enable": True, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_handler_c1),
        )
        self.assertTrue(res_c1["ok"])
        self.assertEqual(res_c1["service_id"], "RCE")
        self.assertEqual(len(seen_c1), 3)
        self.assertEqual([b["serviceId"] for b in seen_c1], ["ZAF", "ZAF", "RCE"])
        self.assertEqual([b["command"] for b in seen_c1], ["S0", "S0", "start"])
        self.assertEqual(seen_c1[2]["setting"]["operationScheduling"], {"duration": 15})
        self.assertEqual(
            {p["key"]: p["value"] for p in seen_c1[2]["setting"]["serviceParameters"]},
            {"rce.conditioner": "5", "rce.heat": "steering_wheel"},
        )

        # Case C2: steering_heat stop (enable=False) ZAF(S0) fails -> RCE stop (rce.conditioner=5, rce.heat=steering_wheel) OK
        seen_c2: list[dict] = []

        def _handler_c2(body: dict):
            seen_c2.append(body)
            if body["serviceId"] == "ZAF":
                return _mock_resp({"code": "1000N001", "message": "内部错误"})
            return _mock_resp({"code": "0", "data": {"sessionId": "SID_SW_STOP"}})

        res_c2 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="steering_heat",
            params={"enable": False, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_handler_c2),
        )
        self.assertTrue(res_c2["ok"])
        self.assertEqual(res_c2["service_id"], "RCE")
        self.assertEqual(len(seen_c2), 2)
        self.assertEqual(seen_c2[0]["command"], "S0")
        self.assertEqual(seen_c2[1]["command"], "stop")
        self.assertEqual(
            {p["key"]: p["value"] for p in seen_c2[1]["setting"]["serviceParameters"]},
            {"rce.conditioner": "5", "rce.heat": "steering_wheel"},
        )

        # Case D: real business rejection stops after 1 call for both seat_heat and steering_heat
        for act, prm in (
            ("seat_heat", {"seat": "driver", "level": 2, "duration_min": 15}),
            ("steering_heat", {"enable": True, "duration_min": 15}),
        ):
            seen_d: list[dict] = []

            def _handler_d(body: dict, _acc=seen_d):
                _acc.append(body)
                return _mock_resp({"code": "20001", "message": "车门未关"})

            res_d = vehicle.execute_gric_remote_control(
                token=self.token,
                device_id=self.device_id,
                secrets=self.secrets,
                gric_secret=self.gric_secret,
                action=act,
                params=prm,
                cached_gric_jwt=cached_jwt,
                cached_gric_jwt_exp=future_exp,
                poll_result=False,
                session=_make_session(_handler_d),
            )
            self.assertFalse(res_d["ok"])
            self.assertEqual(len(seen_d), 1)
            self.assertIn("车门未关", res_d["message"])

        # Case B3: seat_heat falls through ZAF(S0, 1000N001) & RCE(1000P004) to RSH(GEEA10 rce.conditioner=3, rce.level=2, rce.heat=front-left)
        seen_b3: list[dict] = []

        def _handler_b3(body: dict):
            seen_b3.append(body)
            if body["serviceId"] == "ZAF":
                return _mock_resp({"code": "1000N001", "message": "内部错误"})
            if body["serviceId"] in ("RCE", "RCE_2"):
                return _mock_resp({"code": "1000P004", "message": "参数不正确"})
            if body["serviceId"] == "RSH":
                return _mock_resp({"code": "0", "data": {"sessionId": "SID_RSH_OK"}})
            return _mock_resp({"code": "1000N001", "message": "内部错误"})

        res_b3 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="seat_heat",
            params={"seat": "driver", "level": 2, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_handler_b3),
        )
        self.assertTrue(res_b3["ok"])
        self.assertEqual(res_b3["service_id"], "RSH")
        self.assertEqual(
            {p["key"]: p["value"] for p in seen_b3[-1]["setting"]["serviceParameters"]},
            {"rce.conditioner": "3", "rce.level": "2", "rce.heat": "front-left"},
        )

        # Case C3: steering_heat falls through ZAF/RCE/RCE_2 to RCC(rcc.target=steering_wheel, rcc.level=3)
        seen_c3: list[dict] = []

        def _handler_c3(body: dict):
            seen_c3.append(body)
            if body["serviceId"] == "RCC":
                return _mock_resp({"code": "0", "data": {"sessionId": "SID_RCC_SW_OK"}})
            return _mock_resp({"code": "1000N001", "message": "内部错误"})

        res_c3 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="steering_heat",
            params={"enable": True, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_handler_c3),
        )
        self.assertTrue(res_c3["ok"])
        self.assertEqual(res_c3["service_id"], "RCC")
        self.assertEqual(
            {p["key"]: p["value"] for p in seen_c3[-1]["setting"]["serviceParameters"]},
            {"rcc.target": "steering_wheel", "rcc.level": "3"},
        )

        # Case C4: steering_heat all fail -> includes RWR attempt and per-serviceId error codes
        seen_c4: list[dict] = []

        def _handler_c4(body: dict):
            seen_c4.append(body)
            if body["serviceId"] == "RCE":
                return _mock_resp({"code": "1000P004", "message": "参数不正确"})
            return _mock_resp({"code": "1000N001", "message": "内部错误"})

        res_c4 = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="steering_heat",
            params={"enable": True, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_handler_c4),
        )
        self.assertFalse(res_c4["ok"])
        self.assertIn("RWR", [b["serviceId"] for b in seen_c4])
        self.assertIn("ZAF:1000N001", res_c4["message"])
        self.assertIn("RCE:1000P004", res_c4["message"])

    def test_gric_signature_sorts_query_and_trackpoints_order(self) -> None:
        hdrs = {
            "accept-language": "zh_CN",
            "authorization": "Bearer TESTJWT",
            "x-api-signature-nonce": "nonce-q",
            "x-timestamp": "1798200000000",
            "x-app-id": "GEELYCNCH001M0001",
        }
        path = vehicle.EP_GRIC_TRACKPOINT_LIST
        sig_unsorted = vehicle.build_gric_signature(
            "GET",
            path,
            hdrs,
            query="tripReportTime=1798200000000&tripId=42",
            secret=self.gric_secret,
        )
        sig_sorted = vehicle.build_gric_signature(
            "GET",
            path,
            hdrs,
            query="tripId=42&tripReportTime=1798200000000",
            secret=self.gric_secret,
        )
        self.assertEqual(sig_unsorted, sig_sorted)

        seen_urls: list[str] = []
        sess = MagicMock()

        def _req(method, url, **kwargs):
            seen_urls.append(url)
            return _mock_resp({"code": "0", "data": []})

        sess.request.side_effect = _req
        client = vehicle.GricTelematicsClient(
            authorization=_make_fake_jwt(int(time.time()) + 86400),
            gric_secret=self.gric_secret,
            device_id=self.device_id,
            session=sess,
        )
        client.get_trip_trackpoints("42", trip_report_time="1798200000000")
        self.assertTrue(seen_urls and seen_urls[0].endswith("?tripId=42&tripReportTime=1798200000000"))

    def test_trackpoints_and_trips_milliarcsecond_normalization(self) -> None:
        # 直接校验 _normalize_gric_lat_lng 边界：毫角秒 / 十进制度 / 零点 / 非法大度数
        self.assertEqual(
            vehicle._normalize_gric_lat_lng(115345664.0, 435060626.0),
            (32.040462, 120.850174),
        )
        self.assertEqual(vehicle._normalize_gric_lat_lng(31.2304, 121.4737), (31.2304, 121.4737))
        self.assertEqual(vehicle._normalize_gric_lat_lng(0, 0), (None, None))
        self.assertEqual(vehicle._normalize_gric_lat_lng(95.0, 120.0), (None, None))

        # parse_gric_vehicle_status 转换毫角秒定位
        status = vehicle.parse_gric_vehicle_status({
            "vehicleStatus": {
                "position": {"latitude": 115345664.0, "longitude": 435060626.0}
            }
        })
        self.assertTrue(status["position"]["located"])
        self.assertEqual(status["position"]["latitude"], 32.040462)
        self.assertEqual(status["position"]["longitude"], 120.850174)

        raw_vin = "L6T79999X9P123456"
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)
        raw_tp = [
            {
                "altitude": 13.0,
                "direction": 346,
                "latitude": 115345664.0,
                "longitude": 435060626.0,
                "marsCoordinates": False,
                "odometer": 32,
                "speed": 9,
                "systemTime": 1798191697306,
            },
            {
                "altitude": 17.0,
                "direction": 352,
                "latitude": 115347106.0,
                "longitude": 435060324.0,
                "marsCoordinates": False,
                "odometer": 32,
                "speed": 39,
                "systemTime": 1798191712308,
            },
        ]
        raw_trip = {
            "tripId": "t-mas-1",
            "traveledDistance": 32,
            "trackPoints": [dict(raw_tp[0]), dict(raw_tp[1])],
        }

        sess = MagicMock()

        def _req(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({
                    "code": "0",
                    "data": [{"vin": raw_vin, "seriesCode": "L743", "tspPlatform": 3, "defaultCarFlag": True}],
                })
            if vehicle.EP_GRIC_TRACKPOINT_LIST in url:
                return _mock_resp({"code": "0", "data": [dict(raw_tp[0]), dict(raw_tp[1])]})
            if vehicle.EP_GRIC_TRIP_LIST in url:
                return _mock_resp({"code": "0", "data": {"list": [raw_trip], "total": 1}})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess.request.side_effect = _req
        tp_res = vehicle.fetch_gric_trip_trackpoints(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            trip_id="t-mas-1",
            trip_report_time="1798191697306",
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=sess,
        )
        self.assertTrue(tp_res["ok"])
        self.assertEqual(tp_res["trackpoints"][0]["latitude"], 32.040462)
        self.assertEqual(tp_res["trackpoints"][0]["longitude"], 120.850174)
        self.assertEqual(tp_res["trackpoints"][1]["latitude"], 32.040863)
        self.assertEqual(tp_res["trackpoints"][1]["longitude"], 120.85009)
        self.assertIs(tp_res["trackpoints"][0]["marsCoordinates"], False)
        # raw_data 不得被原地修改
        self.assertEqual(tp_res["raw_data"][0]["latitude"], 115345664.0)
        self.assertEqual(tp_res["raw_data"][0]["longitude"], 435060626.0)

        trips_res = vehicle.fetch_gric_driving_trips(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=sess,
        )
        self.assertTrue(trips_res["ok"])
        self.assertEqual(trips_res["trips"][0]["trackPoints"][0]["latitude"], 32.040462)
        self.assertEqual(trips_res["trips"][0]["trackPoints"][0]["longitude"], 120.850174)
        self.assertEqual(trips_res["raw_data"]["list"][0]["trackPoints"][0]["latitude"], 115345664.0)

    def test_new_comfort_controls_zaf_and_rce_fallbacks(self) -> None:
        raw_vin = "L6T79999X9P555666"
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)

        def _make_session(handler):
            sess = MagicMock()

            def _req(method, url, **kwargs):
                if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                    return _mock_resp({
                        "code": "0",
                        "data": [{
                            "vin": raw_vin,
                            "seriesCode": "L743",
                            "tspPlatform": 3,
                            "tboxPlatform": "1",
                            "defaultCarFlag": True,
                        }],
                    })
                if url.endswith(vehicle.EP_GRIC_REMOTE_CONTROL):
                    return handler(json.loads((kwargs.get("data") or b"{}").decode("utf-8")))
                raise AssertionError(f"Unexpected: {method} {url}")

            sess.request.side_effect = _req
            return sess

        # 1. seat_ventilation: ZAF(S0) -> RCE(rce.ventilation.11) -> RCE(front-left) -> RSV
        sv_seen: list[dict] = []

        def _sv_handler(body: dict):
            sv_seen.append(body)
            if body["serviceId"] == "RSV":
                return _mock_resp({"code": "0", "data": {"sessionId": "SID_RSV_OK"}})
            if body["serviceId"] == "ZAF":
                return _mock_resp({"code": "1000N001", "message": "内部错误"})
            return _mock_resp({"code": "1000P004", "message": "参数不正确"})

        sv_res = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="seat_ventilation",
            params={"seat": "driver", "level": 2, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_sv_handler),
        )
        self.assertTrue(sv_res["ok"])
        self.assertEqual(sv_res["service_id"], "RSV")
        self.assertEqual(sv_seen[0]["serviceId"], "ZAF")
        self.assertEqual(sv_seen[0]["command"], "S0")
        self.assertEqual(
            {p["key"]: p["value"] for p in sv_seen[1]["setting"]["serviceParameters"]},
            {"rce.conditioner": "4", "rce.ventilation.11": "2"},
        )
        self.assertEqual(
            {p["key"]: p["value"] for p in sv_seen[2]["setting"]["serviceParameters"]},
            {"rce.conditioner": "4", "rce.level": "2", "rce.ventilation": "front-left"},
        )

        # 2. cabin_ventilation: ZAF(S0) x2 -> RCE(50, cabin) -> RCC(50, 0)
        cv_seen: list[dict] = []

        def _cv_handler(body: dict):
            cv_seen.append(body)
            if body["serviceId"] == "RCC":
                return _mock_resp({"code": "0", "data": {"sessionId": "SID_RCC_CV"}})
            return _mock_resp({"code": "1000N001", "message": "内部错误"})

        cv_res = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="cabin_ventilation",
            params={"enable": True, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            session=_make_session(_cv_handler),
        )
        self.assertTrue(cv_res["ok"])
        self.assertEqual(cv_res["service_id"], "RCC")
        self.assertEqual([b["serviceId"] for b in cv_seen], ["ZAF", "ZAF", "RCE", "RCC"])
        self.assertEqual(
            {p["key"]: p["value"] for p in cv_seen[2]["setting"]["serviceParameters"]},
            {"rce.conditioner": "50", "rce.ventilation": "cabin"},
        )
        self.assertEqual(
            {p["key"]: p["value"] for p in cv_seen[3]["setting"]["serviceParameters"]},
            {"rcc.conditioner": "50", "rcc.ventilation": "0"},
        )

        # 3. defrost: on & off fallback ZAF(S0) -> RCE(rce.conditioner="2")
        for en, expected_cmd in ((True, "start"), (False, "stop")):
            df_seen: list[dict] = []

            def _df_handler(body: dict, _acc=df_seen):
                _acc.append(body)
                if body["serviceId"] == "ZAF":
                    return _mock_resp({"code": "1000N001", "message": "内部错误"})
                return _mock_resp({"code": "0", "data": {"sessionId": "SID_DF"}})

            df_res = vehicle.execute_gric_remote_control(
                token=self.token,
                device_id=self.device_id,
                secrets=self.secrets,
                gric_secret=self.gric_secret,
                action="defrost",
                params={"enable": en, "duration_min": 15},
                cached_gric_jwt=cached_jwt,
                cached_gric_jwt_exp=future_exp,
                poll_result=False,
                session=_make_session(_df_handler),
            )
            self.assertTrue(df_res["ok"])
            self.assertEqual(df_res["service_id"], "RCE")
            self.assertEqual(df_seen[0]["command"], "S0")
            self.assertEqual(df_seen[1]["command"], expected_cmd)
            self.assertEqual(df_seen[1]["setting"]["serviceParameters"], [{"key": "rce.conditioner", "value": "2"}])

        # 4. rapid_warm / rapid_cool on & off payloads
        for act, key in (("rapid_warm", "RW"), ("rapid_cool", "RC")):
            _, sid_on, body_on = vehicle._build_remote_control_request(
                act, {"enable": True, "duration_min": 10}, tsp_platform="3"
            )
            self.assertEqual(sid_on, "ZAF")
            self.assertEqual(body_on["command"], "S0")
            self.assertEqual(
                body_on["setting"]["serviceParameters"],
                [{"key": key, "value": True}, {"key": f"{key}.duration", "value": 10}],
            )
            _, sid_off, body_off = vehicle._build_remote_control_request(
                act, {"enable": False, "duration_min": 10}, tsp_platform="3"
            )
            self.assertEqual(sid_off, "ZAF")
            self.assertEqual(body_off["command"], "S0")
            self.assertEqual(body_off["setting"]["serviceParameters"], [{"key": key, "value": False}])

        # 5. parse_gric_vehicle_status new climate active flags
        parsed = vehicle.parse_gric_vehicle_status({
            "vehicleStatus": {
                "additionalVehicleStatus": {
                    "climateStatus": {
                        "rapidWarmingActive": True,
                        "rapidCoolingActive": False,
                        "cabinVentilationActive": "1",
                    }
                }
            }
        })
        self.assertIs(parsed["climate"]["rapid_warm_active"], True)
        self.assertIs(parsed["climate"]["rapid_cool_active"], False)
        self.assertIs(parsed["climate"]["cabin_vent_active"], True)

    def test_set_gric_travel_plan_v1_v2_zao_fallback_and_validation(self) -> None:
        # 1. 参数校验（零触网）
        for bad_kwargs in (
            {"enabled": True, "departure_time": "25:00", "days": [1]},
            {"enabled": True, "departure_time": "7:30", "days": [1]},
            {"enabled": True, "departure_time": "07:30", "days": []},
            {"enabled": True, "departure_time": "07:30", "days": [0]},
            {"enabled": True, "departure_time": "07:30", "days": [True]},
        ):
            with self.assertRaises(ValueError, msg=f"bad_kwargs={bad_kwargs!r}"):
                vehicle.build_gric_travel_plan_payload(**bad_kwargs)
            with self.assertRaises(ValueError, msg=f"v2 bad_kwargs={bad_kwargs!r}"):
                vehicle.build_gric_travel_plan_v2_payload(**bad_kwargs)

        payload_on = vehicle.build_gric_travel_plan_payload(
            enabled=True,
            departure_time="07:30",
            days=[5, 1, 3, 1],
            ac_enabled=True,
            battery_warm=True,
        )
        self.assertEqual(payload_on["command"], "start")
        self.assertEqual(payload_on["ac"], "true")
        self.assertEqual(payload_on["bw"], "1")
        self.assertEqual(len(payload_on["scheduleList"]), 7)
        active_days = [int(it["day"]) for it in payload_on["scheduleList"] if it["timerActivation"] == "1"]
        self.assertEqual(active_days, [1, 3, 5])
        self.assertTrue(all(it["startTime"] == "07:30" for it in payload_on["scheduleList"]))

        payload_v2 = vehicle.build_gric_travel_plan_v2_payload(
            enabled=True,
            departure_time="07:30",
            days=[5, 1, 3, 1],
            ac_enabled=True,
            temperature=23.5,
            duration_min=20,
            battery_warm=True,
            seat_heat_driver_level=2,
            seat_vent_passenger_level=1,
            steering_heat=True,
        )
        self.assertEqual(payload_v2["serviceId"], "ZAO")
        self.assertEqual(payload_v2["command"], "start")
        s2 = payload_v2["setting"]
        self.assertEqual(s2["sts"], 1)
        self.assertEqual(s2["preHeatSts"], 1)
        self.assertEqual(s2["csSetting"], {"sts": 1, "temp": "23.5", "duration": 20})
        self.assertEqual(s2["heatSettings"], [{"sts": 1, "location": "11", "level": 2, "duration": 20}])
        self.assertEqual(s2["ventiSettings"], [{"sts": 1, "location": "19", "level": 1, "duration": 20}])
        self.assertEqual(s2["whlSetting"], {"sts": 1, "duration": 20, "level": 3})
        self.assertEqual([c["day"] for c in s2["cycleTimes"] if c["sts"] == 1], [1, 3, 5])
        self.assertTrue(all(c["time"] == "07:30:00" for c in s2["cycleTimes"]))

        raw_vin = "L6T79999X9P444333"
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)

        # 2. v1.0 返回非 JSON 404 HTML -> 自动回退 v2.0 (ZAO) 成功
        calls_fb: list[tuple[str, dict]] = []
        sess_fb = MagicMock()

        def _req_fb(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}]})
            if vehicle.EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V1 in url:
                calls_fb.append(("v1", json.loads((kwargs.get("data") or b"{}").decode("utf-8"))))
                html_resp = MagicMock()
                html_resp.status_code = 404
                html_resp.headers = {"content-type": "text/html"}
                html_resp.text = "<h1>404 Not Found</h1>"
                html_resp.json.side_effect = ValueError("No JSON")
                return html_resp
            if vehicle.EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V2 in url:
                calls_fb.append(("v2", json.loads((kwargs.get("data") or b"{}").decode("utf-8"))))
                return _mock_resp({"code": "0", "data": {"ok": True}})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_fb.request.side_effect = _req_fb
        res_fb = vehicle.set_gric_travel_plan(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            enabled=True,
            departure_time="08:00",
            days=[1, 2, 3, 4, 5],
            ac_enabled=True,
            temperature=21.5,
            duration_min=15,
            battery_warm=False,
            seat_heat_driver_level=2,
            steering_heat=True,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=sess_fb,
        )
        self.assertTrue(res_fb["ok"])
        self.assertEqual([c[0] for c in calls_fb], ["v1", "v2"])
        self.assertIn("scheduleList", calls_fb[0][1])
        self.assertEqual(calls_fb[1][1]["serviceId"], "ZAO")
        self.assertEqual(calls_fb[1][1]["setting"]["heatSettings"][0]["location"], "11")
        self.assertEqual(calls_fb[1][1]["setting"]["whlSetting"]["sts"], 1)
        self.assertEqual(res_fb["endpoint"], vehicle.EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V2)
        self.assertEqual(res_fb["protocol_version"], "v2")

        # 3. v1/v2 双失败时返回清晰合并错误摘要
        sess_fail = MagicMock()

        def _req_both_fail(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}]})
            if vehicle.EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V1 in url:
                return _mock_resp({"code": "1000P004", "message": "v1 bad"}, status_code=400)
            if vehicle.EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V2 in url:
                return _mock_resp({"code": "1000N001", "message": "v2 err"}, status_code=400)
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_fail.request.side_effect = _req_both_fail
        res_both_fail = vehicle.set_gric_travel_plan(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            enabled=True,
            departure_time="08:00",
            days=[1],
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=sess_fail,
        )
        self.assertFalse(res_both_fail["ok"])
        self.assertIn("v1:", res_both_fail["message"])
        self.assertIn("v2:", res_both_fail["message"])

        # 4. enabled=False 下发 command="stop" 且全部 timerActivation="0"
        calls_off: list[dict] = []
        sess_off = MagicMock()

        def _req_off(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}]})
            if vehicle.EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V1 in url:
                calls_off.append(json.loads((kwargs.get("data") or b"{}").decode("utf-8")))
                return _mock_resp({"code": "0", "data": {"ok": True}})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_off.request.side_effect = _req_off
        res_off = vehicle.set_gric_travel_plan(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            enabled=False,
            departure_time="08:00",
            days=[],
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=sess_off,
        )
        self.assertTrue(res_off["ok"])
        self.assertEqual(res_off["protocol_version"], "v1")
        self.assertEqual(calls_off[0]["command"], "stop")
        self.assertTrue(all(it["timerActivation"] == "0" for it in calls_off[0]["scheduleList"]))

    def test_remote_control_busy_retry_and_preferred_service_id(self) -> None:
        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)
        raw_vin = "L6T79999X9P123456"

        # 1. preferred_service_id="RCE" skips ZAF first, retries 1000B081 twice on RCE, then succeeds
        attempts: list[str] = []
        sleeps: list[float] = []
        sess_ok = MagicMock()

        def _req_busy_then_ok(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}]})
            if vehicle.EP_GRIC_REMOTE_CONTROL in url:
                body = json.loads((kwargs.get("data") or b"{}").decode("utf-8"))
                attempts.append(str(body.get("serviceId") or ""))
                if len(attempts) <= 2:
                    return _mock_resp({"code": "1000B081", "message": "当前已有指令在执行，请稍后再试"})
                return _mock_resp({"code": "0", "data": {"sessionId": "SID-BUSY-OK"}})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_ok.request.side_effect = _req_busy_then_ok
        res_ok = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="seat_heat",
            params={"seat": "driver", "level": 1, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            busy_retries=3,
            busy_retry_delay_sec=0.5,
            preferred_service_id="RCE",
            sleep_fn=sleeps.append,
            session=sess_ok,
        )
        self.assertTrue(res_ok["ok"])
        self.assertEqual(attempts, ["RCE", "RCE", "RCE"])
        self.assertEqual(sleeps, [0.5, 0.5])
        self.assertEqual(res_ok["session_id"], "SID-BUSY-OK")

        # 2. Retries exhausted on 1000B081 -> stops without falling through to unrelated protocols
        exhaust_attempts: list[str] = []
        sess_ex = MagicMock()

        def _req_always_busy(method, url, **kwargs):
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}]})
            if vehicle.EP_GRIC_REMOTE_CONTROL in url:
                body = json.loads((kwargs.get("data") or b"{}").decode("utf-8"))
                exhaust_attempts.append(str(body.get("serviceId") or ""))
                return _mock_resp({"code": "1000B081", "message": "当前已有指令在执行，请稍后再试"})
            raise AssertionError(f"Unexpected: {method} {url}")

        sess_ex.request.side_effect = _req_always_busy
        res_ex = vehicle.execute_gric_remote_control(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            action="seat_heat",
            params={"seat": "driver", "level": 1, "duration_min": 15},
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            poll_result=False,
            busy_retries=2,
            busy_retry_delay_sec=0.0,
            preferred_service_id="RCE",
            session=sess_ex,
        )
        self.assertFalse(res_ex["ok"])
        self.assertEqual(exhaust_attempts, ["RCE", "RCE", "RCE"])
        self.assertIn("1000B081", res_ex["message"])

    def test_fetch_vehicle_snapshot_parallel_matches_serial_and_fail_fast(self) -> None:
        import threading

        future_exp = int(time.time()) + 86400
        cached_jwt = _make_fake_jwt(future_exp)
        raw_vin = "L6T79999X9P123456"

        class _ThreadSafeSession:
            def __init__(self, *, fail_auth: bool = False) -> None:
                self.fail_auth = fail_auth
                self.lock = threading.Lock()
                self.active = 0
                self.max_active = 0

            def request(self, method, url, **kwargs):
                with self.lock:
                    self.active += 1
                    if self.active > self.max_active:
                        self.max_active = self.active
                try:
                    time.sleep(0.01)
                    if self.fail_auth and "/auth/user/info" in url:
                        return _mock_resp({"code": "401", "message": "token expired"})
                    if "/favorite-vehicles" in url:
                        return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "seriesCode": "L743", "defaultCarFlag": True}]})
                    if "/afterSale/vehicleFile" in url:
                        return _mock_resp({"code": "success", "data": [{"vin": raw_vin, "vehicleTypeName": "领克07"}]})
                    if "/vehicleFile" in url:
                        return _mock_resp({"code": "success", "data": [{"vin": raw_vin, "plateNo": "苏F·PAR01"}]})
                    if "/sim/cert/record" in url:
                        return _mock_resp({"code": "success", "data": [{"vin": raw_vin, "status": "1"}]})
                    if "/vehicle/status/latest" in url:
                        return _mock_resp({"code": "0", "data": {"vehicleStatus": {"basicVehicleStatus": {"distanceToEmpty": 520}}}})
                    if "/messageCount" in url:
                        return _mock_resp({"code": "0", "data": {"unreadTotal": 3}})
                    return _mock_resp({"code": "0" if "/ms-" in url else "success", "data": {}})
                finally:
                    with self.lock:
                        self.active -= 1

            def get(self, url, **kwargs):
                return self.request("GET", url, **kwargs)

            def post(self, url, **kwargs):
                return self.request("POST", url, **kwargs)

        s_serial = _ThreadSafeSession()
        s_parallel = _ThreadSafeSession()
        res_1 = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=s_serial,
            now_ts=1798200000.0,
            max_workers=1,
        )
        res_6 = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
            session=s_parallel,
            now_ts=1798200000.0,
            max_workers=6,
        )
        self.assertTrue(res_1["ok"] and res_6["ok"])
        self.assertEqual(set(res_1["endpoint_statuses"].keys()), set(res_6["endpoint_statuses"].keys()))
        self.assertEqual(res_1["gric"]["unread_car_messages"], res_6["gric"]["unread_car_messages"])
        self.assertEqual(res_1["gric"]["vehicle_status"], res_6["gric"]["vehicle_status"])
        self.assertGreater(s_parallel.max_active, 1)

        s_auth = _ThreadSafeSession(fail_auth=True)
        res_auth = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            session=s_auth,
            max_workers=6,
        )
        self.assertFalse(res_auth["ok"])
        self.assertEqual(res_auth["error_kind"], "auth_invalid")


if __name__ == "__main__":
    unittest.main()
