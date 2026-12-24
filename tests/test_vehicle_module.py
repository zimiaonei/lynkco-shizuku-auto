# -*- coding: utf-8 -*-
"""领克车辆档案、账户扩展与 GRIC 实时车联模块全离线单元测试。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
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


def _mock_resp(payload: dict, status_code: int = 200) -> MagicMock:
    r = MagicMock()
    r.status_code = status_code
    r.headers = {}
    r.json.return_value = payload
    r.text = json.dumps(payload, ensure_ascii=False)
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

    def test_aes128_cbc_pure_python_matches_cryptography_or_known_vector(self) -> None:
        vin = "L6T79999X9P000001"
        pure_ct = vehicle._aes128_cbc_encrypt_pure_python(
            vin.encode("utf-8"),
            vehicle.DEFAULT_VEH_AES_KEY.encode("utf-8"),
            vehicle.DEFAULT_VEH_AES_IV.encode("utf-8"),
        )
        pure_b64 = base64.b64encode(pure_ct).decode("ascii")
        # 无论是否安装 cryptography，encrypt_vehicle_identifier 都必须与纯 Python 结果逐字节一致
        actual_b64 = vehicle.encrypt_vehicle_identifier(vin)
        self.assertEqual(actual_b64, pure_b64)
        self.assertEqual(len(pure_ct), 32)  # 17 字节 PKCS7 填充至 32 字节
        # 强制屏蔽 cryptography 验证兜底路径
        with patch.dict(sys.modules, {"cryptography": None, "cryptography.hazmat": None}):
            fallback_b64 = vehicle.encrypt_vehicle_identifier(vin)
        self.assertEqual(fallback_b64, pure_b64)

        # NIST FIPS-197 Appendix B 向量校验（128-bit ECB 单块）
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

    def test_parse_gric_vehicle_status_strips_gps_coordinates(self) -> None:
        raw_status = {
            "code": "0",
            "data": {
                "vehicleStatus": {
                    "updateTime": 1798113600000,
                    "basicVehicleStatus": {
                        "distanceToEmpty": 412,
                        "fuelLevelPct": 58,
                        "engineStatus": 0,
                    },
                    "additionalVehicleStatus": {
                        "electricVehicleStatus": {
                            "chargeLevel": 82,
                            "distanceToEmptyOnBatteryOnly": 165,
                            "distanceToEmptyTotal": 577,
                            "chargerState": 0,
                        },
                        "drivingSafetyStatus": {
                            "centralLockingStatus": 1,
                            "doorOpenStatusDriver": 0,
                            "doorOpenStatusPassenger": 1,
                            "doorOpenStatusDriverRear": 0,
                            "doorOpenStatusPassengerRear": 0,
                            "trunkOpenStatus": 0,
                            "engineHoodOpenStatus": 0,
                        },
                        "climateStatus": {
                            "interiorTemp": 22.5,
                            "exteriorTemp": 11.0,
                            "airBlowerActive": False,
                            "winStatusDriver": 0,
                            "winStatusPassenger": 0,
                            "winStatusDriverRear": 0,
                            "winStatusPassengerRear": 0,
                            "sunroofOpenStatus": 0,
                        },
                        "maintenanceStatus": {
                            "odometer": 18234.5,
                            "distanceToService": 6500,
                            "daysToService": 180,
                            "tyreStatusDriver": 2.4,
                            "tyreStatusPassenger": 2.4,
                            "tyreStatusDriverRear": 2.5,
                            "tyreStatusPassengerRear": 2.5,
                        },
                    },
                    "position": {
                        "latitude": 30.2741,
                        "longitude": 120.1551,
                        "timestamp": 1798113590000,
                    },
                }
            },
        }
        parsed = vehicle.parse_gric_vehicle_status(raw_status)
        self.assertEqual(parsed["energy"]["soc_pct"], 82.0)
        self.assertEqual(parsed["energy"]["total_range_km"], 577.0)
        self.assertEqual(parsed["energy"]["odometer_km"], 18234.5)
        self.assertEqual(parsed["security"]["central_locked"], True)
        self.assertEqual(parsed["security"]["doors_open_count"], 1)
        self.assertEqual(parsed["tires"]["fl"]["pressure_bar"], 2.4)
        self.assertTrue(parsed["position"]["located"])
        serialized = json.dumps(parsed, ensure_ascii=False)
        self.assertNotIn("30.2741", serialized)
        self.assertNotIn("120.1551", serialized)
        self.assertNotIn("latitude", serialized)
        self.assertNotIn("longitude", serialized)

    def test_fetch_snapshot_direct_strips_pii_and_skips_unconfigured_gric(self) -> None:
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
                        "email": "secret@example.com",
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
                        "realName": "张三敏感姓名",
                        "email": "real@example.com",
                        "hasMedals": [{"medalName": "领克之友", "levelName": "Lv1", "expiredDate": "", "wearFlag": 1}],
                    },
                })
            if url.endswith("/app/energy/expire"):
                return _mock_resp({"code": "success", "data": {"point": 120, "expriedDate": "2026-12-31"}})
            if url.endswith("/app/setUp/all/count"):
                return _mock_resp({
                    "code": "success",
                    "data": {"pointBalance": "3450", "growth": 520, "couponCount": "7", "medalCount": 2, "focusCount": 5, "fansCount": 3, "collectionCount": "1", "publishCount": "0"},
                })
            if url.endswith("/app/setUp/check/car/owner"):
                return _mock_resp({"code": "success", "data": True})
            if url.endswith("/app/car/afterSale/vehicleFile"):
                return _mock_resp({
                    "code": "success",
                    "data": [{"vin": raw_vin, "vehicleType": "08EMP", "vehicleTypeName": "领克08 EM-P", "yearEditionName": "2025款"}],
                })
            if url.endswith("/app/car/vehicleFile"):
                return _mock_resp({
                    "code": "success",
                    "data": [{"vin": raw_vin, "colorName": "暮光紫", "colorCode": "P12", "itemName": "120长续航Pro", "firstCategoryName": "新能源", "secondCategoryName": "SUV", "thirdCategoryName": "08"}],
                })
            if url.endswith("/app/car/sim/cert/record"):
                return _mock_resp({
                    "code": "success",
                    "data": [{
                        "vin": raw_vin,
                        "authStatus": "1",
                        "authResult": "已实名",
                        "authDate": "2026-06-01",
                        "ownerType": "个人",
                        "ownerInfo": {"name": "车主真名", "idNo": "330101199001019999"},
                        "agentInfo": {"name": "经办真名", "idNo": "330101199001018888"},
                    }],
                })
            raise AssertionError(f"Unexpected request: {method} {url}")

        session.request.side_effect = _req
        res = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            session=session,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["gric"]["status"], "not_configured")
        self.assertEqual(len(res["vehicles"]), 1)
        self.assertEqual(res["vehicles"][0]["vin_masked"], vehicle.mask_vin(raw_vin))
        self.assertEqual(res["vehicles"][0]["color_name"], "暮光紫")
        self.assertEqual(res["profile"]["counts"]["coupon_count"], 7)
        self.assertEqual(res["profile"]["expiring_energy"]["point"], 120)
        dumped = json.dumps(res, ensure_ascii=False)
        for pii in (raw_vin, "13800138000", "330101199001011234", "secret@example.com", "198.51.100.7", "张三敏感姓名", "车主真名", "330101199001019999", "经办真名"):
            self.assertNotIn(pii, dumped)

    def test_fetch_snapshot_gric_exchange_and_cached_jwt_reuse(self) -> None:
        raw_vin = "L6T78888X9P654321"
        future_exp = int(time.time()) + 86400 * 5
        fresh_jwt = _make_fake_jwt(future_exp)
        calls: list[str] = []
        session = MagicMock()

        def _req(method, url, **kwargs):
            calls.append(f"{method} {url}")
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
            if url.endswith("/auth/oauth2/access-code"):
                return _mock_resp({"code": "success", "data": {"accessCode": "AC_ONCE_123"}})
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "plateNo": "浙A88888", "seriesCode": "DCY11-A2", "modelName": "领克08", "defaultCarFlag": True}]})
            if "/ms-vehicle-account/api/v1.0/vehicle-detail" in url:
                return _mock_resp({"code": "0", "data": {"modelName": "领克08", "plateNo": "浙A88888"}})
            if url.endswith("/ms-vehicle-status/api/v2.0/vehicle/status/latest"):
                return _mock_resp({"code": "0", "data": {"vehicleStatus": {"basicVehicleStatus": {"distanceToEmpty": 300}, "additionalVehicleStatus": {"electricVehicleStatus": {"chargeLevel": 76}}, "position": {"latitude": 31.23, "longitude": 121.47}}}})
            if url.endswith("/ms-app-message-center/api/v1.0/car/message/messageCount"):
                return _mock_resp({"code": "0", "data": {"unreadCount": 2}})
            raise AssertionError(f"Unexpected: {method} {url}")

        session.request.side_effect = _req
        session.post.side_effect = lambda url, **kwargs: _mock_resp({"code": "0", "data": {"accessToken": fresh_jwt}})

        res1 = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            session=session,
        )
        self.assertTrue(res1["ok"])
        self.assertTrue(res1["gric_jwt_updated"])
        self.assertEqual(res1["new_gric_jwt"], fresh_jwt)
        self.assertEqual(res1["gric"]["status"], "ok")
        self.assertEqual(res1["gric"]["unread_car_messages"], 2)
        self.assertEqual(res1["gric"]["vehicle_status"]["energy"]["soc_pct"], 76.0)
        self.assertNotIn("31.23", json.dumps(res1))
        self.assertNotIn("浙A88888", json.dumps(res1, ensure_ascii=False))
        self.assertNotIn(raw_vin, json.dumps(res1))
        self.assertEqual(session.post.call_count, 1)

        # 第二次传入未过期缓存 JWT：不应再调用 access-code 或 get/token
        calls.clear()
        session.post.reset_mock()
        res2 = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=fresh_jwt,
            cached_gric_jwt_exp=future_exp,
            session=session,
        )
        self.assertTrue(res2["ok"])
        self.assertFalse(res2["gric_jwt_updated"])
        self.assertEqual(session.post.call_count, 0)
        self.assertFalse(any("access-code" in c for c in calls))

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

    def test_parse_gric_v3_flat_schema_normalizes_tires_charging_and_strips_gps(self) -> None:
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
        self.assertTrue(parsed["updated_at"])
        dumped = json.dumps(parsed, ensure_ascii=False)
        for forbidden in ("31.234567", "121.456789", "18.2", "309", "latitude", "longitude", "altitude", "direction"):
            self.assertNotIn(forbidden, dumped)

        # 验证 timeToFullyCharged 哨兵值 2047 归一化为 None
        v3_sentinel = json.loads(json.dumps(v3_payload))
        v3_sentinel["data"]["electricVehicleStatus"]["timeToFullyCharged"] = "2047"
        self.assertIsNone(vehicle.parse_gric_vehicle_status(v3_sentinel)["charging"]["time_to_full_min"])

    def test_fetch_snapshot_routes_dynamic_tsp_host_strips_hw_pii_and_formats_sim_date(self) -> None:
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
            if url == "https://gric-g-api.geely.com/ms-app-message-center/api/v1.0/car/message/messageCount":
                return _mock_resp({"code": "0", "data": {"alarmsTotal": 130}})
            raise AssertionError(f"Unexpected route: {method} {url}")

        session.request.side_effect = _req
        res = vehicle.fetch_vehicle_and_profile_snapshot(
            token=self.token,
            device_id=self.device_id,
            secrets=self.secrets,
            gric_secret=self.gric_secret,
            cached_gric_jwt=cached_jwt,
            cached_gric_jwt_exp=future_exp,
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
            session=session,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["gric"]["status"], "error")
        self.assertIsNone(res["gric"]["vehicle_status"])
        self.assertIn("1051B020", res["gric"]["message"])
        self.assertFalse(res["endpoint_statuses"]["gric_vehicle_detail"]["ok"])
        self.assertFalse(res["endpoint_statuses"]["gric_vehicle_status"]["ok"])
        self.assertFalse(res["endpoint_statuses"]["gric_message_count"]["ok"])


if __name__ == "__main__":
    unittest.main()
