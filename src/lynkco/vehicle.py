# -*- coding: utf-8 -*-
"""
领克车辆档案、账户扩展参数、吉利 GRIC 实时车联（全量只读扩展）与远程车控引擎模块：

1. 第一阶段（现有 Token + nativeAppKey/nativeAppSecret 直连）：
   - GET /auth/user/info                   账号基础资料
   - GET /app/member/service/memberInFo    会员等级、勋章、身份标识
   - GET /app/energy/expire                即将过期 Co客积分与过期日期（上游拼写 expriedDate）
   - GET /app/setUp/all/count              卡券总数、积分、成长值、勋章与社区计数
   - GET /app/setUp/check/car/owner        认证车主布尔值
   - GET /app/car/afterSale/vehicleFile    售后车辆档案列表
   - GET /app/car/vehicleFile?vin=<vin>    车辆外观颜色、配置 SKU 与类目信息
   - GET /app/car/sim/cert/record          车机 SIM 实名状态
   - 扩展只读接口（include_extended=True）：
     - /app/car/sim/cert/record/detail
     - /app/mall/v2/message/paging
     - /app/mall/message/unread/count
     - /app/member/service/birthday/reminder
     - /app/order/dealer/list/v1

2. 第二阶段（可选配置 gricSecret 后自动解锁 GRIC 实时车联，约 7 天有效 JWT 缓存）：
   - 鉴权握手与车辆列表、车辆详情、全量实时车况、未读车端消息（v2.0 优先、v1.0 回退）
   - 全量扩展只读接口（电源模式、组件状态、能力集、权限、行车日志/排行、充放电计划与记录、
     流量查询、OTA、车端消息、哨兵模式、电子围栏、座舱空调/香氛/冰箱/制氧/AI空调、数字钥匙、车辆共享）
   - 按需查询入口：行程列表、行程 GPS 轨迹点、充电记录
   - 远程车控引擎：14 项受控动作、参数边界校验、tspPlatform=2/3 适配与异步结果轮询

安全与兼容红线：
- 默认启用车主个人全量模式（mask_personal_data=False），完整保留 VIN/车牌/GPS/设备标识与个人档案，
  同时支持 mask_personal_data=True / strip_gps=True 严格脱敏模式；
- 无论是否脱敏，始终对 token / gric_secret / lynkco_appsecret / access_code / active_jwt / pin_code
  进行秘密登记与全链路防泄露，绝不硬编码任何第三方密钥；
- 严禁顶层导入 PIL（兼容 Termux 精简环境）。
"""
from __future__ import annotations

import argparse
import base64
import copy
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import ipaddress
import json
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlparse
import uuid

from loguru import logger
import requests
from requests.adapters import HTTPAdapter

from .common import (
    BASE_URL,
    NATIVE_BASE_URL,
    build_ios_signature,
    env_value,
    get_state_file,
    get_timeout,
    inspect_secrets_status,
    load_project_env,
    redact_text,
    register_secret_value,
    request_with_retry,
    resolve_credentials,
    setup_logging,
)
from .login import _build_client_native_headers, _resolve_secret_pair, load_token

GRIC_BASE_URL = "https://gric-hf-api.geely.com"
GRIC_API_BASE_URL = "https://gric-api.geely.com"
GRIC_DEFAULT_APP_ID = "GEELYCNCH001M0001"
GRIC_DEFAULT_APP_VERSION = "4.2.6"
_ALLOWED_TSP_HOST_SUFFIXES = (".geely.com", ".lynkco.com", ".lynkco.com.cn")


def _resolve_safe_tsp_host(raw_host: Any) -> str:
    """校验车辆下发的 `tspHost` 是否为合法的吉利/领克 HTTPS 网关域名，防 SSRF 回退默认域名。"""
    if not isinstance(raw_host, str):
        return GRIC_BASE_URL
    cleaned = raw_host.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return GRIC_BASE_URL
    candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return GRIC_BASE_URL
    if (
        parsed.scheme.lower() != "https"
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        return GRIC_BASE_URL
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        return GRIC_BASE_URL
    try:
        ipaddress.ip_address(host)
        return GRIC_BASE_URL
    except ValueError:
        pass
    if not any(host.endswith(sfx) and len(host) > len(sfx) for sfx in _ALLOWED_TSP_HOST_SUFFIXES):
        return GRIC_BASE_URL
    return f"https://{host}"


# 车辆头静态加密参数（与参考实现 geely_gric.py 一致，可经 GEELY_VEH_AES_KEY / GEELY_VEH_AES_IV 覆盖）
DEFAULT_VEH_AES_KEY = "2cd8bafdd1c4789a"
DEFAULT_VEH_AES_IV = "765a61ce8a29a2e1"

# ---- 直连领克网关路径 ----
EP_USER_INFO = "/auth/user/info"
EP_MEMBER_INFO = "/app/member/service/memberInFo"
EP_ENERGY_EXPIRE = "/app/energy/expire"
EP_ALL_COUNT = "/app/setUp/all/count"
EP_CHECK_CAR_OWNER = "/app/setUp/check/car/owner"
EP_AFTERSALE_VEHICLE_FILE = "/app/car/afterSale/vehicleFile"
EP_VEHICLE_FILE = "/app/car/vehicleFile"
EP_SIM_CERT_RECORD = "/app/car/sim/cert/record"
EP_OAUTH2_ACCESS_CODE = "/auth/oauth2/access-code"

# Section A.13 直连扩展只读路径
EP_SIM_CERT_RECORD_DETAIL = "/app/car/sim/cert/record/detail"
EP_MALL_MESSAGE_PAGING = "/app/mall/v2/message/paging"
EP_MALL_MESSAGE_UNREAD_COUNT = "/app/mall/message/unread/count"
EP_MEMBER_BIRTHDAY_REMINDER = "/app/member/service/birthday/reminder"
EP_ORDER_DEALER_LIST = "/app/order/dealer/list/v1"
EP_HCHARGER_MY_RECORDS = "/app/hcharger/getMyChargeRecordByPage"

# ---- GRIC 核心与实时状态路径 ----
EP_GRIC_GET_TOKEN = "/ms-midground-user/api/v1.0/user/auth/get/token"
EP_GRIC_FAVORITE_VEHICLES = "/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"
EP_GRIC_VEHICLE_DETAIL = "/ms-vehicle-account/api/v1.0/vehicle-detail"
EP_GRIC_VEHICLE_STATUS_LATEST = "/ms-vehicle-status/api/v2.0/vehicle/status/latest"
EP_GRIC_MESSAGE_COUNT = "/ms-app-message-center/api/v1.0/car/message/messageCount"
EP_GRIC_MESSAGE_COUNT_V2 = "/ms-app-message-center/api/v2.0/car/message/messageCount"
EP_GRIC_HEARTBEAT = "/ms-app-online-center/api/v2.0/app/hb"

# Section A.2 – A.12 GRIC 扩展只读路径
EP_GRIC_POWER_MODE = "/ms-vehicle-status/api/v1.0/vehicle/status/powerMode"
EP_GRIC_WIDGET_STATUS = "/ms-vehicle-status/api/v2.0/vehicle/status/widget"
EP_GRIC_CAPABILITY_AVAILABLE = "/ms-vehicle-capability-set/api/app/v1/vehicle/capability/available"
EP_GRIC_PERMISSIONS = "/ms-app-bff/api/1.0/permissions"

EP_GRIC_JOURNAL_LOG_ON_OFF = "/ms-vehicle-trail/api/v1.0/journalLog/onOff"
EP_GRIC_TRIP_LIST = "/ms-vehicle-trail/api/v1.0/journalLog/trip/listForPage"
EP_GRIC_TRACKPOINT_LIST = "/ms-vehicle-trail/api/v1.0/journalLog/trackpoint/list"
EP_GRIC_RANK_MILEAGE = "/ms-vehicle-trail/api/v1.0/rank/getMileage"
EP_GRIC_RANK_FUEL = "/ms-vehicle-trail/api/v1.0/rank/getFuelConsumption"
EP_GRIC_RANK_ELECTRICITY = "/ms-vehicle-trail/api/v1.0/rank/getElectricityConsumption"

EP_GRIC_CHARGE_RECORD_QUERY = "/ms-charge-manage/api/v1.0/charge/record/query"
EP_GRIC_CHARGE_LATEST_SOC = "/ms-charge-manage/api/v1.0/charge/getLatestSoc"
EP_GRIC_CHARGE_LATEST_DISCHARGE_SOC = "/ms-charge-manage/api/v1.0/charge/getLatestDischargeSoc"
EP_GRIC_CHARGE_PLAN_NEW = "/ms-charge-manage/api/v1.0/charge/getChargingPlanNew"
EP_GRIC_CHARGE_ONCE_PLAN = "/ms-charge-manage/api/v1.0/charge/getOnceChargingPlan"
EP_GRIC_CHARGE_BOOKING = "/ms-charge-manage/api/v2.0/charge/getBookingCharge"
EP_GRIC_CHARGE_TRAVEL_PLAN_V2 = "/ms-charge-manage/api/v2.0/charge/getTravelPlan"
EP_GRIC_CHARGE_TRAVEL_PLAN_NEW = "/ms-charge-manage/api/v1.0/charge/getLatestTravelPlanNew"
EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V2 = "/ms-charge-manage/api/v2.0/charge/setTravelPlan"
EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V1 = "/ms-charge-manage/api/v1.0/charge/setTravelPlan"
EP_GRIC_CHARGE_BOOKING_VTM = "/ms-charge-manage/api/v1.0/charge/getBookingVtm"

EP_GRIC_FLOW_QUERY = "/ms-mno-service/api/v1.0/vehicle-mno/flow/query"
EP_GRIC_FLOW_QUERY_FALLBACK = "/ms-mno-service/api/v1.0/ban/ma/flow/query"

EP_GRIC_OTA_VERSION = "/ms-ota-server/api/v1.0/ota/version/query"
EP_GRIC_OTA_CHECK_APP = "/ms-ota-server/api/v1.0/ota/check/app"
EP_GRIC_OTA_SETTING = "/ms-ota-server/api/v1.0/ota/setting/query"

EP_GRIC_CAR_MESSAGE_LIST_V2 = "/ms-app-message-center/api/v2.0/car/message/list"
EP_GRIC_CAR_MESSAGE_LIST_INDEX = "/ms-app-message-center/api/v1.0/car/message/list/indexMessage"

EP_GRIC_SENTINEL_PHOTOS = "/ms-vehicle-guard/api/v1.0/sentinel/queryPhotoList"
EP_GRIC_SENTINEL_FILES = "/ms-vehicle-guard/api/v1.0/sentinel/getFileList"
EP_GRIC_SENTINEL_PIC_LIST_V2 = "/sentinel-monitoring-service/api/v2.0/pic/list"
EP_GRIC_SENTINEL_PIC_LIST_V1 = "/sentinel-monitoring-service/api/v1/pic/list"
EP_GRIC_SENTINEL_ALARM_EVENTS_V2 = "/sentinel-monitoring-service/api/v2.0/alarm/event/query"
EP_GRIC_SENTINEL_ALARM_EVENTS_V1 = "/sentinel-monitoring-service/api/v1/alarm/event/query"

EP_GRIC_FENCE_PAGE = "/ms-vehicle-defence/api/v1.0/fence/page"

EP_GRIC_CLIMATE_SCHEDULES = "/ms-app-bff/api/v1.0/climate/getScheduleList"
EP_GRIC_SMART_TEMP = "/ms-app-bff/api/v1.0/remoteControl/getSmartTemp"
EP_GRIC_TEMP_PATTERN = "/ms-remote-control/api/v1.0/remoteControl/temperature/get/pattern"
EP_GRIC_VEHICLE_FRAGRANCE = "/ms-app-bff/api/v1.0/remoteControl/queryVehicleFragrance"
EP_GRIC_FRIDGE_DATA = "/ms-app-bff/api/v1.0/remoteControl/queryFridgeData"
EP_GRIC_FREEZER_DATA = "/ms-app-bff/api/v1.0/remoteControl/queryFreezerData"
EP_GRIC_OXYGEN_SUPPLY = "/ms-remote-control/api/v1.0/remoteControl/getOxygenSupply"
EP_GRIC_AI_CLIMATE = "/ms-remote-control/api/v1.0/remoteControl/queryAiClimate"

EP_GRIC_DKBS_KEY_LIST = "/ms-tsp-dkbs-geely/api/v2.0/app/digital-key-center/key-list"
EP_GRIC_DKBS_CCC_KEY_LIST = "/ms-tsp-dkbs-geely/api/v2.0/app/digital-key-center/get-ccc-key-list"
EP_GRIC_DKBS_REMAINING_SLOTS = "/ms-tsp-dkbs-geely/api/v1.0/app/digital-key-center/get-remaining-slot-quantity"
EP_GRIC_BKS_KEY_LIST = "/ms-tsp-bks-geely/api/v1.5/digital-key-center/key-list"
EP_GRIC_SHARE_COUNT = "/ms-tsp-user-vehicle/api/v1.0/vehicle-shares/owner/share-count"
EP_GRIC_SHARE_LIST = "/ms-tsp-user-vehicle/api/v1.0/vehicle-shares/owner/share-list"
EP_GRIC_SHARE_HISTORIES = "/ms-tsp-user-vehicle/api/v1.0/vehicle-shares/owner/share-histories"

# Section B 远程车控路径
EP_GRIC_REMOTE_CONTROL = "/ms-remote-control/api/v1.0/remoteControl/control"
EP_GRIC_REMOTE_CONTROL_QUERY = "/ms-remote-control/api/v1.0/remoteControl/queryProcessResult"
EP_GRIC_CHARGE_CONTROL = "/ms-charge-manage/api/v1.0/charge/control"

# ---- 远程车控受控动作元数据表（共 20 项，含环境温度页全套控制） ----
REMOTE_CONTROL_ACTIONS: dict[str, dict[str, Any]] = {
    "lock_doors": {
        "action": "lock_doors",
        "label": "远程锁车",
        "category": "lock",
        "risk_level": "low",
        "confirm_warning": "确认向车辆发送远程锁车指令？请确认车内无遗留人员或宠物。",
        "params_schema": {},
    },
    "unlock_doors": {
        "action": "unlock_doors",
        "label": "远程解锁",
        "category": "lock",
        "risk_level": "high",
        "confirm_warning": "高风险操作：远程解锁将打开全车门锁！请确认车辆位于安全可控环境且无财物失窃风险。",
        "params_schema": {},
    },
    "find_car_horn_flash": {
        "action": "find_car_horn_flash",
        "label": "闪灯鸣笛寻车",
        "category": "find",
        "risk_level": "low",
        "confirm_warning": "确认触发车辆闪灯并鸣笛寻车？请注意夜间及禁鸣区域的扰民风险。",
        "params_schema": {},
    },
    "find_car_flash": {
        "action": "find_car_flash",
        "label": "仅闪灯寻车",
        "category": "find",
        "risk_level": "low",
        "confirm_warning": "确认触发车辆双闪灯光寻车？",
        "params_schema": {},
    },
    "close_windows": {
        "action": "close_windows",
        "label": "一键关窗",
        "category": "window",
        "risk_level": "low",
        "confirm_warning": "确认向车辆发送远程关窗指令？请确保车窗附近无人员伸手，防止夹伤。",
        "params_schema": {},
    },
    "vent_windows": {
        "action": "vent_windows",
        "label": "车窗透气",
        "category": "window",
        "risk_level": "high",
        "confirm_warning": "高风险操作：车窗透气将微降车窗！请确认当前无雨雪天气且车辆停放在安全区域。",
        "params_schema": {},
    },
    "open_windows": {
        "action": "open_windows",
        "label": "车窗全开",
        "category": "window",
        "risk_level": "high",
        "confirm_warning": "高风险操作：车窗全开将降下全部车窗！请确认当前无雨雪天气且车辆停放在安全可控区域。",
        "params_schema": {},
    },
    "unlock_trunk": {
        "action": "unlock_trunk",
        "label": "解锁/开启后备箱",
        "category": "lock",
        "risk_level": "high",
        "confirm_warning": "高风险操作：远程解锁/开启后备箱可能导致车内物品暴露或碰撞上方障碍物！请确认周边安全。",
        "params_schema": {},
    },
    "lock_trunk": {
        "action": "lock_trunk",
        "label": "锁闭后备箱",
        "category": "lock",
        "risk_level": "medium",
        "confirm_warning": "确认向车辆发送远程锁闭后备箱指令？请确认后备箱盖周围无人员或障碍物。",
        "params_schema": {},
    },
    "climate_start": {
        "action": "climate_start",
        "label": "启动远程空调",
        "category": "climate",
        "risk_level": "medium",
        "confirm_warning": "确认启动远程空调？将消耗动力电池电量，请确保车辆未停放在密闭无通风环境。",
        "params_schema": {
            "temperature": {
                "type": "number",
                "min": 15.5,
                "max": 30.0,
                "default": 22.0,
                "unit": "°C",
            },
            "duration_min": {
                "type": "integer",
                "min": 5,
                "max": 30,
                "default": 15,
                "unit": "min",
            },
        },
    },
    "climate_stop": {
        "action": "climate_stop",
        "label": "关闭远程空调",
        "category": "climate",
        "risk_level": "low",
        "confirm_warning": "确认关闭远程空调？",
        "params_schema": {},
    },
    "seat_heat": {
        "action": "seat_heat",
        "label": "座椅加热",
        "category": "climate",
        "risk_level": "medium",
        "confirm_warning": "确认调节远程座椅加热？开启加热将消耗车辆电能，请确认座椅上无易燃或热敏物品。",
        "params_schema": {
            "seat": {
                "type": "string",
                "enum": ["driver", "passenger"],
                "default": "driver",
            },
            "level": {
                "type": "integer",
                "min": 0,
                "max": 3,
                "default": 2,
            },
            "duration_min": {
                "type": "integer",
                "min": 5,
                "max": 30,
                "default": 15,
                "unit": "min",
            },
        },
    },
    "steering_heat": {
        "action": "steering_heat",
        "label": "方向盘加热",
        "category": "climate",
        "risk_level": "medium",
        "confirm_warning": "确认开启/关闭远程方向盘加热？开启加热将消耗车辆电能。",
        "params_schema": {
            "enable": {
                "type": "boolean",
                "default": True,
            },
            "duration_min": {
                "type": "integer",
                "min": 5,
                "max": 30,
                "default": 15,
                "unit": "min",
            },
        },
    },
    "seat_ventilation": {
        "action": "seat_ventilation",
        "label": "座椅通风",
        "category": "climate",
        "risk_level": "medium",
        "confirm_warning": "确认调节远程座椅通风？开启通风将消耗车辆电能（档位选 0 可关闭）。",
        "params_schema": {
            "seat": {
                "type": "string",
                "enum": ["driver", "passenger"],
                "default": "driver",
            },
            "level": {
                "type": "integer",
                "min": 0,
                "max": 3,
                "default": 2,
            },
            "duration_min": {
                "type": "integer",
                "min": 5,
                "max": 30,
                "default": 15,
                "unit": "min",
            },
        },
    },
    "cabin_ventilation": {
        "action": "cabin_ventilation",
        "label": "座舱通风",
        "category": "climate",
        "risk_level": "medium",
        "confirm_warning": "确认开启/关闭远程座舱通风换气？开启将消耗车辆电能。",
        "params_schema": {
            "enable": {
                "type": "boolean",
                "default": True,
            },
            "duration_min": {
                "type": "integer",
                "min": 5,
                "max": 30,
                "default": 15,
                "unit": "min",
            },
        },
    },
    "defrost": {
        "action": "defrost",
        "label": "前风挡除霜",
        "category": "climate",
        "risk_level": "medium",
        "confirm_warning": "确认开启/关闭远程前风挡除霜除雾？开启将消耗动力电池电量。",
        "params_schema": {
            "enable": {
                "type": "boolean",
                "default": True,
            },
            "duration_min": {
                "type": "integer",
                "min": 5,
                "max": 30,
                "default": 15,
                "unit": "min",
            },
        },
    },
    "rapid_warm": {
        "action": "rapid_warm",
        "label": "极速升温",
        "category": "climate",
        "risk_level": "medium",
        "confirm_warning": "确认开启/关闭极速升温？高功率制热将较快消耗动力电池电量，请确保车辆未停放在密闭无通风环境。",
        "params_schema": {
            "enable": {
                "type": "boolean",
                "default": True,
            },
            "duration_min": {
                "type": "integer",
                "min": 5,
                "max": 30,
                "default": 15,
                "unit": "min",
            },
        },
    },
    "rapid_cool": {
        "action": "rapid_cool",
        "label": "极速降温",
        "category": "climate",
        "risk_level": "medium",
        "confirm_warning": "确认开启/关闭极速降温？高功率制冷将较快消耗动力电池电量，请确保车辆未停放在密闭无通风环境。",
        "params_schema": {
            "enable": {
                "type": "boolean",
                "default": True,
            },
            "duration_min": {
                "type": "integer",
                "min": 5,
                "max": 30,
                "default": 15,
                "unit": "min",
            },
        },
    },
    "charge_start": {
        "action": "charge_start",
        "label": "立即开始充电",
        "category": "charge",
        "risk_level": "medium",
        "confirm_warning": "确认发送立即开始充电指令？请确认充电枪已可靠插接且周边充电环境安全。",
        "params_schema": {},
    },
    "charge_stop": {
        "action": "charge_stop",
        "label": "立即停止充电",
        "category": "charge",
        "risk_level": "medium",
        "confirm_warning": "确认发送立即停止充电指令？",
        "params_schema": {},
    },
}


def list_remote_control_actions() -> list[dict[str, Any]]:
    """返回全部远程车控动作的深拷贝元数据列表。"""
    return [copy.deepcopy(meta) for meta in REMOTE_CONTROL_ACTIONS.values()]


_SHANGHAI_TZ = timezone(timedelta(hours=8))

_AUTH_CODES = frozenset(
    {
        "user-not-login",
        "user-login-invalid-expired",
        "401",
        "10001",
        "10002",
        "40001",
        "token_invalid",
        "token_expired",
        "unauthorized",
        "auth_invalid",
        "invalid_token",
        "not_login",
        "session_expired",
        "kick_out",
        "relogin",
    }
)

_AUTH_KEYWORDS = (
    "user-not-login",
    "user-login-invalid-expired",
    "未登录",
    "登录状态失效",
    "登录失效",
    "重新登录",
    "token无效",
    "token失效",
    "token过期",
    "unauthorized",
    "token expired",
    "invalid token",
    "not login",
)

_MASK_MODE_STRIP_KEYS = frozenset(
    {
        "vin",
        "plateno",
        "plate_no",
        "iccid",
        "imsi",
        "msisdn",
        "tboxid",
        "tbox_id",
        "mobile",
        "phone",
        "email",
        "realname",
        "real_name",
        "idcode",
        "id_code",
        "idno",
        "loginip",
        "login_ip",
        "ownerinfo",
        "owner_info",
        "agentinfo",
        "agent_info",
        "latitude",
        "longitude",
        "lat",
        "lng",
        "lon",
        "altitude",
        "direction",
    }
)


# ---------------------------------------------------------------- 纯 Python AES-128-CBC 兜底 ----
_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(val: int) -> int:
    return ((val << 1) ^ 0x1B) & 0xFF if (val & 0x80) else (val << 1)


def _aes128_expand_key(key: bytes) -> list[list[int]]:
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[(j + 1) % 4]] for j in range(4)]
            temp[0] ^= _AES_RCON[i // 4]
        prev = words[i - 4]
        words.append([prev[j] ^ temp[j] for j in range(4)])
    return [words[4 * r] + words[4 * r + 1] + words[4 * r + 2] + words[4 * r + 3] for r in range(11)]


def _aes128_encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    state = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 11):
        # SubBytes
        state = [_AES_SBOX[b] for b in state]
        # ShiftRows (column-major)
        state = [
            state[0], state[5], state[10], state[15],
            state[4], state[9], state[14], state[3],
            state[8], state[13], state[2], state[7],
            state[12], state[1], state[6], state[11],
        ]
        # MixColumns (skip on final round)
        if rnd < 10:
            mixed = [0] * 16
            for c in range(4):
                off = c * 4
                a0, a1, a2, a3 = state[off : off + 4]
                t = a0 ^ a1 ^ a2 ^ a3
                mixed[off] = a0 ^ t ^ _xtime(a0 ^ a1)
                mixed[off + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                mixed[off + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                mixed[off + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            state = mixed
        rk = round_keys[rnd]
        state = [state[i] ^ rk[i] for i in range(16)]
    return bytes(state)


def _aes128_cbc_encrypt_pure_python(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    round_keys = _aes128_expand_key(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(padded), 16):
        block = bytes(padded[off + i] ^ prev[i] for i in range(16))
        enc = _aes128_encrypt_block(block, round_keys)
        out.extend(enc)
        prev = enc
    return bytes(out)


def encrypt_vehicle_identifier(
    vin: str,
    *,
    aes_key: str | None = None,
    aes_iv: str | None = None,
) -> str:
    """将 VIN 明文加密为 `X-VEHICLE-IDENTIFIER`（Base64(AES-128-CBC-PKCS7)）。"""
    cleaned_vin = str(vin or "").strip()
    if not cleaned_vin:
        raise ValueError("VIN 不能为空")
    key_bytes = (aes_key or env_value("GEELY_VEH_AES_KEY") or DEFAULT_VEH_AES_KEY).encode("utf-8")
    iv_bytes = (aes_iv or env_value("GEELY_VEH_AES_IV") or DEFAULT_VEH_AES_IV).encode("utf-8")
    if len(key_bytes) != 16 or len(iv_bytes) != 16:
        raise ValueError(f"VIN 加密 key/iv 必须各为 16 字节（当前 {len(key_bytes)}/{len(iv_bytes)}）")
    raw = cleaned_vin.encode("utf-8")
    try:
        from cryptography.hazmat.primitives import padding as crypto_padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        padder = crypto_padding.PKCS7(128).padder()
        padded = padder.update(raw) + padder.finalize()
        encryptor = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes)).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
    except ImportError:
        ciphertext = _aes128_cbc_encrypt_pure_python(raw, key_bytes, iv_bytes)
    return base64.b64encode(ciphertext).decode("ascii")


def mask_vin(vin: Any) -> str:
    """脱敏 VIN：仅保留前 4 后 4（如 `L6T7****1234`），短串全掩码。"""
    s = str(vin or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}{'*' * max(4, len(s) - 8)}{s[-4:]}"


def mask_plate(plate: Any) -> str:
    """脱敏车牌号：保留前 2 后 1（如 `浙A****8`）。"""
    s = str(plate or "").strip()
    if not s:
        return ""
    if len(s) <= 3:
        return s[0] + "*" * (len(s) - 1)
    return f"{s[:2]}{'*' * max(3, len(s) - 3)}{s[-1]}"


def _safe_str(val: Any) -> str:
    if val is None or isinstance(val, bool):
        return ""
    return str(val).strip()


def _safe_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if num != num or num in (float("inf"), float("-inf")):
        return None
    return round(num, 2)


def _safe_coord(val: Any) -> float | None:
    """解析高精度 GPS 经纬度坐标（不截断小数位）。"""
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if num != num or num in (float("inf"), float("-inf")):
        return None
    return num


def _normalize_gric_lat_lng(lat_raw: Any, lng_raw: Any) -> tuple[float | None, float | None]:
    """将 GRIC 坐标统一归一化为十进制度；兼容毫角秒（÷ 3,600,000）。"""
    lat = _safe_coord(lat_raw)
    lng = _safe_coord(lng_raw)
    if lat is None or lng is None:
        return None, None
    if -90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0:
        if lat == 0.0 and lng == 0.0:
            return None, None
        return lat, lng
    if max(abs(lat), abs(lng)) >= 10000.0:
        lat_deg = lat / 3600000.0
        lng_deg = lng / 3600000.0
        if -90.0 <= lat_deg <= 90.0 and -180.0 <= lng_deg <= 180.0:
            if lat_deg == 0.0 and lng_deg == 0.0:
                return None, None
            return round(lat_deg, 6), round(lng_deg, 6)
    return None, None


def _normalize_trackpoint_item(item: Any) -> Any:
    """浅拷贝轨迹点并按需将毫角秒经纬度转换为十进制度（保留原键名）。"""
    if not isinstance(item, Mapping):
        return item
    lat_key = "latitude" if "latitude" in item else ("lat" if "lat" in item else None)
    lng_key = (
        "longitude"
        if "longitude" in item
        else ("lng" if "lng" in item else ("lon" if "lon" in item else None))
    )
    if not lat_key or not lng_key:
        return dict(item)
    raw_lat = _safe_coord(item.get(lat_key))
    raw_lng = _safe_coord(item.get(lng_key))
    if raw_lat is None or raw_lng is None:
        return dict(item)
    if -90.0 <= raw_lat <= 90.0 and -180.0 <= raw_lng <= 180.0:
        return dict(item)
    norm_lat, norm_lng = _normalize_gric_lat_lng(raw_lat, raw_lng)
    out = dict(item)
    if norm_lat is not None and norm_lng is not None:
        out[lat_key] = norm_lat
        out[lng_key] = norm_lng
    return out


def _normalize_trackpoint_list(items: Any) -> list[Any]:
    if not isinstance(items, list):
        return []
    return [_normalize_trackpoint_item(item) for item in items]


def _normalize_trip_item(trip: Any) -> Any:
    """浅拷贝行程记录，归一化内联轨迹点及起止毫角秒坐标。"""
    if not isinstance(trip, Mapping):
        return trip
    out = dict(trip)
    for list_key in ("trackPoints", "trackpoints"):
        if isinstance(out.get(list_key), list):
            out[list_key] = _normalize_trackpoint_list(out[list_key])
    for lat_keys, lng_keys in (
        (("startLatitude", "startLat", "start_lat"), ("startLongitude", "startLng", "start_lng")),
        (("endLatitude", "endLat", "end_lat"), ("endLongitude", "endLng", "end_lng")),
    ):
        lk = next((k for k in lat_keys if k in out and out.get(k) not in (None, "")), None)
        gk = next((k for k in lng_keys if k in out and out.get(k) not in (None, "")), None)
        if lk and gk:
            raw_lat = _safe_coord(out.get(lk))
            raw_lng = _safe_coord(out.get(gk))
            if raw_lat is not None and raw_lng is not None and not (
                -90.0 <= raw_lat <= 90.0 and -180.0 <= raw_lng <= 180.0
            ):
                norm_lat, norm_lng = _normalize_gric_lat_lng(raw_lat, raw_lng)
                if norm_lat is not None and norm_lng is not None:
                    out[lk] = norm_lat
                    out[gk] = norm_lng
    return out


def _safe_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return None


def _safe_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if val is None or val == "":
        return None
    text = str(val).strip().lower()
    if text in ("1", "true", "yes", "on", "open", "locked"):
        return True
    if text in ("0", "false", "no", "off", "closed", "unlocked"):
        return False
    return None


def _parse_lock_state(val: Any) -> bool | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return val
    ls = str(val).strip().lower()
    if ls in ("1", "2", "locked", "true"):
        return True
    if ls in ("0", "unlocked", "false"):
        return False
    return None


def _first_present(mapping: Mapping[str, Any] | None, *keys: str) -> Any:
    if not isinstance(mapping, Mapping):
        return None
    for k in keys:
        if k in mapping and mapping[k] is not None and mapping[k] != "":
            return mapping[k]
    return None


def _first_not_none(*values: Any) -> Any:
    for v in values:
        if v is not None:
            return v
    return None


def _extract_code_and_msg(payload: Any) -> tuple[str, str]:
    if not isinstance(payload, Mapping):
        return "", ""
    code = str(payload.get("code") if payload.get("code") is not None else "").strip()
    msg = str(payload.get("message") or payload.get("msg") or "").strip()
    return code, msg


def _scrub_extended_pii(data: Any) -> Any:
    """在 `mask_personal_data=True` 时递归剥离扩展接口响应中的个人敏感字段。"""
    if isinstance(data, Mapping):
        out: dict[Any, Any] = {}
        for k, v in data.items():
            if isinstance(k, str) and k.replace("-", "").lower() in _MASK_MODE_STRIP_KEYS:
                continue
            out[k] = _scrub_extended_pii(v)
        return out
    if isinstance(data, list):
        return [_scrub_extended_pii(item) for item in data]
    return data


def _redact_pin(text: str, pin_code: str = "") -> str:
    redacted = redact_text(text)
    cleaned_pin = str(pin_code or "").strip()
    if cleaned_pin and cleaned_pin in redacted:
        redacted = redacted.replace(cleaned_pin, "***")
    return redacted


def is_api_ok(payload: Any) -> bool:
    """兼容领克主网关与 GRIC 网关成功响应判定。"""
    if not isinstance(payload, Mapping):
        return False
    code = payload.get("code")
    if isinstance(code, str) and code.strip().lower() in ("success", "ok", "0", "200", "000000"):
        return True
    if isinstance(code, (int, float)) and not isinstance(code, bool) and int(code) in (0, 200):
        return True
    if payload.get("success") is True and code in (None, "", "0", 0, "success"):
        return True
    return False


def _is_method_not_supported(status_code: int, payload: Any) -> bool:
    """识别网关 HTTP 405 或 GRIC 包装为 HTTP 200/500 JSON 的方法不匹配响应。"""
    if status_code == 405:
        return True
    if not isinstance(payload, Mapping) or is_api_ok(payload):
        return False
    code, msg = _extract_code_and_msg(payload)
    combined = f"{code} {msg}".lower()
    return "method not supported" in combined or "method not allowed" in combined


def is_vehicle_auth_error(payload: Any, *, http_status: int | None = None) -> bool:
    """识别领克/GRIC 鉴权失效或顶下线响应。"""
    if http_status == 401:
        return True
    code, msg = _extract_code_and_msg(payload)
    if code.lower() in _AUTH_CODES:
        return True
    combined = f"{code} {msg}".lower()
    return any(kw in combined for kw in _AUTH_KEYWORDS)


def build_gric_signature(
    method: str,
    path: str,
    headers: Mapping[str, str],
    *,
    body: str = "",
    query: str = "",
    secret: str,
) -> str:
    """计算吉利 GRIC 网关 `X-SIGNATURE v2.1`（HMAC-SHA256 + Base64）。"""
    if not secret:
        raise ValueError("GRIC_SECRET 不能为空")
    register_secret_value(secret)
    lowered = {str(k).lower(): str(v) for k, v in headers.items() if v is not None}
    lines: list[str] = []
    for name in ("accept-language", "authorization"):
        if lowered.get(name):
            lines.append(f"{name}:{lowered[name]}")
    for k in sorted(k for k in lowered if k.startswith("x-") and k != "x-signature" and lowered[k]):
        lines.append(f"{k}:{lowered[k]}")
    if body:
        lines.append(base64.b64encode(hashlib.md5(body.encode("utf-8")).digest()).decode("ascii"))
    if query:
        canonical_query = (
            "&".join(sorted(part for part in query.split("&") if part))
            if "&" in query
            else query
        )
        lines.append(canonical_query)
    lines.append(method.upper())
    lines.append(path)
    sts = "\n".join(lines)
    digest = hmac.new(secret.encode("utf-8"), sts.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def decode_jwt_exp(jwt_token: str) -> int:
    """解码 JWT payload 中的 Unix `exp` 秒级时间戳，失败返回 0。"""
    raw = str(jwt_token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    if len(parts) < 2:
        return 0
    try:
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
        exp = int(payload.get("exp") or 0)
        return exp if exp > 0 else 0
    except Exception:
        return 0


def _normalize_gric_device_id(device_id: str) -> str:
    """确保 GRIC `X-DEVICE-ID` 长度满足网关下限（>= 18 字符，避免 `00A02` 校验失败）。"""
    cleaned = str(device_id or "").strip()
    if len(cleaned) >= 18:
        return cleaned
    if cleaned:
        return hashlib.sha256(f"lynkco-gric-device:{cleaned}".encode("utf-8")).hexdigest()[:32]
    return "00000000000000000000000000000000"


def _build_gric_headers(
    *,
    authorization: str = "",
    device_id: str = "",
    vehicle_identifier: str = "",
    vehicle_series: str = "",
    vehicle_brand: str = "LYNKCO",
    tsp_platform: str = "2",
    tenant_id: str = "LYNKCO",
    sales_platform: str = "LYNKCO",
    accept_language: str = "zh_CN",
    app_id: str = GRIC_DEFAULT_APP_ID,
    app_version: str = GRIC_DEFAULT_APP_VERSION,
    ts_ms: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    headers = {
        "accept-language": accept_language,
        "authorization": authorization,
        "x-api-signature-nonce": nonce or str(uuid.uuid4()),
        "x-api-signature-version": "2.1",
        "x-app-id": app_id,
        "x-app-version": app_version,
        "x-device-brand": "Apple",
        "x-device-id": _normalize_gric_device_id(device_id),
        "x-device-model": "iPhone15,3",
        "x-device-os-version": "18.0",
        "x-platform": "iOS",
        "x-sales-platform": str(sales_platform or "LYNKCO").strip() or "LYNKCO",
        "x-tenant-id": str(tenant_id or "LYNKCO").strip() or "LYNKCO",
        "x-timestamp": str(int(ts_ms if ts_ms is not None else time.time() * 1000)),
        "x-tsp-platform": str(tsp_platform or "2").strip() or "2",
        "x-vehicle-brand": vehicle_brand,
        "x-vehicle-identifier": vehicle_identifier,
        "x-vehicle-series": vehicle_series,
    }
    return {k: v for k, v in headers.items() if v}


class LynkCoProfileVehicleClient:
    """使用现有领克 Token 与 nativeAppKey/nativeAppSecret 直连的只读资料/车辆档案客户端。"""

    def __init__(
        self,
        token: str,
        *,
        session: requests.Session | None = None,
        device_id: str | None = None,
        secrets: Mapping[str, str] | None = None,
    ) -> None:
        if not token:
            raise ValueError("token 不能为空")
        self.token = token if token.lower().startswith("bearer") else f"bearer{token}"
        register_secret_value(self.token)
        self.device_id = (device_id or "").strip() or None
        self.secrets = dict(secrets) if secrets is not None else None
        if self.secrets is not None:
            _resolve_secret_pair(self.secrets)
        self.session = session if session is not None else requests.Session()

    def _request_signed_raw(
        self,
        method: str,
        base_url: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
        allow_405_non_json: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        app_key, app_secret = _resolve_secret_pair(self.secrets)
        url = base_url + path
        body_bytes = (
            json.dumps(json_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if json_body is not None
            else None
        )

        def _make_headers() -> dict[str, str]:
            hdrs = build_ios_signature(
                method,
                path,
                token=self.token,
                query=params,
                body=body_bytes,
                accept="application/json",
                content_type="application/json; charset=UTF-8",
                app_key=app_key,
                app_secret=app_secret,
            )
            hdrs.update(
                _build_client_native_headers(
                    device_id=self.device_id,
                    secrets=self.secrets,
                    token=self.token,
                )
            )
            if extra_headers:
                hdrs.update(extra_headers)
            return hdrs

        req_kwargs: dict[str, Any] = {"params": params}
        if body_bytes is not None:
            req_kwargs["data"] = body_bytes
        resp = request_with_retry(
            self.session,
            method,
            url,
            build_headers=_make_headers,
            **req_kwargs,
        )
        try:
            payload = resp.json()
        except ValueError:
            if allow_405_non_json and resp.status_code == 405:
                return 405, {"code": "405", "message": "Method Not Allowed"}
            snippet = redact_text(resp.text[:200])
            raise RuntimeError(
                f"[{method} {path}] 接口未返回有效 JSON（HTTP {resp.status_code}）: {snippet!r}"
            )
        return resp.status_code, (payload if isinstance(payload, dict) else {"data": payload})

    def _get_signed(
        self,
        base_url: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        _, payload = self._request_signed_raw(
            "GET",
            base_url,
            path,
            params=params,
            extra_headers=extra_headers,
        )
        return payload

    def _read_signed_flexible(
        self,
        base_url: str,
        path: str,
        *,
        preferred_method: str = "GET",
        params: dict[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        method = preferred_method.upper()
        status_code, payload = self._request_signed_raw(
            method,
            base_url,
            path,
            params=(params if method == "GET" else None),
            json_body=(json_body if method == "POST" else None),
            allow_405_non_json=True,
        )
        if _is_method_not_supported(status_code, payload):
            alt_method = "POST" if method == "GET" else "GET"
            _, payload = self._request_signed_raw(
                alt_method,
                base_url,
                path,
                params=(params if alt_method == "GET" else None),
                json_body=((json_body if json_body is not None else (params or {})) if alt_method == "POST" else None),
            )
        return payload

    def get_hcharger_records(self, *, page_num: int = 1, page_size: int = 20) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        paging = {"pageNum": pn, "pageSize": ps, "current": pn, "size": ps}
        return self._read_signed_flexible(
            BASE_URL,
            EP_HCHARGER_MY_RECORDS,
            preferred_method="POST",
            params=paging,
            json_body=paging,
        )

    def get_user_info(self) -> dict[str, Any]:
        return self._get_signed(NATIVE_BASE_URL, EP_USER_INFO)

    def get_member_info(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_MEMBER_INFO)

    def get_energy_expire(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_ENERGY_EXPIRE)

    def get_account_counts(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_ALL_COUNT)

    def check_car_owner(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_CHECK_CAR_OWNER)

    def get_aftersale_vehicle_files(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_AFTERSALE_VEHICLE_FILE)

    def get_vehicle_file(self, vin: str, *, register_vin_secret: bool = False) -> dict[str, Any]:
        cleaned = str(vin or "").strip()
        if not cleaned:
            raise ValueError("vin 不能为空")
        if register_vin_secret:
            register_secret_value(cleaned)
        return self._get_signed(BASE_URL, EP_VEHICLE_FILE, params={"vin": cleaned})

    def get_sim_cert_records(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_SIM_CERT_RECORD)

    # ---- Section A.13 扩展直连只读接口 ----
    def get_sim_cert_record_detail(self, vin: str = "") -> dict[str, Any]:
        cleaned = str(vin or "").strip()
        params = {"vin": cleaned} if cleaned else None
        return self._read_signed_flexible(BASE_URL, EP_SIM_CERT_RECORD_DETAIL, params=params)

    def get_mall_messages(self, *, page_num: int = 1, page_size: int = 20) -> dict[str, Any]:
        paging = {"pageNum": int(page_num), "pageSize": int(page_size)}
        return self._read_signed_flexible(
            BASE_URL,
            EP_MALL_MESSAGE_PAGING,
            preferred_method="GET",
            params=paging,
            json_body=paging,
        )

    def get_mall_message_unread_count(self) -> dict[str, Any]:
        return self._read_signed_flexible(BASE_URL, EP_MALL_MESSAGE_UNREAD_COUNT)

    def get_member_birthday_reminder(self) -> dict[str, Any]:
        return self._read_signed_flexible(BASE_URL, EP_MEMBER_BIRTHDAY_REMINDER)

    def get_order_dealer_list(self, *, page_num: int = 1, page_size: int = 20) -> dict[str, Any]:
        paging = {"pageNum": int(page_num), "pageSize": int(page_size)}
        return self._read_signed_flexible(
            BASE_URL,
            EP_ORDER_DEALER_LIST,
            preferred_method="GET",
            params=paging,
            json_body=paging,
        )

    def get_oauth2_access_code(self, *, lynkco_appsecret: str = "") -> str:
        extra: dict[str, str] = {}
        cleaned_sec = str(lynkco_appsecret or "").strip()
        if cleaned_sec:
            register_secret_value(cleaned_sec)
            extra["appsecret"] = cleaned_sec
        payload = self._get_signed(
            NATIVE_BASE_URL,
            EP_OAUTH2_ACCESS_CODE,
            params={"scope": "openid", "state": "vehiclenet"},
            extra_headers=extra or None,
        )
        if is_vehicle_auth_error(payload):
            raise PermissionError("access-code 获取失败：领克登录态已失效")
        data = payload.get("data")
        code = str((data or {}).get("accessCode") or "").strip() if isinstance(data, Mapping) else ""
        if not is_api_ok(payload) or not code:
            err_code, err_msg = _extract_code_and_msg(payload)
            raise RuntimeError(f"access-code 获取失败：{redact_text(err_msg or err_code or '响应缺少 accessCode')}")
        register_secret_value(code)
        return code


class GricTelematicsClient:
    """吉利 GRIC 车联只读与远程车控客户端（`X-SIGNATURE v2.1`）。"""

    def __init__(
        self,
        *,
        authorization: str,
        gric_secret: str,
        device_id: str = "",
        vehicle_identifier: str = "",
        vehicle_series: str = "",
        vehicle_brand: str = "LYNKCO",
        base_url: str = GRIC_BASE_URL,
        tsp_platform: str = "2",
        tenant_id: str = "LYNKCO",
        sales_platform: str = "LYNKCO",
        session: requests.Session | None = None,
    ) -> None:
        if not authorization:
            raise ValueError("GRIC JWT 不能为空")
        if not gric_secret:
            raise ValueError("GRIC_SECRET 不能为空")
        register_secret_value(authorization)
        register_secret_value(gric_secret)
        if vehicle_identifier:
            register_secret_value(vehicle_identifier)
        self.authorization = authorization
        self.gric_secret = gric_secret
        self.device_id = str(device_id or "").strip()
        self.vehicle_identifier = str(vehicle_identifier or "").strip()
        self.vehicle_series = str(vehicle_series or "").strip()
        self.vehicle_brand = str(vehicle_brand or "LYNKCO").strip() or "LYNKCO"
        self.base_url = _resolve_safe_tsp_host(base_url)
        self.tsp_platform = str(tsp_platform or "2").strip() or "2"
        self.tenant_id = str(tenant_id or "LYNKCO").strip() or "LYNKCO"
        self.sales_platform = str(sales_platform or "LYNKCO").strip() or "LYNKCO"
        self.session = session if session is not None else requests.Session()

    @staticmethod
    def exchange_jwt(
        access_code: str,
        *,
        gric_secret: str,
        device_id: str = "",
        session: requests.Session | None = None,
    ) -> tuple[str, int]:
        """用领克 `accessCode` 换取约 7 天有效的 GRIC JWT（返回 `(jwt, exp_ts)`）。"""
        if not access_code:
            raise ValueError("access_code 不能为空")
        if not gric_secret:
            raise ValueError("gric_secret 不能为空")
        register_secret_value(access_code)
        register_secret_value(gric_secret)
        body = json.dumps({"authCode": access_code, "identityType": "1"}, separators=(",", ":"))
        headers = _build_gric_headers(device_id=device_id)
        headers["x-signature"] = build_gric_signature(
            "POST",
            EP_GRIC_GET_TOKEN,
            headers,
            body=body,
            secret=gric_secret,
        )
        headers["accept"] = "application/json"
        headers["content-type"] = "application/json"
        sess = session if session is not None else requests.Session()
        resp = sess.post(
            GRIC_API_BASE_URL + EP_GRIC_GET_TOKEN,
            headers=headers,
            data=body.encode("utf-8"),
            timeout=get_timeout(),
        )
        try:
            payload = resp.json()
        except ValueError:
            raise RuntimeError(f"GRIC get/token 未返回有效 JSON（HTTP {resp.status_code}）")
        if resp.status_code == 401 or is_vehicle_auth_error(payload, http_status=resp.status_code):
            raise PermissionError("GRIC get/token 鉴权失败")
        if resp.status_code != 200 or not is_api_ok(payload):
            err_code, err_msg = _extract_code_and_msg(payload)
            raise RuntimeError(
                f"GRIC get/token 换票失败（HTTP {resp.status_code}）: "
                f"{redact_text(err_msg or err_code or '未知错误')}"
            )
        data = payload.get("data")
        jwt_tok = ""
        if isinstance(data, Mapping):
            jwt_tok = str(
                data.get("token") or data.get("accessToken") or data.get("access_token") or ""
            ).strip()
        if not jwt_tok:
            raise RuntimeError("GRIC get/token 响应中缺少 JWT 字段（请核对 tenantId=LYNKCO 与 gricSecret）")
        register_secret_value(jwt_tok)
        return jwt_tok, decode_jwt_exp(jwt_tok)

    def _request_raw(
        self,
        method: str,
        path: str,
        *,
        base_url: str | None = None,
        query: str = "",
        body: str = "",
        allow_405_non_json: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        target_base = (base_url or self.base_url or GRIC_BASE_URL).rstrip("/")
        url = target_base + path + (f"?{query}" if query else "")

        def _make_headers() -> dict[str, str]:
            hdrs = _build_gric_headers(
                authorization=self.authorization,
                device_id=self.device_id,
                vehicle_identifier=self.vehicle_identifier,
                vehicle_series=self.vehicle_series,
                vehicle_brand=self.vehicle_brand,
                tsp_platform=self.tsp_platform,
                tenant_id=self.tenant_id,
                sales_platform=self.sales_platform,
            )
            hdrs["x-signature"] = build_gric_signature(
                method,
                path,
                hdrs,
                body=body,
                query=query,
                secret=self.gric_secret,
            )
            hdrs["accept"] = "application/json"
            if body:
                hdrs["content-type"] = "application/json"
            return hdrs

        resp = request_with_retry(
            self.session,
            method,
            url,
            build_headers=_make_headers,
            data=(body.encode("utf-8") if body else None),
        )
        try:
            payload = resp.json()
        except ValueError:
            if allow_405_non_json and resp.status_code == 405:
                return 405, {"code": "405", "message": "Method Not Allowed"}
            raise RuntimeError(f"[GRIC {method} {path}] 未返回有效 JSON（HTTP {resp.status_code}）")
        if resp.status_code == 401 or is_vehicle_auth_error(payload, http_status=resp.status_code):
            raise PermissionError(f"GRIC 鉴权失效（HTTP {resp.status_code}）")
        return resp.status_code, (payload if isinstance(payload, dict) else {"data": payload})

    def _request(
        self,
        method: str,
        path: str,
        *,
        base_url: str | None = None,
        query: str = "",
        body: str = "",
    ) -> dict[str, Any]:
        _, payload = self._request_raw(
            method,
            path,
            base_url=base_url,
            query=query,
            body=body,
        )
        return payload

    def request_read_flexible(
        self,
        path: str,
        *,
        preferred_method: str = "GET",
        base_url: str | None = None,
        query: str = "",
        body: str = "",
        fallback_query: str = "",
        fallback_body: str = "{}",
    ) -> dict[str, Any]:
        """弹性只读请求助手：首选方法遇到 HTTP 405 时自动在 GET/POST 间切换重试。"""
        method = preferred_method.upper()
        status_code, payload = self._request_raw(
            method,
            path,
            base_url=base_url,
            query=query,
            body=body,
            allow_405_non_json=True,
        )
        if _is_method_not_supported(status_code, payload):
            if method == "GET":
                _, payload = self._request_raw(
                    "POST",
                    path,
                    base_url=base_url,
                    query=fallback_query,
                    body=fallback_body,
                )
            else:
                _, payload = self._request_raw(
                    "GET",
                    path,
                    base_url=base_url,
                    query=fallback_query or query,
                    body="",
                )
        return payload

    def _read_with_fallback(
        self,
        primary_fn: Callable[[], dict[str, Any]],
        fallback_fn: Callable[[], dict[str, Any]],
    ) -> dict[str, Any]:
        try:
            primary_resp = primary_fn()
            if is_api_ok(primary_resp):
                return primary_resp
        except PermissionError:
            raise
        except (RuntimeError, requests.RequestException):
            pass
        return fallback_fn()

    # ---- 核心接口 ----
    def get_favorite_vehicles(self) -> dict[str, Any]:
        return self._request("GET", EP_GRIC_FAVORITE_VEHICLES, base_url=GRIC_API_BASE_URL)

    def get_vehicle_detail(self) -> dict[str, Any]:
        return self._request("GET", EP_GRIC_VEHICLE_DETAIL, query="os=1")

    def get_vehicle_status_latest(self) -> dict[str, Any]:
        return self._request("GET", EP_GRIC_VEHICLE_STATUS_LATEST)

    def get_car_message_count(self) -> dict[str, Any]:
        """优先查询 v2.0 车端未读消息数，非成功或异常时无缝回退 v1.0。"""
        return self._read_with_fallback(
            lambda: self.request_read_flexible(EP_GRIC_MESSAGE_COUNT_V2),
            lambda: self.request_read_flexible(EP_GRIC_MESSAGE_COUNT),
        )

    def heartbeat(self) -> dict[str, Any]:
        body = json.dumps(
            {"deviceType": 1, "enableWakeUp": False, "hbType": 3, "ts": int(time.time() * 1000)},
            separators=(",", ":"),
        )
        return self._request("POST", EP_GRIC_HEARTBEAT, body=body)

    # ---- Section A.2 – A.3 状态扩展与能力权限 ----
    def get_power_mode(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_POWER_MODE)

    def get_widget_status(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_WIDGET_STATUS)

    def get_capabilities(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_CAPABILITY_AVAILABLE)

    def get_permissions(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_PERMISSIONS)

    # ---- Section A.4 行车日志与驾驶排行 ----
    def get_journal_log_on_off(self) -> dict[str, Any]:
        return self.request_read_flexible(
            EP_GRIC_JOURNAL_LOG_ON_OFF,
            preferred_method="POST",
            body="{}",
            fallback_query="",
        )

    def get_driving_trips(
        self,
        *,
        page_num: int = 1,
        page_size: int = 20,
        now_ts: float | None = None,
        days: int = 90,
    ) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        end_ms = int((now_ts if now_ts is not None else time.time()) * 1000)
        start_ms = end_ms - max(1, int(days)) * 86400 * 1000
        body = json.dumps(
            {
                "current": pn,
                "pageSize": ps,
                "startTime": start_ms,
                "endTime": end_ms,
                "lastId": -1,
            },
            separators=(",", ":"),
        )
        return self.request_read_flexible(
            EP_GRIC_TRIP_LIST,
            preferred_method="POST",
            body=body,
            fallback_query=f"current={pn}&endTime={end_ms}&lastId=-1&pageSize={ps}&startTime={start_ms}",
        )

    def get_trip_trackpoints(
        self,
        trip_id: str,
        *,
        trip_report_time: str | int | None = None,
    ) -> dict[str, Any]:
        cleaned = str(trip_id or "").strip()
        if not cleaned:
            raise ValueError("trip_id 不能为空")
        rt = str(trip_report_time or "").strip()
        if rt:
            query = f"tripId={quote(cleaned, safe='')}&tripReportTime={quote(rt, safe='')}"
            fb_body = json.dumps({"tripId": cleaned, "tripReportTime": rt}, separators=(",", ":"))
        else:
            query = f"tripId={quote(cleaned, safe='')}"
            fb_body = json.dumps({"tripId": cleaned}, separators=(",", ":"))
        return self.request_read_flexible(
            EP_GRIC_TRACKPOINT_LIST,
            preferred_method="GET",
            query=query,
            fallback_body=fb_body,
        )

    def get_rank_mileage(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_RANK_MILEAGE)

    def get_rank_fuel_consumption(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_RANK_FUEL)

    def get_rank_electricity_consumption(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_RANK_ELECTRICITY)

    # ---- Section A.5 充放电管理 ----
    def get_charging_records(
        self,
        *,
        page_num: int = 1,
        page_size: int = 20,
        now_ts: float | None = None,
        base_url: str | None = None,
    ) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        end_ms = int((now_ts if now_ts is not None else time.time()) * 1000)
        start_ms = end_ms - 180 * 86400 * 1000
        body = json.dumps(
            {
                "startTimeStart": start_ms,
                "startTimeEnd": end_ms,
                "current": pn,
                "size": ps,
                "pageNum": pn,
                "pageSize": ps,
            },
            separators=(",", ":"),
        )
        return self.request_read_flexible(
            EP_GRIC_CHARGE_RECORD_QUERY,
            preferred_method="POST",
            base_url=base_url,
            body=body,
            fallback_query=f"current={pn}&size={ps}&pageNum={pn}&pageSize={ps}",
        )

    def get_latest_soc(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_CHARGE_LATEST_SOC)

    def get_latest_discharge_soc(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_CHARGE_LATEST_DISCHARGE_SOC)

    def get_charging_plan_new(self, *, biz_type: int = 1) -> dict[str, Any]:
        bt = int(biz_type)
        return self.request_read_flexible(
            EP_GRIC_CHARGE_PLAN_NEW,
            preferred_method="GET",
            query=f"bizType={bt}",
            fallback_body=json.dumps({"bizType": bt}, separators=(",", ":")),
        )

    def get_once_charging_plan(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_CHARGE_ONCE_PLAN)

    def get_booking_charge(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_CHARGE_BOOKING)

    def get_travel_plan(self) -> dict[str, Any]:
        return self._read_with_fallback(
            lambda: self.request_read_flexible(EP_GRIC_CHARGE_TRAVEL_PLAN_V2),
            lambda: self.request_read_flexible(EP_GRIC_CHARGE_TRAVEL_PLAN_NEW),
        )

    def set_travel_plan(self, body_dict: Mapping[str, Any], *, use_v1: bool = True) -> dict[str, Any]:
        """写入原车预约出行计划（v1=`SetTravelPlanRequest`，v2=`ZAO` `BookingTravelSetting`）。"""
        endpoint = EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V1 if use_v1 else EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V2
        body = json.dumps(dict(body_dict), ensure_ascii=False, separators=(",", ":"))
        status_code, payload = self._request_raw("POST", endpoint, body=body, allow_405_non_json=True)
        out = dict(payload) if isinstance(payload, Mapping) else {"data": payload}
        out["_http_status"] = int(status_code or 0)
        return out

    def get_booking_vtm(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_CHARGE_BOOKING_VTM)

    # ---- Section A.6 车机流量 ----
    def get_vehicle_flow(self) -> dict[str, Any]:
        return self._read_with_fallback(
            lambda: self.request_read_flexible(EP_GRIC_FLOW_QUERY),
            lambda: self.request_read_flexible(EP_GRIC_FLOW_QUERY_FALLBACK),
        )

    # ---- Section A.7 OTA ----
    def get_ota_version(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_OTA_VERSION)

    def get_ota_check_app(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_OTA_CHECK_APP)

    def get_ota_setting(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_OTA_SETTING)

    # ---- Section A.8 车端消息列表 ----
    def get_car_message_list(self, *, page_num: int = 1, page_size: int = 20) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        q = f"pageNum={pn}&pageSize={ps}"
        fb_body = json.dumps({"pageNum": pn, "pageSize": ps}, separators=(",", ":"))
        return self._read_with_fallback(
            lambda: self.request_read_flexible(
                EP_GRIC_CAR_MESSAGE_LIST_V2,
                preferred_method="GET",
                query=q,
                fallback_body=fb_body,
            ),
            lambda: self.request_read_flexible(
                EP_GRIC_CAR_MESSAGE_LIST_INDEX,
                preferred_method="GET",
                query=q,
                fallback_body=fb_body,
            ),
        )

    # ---- Section A.9 哨兵模式与驻车拍照 ----
    def get_parking_photos(self) -> dict[str, Any]:
        return self._read_with_fallback(
            lambda: self.request_read_flexible(EP_GRIC_SENTINEL_PIC_LIST_V2, preferred_method="GET"),
            lambda: self.request_read_flexible(EP_GRIC_SENTINEL_PIC_LIST_V1, preferred_method="GET"),
        )

    def get_sentinel_alarm_events(
        self,
        *,
        vin: str = "",
        page_num: int = 1,
        page_size: int = 20,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        end_ms = int((now_ts if now_ts is not None else time.time()) * 1000)
        start_ms = end_ms - 30 * 86400 * 1000
        cleaned_vin = str(vin or "").strip()
        parts = [f"alarmEndTime={end_ms}", f"alarmStartTime={start_ms}"]
        if cleaned_vin:
            parts.append(f"alarmVin={quote(cleaned_vin, safe='')}")
        parts.extend([f"pageNo={pn}", f"pageSize={ps}"])
        q = "&".join(parts)
        fb_payload: dict[str, Any] = {
            "alarmStartTime": start_ms,
            "alarmEndTime": end_ms,
            "pageNo": pn,
            "pageSize": ps,
        }
        if cleaned_vin:
            fb_payload["alarmVin"] = cleaned_vin
        fb_body = json.dumps(fb_payload, separators=(",", ":"))
        return self._read_with_fallback(
            lambda: self.request_read_flexible(
                EP_GRIC_SENTINEL_ALARM_EVENTS_V2,
                preferred_method="GET",
                query=q,
                fallback_body=fb_body,
            ),
            lambda: self.request_read_flexible(
                EP_GRIC_SENTINEL_ALARM_EVENTS_V1,
                preferred_method="GET",
                query=q,
                fallback_body=fb_body,
            ),
        )

    def get_sentinel_photos(self, *, page_num: int = 1, page_size: int = 20) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        return self.request_read_flexible(
            EP_GRIC_SENTINEL_PHOTOS,
            preferred_method="POST",
            body=json.dumps(
                {
                    "current": pn,
                    "size": ps,
                    "pageNum": pn,
                    "pageSize": ps,
                    "fileType": ["PARKING_PHOTO"],
                },
                separators=(",", ":"),
            ),
            fallback_query=f"current={pn}&pageSize={ps}",
        )

    def get_sentinel_files(
        self,
        *,
        page_num: int = 1,
        page_size: int = 20,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        end_ms = int((now_ts if now_ts is not None else time.time()) * 1000)
        start_ms = end_ms - 30 * 86400 * 1000
        return self.request_read_flexible(
            EP_GRIC_SENTINEL_FILES,
            preferred_method="POST",
            body=json.dumps(
                {
                    "current": pn,
                    "size": ps,
                    "pageNo": pn,
                    "pageNum": pn,
                    "pageSize": ps,
                    "startTime": start_ms,
                    "endTime": end_ms,
                },
                separators=(",", ":"),
            ),
            fallback_query=f"current={pn}&endTime={end_ms}&pageNo={pn}&pageSize={ps}&startTime={start_ms}",
        )

    # ---- Section A.10 电子围栏 ----
    def get_fences(self, *, page_num: int = 1, page_size: int = 20) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        return self.request_read_flexible(
            EP_GRIC_FENCE_PAGE,
            preferred_method="POST",
            body=json.dumps({"current": pn, "size": ps, "pageNum": pn, "pageSize": ps}, separators=(",", ":")),
            fallback_query=f"current={pn}&size={ps}",
        )

    # ---- Section A.11 座舱舒适与空调计划 ----
    def get_climate_schedule_list(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_CLIMATE_SCHEDULES)

    def get_smart_temp(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_SMART_TEMP)

    def get_temperature_pattern(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_TEMP_PATTERN)

    def get_vehicle_fragrance(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_VEHICLE_FRAGRANCE)

    def get_fridge_data(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_FRIDGE_DATA)

    def get_freezer_data(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_FREEZER_DATA)

    def get_oxygen_supply(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_OXYGEN_SUPPLY)

    def get_ai_climate(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_AI_CLIMATE)

    # ---- Section A.12 数字钥匙与车辆共享 ----
    def get_dkbs_key_list(self) -> dict[str, Any]:
        return self.request_read_flexible(
            EP_GRIC_DKBS_KEY_LIST,
            preferred_method="POST",
            body=json.dumps({"deviceId": _normalize_gric_device_id(self.device_id)}, separators=(",", ":")),
            fallback_query="",
        )

    def get_dkbs_ccc_key_list(self) -> dict[str, Any]:
        return self.request_read_flexible(
            EP_GRIC_DKBS_CCC_KEY_LIST,
            preferred_method="POST",
            body=json.dumps({"deviceId": _normalize_gric_device_id(self.device_id)}, separators=(",", ":")),
            fallback_query="",
        )

    def get_dkbs_remaining_slots(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_DKBS_REMAINING_SLOTS)

    def get_bks_key_list(self) -> dict[str, Any]:
        return self.request_read_flexible(EP_GRIC_BKS_KEY_LIST)

    def get_vehicle_share_count(self) -> dict[str, Any]:
        return self.request_read_flexible(
            EP_GRIC_SHARE_COUNT,
            preferred_method="POST",
            body="{}",
            fallback_query="",
        )

    def get_vehicle_share_list(self, *, page_num: int = 1, page_size: int = 20) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        return self.request_read_flexible(
            EP_GRIC_SHARE_LIST,
            preferred_method="GET",
            query=f"current={pn}&size={ps}",
            fallback_body=json.dumps({"current": pn, "size": ps}, separators=(",", ":")),
        )

    def get_vehicle_share_histories(self, *, page_num: int = 1, page_size: int = 20) -> dict[str, Any]:
        pn, ps = max(1, int(page_num)), max(1, int(page_size))
        return self.request_read_flexible(
            EP_GRIC_SHARE_HISTORIES,
            preferred_method="GET",
            query=f"current={pn}&size={ps}",
            fallback_body=json.dumps({"current": pn, "size": ps}, separators=(",", ":")),
        )

    # ---- Section B 远程车控与异步结果轮询 ----
    def send_remote_control(
        self,
        payload: Mapping[str, Any],
        *,
        endpoint: str = EP_GRIC_REMOTE_CONTROL,
    ) -> dict[str, Any]:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        return self._request("POST", endpoint, body=body)

    def query_remote_control_result(self, session_id: str) -> dict[str, Any]:
        cleaned = str(session_id or "").strip()
        if not cleaned:
            raise ValueError("session_id 不能为空")
        return self.request_read_flexible(
            EP_GRIC_REMOTE_CONTROL_QUERY,
            preferred_method="GET",
            query=f"sessionId={quote(cleaned, safe='')}",
            fallback_body=json.dumps({"sessionId": cleaned}, separators=(",", ":")),
        )


def _format_ts(val: Any) -> str:
    if val is None or val == "" or isinstance(val, bool):
        return ""
    num: float | None = None
    if isinstance(val, (int, float)):
        num = float(val)
    elif isinstance(val, str):
        cleaned = val.strip()
        if cleaned.isdigit() and len(cleaned) in (10, 13):
            num = float(cleaned)
        else:
            return cleaned
    if num is not None:
        sec = num / 1000.0 if num > 10_000_000_000 else num
        if sec > 0:
            return datetime.fromtimestamp(sec, tz=_SHANGHAI_TZ).isoformat()
        return ""
    return str(val).strip()


def _first_mapping(mapping: Mapping[str, Any] | None, *keys: str) -> Mapping[str, Any]:
    if not isinstance(mapping, Mapping):
        return {}
    for k in keys:
        val = mapping.get(k)
        if isinstance(val, Mapping):
            return val
    return {}


def _extract_tire(mapping: Mapping[str, Any] | None, prefix: str) -> dict[str, Any]:
    if not isinstance(mapping, Mapping):
        return {
            "pressure_bar": None,
            "pressure_kpa": None,
            "temp_c": None,
            "warning": None,
            "temp_warning": None,
        }
    raw_pressure = _safe_float(
        _first_present(
            mapping,
            f"tyreStatus{prefix}",
            f"tireStatus{prefix}",
            f"tyrePre{prefix}",
            f"tirePressure{prefix}",
        )
    )
    pressure_bar: float | None = raw_pressure
    pressure_kpa: float | None = None
    if raw_pressure is not None and raw_pressure > 20.0:
        pressure_kpa = round(raw_pressure, 1)
        pressure_bar = round(raw_pressure / 100.0, 2)
    temp = _safe_float(
        _first_present(
            mapping,
            f"tyreTemp{prefix}",
            f"tireTemp{prefix}",
            f"tyreTemperature{prefix}",
        )
    )
    warning = _first_present(
        mapping,
        f"tyrePreWarning{prefix}",
        f"tireWarning{prefix}",
        f"tyreStatusWarning{prefix}",
    )
    temp_warning = _first_present(
        mapping,
        f"tyreTempWarning{prefix}",
        f"tireTempWarning{prefix}",
    )
    return {
        "pressure_bar": pressure_bar,
        "pressure_kpa": pressure_kpa,
        "temp_c": temp,
        "warning": _safe_str(warning) if warning is not None else None,
        "temp_warning": _safe_str(temp_warning) if temp_warning is not None else None,
    }


def parse_gric_vehicle_status(
    payload: Mapping[str, Any] | None,
    *,
    strip_gps: bool = False,
) -> dict[str, Any]:
    """
    防御性解析 GRIC `/ms-vehicle-status/api/v2.0/vehicle/status/latest` 响应。
    同时兼容旧版嵌套结构（`gric-hf-api`）与新版扁平结构（`gric-g-api` / `tspPlatform=3`）。
    默认（`strip_gps=False`）保留完整高精度 GPS 经纬度/海拔/方向；传 `strip_gps=True` 时剥离原始坐标。
    """
    root = payload if isinstance(payload, Mapping) else {}
    data = _first_mapping(root, "data") or root
    vs = _first_mapping(data, "vehicleStatus") or data
    basic = _first_mapping(vs, "basicVehicleStatus", "basic")
    add = _first_mapping(vs, "additionalVehicleStatus")
    ev = _first_mapping(add, "electricVehicleStatus") or _first_mapping(vs, "electricVehicleStatus")
    bigdata = _first_mapping(vs, "bigdataVehicleStatus") or _first_mapping(add, "bigdataVehicleStatus")
    running = _first_mapping(vs, "runningStatus") or _first_mapping(add, "runningStatus")
    safety = _first_mapping(add, "drivingSafetyStatus") or _first_mapping(vs, "drivingSafetyStatus")
    climate = _first_mapping(add, "climateStatus") or _first_mapping(vs, "climateStatus")
    maint = (
        _first_mapping(add, "maintenanceStatus", "additionalMaintenanceStatus")
        or _first_mapping(vs, "additionalMaintenanceStatus", "maintenanceStatus")
    )
    pollution = _first_mapping(vs, "pollutionStatus") or _first_mapping(add, "pollutionStatus")
    pos = (
        _first_mapping(vs, "position")
        or _first_mapping(basic, "position")
        or _first_mapping(data, "position")
    )

    # ---- Energy & EV ----
    soc_pct = _safe_float(_first_present(ev, "chargeLevel", "chargeLevelPct", "soc", "batteryLevel", "evBatteryPct"))
    if soc_pct is None:
        soc_pct = _safe_float(_first_present(bigdata, "meterDisplaySoc", "soc"))
    if soc_pct is None:
        soc_pct = _safe_float(_first_present(basic, "chargeLevel", "soc"))
    ev_range_km = _safe_float(
        _first_present(ev, "distanceToEmptyOnBatteryOnly", "evDistanceToEmpty", "evRange")
    )
    if ev_range_km is None:
        ev_range_km = _safe_float(_first_present(bigdata, "distanceToEmptyOnBatteryOnly"))
    if ev_range_km is None:
        ev_range_km = _safe_float(_first_present(basic, "distanceToEmptyOnBatteryOnly"))
    ev_range_100_km = _safe_float(
        _first_not_none(
            _first_present(basic, "distanceToEmptyOnBattery100Soc"),
            _first_present(ev, "distanceToEmptyOnBattery100Soc"),
            _first_present(bigdata, "distanceToEmptyOnBattery100Soc"),
        )
    )
    ev_range_20_km = _safe_float(
        _first_not_none(
            _first_present(basic, "distanceToEmptyOnBattery20Soc"),
            _first_present(ev, "distanceToEmptyOnBattery20Soc"),
            _first_present(bigdata, "distanceToEmptyOnBattery20Soc"),
        )
    )
    fuel_level_pct = _safe_float(_first_present(running, "fuelLevelPct"))
    if fuel_level_pct is None:
        fuel_level_pct = _safe_float(_first_present(basic, "fuelLevelPct", "fuelLevel"))
    if fuel_level_pct is None:
        fuel_level_pct = _safe_float(_first_present(maint, "fuelLevelPct"))
    fuel_level_l = _safe_float(_first_present(running, "fuelLevel"))
    fuel_range_km = _safe_float(
        _first_present(basic, "distanceToEmptyOnFuelOnly", "distanceToEmpty", "fuelRange")
    )
    total_range_km = _safe_float(_first_present(basic, "combinedDistanceToEmpty"))
    if total_range_km is None:
        total_range_km = _safe_float(_first_present(ev, "distanceToEmptyTotal", "totalRange"))
    if total_range_km is None:
        total_range_km = _safe_float(_first_present(basic, "distanceToEmpty", "totalRange"))
    odometer_km = _safe_float(_first_present(maint, "odometer", "mileage", "totalMileage"))
    if odometer_km is None:
        odometer_km = _safe_float(_first_present(basic, "odometer", "mileage"))
    ev_odometer_km = _safe_float(_first_present(ev, "odometerOnBatteryOnly"))
    avg_power_consumption = _safe_float(_first_present(ev, "averPowerConsumption"))
    battery_12v = _safe_float(_first_present(maint, "voltage"))
    hv_battery_temp_c = _safe_float(_first_present(bigdata, "batteryTemperature"))
    hv_battery_voltage = _safe_float(_first_present(bigdata, "voltage"))
    soh_pct = _safe_float(
        _first_not_none(_first_present(bigdata, "soh", "sohu"), _first_present(ev, "soh", "sohu"))
    )
    battery_temp_smart_c = _safe_float(
        _first_present(bigdata, "batteryTempOfSmart", "batteryTempRegulation")
    )
    charge_mode = _safe_str(_first_present(ev, "chargeMode", "chargeModel")) or None
    charge_lid_status = (
        _safe_str(
            _first_present(
                ev,
                "chargeLidStatus",
                "chargeLidAcStatus",
                "chargeLidDcAcStatus",
                "chargeLidFrontStatus",
                "chargeLidRearStatus",
            )
        )
        or None
    )
    discharging = _safe_bool(_first_present(ev, "discharging"))

    # ---- Charging ----
    charge_state = _safe_str(_first_present(ev, "chargerState", "chargeState", "chargeSts", "chargingStatus"))
    is_charging = _safe_bool(_first_present(ev, "isCharging"))
    if is_charging is None and charge_state:
        cl = charge_state.lower()
        if cl in ("1", "2", "charging", "fast_charging", "slow_charging"):
            is_charging = True
        elif cl in ("0", "3", "4", "idle", "not_charging", "complete", "completed", "disconnected"):
            is_charging = False

    power_kw = _safe_float(
        _first_present(ev, "chargePower", "chargingPower", "acChargePower", "dcChargePower")
    )
    if power_kw is None and is_charging is True:
        charge_u = _safe_float(_first_present(ev, "chargeUAct"))
        charge_i = _safe_float(_first_present(ev, "chargeIAct"))
        if charge_u is not None and charge_i is not None and charge_u > 0 and charge_i > 0:
            power_kw = round(abs(charge_u * charge_i) / 1000.0, 2)

    time_to_full_min = _safe_int(_first_present(ev, "timeToFullyCharged", "remainChargeTime", "chargeTime"))
    if time_to_full_min is not None and (time_to_full_min < 0 or time_to_full_min >= 2000):
        time_to_full_min = None

    # ---- Doors, Locks & Windows ----
    doors_map = {
        "driver": _safe_str(_first_present(safety, "doorOpenStatusDriver")),
        "passenger": _safe_str(_first_present(safety, "doorOpenStatusPassenger")),
        "driver_rear": _safe_str(_first_present(safety, "doorOpenStatusDriverRear")),
        "passenger_rear": _safe_str(_first_present(safety, "doorOpenStatusPassengerRear")),
    }
    door_locks_map = {
        "driver": _safe_str(_first_present(safety, "doorLockStatusDriver")) or None,
        "passenger": _safe_str(_first_present(safety, "doorLockStatusPassenger")) or None,
        "driver_rear": _safe_str(_first_present(safety, "doorLockStatusDriverRear")) or None,
        "passenger_rear": _safe_str(_first_present(safety, "doorLockStatusPassengerRear")) or None,
    }
    door_positions_map = {
        "driver": _safe_str(_first_present(safety, "doorPosDriver")) or None,
        "passenger": _safe_str(_first_present(safety, "doorPosPassenger")) or None,
        "driver_rear": _safe_str(_first_present(safety, "doorPosDriverRear")) or None,
        "passenger_rear": _safe_str(_first_present(safety, "doorPosPassengerRear")) or None,
    }
    windows_map = {
        "driver": _safe_str(_first_present(climate, "winStatusDriver", "windowStatusDriver")),
        "passenger": _safe_str(_first_present(climate, "winStatusPassenger", "windowStatusPassenger")),
        "driver_rear": _safe_str(_first_present(climate, "winStatusDriverRear", "windowStatusDriverRear")),
        "passenger_rear": _safe_str(
            _first_present(climate, "winStatusPassengerRear", "windowStatusPassengerRear")
        ),
    }
    window_positions_map = {
        "driver": _safe_str(_first_present(climate, "winPosDriver")) or None,
        "passenger": _safe_str(_first_present(climate, "winPosPassenger")) or None,
        "driver_rear": _safe_str(_first_present(climate, "winPosDriverRear")) or None,
        "passenger_rear": _safe_str(_first_present(climate, "winPosPassengerRear")) or None,
    }

    def _is_open_state(val: str) -> bool:
        return val.strip().lower() in ("1", "open", "true", "ajar", "vent")

    doors_open_count = sum(1 for v in doors_map.values() if _is_open_state(v))
    windows_open_count = sum(1 for v in windows_map.values() if _is_open_state(v))

    central_locked = _parse_lock_state(
        _first_present(safety, "centralLockingStatus", "centralLockingDisStatus", "lockStatus")
    )
    trunk_locked = _parse_lock_state(_first_present(safety, "trunkLockStatus", "trunkLockStatus15"))

    engine_running = _safe_bool(_first_present(running, "engineEnableRunning"))
    if engine_running is None:
        raw_engine = _first_present(basic, "engineStatus", "ignitionStatus")
        if raw_engine is not None:
            es = str(raw_engine).strip().lower()
            if es in ("1", "2", "running", "on", "true", "engine_running"):
                engine_running = True
            elif es in ("0", "off", "stopped", "false", "engine_off"):
                engine_running = False

    electric_park_brake = _safe_bool(_first_present(safety, "electricParkBrakeStatus"))
    slide_door_left = _safe_str(_first_present(safety, "slideDoorLeft")) or None
    slide_door_right = _safe_str(_first_present(safety, "slideDoorRight")) or None

    raw_trunk = _first_present(safety, "trunkOpenStatus")
    raw_hood = _first_present(safety, "engineHoodOpenStatus", "hoodOpenStatus")
    raw_sunroof = _first_present(climate, "sunroofOpenStatus")

    # ---- Position / GPS ----
    raw_lat = _first_present(pos, "latitude", "lat")
    raw_lng = _first_present(pos, "longitude", "lng", "lon")
    if raw_lat is not None and raw_lng is not None:
        lat, lng = _normalize_gric_lat_lng(raw_lat, raw_lng)
    else:
        lat = _safe_coord(raw_lat)
        lng = _safe_coord(raw_lng)
    altitude = _safe_float(_first_present(pos, "altitude"))
    direction = _safe_float(_first_present(pos, "direction"))
    pos_updated = _format_ts(_first_present(pos, "timestamp", "updateTime", "gpsTime"))
    updated_at = _format_ts(
        _first_present(vs, "updateTime", "timestamp")
        or _first_present(basic, "updateTime", "timestamp")
        or _first_present(data, "updateTime", "timestamp")
    )

    if strip_gps:
        position_dict: dict[str, Any] = {
            "located": bool(lat is not None and lng is not None),
            "updated_at": pos_updated or None,
        }
    else:
        position_dict = {
            "located": bool(lat is not None and lng is not None),
            "latitude": lat,
            "longitude": lng,
            "altitude": altitude,
            "direction": direction,
            "updated_at": pos_updated or None,
        }

    return {
        "energy": {
            "soc_pct": soc_pct,
            "ev_range_km": ev_range_km,
            "ev_range_100_km": ev_range_100_km,
            "ev_range_20_km": ev_range_20_km,
            "fuel_level_pct": fuel_level_pct,
            "fuel_level_l": fuel_level_l,
            "fuel_range_km": fuel_range_km,
            "total_range_km": total_range_km,
            "odometer_km": odometer_km,
            "ev_odometer_km": ev_odometer_km,
            "avg_power_consumption": avg_power_consumption,
            "battery_12v": battery_12v,
            "hv_battery_temp_c": hv_battery_temp_c,
            "hv_battery_voltage": hv_battery_voltage,
            "soh_pct": soh_pct,
            "battery_temp_smart_c": battery_temp_smart_c,
            "charge_mode": charge_mode,
            "charge_lid_status": charge_lid_status,
            "discharging": discharging,
        },
        "charging": {
            "status": charge_state or None,
            "is_charging": is_charging,
            "power_kw": power_kw,
            "time_to_full_min": time_to_full_min,
        },
        "security": {
            "central_locked": central_locked,
            "engine_running": engine_running,
            "electric_park_brake": electric_park_brake,
            "doors_open_count": doors_open_count,
            "windows_open_count": windows_open_count,
            "trunk_open": _is_open_state(str(raw_trunk)) if raw_trunk is not None else None,
            "trunk_locked": trunk_locked,
            "hood_open": _is_open_state(str(raw_hood)) if raw_hood is not None else None,
            "sunroof_open": _is_open_state(str(raw_sunroof)) if raw_sunroof is not None else None,
            "doors": {k: (v or None) for k, v in doors_map.items()},
            "door_locks": door_locks_map,
            "door_positions": door_positions_map,
            "slide_door_left": slide_door_left,
            "slide_door_right": slide_door_right,
            "windows": {k: (v or None) for k, v in windows_map.items()},
        },
        "tires": {
            "fl": _extract_tire(maint, "Driver"),
            "fr": _extract_tire(maint, "Passenger"),
            "rl": _extract_tire(maint, "DriverRear"),
            "rr": _extract_tire(maint, "PassengerRear"),
        },
        "climate": {
            "interior_temp_c": _safe_float(
                _first_present(climate, "interiorTemp", "insideTemperature", "insideTemp")
            ),
            "exterior_temp_c": _safe_float(
                _first_present(climate, "exteriorTemp", "outsideTemperature", "outsideTemp")
            ),
            "interior_humidity_pct": _safe_float(
                _first_not_none(_first_present(pollution, "relHumSts"), _first_present(climate, "relHumSts"))
            ),
            "ac_on": _safe_bool(_first_present(climate, "airBlowerActive", "acOn", "climateOn")),
            "pm25": _safe_float(
                _first_not_none(_first_present(pollution, "pm25"), _first_present(climate, "pm25"))
            ),
            "aqi": _safe_float(
                _first_not_none(
                    _first_present(pollution, "airQualityIndex", "aqi"),
                    _first_present(climate, "airQualityIndex", "aqi"),
                )
            ),
            "pre_climate_active": _safe_bool(_first_present(climate, "preClimateActive")),
            "defrost_active": _safe_bool(_first_present(climate, "defrostActive")),
            "rapid_warm_active": _safe_bool(_first_present(climate, "rapidWarmingActive", "rapidWarmActive")),
            "rapid_cool_active": _safe_bool(_first_present(climate, "rapidCoolingActive", "rapidCoolActive")),
            "cabin_vent_active": _safe_bool(
                _first_present(climate, "cabinVentilationActive", "airPurificationActive")
            ),
            "seat_heat_active": _safe_bool(_first_present(climate, "seatHeatActive")),
            "seat_heat_level": _safe_str(_first_present(climate, "seatHeatLevel", "seatHeatStatus")) or None,
            "seat_vent_active": _safe_bool(_first_present(climate, "seatVentilationActive")),
            "seat_vent_level": _safe_str(_first_present(climate, "seatVentilateLevel")) or None,
            "steering_heat_active": _safe_bool(
                _first_present(climate, "steeringWheelHeatActive", "steeringWheelHeatingIsOpen")
            ),
            "sunroof_pos": _safe_str(_first_present(climate, "sunroofPos")) or None,
            "sunshade": _safe_str(_first_present(climate, "sunshade")) or None,
            "fragrance_level": _safe_str(_first_present(climate, "fragranceLevel", "fragrance")) or None,
            "window_positions": window_positions_map,
        },
        "maintenance": {
            "distance_to_service_km": _safe_float(
                _first_present(maint, "distanceToService", "serviceRemainMileage")
            ),
            "days_to_service": _safe_int(
                _first_present(maint, "daysToService", "serviceRemainDays")
            ),
            "oil_health_pct": _safe_float(_first_present(maint, "engineOilHealthLevel")),
            "oil_level_status": _safe_str(_first_present(maint, "engineOilLevelStatus")) or None,
            "oil_pressure_status": (
                _safe_str(_first_present(maint, "engineOilPressureStatus", "engineOilPressureWarning"))
                or None
            ),
            "oil_temp_c": _safe_float(_first_present(maint, "engineOilTemperature")),
            "brake_fluid_status": _safe_str(_first_present(maint, "brakeFluidLevelStatus")) or None,
            "washer_fluid_status": _safe_str(_first_present(maint, "washerFluidLevelStatus")) or None,
            "coolant_level": (
                _safe_str(_first_present(maint, "coolant_level", "coolantLevel", "coolantLevelStatus"))
                or None
            ),
            "coolant_temp_c": _safe_float(
                _first_present(maint, "coolant_temperature", "coolantTemperature")
            ),
            "service_warning": (
                _safe_str(
                    _first_present(
                        maint,
                        "serviceWarningStatus",
                        "serviceWarningTrigger",
                        "engineOilServiceWarning",
                    )
                )
                or None
            ),
            "high_beam": _safe_bool(
                _first_not_none(
                    _first_present(maint, "highBeam"),
                    _first_present(safety, "highBeam"),
                    _first_present(basic, "highBeam"),
                    _first_present(running, "highBeam"),
                )
            ),
            "low_beam": _safe_bool(
                _first_not_none(
                    _first_present(maint, "lowBeam", "lowBeamLight"),
                    _first_present(safety, "lowBeam", "lowBeamLight"),
                    _first_present(basic, "lowBeam", "lowBeamLight"),
                    _first_present(running, "lowBeam", "lowBeamLight"),
                )
            ),
        },
        "position": position_dict,
        "updated_at": updated_at or None,
    }


def _sanitize_profile(
    *,
    user_info: Mapping[str, Any] | None,
    member_info: Mapping[str, Any] | None,
    energy_expire: Mapping[str, Any] | None,
    all_count: Mapping[str, Any] | None,
    is_owner: Any,
    mask_personal_data: bool = False,
) -> dict[str, Any]:
    ui = user_info if isinstance(user_info, Mapping) else {}
    mi = member_info if isinstance(member_info, Mapping) else {}
    ee = energy_expire if isinstance(energy_expire, Mapping) else {}
    ac = all_count if isinstance(all_count, Mapping) else {}

    level_vo = mi.get("accountLevelVo") if isinstance(mi.get("accountLevelVo"), Mapping) else {}
    raw_medals = mi.get("hasMedals") if isinstance(mi.get("hasMedals"), list) else []
    medals = [
        {
            "name": _safe_str(m.get("medalName")),
            "level_name": _safe_str(m.get("levelName")),
            "expired_date": _safe_str(m.get("expiredDate")),
            "wearing": bool(m.get("wearFlag") == 1),
        }
        for m in raw_medals
        if isinstance(m, Mapping)
    ][:20]

    comm_id = mi.get("communityIdentify")
    community_tags = (
        [_safe_str(x) for x in comm_id if _safe_str(x)][:10]
        if isinstance(comm_id, list)
        else []
    )

    exp_point = _safe_int(ee.get("point"))
    exp_date = _safe_str(ee.get("expriedDate") or ee.get("expiredDate"))

    profile: dict[str, Any] = {
        "display_name": _safe_str(ui.get("displayName")),
        "brand_code": _safe_str(ui.get("brandCode")),
        "channel_name": _safe_str(ui.get("channelName")),
        "created_at": _format_ts(ui.get("createdAt")),
        "updated_at": _format_ts(ui.get("updatedAt")),
        "is_car_owner": bool(is_owner) if isinstance(is_owner, bool) else None,
        "member_level": _safe_str(level_vo.get("name")),
        "member_level_num": _safe_int(level_vo.get("num")),
        "member_level_expire_at": _safe_str(level_vo.get("expiredAt")),
        "member_growth": _safe_str(level_vo.get("growth")),
        "vehicle_identify": _safe_str(mi.get("vehicleIdentify")),
        "community_identify": community_tags,
        "medals": medals,
        "counts": {
            "point_balance": _safe_str(ac.get("pointBalance") or mi.get("point")),
            "growth": _safe_int(ac.get("growth")),
            "coupon_count": _safe_int(ac.get("couponCount")),
            "medal_count": _safe_int(ac.get("medalCount")),
            "collection_count": _safe_int(ac.get("collectionCount")),
            "focus_count": _safe_int(ac.get("focusCount")),
            "fans_count": _safe_int(ac.get("fansCount")),
            "publish_count": _safe_int(ac.get("publishCount")),
        },
        "expiring_energy": {
            "point": exp_point,
            "expired_date": exp_date or None,
        },
    }
    if not mask_personal_data:
        profile.update(
            {
                "mobile": _safe_str(ui.get("mobile") or mi.get("mobile")),
                "email": _safe_str(ui.get("email") or mi.get("email")),
                "real_name": _safe_str(mi.get("realName") or ui.get("realName")),
                "id_code": _safe_str(ui.get("idCode") or mi.get("idCode")),
                "login_ip": _safe_str(ui.get("loginIp")),
            }
        )
    return profile


def _sanitize_vehicles(
    *,
    aftersale_list: list[Mapping[str, Any]],
    detail_by_vin: Mapping[str, Mapping[str, Any]],
    sim_by_vin: Mapping[str, Mapping[str, Any]],
    mask_personal_data: bool = False,
) -> list[dict[str, Any]]:
    vehicles: list[dict[str, Any]] = []
    seen_vins: set[str] = set()

    ordered_vins: list[str] = []
    aftersale_by_vin: dict[str, Mapping[str, Any]] = {}
    for item in aftersale_list:
        if not isinstance(item, Mapping):
            continue
        vin = _safe_str(item.get("vin"))
        if vin:
            if mask_personal_data:
                register_secret_value(vin)
            aftersale_by_vin[vin] = item
            if vin not in seen_vins:
                seen_vins.add(vin)
                ordered_vins.append(vin)
    for vin in sim_by_vin:
        if vin and vin not in seen_vins:
            if mask_personal_data:
                register_secret_value(vin)
            seen_vins.add(vin)
            ordered_vins.append(vin)

    for vin in ordered_vins:
        af = aftersale_by_vin.get(vin) or {}
        dt = detail_by_vin.get(vin) or {}
        sim = sim_by_vin.get(vin) or {}
        raw_plate = _safe_str(af.get("plateNo") or dt.get("plateNo") or sim.get("plateNo"))

        sim_cert: dict[str, Any] | None = None
        if sim:
            sim_cert = {
                "auth_status": _safe_str(sim.get("authStatus")),
                "auth_result": _safe_str(sim.get("authResult")),
                "auth_date": _format_ts(sim.get("authDate")),
                "owner_type": _safe_str(sim.get("ownerType")),
                "category_name": _safe_str(sim.get("categoryName")),
            }
            if not mask_personal_data:
                owner_info = sim.get("ownerInfo")
                agent_info = sim.get("agentInfo")
                sim_cert["owner_info"] = copy.deepcopy(owner_info) if owner_info is not None else None
                sim_cert["agent_info"] = copy.deepcopy(agent_info) if agent_info is not None else None

        veh_entry: dict[str, Any] = {
            "vin_masked": mask_vin(vin),
            "plate_masked": mask_plate(raw_plate),
            "vehicle_type": _safe_str(af.get("vehicleType")),
            "vehicle_type_name": _safe_str(af.get("vehicleTypeName") or sim.get("vehicleName")),
            "sale_version_name": _safe_str(af.get("saleVersionName")),
            "year_edition_name": _safe_str(af.get("yearEditionName")),
            "engine_name": _safe_str(af.get("engineName")),
            "transmission_name": _safe_str(af.get("transmissionName")),
            "steering_wheel_position": _safe_str(af.get("steeringWheelPositionName")),
            "market_name": _safe_str(af.get("marketName")),
            "color_code": _safe_str(dt.get("colorCode")),
            "color_name": _safe_str(dt.get("colorName") or sim.get("colorName")),
            "appearance_name": _safe_str(dt.get("appearanceName")),
            "item_name": _safe_str(dt.get("itemName")),
            "pno18": _safe_str(dt.get("pno18")),
            "category_path": " / ".join(
                p
                for p in (
                    _safe_str(dt.get("firstCategoryName")),
                    _safe_str(dt.get("secondCategoryName")),
                    _safe_str(dt.get("thirdCategoryName")),
                )
                if p
            ),
            "sku_img": _safe_str(dt.get("skuImg") or sim.get("vehicleImageUrl")),
            "sim_cert": sim_cert,
        }
        if not mask_personal_data:
            veh_entry["vin"] = vin
            veh_entry["plate_no"] = raw_plate
            veh_entry["iccid"] = _safe_str(sim.get("iccid") or dt.get("iccid") or af.get("iccid"))
            veh_entry["imsi"] = _safe_str(sim.get("imsi") or dt.get("imsi") or af.get("imsi"))
            veh_entry["msisdn"] = _safe_str(sim.get("msisdn") or dt.get("msisdn") or af.get("msisdn"))
            veh_entry["tbox_id"] = _safe_str(sim.get("tboxId") or dt.get("tboxId") or af.get("tboxId"))

        vehicles.append(veh_entry)
    return vehicles


def _is_real_requests_session(sess: Any) -> bool:
    return type(sess) is requests.Session


def _configure_http_pool(sess: Any, *, pool_size: int = 16) -> None:
    if not _is_real_requests_session(sess):
        return
    adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
    sess.mount("https://", adapter)
    sess.mount("http://", adapter)


def _bootstrap_gric_vehicle_session(
    *,
    token: str,
    device_id: str = "",
    secrets: Mapping[str, str] | None = None,
    gric_secret: str = "",
    lynkco_appsecret: str = "",
    cached_gric_jwt: str = "",
    cached_gric_jwt_exp: int = 0,
    session: requests.Session | None = None,
    now_ts: float | None = None,
    mask_personal_data: bool = False,
) -> dict[str, Any]:
    """公共 GRIC 会话引导：处理 JWT 缓存/换票/401 重试、`favorite-vehicles` 选车与车辆客户端构造。"""
    ref_ts = float(now_ts if now_ts is not None else time.time())
    own_session = session is None
    sess = session if session is not None else requests.Session()
    if own_session:
        sess.trust_env = False
        _configure_http_pool(sess)

    try:
        cleaned_gric_secret = str(gric_secret or "").strip()
        if not cleaned_gric_secret:
            raise ValueError("未配置 GRIC_SECRET（gricSecret）")
        register_secret_value(cleaned_gric_secret)

        client = LynkCoProfileVehicleClient(
            token,
            session=sess,
            device_id=device_id or None,
            secrets=secrets,
        )

        active_jwt = str(cached_gric_jwt or "").strip()
        active_exp = int(cached_gric_jwt_exp or 0) or (decode_jwt_exp(active_jwt) if active_jwt else 0)
        if active_jwt:
            register_secret_value(active_jwt)

        gric_jwt_updated = False
        new_gric_jwt = ""
        new_gric_jwt_exp = 0

        def _obtain_fresh_jwt() -> tuple[str, int]:
            access_code = client.get_oauth2_access_code(lynkco_appsecret=lynkco_appsecret)
            return GricTelematicsClient.exchange_jwt(
                access_code,
                gric_secret=cleaned_gric_secret,
                device_id=device_id,
                session=sess,
            )

        if not active_jwt or active_exp <= int(ref_ts) + 120:
            active_jwt, active_exp = _obtain_fresh_jwt()
            gric_jwt_updated = True
            new_gric_jwt = active_jwt
            new_gric_jwt_exp = active_exp

        fav_resp = None
        for attempt in range(2):
            base_gric = GricTelematicsClient(
                authorization=active_jwt,
                gric_secret=cleaned_gric_secret,
                device_id=device_id,
                session=sess,
            )
            try:
                fav_resp = base_gric.get_favorite_vehicles()
                break
            except PermissionError:
                if attempt == 0:
                    active_jwt, active_exp = _obtain_fresh_jwt()
                    gric_jwt_updated = True
                    new_gric_jwt = active_jwt
                    new_gric_jwt_exp = active_exp
                    continue
                raise

        if not is_api_ok(fav_resp):
            ec, em = _extract_code_and_msg(fav_resp)
            raise RuntimeError(f"favorite-vehicles 查询失败：{redact_text(em or ec or '业务返回非成功')}")

        fav_items_raw = (fav_resp or {}).get("data")
        fav_items = [x for x in fav_items_raw if isinstance(x, Mapping)] if isinstance(fav_items_raw, list) else []
        chosen_car: Mapping[str, Any] | None = None
        for car in fav_items:
            car_vin = _safe_str(car.get("vin"))
            if car_vin and mask_personal_data:
                register_secret_value(car_vin)
            if chosen_car is None and car.get("defaultCarFlag"):
                chosen_car = car
        if chosen_car is None and fav_items:
            chosen_car = fav_items[0]

        veh_client: GricTelematicsClient | None = None
        car_vin = ""
        series_code = ""
        tsp_platform = "2"
        tbox_platform = ""
        if chosen_car is not None:
            car_vin = _safe_str(chosen_car.get("vin"))
            series_code = _safe_str(chosen_car.get("seriesCode"))
            tsp_host = _resolve_safe_tsp_host(chosen_car.get("tspHost"))
            tsp_platform = _safe_str(chosen_car.get("tspPlatform")) or "2"
            tbox_platform = _safe_str(chosen_car.get("tboxPlatform"))
            tenant_id = _safe_str(chosen_car.get("tenantId")) or "LYNKCO"
            vehicle_brand = _safe_str(chosen_car.get("brandCode")) or "LYNKCO"
            veh_id_enc = encrypt_vehicle_identifier(car_vin) if car_vin else ""
            veh_series_b64 = (
                base64.b64encode(series_code.encode("utf-8")).decode("ascii")
                if series_code
                else ""
            )
            veh_client = GricTelematicsClient(
                authorization=active_jwt,
                gric_secret=cleaned_gric_secret,
                device_id=device_id,
                vehicle_identifier=veh_id_enc,
                vehicle_series=veh_series_b64,
                vehicle_brand=vehicle_brand,
                base_url=tsp_host,
                tsp_platform=tsp_platform,
                tenant_id=tenant_id,
                session=sess,
            )

        return {
            "ref_ts": ref_ts,
            "fav_items": fav_items,
            "chosen_car": chosen_car,
            "veh_client": veh_client,
            "car_vin": car_vin,
            "series_code": series_code,
            "tsp_platform": tsp_platform,
            "tbox_platform": tbox_platform,
            "active_exp": active_exp,
            "gric_jwt_updated": gric_jwt_updated,
            "new_gric_jwt": new_gric_jwt,
            "new_gric_jwt_exp": new_gric_jwt_exp,
        }
    finally:
        if own_session:
            try:
                sess.close()
            except Exception:
                pass


def fetch_vehicle_and_profile_snapshot(
    *,
    token: str,
    device_id: str = "",
    secrets: Mapping[str, str] | None = None,
    gric_secret: str = "",
    lynkco_appsecret: str = "",
    cached_gric_jwt: str = "",
    cached_gric_jwt_exp: int = 0,
    session: requests.Session | None = None,
    include_gric: bool = True,
    include_extended: bool = True,
    mask_personal_data: bool = False,
    now_ts: float | None = None,
    max_workers: int | None = None,
) -> dict[str, Any]:
    """
    统一只读采集入口：
    - 第一阶段调用 8 个直连只读接口，并在 `include_extended=True` 时采集 5 个扩展直连只读接口；
    - 第二阶段在配置 `gric_secret` 且 `include_gric=True` 时换取/复用 JWT，采集核心车况与全量扩展 GRIC 只读接口；
    - 真实 `requests.Session` 或显式传入 `max_workers > 1` 时自动通过线程池并发扇出，单测 Mock 默认保持串行兼容。
    """
    ref_ts = float(now_ts if now_ts is not None else time.time())
    checked_at = datetime.fromtimestamp(ref_ts, tz=_SHANGHAI_TZ).isoformat()
    own_session = session is None
    sess = session if session is not None else requests.Session()
    if own_session:
        sess.trust_env = False
        _configure_http_pool(sess)

    if max_workers is not None:
        effective_workers = max(1, int(max_workers))
    else:
        effective_workers = 6 if _is_real_requests_session(sess) else 1

    try:
        client = LynkCoProfileVehicleClient(
            token,
            session=sess,
            device_id=device_id or None,
            secrets=secrets,
        )
        ep_lock = threading.Lock()
        endpoint_statuses: dict[str, dict[str, Any]] = {}
        auth_error_msg = ""

        def _set_ep(key: str, val: dict[str, Any]) -> None:
            with ep_lock:
                endpoint_statuses[key] = val

        def _safe_direct(key: str, fn: Callable[[], dict[str, Any]]) -> Any:
            nonlocal auth_error_msg
            t0 = time.monotonic()
            try:
                payload = fn()
            except Exception as exc:
                ms = int((time.monotonic() - t0) * 1000)
                msg = redact_text(str(exc))[:180]
                if is_vehicle_auth_error(None) or "未登录" in msg or ("token" in msg.lower() and "401" in msg):
                    with ep_lock:
                        if not auth_error_msg:
                            auth_error_msg = msg
                        endpoint_statuses[key] = {"ok": False, "auth_invalid": True, "ms": ms, "error": msg}
                    return None
                _set_ep(key, {"ok": False, "ms": ms, "error": msg})
                return None
            ms = int((time.monotonic() - t0) * 1000)
            if is_vehicle_auth_error(payload):
                _, em = _extract_code_and_msg(payload)
                err_txt = redact_text(em or "领克登录态已失效")
                with ep_lock:
                    if not auth_error_msg:
                        auth_error_msg = err_txt
                    endpoint_statuses[key] = {"ok": False, "auth_invalid": True, "ms": ms, "error": err_txt}
                return None
            if not is_api_ok(payload):
                ec, em = _extract_code_and_msg(payload)
                _set_ep(
                    key,
                    {
                        "ok": False,
                        "ms": ms,
                        "error": redact_text(em or ec or "业务返回非成功")[:160],
                    },
                )
                return None
            _set_ep(key, {"ok": True, "ms": ms})
            return payload.get("data")

        def _safe_extended_direct(key: str, fn: Callable[[], dict[str, Any]]) -> Any:
            """扩展直连只读接口隔离调用：单接口失败/无权限绝不中断整体快照。"""
            t0 = time.monotonic()
            try:
                payload = fn()
            except Exception as exc:
                ms = int((time.monotonic() - t0) * 1000)
                _set_ep(key, {"ok": False, "ms": ms, "error": redact_text(str(exc))[:160]})
                return None
            ms = int((time.monotonic() - t0) * 1000)
            if not is_api_ok(payload):
                ec, em = _extract_code_and_msg(payload)
                _set_ep(
                    key,
                    {
                        "ok": False,
                        "ms": ms,
                        "error": redact_text(em or ec or "业务返回非成功")[:160],
                    },
                )
                return None
            _set_ep(key, {"ok": True, "ms": ms})
            data = payload.get("data")
            return _scrub_extended_pii(data) if mask_personal_data else data

        def _auth_abort() -> dict[str, Any]:
            return {
                "ok": False,
                "error_kind": "auth_invalid",
                "error_message": auth_error_msg or "领克登录态已失效",
                "checked_at": checked_at,
                "endpoint_statuses": endpoint_statuses,
                "gric_jwt_updated": False,
                "new_gric_jwt": "",
                "new_gric_jwt_exp": 0,
            }

        def _run_tasks(tasks: list[tuple[str, Callable[[], Any]]]) -> dict[str, Any]:
            if effective_workers > 1 and len(tasks) > 1:
                workers = min(effective_workers, len(tasks))
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futs = {name: pool.submit(fn) for name, fn in tasks}
                    return {name: fut.result() for name, fut in futs.items()}
            return {name: fn() for name, fn in tasks}

        # 第一阶段：先探测 user_info 快速识别 auth_invalid，再并发其余独立直连只读接口
        user_info = _safe_direct("user_info", client.get_user_info)
        if auth_error_msg:
            return _auth_abort()

        if effective_workers > 1:
            phase1_res = _run_tasks([
                ("member_info", lambda: _safe_direct("member_info", client.get_member_info)),
                ("energy_expire", lambda: _safe_direct("energy_expire", client.get_energy_expire)),
                ("all_count", lambda: _safe_direct("all_count", client.get_account_counts)),
                ("car_owner", lambda: _safe_direct("car_owner", client.check_car_owner)),
                ("aftersale_vehicle_file", lambda: _safe_direct("aftersale_vehicle_file", client.get_aftersale_vehicle_files)),
                ("sim_cert_record", lambda: _safe_direct("sim_cert_record", client.get_sim_cert_records)),
            ])
            if auth_error_msg:
                return _auth_abort()
            member_info = phase1_res["member_info"]
            energy_expire = phase1_res["energy_expire"]
            all_count = phase1_res["all_count"]
            is_owner = phase1_res["car_owner"]
            aftersale_raw = phase1_res["aftersale_vehicle_file"]
            sim_raw = phase1_res["sim_cert_record"]
        else:
            member_info = _safe_direct("member_info", client.get_member_info)
            if auth_error_msg:
                return _auth_abort()
            energy_expire = _safe_direct("energy_expire", client.get_energy_expire)
            if auth_error_msg:
                return _auth_abort()
            all_count = _safe_direct("all_count", client.get_account_counts)
            if auth_error_msg:
                return _auth_abort()
            is_owner = _safe_direct("car_owner", client.check_car_owner)
            if auth_error_msg:
                return _auth_abort()
            aftersale_raw = _safe_direct("aftersale_vehicle_file", client.get_aftersale_vehicle_files)
            if auth_error_msg:
                return _auth_abort()
            sim_raw = None

        aftersale_list = [x for x in aftersale_raw if isinstance(x, Mapping)] if isinstance(aftersale_raw, list) else []
        detail_by_vin: dict[str, Mapping[str, Any]] = {}
        vins_to_fetch: list[str] = []
        first_vin = ""
        for item in aftersale_list:
            vin = _safe_str(item.get("vin"))
            if not vin:
                continue
            if not first_vin:
                first_vin = vin
            if mask_personal_data:
                register_secret_value(vin)
            vins_to_fetch.append(vin)

        if effective_workers > 1:
            sim_by_vin: dict[str, Mapping[str, Any]] = {}
            if isinstance(sim_raw, list):
                for rec in sim_raw:
                    if isinstance(rec, Mapping):
                        rec_vin = _safe_str(rec.get("vin"))
                        if rec_vin:
                            if not first_vin:
                                first_vin = rec_vin
                            if mask_personal_data:
                                register_secret_value(rec_vin)
                            sim_by_vin[rec_vin] = rec
            p1b_tasks: list[tuple[str, Callable[[], Any]]] = [
                (
                    f"vf:{v}",
                    lambda vv=v: (
                        vv,
                        _safe_direct(
                            "vehicle_file",
                            lambda: client.get_vehicle_file(vv, register_vin_secret=mask_personal_data),
                        ),
                    ),
                )
                for v in vins_to_fetch
            ]
            if include_extended:
                p1b_tasks.extend([
                    ("ext_sim_detail", lambda: _safe_extended_direct("sim_cert_record_detail", lambda: client.get_sim_cert_record_detail(first_vin))),
                    ("ext_mall_msg", lambda: _safe_extended_direct("mall_message_paging", client.get_mall_messages)),
                    ("ext_mall_unread", lambda: _safe_extended_direct("mall_message_unread_count", client.get_mall_message_unread_count)),
                    ("ext_birthday", lambda: _safe_extended_direct("member_birthday_reminder", client.get_member_birthday_reminder)),
                    ("ext_dealers", lambda: _safe_extended_direct("order_dealer_list", client.get_order_dealer_list)),
                ])
            p1b_res = _run_tasks(p1b_tasks)
            if auth_error_msg:
                return _auth_abort()
            for v in vins_to_fetch:
                _, vf_raw = p1b_res[f"vf:{v}"]
                if isinstance(vf_raw, list):
                    for rec in vf_raw:
                        if isinstance(rec, Mapping):
                            rec_vin = _safe_str(rec.get("vin")) or v
                            if mask_personal_data:
                                register_secret_value(rec_vin)
                            detail_by_vin[rec_vin] = rec
                elif isinstance(vf_raw, Mapping):
                    detail_by_vin[v] = vf_raw
            extended_direct: dict[str, Any] = (
                {
                    "sim_cert_detail": p1b_res["ext_sim_detail"],
                    "mall_messages": p1b_res["ext_mall_msg"],
                    "mall_unread_count": p1b_res["ext_mall_unread"],
                    "birthday_reminder": p1b_res["ext_birthday"],
                    "order_dealers": p1b_res["ext_dealers"],
                }
                if include_extended
                else {}
            )
        else:
            for vin in vins_to_fetch:
                vf_raw = _safe_direct(
                    "vehicle_file",
                    lambda v=vin: client.get_vehicle_file(v, register_vin_secret=mask_personal_data),
                )
                if auth_error_msg:
                    return _auth_abort()
                if isinstance(vf_raw, list):
                    for rec in vf_raw:
                        if isinstance(rec, Mapping):
                            rec_vin = _safe_str(rec.get("vin")) or vin
                            if mask_personal_data:
                                register_secret_value(rec_vin)
                            detail_by_vin[rec_vin] = rec
                elif isinstance(vf_raw, Mapping):
                    detail_by_vin[vin] = vf_raw

            sim_raw = _safe_direct("sim_cert_record", client.get_sim_cert_records)
            if auth_error_msg:
                return _auth_abort()
            sim_by_vin = {}
            if isinstance(sim_raw, list):
                for rec in sim_raw:
                    if isinstance(rec, Mapping):
                        rec_vin = _safe_str(rec.get("vin"))
                        if rec_vin:
                            if not first_vin:
                                first_vin = rec_vin
                            if mask_personal_data:
                                register_secret_value(rec_vin)
                            sim_by_vin[rec_vin] = rec

            # Section A.13 扩展直连只读接口（单点隔离）
            extended_direct = {}
            if include_extended:
                extended_direct = {
                    "sim_cert_detail": _safe_extended_direct(
                        "sim_cert_record_detail",
                        lambda: client.get_sim_cert_record_detail(first_vin),
                    ),
                    "mall_messages": _safe_extended_direct("mall_message_paging", client.get_mall_messages),
                    "mall_unread_count": _safe_extended_direct(
                        "mall_message_unread_count", client.get_mall_message_unread_count
                    ),
                    "birthday_reminder": _safe_extended_direct(
                        "member_birthday_reminder", client.get_member_birthday_reminder
                    ),
                    "order_dealers": _safe_extended_direct("order_dealer_list", client.get_order_dealer_list),
                }

        profile = _sanitize_profile(
            user_info=user_info,
            member_info=member_info,
            energy_expire=energy_expire,
            all_count=all_count,
            is_owner=is_owner,
            mask_personal_data=mask_personal_data,
        )
        vehicles = _sanitize_vehicles(
            aftersale_list=aftersale_list,
            detail_by_vin=detail_by_vin,
            sim_by_vin=sim_by_vin,
            mask_personal_data=mask_personal_data,
        )

        # 第二阶段：GRIC 车联实时状态与扩展只读接口
        gric_jwt_updated = False
        new_gric_jwt = ""
        new_gric_jwt_exp = 0
        cleaned_gric_secret = str(gric_secret or "").strip()
        if cleaned_gric_secret:
            register_secret_value(cleaned_gric_secret)

        if not include_gric:
            gric_result: dict[str, Any] = {
                "status": "skipped",
                "message": "本次仅采集直连车辆档案与账户扩展参数。",
                "extended": {},
            }
        elif not cleaned_gric_secret:
            gric_result = {
                "status": "not_configured",
                "message": (
                    "未配置 GRIC 车联密钥（gricSecret），已采集现有 Token 直连可获取的车辆档案与账户扩展参数；"
                    "配置后可解锁实时电量/油量、续航、里程、胎压与门窗锁态。"
                ),
                "extended": {},
            }
        else:
            gric_result = {
                "status": "error",
                "message": "",
                "vehicles": [],
                "vehicle_detail": None,
                "vehicle_status": None,
                "unread_car_messages": None,
                "jwt_expires_in_sec": None,
                "extended": {},
            }
            try:
                boot = _bootstrap_gric_vehicle_session(
                    token=token,
                    device_id=device_id,
                    secrets=secrets,
                    gric_secret=cleaned_gric_secret,
                    lynkco_appsecret=lynkco_appsecret,
                    cached_gric_jwt=cached_gric_jwt,
                    cached_gric_jwt_exp=cached_gric_jwt_exp,
                    session=sess,
                    now_ts=ref_ts,
                    mask_personal_data=mask_personal_data,
                )
                gric_jwt_updated = boot["gric_jwt_updated"]
                new_gric_jwt = boot["new_gric_jwt"]
                new_gric_jwt_exp = boot["new_gric_jwt_exp"]
                active_exp = boot["active_exp"]
                fav_items = boot["fav_items"]
                chosen_car = boot["chosen_car"]
                veh_client = boot["veh_client"]

                _set_ep("gric_favorite_vehicles", {"ok": True})
                sanitized_favs: list[dict[str, Any]] = []
                for car in fav_items:
                    car_vin_i = _safe_str(car.get("vin"))
                    car_plate_i = _safe_str(car.get("plateNo"))
                    fav_entry: dict[str, Any] = {
                        "vin_masked": mask_vin(car_vin_i),
                        "plate_masked": mask_plate(car_plate_i),
                        "model_name": _safe_str(car.get("modelName")),
                        "series_code": _safe_str(car.get("seriesCode")),
                        "default": bool(car.get("defaultCarFlag")),
                    }
                    if not mask_personal_data:
                        fav_entry["vin"] = car_vin_i
                        fav_entry["plate_no"] = car_plate_i
                    sanitized_favs.append(fav_entry)

                gric_result["vehicles"] = sanitized_favs
                gric_result["jwt_expires_in_sec"] = max(0, int(active_exp - ref_ts)) if active_exp > 0 else None

                if chosen_car is None or veh_client is None:
                    gric_result["status"] = "ok"
                    gric_result["message"] = "GRIC 登录成功，但未查询到绑定车辆。"
                else:
                    car_vin = boot["car_vin"]
                    series_code = boot["series_code"]
                    tsp_platform = boot["tsp_platform"]

                    def _gric_resp_error(resp_payload: Mapping[str, Any] | None) -> str:
                        ec, em = _extract_code_and_msg(resp_payload)
                        if ec and em:
                            return redact_text(f"{ec}: {em}")[:140]
                        return redact_text(em or ec or "业务返回非成功")[:140]

                    def _fetch_vehicle_detail() -> dict[str, Any] | None:
                        try:
                            vd_resp = veh_client.get_vehicle_detail()
                            vd_data = vd_resp.get("data") if isinstance(vd_resp.get("data"), Mapping) else {}
                            if mask_personal_data:
                                for secret_key in ("iccid", "imsi", "msisdn", "tboxId", "vin"):
                                    sec_val = _safe_str(vd_data.get(secret_key))
                                    if sec_val:
                                        register_secret_value(sec_val)
                            if is_api_ok(vd_resp):
                                _set_ep("gric_vehicle_detail", {"ok": True})
                                raw_plate = _safe_str(vd_data.get("plateNo") or chosen_car.get("plateNo"))
                                vd_out: dict[str, Any] = {
                                    "model_name": _safe_str(vd_data.get("modelName") or chosen_car.get("modelName")),
                                    "item_name": _safe_str(vd_data.get("itemName") or chosen_car.get("itemName")),
                                    "series_code": _safe_str(vd_data.get("seriesCode") or series_code),
                                    "plate_masked": mask_plate(raw_plate),
                                    "color_name": _safe_str(
                                        vd_data.get("colorName")
                                        or vd_data.get("exteriorColorName")
                                        or chosen_car.get("colorName")
                                        or chosen_car.get("appearanceName")
                                    ),
                                    "tsp_platform": tsp_platform,
                                    "vin_masked": mask_vin(car_vin),
                                }
                                if not mask_personal_data:
                                    vd_out["vin"] = car_vin
                                    vd_out["plate_no"] = raw_plate
                                    vd_out["iccid"] = _safe_str(vd_data.get("iccid"))
                                    vd_out["imsi"] = _safe_str(vd_data.get("imsi"))
                                    vd_out["msisdn"] = _safe_str(vd_data.get("msisdn"))
                                    vd_out["tbox_id"] = _safe_str(vd_data.get("tboxId"))
                                return vd_out
                            _set_ep("gric_vehicle_detail", {"ok": False, "error": _gric_resp_error(vd_resp)})
                        except Exception as exc:
                            _set_ep("gric_vehicle_detail", {"ok": False, "error": redact_text(str(exc))[:140]})
                        return None

                    def _fetch_vehicle_status() -> dict[str, Any] | None:
                        try:
                            vs_resp = veh_client.get_vehicle_status_latest()
                            if is_api_ok(vs_resp):
                                _set_ep("gric_vehicle_status", {"ok": True})
                                return parse_gric_vehicle_status(vs_resp, strip_gps=mask_personal_data)
                            _set_ep("gric_vehicle_status", {"ok": False, "error": _gric_resp_error(vs_resp)})
                        except Exception as exc:
                            _set_ep("gric_vehicle_status", {"ok": False, "error": redact_text(str(exc))[:140]})
                        return None

                    def _fetch_message_count() -> int | None:
                        try:
                            mc_resp = veh_client.get_car_message_count()
                            if is_api_ok(mc_resp):
                                _set_ep("gric_message_count", {"ok": True})
                                mc_data = mc_resp.get("data")
                                if isinstance(mc_data, Mapping):
                                    return _safe_int(
                                        _first_present(
                                            mc_data,
                                            "unreadTotal",
                                            "unreadCount",
                                            "unReadCount",
                                            "alarmsTotal",
                                            "total",
                                            "count",
                                        )
                                    )
                                return _safe_int(mc_data)
                            _set_ep("gric_message_count", {"ok": False, "error": _gric_resp_error(mc_resp)})
                        except Exception as exc:
                            _set_ep("gric_message_count", {"ok": False, "error": redact_text(str(exc))[:140]})
                        return None

                    def _safe_gric_ext(ep_key: str, fn: Callable[[], dict[str, Any]]) -> Any:
                        t0 = time.monotonic()
                        try:
                            resp = fn()
                        except Exception as exc:
                            ms = int((time.monotonic() - t0) * 1000)
                            _set_ep(ep_key, {"ok": False, "ms": ms, "error": redact_text(str(exc))[:140]})
                            return None
                        ms = int((time.monotonic() - t0) * 1000)
                        if not is_api_ok(resp):
                            _set_ep(ep_key, {"ok": False, "ms": ms, "error": _gric_resp_error(resp)})
                            return None
                        _set_ep(ep_key, {"ok": True, "ms": ms})
                        data = resp.get("data")
                        return _scrub_extended_pii(data) if mask_personal_data else data

                    gric_tasks: list[tuple[str, Callable[[], Any]]] = [
                        ("gric_vehicle_detail", _fetch_vehicle_detail),
                        ("gric_vehicle_status", _fetch_vehicle_status),
                        ("gric_message_count", _fetch_message_count),
                    ]
                    if include_extended:
                        gric_tasks.extend([
                            ("gric_power_mode", lambda: _safe_gric_ext("gric_power_mode", veh_client.get_power_mode)),
                            ("gric_widget_status", lambda: _safe_gric_ext("gric_widget_status", veh_client.get_widget_status)),
                            ("gric_capabilities", lambda: _safe_gric_ext("gric_capabilities", veh_client.get_capabilities)),
                            ("gric_permissions", lambda: _safe_gric_ext("gric_permissions", veh_client.get_permissions)),
                            ("gric_charge_latest_soc", lambda: _safe_gric_ext("gric_charge_latest_soc", veh_client.get_latest_soc)),
                            ("gric_charge_latest_discharge_soc", lambda: _safe_gric_ext("gric_charge_latest_discharge_soc", veh_client.get_latest_discharge_soc)),
                            ("gric_charge_plan_new", lambda: _safe_gric_ext("gric_charge_plan_new", veh_client.get_charging_plan_new)),
                            ("gric_charge_once_plan", lambda: _safe_gric_ext("gric_charge_once_plan", veh_client.get_once_charging_plan)),
                            ("gric_charge_booking", lambda: _safe_gric_ext("gric_charge_booking", veh_client.get_booking_charge)),
                            ("gric_charge_travel_plan", lambda: _safe_gric_ext("gric_charge_travel_plan", veh_client.get_travel_plan)),
                            ("gric_charge_booking_vtm", lambda: _safe_gric_ext("gric_charge_booking_vtm", veh_client.get_booking_vtm)),
                            ("gric_flow", lambda: _safe_gric_ext("gric_flow", veh_client.get_vehicle_flow)),
                            ("gric_ota_version", lambda: _safe_gric_ext("gric_ota_version", veh_client.get_ota_version)),
                            ("gric_ota_check_app", lambda: _safe_gric_ext("gric_ota_check_app", veh_client.get_ota_check_app)),
                            ("gric_ota_setting", lambda: _safe_gric_ext("gric_ota_setting", veh_client.get_ota_setting)),
                            ("gric_car_message_list", lambda: _safe_gric_ext("gric_car_message_list", veh_client.get_car_message_list)),
                            ("gric_parking_pics", lambda: _safe_gric_ext("gric_parking_pics", veh_client.get_parking_photos)),
                            ("gric_sentinel_events", lambda: _safe_gric_ext("gric_sentinel_events", lambda: veh_client.get_sentinel_alarm_events(vin=car_vin, now_ts=ref_ts))),
                            ("gric_sentinel_photos", lambda: _safe_gric_ext("gric_sentinel_photos", veh_client.get_sentinel_photos)),
                            ("gric_sentinel_files", lambda: _safe_gric_ext("gric_sentinel_files", lambda: veh_client.get_sentinel_files(now_ts=ref_ts))),
                            ("gric_fences", lambda: _safe_gric_ext("gric_fences", veh_client.get_fences)),
                            ("gric_climate_schedules", lambda: _safe_gric_ext("gric_climate_schedules", veh_client.get_climate_schedule_list)),
                            ("gric_smart_temp", lambda: _safe_gric_ext("gric_smart_temp", veh_client.get_smart_temp)),
                            ("gric_temperature_pattern", lambda: _safe_gric_ext("gric_temperature_pattern", veh_client.get_temperature_pattern)),
                            ("gric_vehicle_fragrance", lambda: _safe_gric_ext("gric_vehicle_fragrance", veh_client.get_vehicle_fragrance)),
                            ("gric_fridge_data", lambda: _safe_gric_ext("gric_fridge_data", veh_client.get_fridge_data)),
                            ("gric_freezer_data", lambda: _safe_gric_ext("gric_freezer_data", veh_client.get_freezer_data)),
                            ("gric_oxygen_supply", lambda: _safe_gric_ext("gric_oxygen_supply", veh_client.get_oxygen_supply)),
                            ("gric_ai_climate", lambda: _safe_gric_ext("gric_ai_climate", veh_client.get_ai_climate)),
                            ("gric_dkbs_key_list", lambda: _safe_gric_ext("gric_dkbs_key_list", veh_client.get_dkbs_key_list)),
                            ("gric_dkbs_ccc_key_list", lambda: _safe_gric_ext("gric_dkbs_ccc_key_list", veh_client.get_dkbs_ccc_key_list)),
                            ("gric_dkbs_remaining_slots", lambda: _safe_gric_ext("gric_dkbs_remaining_slots", veh_client.get_dkbs_remaining_slots)),
                            ("gric_bks_key_list", lambda: _safe_gric_ext("gric_bks_key_list", veh_client.get_bks_key_list)),
                            ("gric_share_count", lambda: _safe_gric_ext("gric_share_count", veh_client.get_vehicle_share_count)),
                            ("gric_share_list", lambda: _safe_gric_ext("gric_share_list", veh_client.get_vehicle_share_list)),
                            ("gric_share_histories", lambda: _safe_gric_ext("gric_share_histories", veh_client.get_vehicle_share_histories)),
                            ("gric_rank_mileage", lambda: _safe_gric_ext("gric_rank_mileage", veh_client.get_rank_mileage)),
                            ("gric_rank_fuel", lambda: _safe_gric_ext("gric_rank_fuel", veh_client.get_rank_fuel_consumption)),
                            ("gric_rank_electricity", lambda: _safe_gric_ext("gric_rank_electricity", veh_client.get_rank_electricity_consumption)),
                        ])

                    gric_res_map = _run_tasks(gric_tasks)
                    gric_result["vehicle_detail"] = gric_res_map["gric_vehicle_detail"]
                    gric_result["vehicle_status"] = gric_res_map["gric_vehicle_status"]
                    gric_result["unread_car_messages"] = gric_res_map["gric_message_count"]

                    if include_extended:
                        gric_result["extended"] = {
                            "power_mode": gric_res_map["gric_power_mode"],
                            "widget_status": gric_res_map["gric_widget_status"],
                            "capabilities": gric_res_map["gric_capabilities"],
                            "permissions": gric_res_map["gric_permissions"],
                            "journal_log_status": None,
                            "charging": {
                                "latest_soc": gric_res_map["gric_charge_latest_soc"],
                                "latest_discharge_soc": gric_res_map["gric_charge_latest_discharge_soc"],
                                "charging_plan": gric_res_map["gric_charge_plan_new"],
                                "once_charging_plan": gric_res_map["gric_charge_once_plan"],
                                "booking_charge": gric_res_map["gric_charge_booking"],
                                "travel_plan": gric_res_map["gric_charge_travel_plan"],
                                "booking_vtm": gric_res_map["gric_charge_booking_vtm"],
                            },
                            "flow": gric_res_map["gric_flow"],
                            "ota": {
                                "version": gric_res_map["gric_ota_version"],
                                "check_app": gric_res_map["gric_ota_check_app"],
                                "setting": gric_res_map["gric_ota_setting"],
                            },
                            "car_messages": gric_res_map["gric_car_message_list"],
                            "sentinel": {
                                "parking_pics": gric_res_map["gric_parking_pics"],
                                "alarm_events": gric_res_map["gric_sentinel_events"],
                                "photos": gric_res_map["gric_sentinel_photos"],
                                "files": gric_res_map["gric_sentinel_files"],
                            },
                            "fences": gric_res_map["gric_fences"],
                            "cabin": {
                                "climate_schedules": gric_res_map["gric_climate_schedules"],
                                "smart_temp": gric_res_map["gric_smart_temp"],
                                "temperature_pattern": gric_res_map["gric_temperature_pattern"],
                                "fragrance": gric_res_map["gric_vehicle_fragrance"],
                                "fridge": gric_res_map["gric_fridge_data"],
                                "freezer": gric_res_map["gric_freezer_data"],
                                "oxygen_supply": gric_res_map["gric_oxygen_supply"],
                                "ai_climate": gric_res_map["gric_ai_climate"],
                            },
                            "digital_keys": {
                                "dkbs_keys": gric_res_map["gric_dkbs_key_list"],
                                "ccc_keys": gric_res_map["gric_dkbs_ccc_key_list"],
                                "remaining_slots": gric_res_map["gric_dkbs_remaining_slots"],
                                "bks_keys": gric_res_map["gric_bks_key_list"],
                            },
                            "vehicle_shares": {
                                "share_count": gric_res_map["gric_share_count"],
                                "share_list": gric_res_map["gric_share_list"],
                                "share_histories": gric_res_map["gric_share_histories"],
                            },
                            "rankings": {
                                "mileage": gric_res_map["gric_rank_mileage"],
                                "fuel_consumption": gric_res_map["gric_rank_fuel"],
                                "electricity_consumption": gric_res_map["gric_rank_electricity"],
                            },
                        }

                    if endpoint_statuses.get("gric_vehicle_status", {}).get("ok"):
                        gric_result["status"] = "ok"
                        gric_result["message"] = (
                            "GRIC 实时车况采集完成（已自动剔除原始 GPS 坐标）。"
                            if mask_personal_data
                            else "GRIC 实时车况采集完成。"
                        )
                    else:
                        first_err = ""
                        for ep_key in ("gric_vehicle_status", "gric_vehicle_detail", "gric_message_count"):
                            ep_err = _safe_str((endpoint_statuses.get(ep_key) or {}).get("error"))
                            if ep_err:
                                first_err = ep_err
                                break
                        gric_result["status"] = "error"
                        gric_result["message"] = f"GRIC 车况接口未返回有效数据：{first_err or '未知错误'}"
            except PermissionError as exc:
                msg = redact_text(str(exc))[:180]
                _set_ep("gric_auth", {"ok": False, "error": msg})
                gric_result["status"] = "error"
                gric_result["message"] = f"GRIC 鉴权失败：{msg}"
            except Exception as exc:
                msg = redact_text(str(exc))[:180]
                _set_ep("gric_error", {"ok": False, "error": msg})
                gric_result["status"] = "error"
                gric_result["message"] = f"GRIC 车联暂不可用：{msg}"

        return {
            "ok": True,
            "checked_at": checked_at,
            "profile": profile,
            "vehicles": vehicles,
            "extended_direct": extended_direct,
            "gric": gric_result,
            "endpoint_statuses": endpoint_statuses,
            "gric_jwt_updated": gric_jwt_updated,
            "new_gric_jwt": new_gric_jwt,
            "new_gric_jwt_exp": new_gric_jwt_exp,
        }
    finally:
        if own_session:
            try:
                sess.close()
            except Exception:
                pass


def _extract_paged_items(data: Any, *list_keys: str) -> tuple[list[Any], int | None]:
    if isinstance(data, list):
        return data, len(data)
    if isinstance(data, Mapping):
        total = _safe_int(_first_present(data, "total", "totalCount", "count"))
        for key in (*list_keys, "list", "records", "rows", "items", "data"):
            val = data.get(key)
            if isinstance(val, list):
                return val, total if total is not None else len(val)
        for val in data.values():
            if isinstance(val, list):
                return val, total if total is not None else len(val)
        return [], total
    return [], None


def fetch_gric_driving_trips(
    *,
    token: str,
    device_id: str = "",
    secrets: Mapping[str, str] | None = None,
    gric_secret: str = "",
    lynkco_appsecret: str = "",
    cached_gric_jwt: str = "",
    cached_gric_jwt_exp: int = 0,
    page_num: int = 1,
    page_size: int = 20,
    session: requests.Session | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """按需查询 GRIC 行车日志行程分页列表（不脱敏，保留完整行程记录与 JWT 缓存更新）。"""
    ref_ts = float(now_ts if now_ts is not None else time.time())
    checked_at = datetime.fromtimestamp(ref_ts, tz=_SHANGHAI_TZ).isoformat()
    pn, ps = max(1, int(page_num)), max(1, int(page_size))
    jwt_updated = False
    new_jwt = ""
    new_exp = 0
    car_vin = ""
    try:
        boot = _bootstrap_gric_vehicle_session(
            token=token,
            device_id=device_id,
            secrets=secrets,
            gric_secret=gric_secret,
            lynkco_appsecret=lynkco_appsecret,
            cached_gric_jwt=cached_gric_jwt,
            cached_gric_jwt_exp=cached_gric_jwt_exp,
            session=session,
            now_ts=ref_ts,
        )
        jwt_updated = boot["gric_jwt_updated"]
        new_jwt = boot["new_gric_jwt"]
        new_exp = boot["new_gric_jwt_exp"]
        car_vin = boot["car_vin"]
        veh_client = boot["veh_client"]
        if veh_client is None:
            return {
                "ok": False,
                "message": "未查询到绑定车辆",
                "vin": "",
                "page_num": pn,
                "page_size": ps,
                "total": 0,
                "trips": [],
                "raw_data": None,
                "checked_at": checked_at,
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }
        resp = veh_client.get_driving_trips(page_num=pn, page_size=ps, now_ts=ref_ts)
        if not is_api_ok(resp):
            ec, em = _extract_code_and_msg(resp)
            return {
                "ok": False,
                "message": redact_text(f"{ec}: {em}" if ec and em else (em or ec or "行程查询失败"))[:180],
                "vin": car_vin,
                "page_num": pn,
                "page_size": ps,
                "total": None,
                "trips": [],
                "raw_data": resp.get("data"),
                "checked_at": checked_at,
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }
        raw_data = resp.get("data")
        trips, total = _extract_paged_items(raw_data, "trips", "tripList")
        norm_trips = [_normalize_trip_item(item) for item in trips]
        return {
            "ok": True,
            "message": "行程列表查询成功",
            "vin": car_vin,
            "page_num": pn,
            "page_size": ps,
            "total": total,
            "trips": norm_trips,
            "raw_data": raw_data,
            "checked_at": checked_at,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }
    except Exception as exc:
        return {
            "ok": False,
            "message": redact_text(str(exc))[:180],
            "vin": car_vin,
            "page_num": pn,
            "page_size": ps,
            "total": None,
            "trips": [],
            "raw_data": None,
            "checked_at": checked_at,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }


def _validate_travel_plan_base(
    *,
    enabled: bool,
    departure_time: str,
    days: Sequence[int],
) -> tuple[str, list[int]]:
    """统一校验预约出行启用态、出发时刻（HH:MM）与星期列表（1..7）。"""
    if not isinstance(enabled, bool):
        raise ValueError("enabled 必须为布尔值")
    if not isinstance(departure_time, str):
        raise ValueError("departure_time 必须为 HH:MM 字符串")
    cleaned_time = departure_time.strip()
    parts = cleaned_time.split(":")
    if len(parts) != 2 or not (len(parts[0]) == 2 and len(parts[1]) == 2 and parts[0].isdigit() and parts[1].isdigit()):
        raise ValueError(f"departure_time 格式须为 HH:MM: {departure_time!r}")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"departure_time 时刻越界: {departure_time!r}")
    if isinstance(days, (str, bytes)) or not isinstance(days, Sequence):
        raise ValueError("days 必须为 1..7 整数列表")
    normalized_days: list[int] = []
    for raw_d in days:
        if isinstance(raw_d, bool) or not isinstance(raw_d, int) or not (1 <= raw_d <= 7):
            raise ValueError(f"days 元素必须为 1..7 的整数: {raw_d!r}")
        if raw_d not in normalized_days:
            normalized_days.append(raw_d)
    normalized_days.sort()
    if enabled and not normalized_days:
        raise ValueError("启用预约出行时至少须选择一个星期日期（1..7）")
    return cleaned_time, normalized_days


def build_gric_travel_plan_payload(
    *,
    enabled: bool,
    departure_time: str,
    days: Sequence[int],
    ac_enabled: bool = True,
    battery_warm: bool = False,
    timer_id: str = "1",
) -> dict[str, Any]:
    """按 APK `IEnergyApi.setTravelPlan` (v1.0) `SetTravelPlanRequest` 契约构建预约出行载荷。"""
    cleaned_time, normalized_days = _validate_travel_plan_base(
        enabled=enabled,
        departure_time=departure_time,
        days=days,
    )
    active_set = set(normalized_days) if enabled else set()
    cleaned_tid = str(timer_id or "1").strip() or "1"
    return {
        "timerId": cleaned_tid,
        "command": "start" if enabled else "stop",
        "ac": "true" if ac_enabled else "false",
        "bw": "1" if battery_warm else "0",
        "ibh": "0",
        "scheduleList": [
            {
                "day": str(d),
                "startTime": cleaned_time,
                "timerActivation": "1" if d in active_set else "0",
            }
            for d in range(1, 8)
        ],
    }


def build_gric_travel_plan_v2_payload(
    *,
    enabled: bool,
    departure_time: str,
    days: Sequence[int],
    ac_enabled: bool = True,
    temperature: float = 22.0,
    duration_min: int = 15,
    battery_warm: bool = False,
    seat_heat_driver_level: int = 0,
    seat_heat_passenger_level: int = 0,
    seat_vent_driver_level: int = 0,
    seat_vent_passenger_level: int = 0,
    steering_heat: bool = False,
    timer_id: str = "1",
) -> dict[str, Any]:
    """按 APK `IEnergyApi.setTravelPlanPlus` (v2.0) `EnergyBaseRequest(serviceId='ZAO', setting=BookingTravelSetting)` 契约构建载荷。"""
    cleaned_time, normalized_days = _validate_travel_plan_base(
        enabled=enabled,
        departure_time=departure_time,
        days=days,
    )
    active_set = set(normalized_days) if enabled else set()
    cleaned_tid = str(timer_id or "1").strip() or "1"
    bt_id = int(cleaned_tid) if cleaned_tid.isdigit() else 1
    dur = _parse_strict_int(duration_min, "duration_min", 5, 30)
    temp = _parse_strict_float(temperature, "temperature", 15.5, 30.0)
    sh_d = _parse_strict_int(seat_heat_driver_level, "seat_heat_driver_level", 0, 3)
    sh_p = _parse_strict_int(seat_heat_passenger_level, "seat_heat_passenger_level", 0, 3)
    sv_d = _parse_strict_int(seat_vent_driver_level, "seat_vent_driver_level", 0, 3)
    sv_p = _parse_strict_int(seat_vent_passenger_level, "seat_vent_passenger_level", 0, 3)

    heat_settings: list[dict[str, Any]] = []
    for loc, lv in (("11", sh_d), ("19", sh_p)):
        if lv > 0:
            heat_settings.append({"sts": 1, "location": loc, "level": lv, "duration": dur})
    venti_settings: list[dict[str, Any]] = []
    for loc, lv in (("11", sv_d), ("19", sv_p)):
        if lv > 0:
            venti_settings.append({"sts": 1, "location": loc, "level": lv, "duration": dur})

    return {
        "serviceId": "ZAO",
        "command": "start" if enabled else "stop",
        "setting": {
            "btId": bt_id,
            "name": "预约出行",
            "sts": 1 if enabled else 0,
            "displaySts": 1 if enabled else 0,
            "bookingType": 1,
            "temporaryTime": "",
            "cycleTimes": [
                {
                    "day": d,
                    "sts": 1 if (enabled and d in active_set) else 0,
                    "time": f"{cleaned_time}:00",
                }
                for d in range(1, 8)
            ],
            "preHeatSts": 1 if battery_warm else 0,
            "csSetting": {
                "sts": 1 if ac_enabled else 0,
                "temp": f"{temp:.1f}",
                "duration": dur,
            },
            "heatSettings": heat_settings,
            "ventiSettings": venti_settings,
            "whlSetting": {
                "sts": 1 if steering_heat else 0,
                "duration": dur,
                "level": 3 if steering_heat else 0,
            },
        },
    }


def set_gric_travel_plan(
    *,
    token: str,
    device_id: str = "",
    secrets: Mapping[str, str] | None = None,
    gric_secret: str = "",
    enabled: bool,
    departure_time: str,
    days: Sequence[int],
    ac_enabled: bool = True,
    battery_warm: bool = False,
    timer_id: str = "1",
    temperature: float = 22.0,
    duration_min: int = 15,
    seat_heat_driver_level: int = 0,
    seat_heat_passenger_level: int = 0,
    seat_vent_driver_level: int = 0,
    seat_vent_passenger_level: int = 0,
    steering_heat: bool = False,
    lynkco_appsecret: str = "",
    cached_gric_jwt: str = "",
    cached_gric_jwt_exp: int = 0,
    session: requests.Session | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """写入原车预约出行计划（v1.0 `SetTravelPlanRequest` 优先，失败自动回退 v2.0 `ZAO` `BookingTravelSetting`）。"""
    payload_v1 = build_gric_travel_plan_payload(
        enabled=enabled,
        departure_time=departure_time,
        days=days,
        ac_enabled=ac_enabled,
        battery_warm=battery_warm,
        timer_id=timer_id,
    )
    payload_v2 = build_gric_travel_plan_v2_payload(
        enabled=enabled,
        departure_time=departure_time,
        days=days,
        ac_enabled=ac_enabled,
        temperature=temperature,
        duration_min=duration_min,
        battery_warm=battery_warm,
        seat_heat_driver_level=seat_heat_driver_level,
        seat_heat_passenger_level=seat_heat_passenger_level,
        seat_vent_driver_level=seat_vent_driver_level,
        seat_vent_passenger_level=seat_vent_passenger_level,
        steering_heat=steering_heat,
        timer_id=timer_id,
    )
    ref_ts = float(now_ts if now_ts is not None else time.time())
    checked_at = datetime.fromtimestamp(ref_ts, tz=_SHANGHAI_TZ).isoformat()
    jwt_updated = False
    new_jwt = ""
    new_exp = 0
    car_vin = ""
    try:
        boot = _bootstrap_gric_vehicle_session(
            token=token,
            device_id=device_id,
            secrets=secrets,
            gric_secret=gric_secret,
            lynkco_appsecret=lynkco_appsecret,
            cached_gric_jwt=cached_gric_jwt,
            cached_gric_jwt_exp=cached_gric_jwt_exp,
            session=session,
            now_ts=ref_ts,
        )
        jwt_updated = boot["gric_jwt_updated"]
        new_jwt = boot["new_gric_jwt"]
        new_exp = boot["new_gric_jwt_exp"]
        car_vin = boot["car_vin"]
        veh_client = boot["veh_client"]
        if veh_client is None:
            return {
                "ok": False,
                "message": "未查询到绑定车辆",
                "vin": "",
                "endpoint": EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V1,
                "protocol_version": "",
                "payload": payload_v1,
                "raw_data": None,
                "checked_at": checked_at,
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }

        def _fmt_err(resp_obj: Mapping[str, Any]) -> str:
            ec, em = _extract_code_and_msg(resp_obj)
            return redact_text(
                f"{ec}: {em}" if ec and em else (em or ec or "接口不可用")
            )[:90]

        attempts: list[tuple[str, str, dict[str, Any], bool]] = [
            ("v1", EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V1, payload_v1, True),
            ("v2", EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V2, payload_v2, False),
        ]
        err_notes: list[str] = []
        last_ep = EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V1
        last_payload = payload_v1
        last_raw: Any = None
        for ver_tag, ep, body_obj, use_v1_flag in attempts:
            last_ep = ep
            last_payload = body_obj
            try:
                resp = veh_client.set_travel_plan(body_obj, use_v1=use_v1_flag)
            except PermissionError:
                raise
            except RuntimeError as exc:
                err_notes.append(f"{ver_tag}: {redact_text(str(exc))[:80]}")
                continue
            last_raw = resp.get("data")
            if is_api_ok(resp):
                return {
                    "ok": True,
                    "message": "原车预约出行计划已同步" if enabled else "原车预约出行计划已关闭",
                    "vin": car_vin,
                    "endpoint": ep,
                    "protocol_version": ver_tag,
                    "payload": body_obj,
                    "raw_data": last_raw,
                    "checked_at": checked_at,
                    "gric_jwt_updated": jwt_updated,
                    "new_gric_jwt": new_jwt,
                    "new_gric_jwt_exp": new_exp,
                }
            err_notes.append(f"{ver_tag}: {_fmt_err(resp)}")

        return {
            "ok": False,
            "message": redact_text(" / ".join(err_notes) or "原车预约出行接口不可用")[:180],
            "vin": car_vin,
            "endpoint": last_ep,
            "protocol_version": "",
            "payload": last_payload,
            "raw_data": last_raw,
            "checked_at": checked_at,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }
    except Exception as exc:
        return {
            "ok": False,
            "message": redact_text(str(exc))[:180],
            "vin": car_vin,
            "endpoint": EP_GRIC_CHARGE_SET_TRAVEL_PLAN_V1,
            "protocol_version": "",
            "payload": payload_v1,
            "raw_data": None,
            "checked_at": checked_at,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }


def fetch_gric_trip_trackpoints(
    *,
    token: str,
    device_id: str = "",
    secrets: Mapping[str, str] | None = None,
    gric_secret: str = "",
    trip_id: str,
    trip_report_time: str | int | None = None,
    lynkco_appsecret: str = "",
    cached_gric_jwt: str = "",
    cached_gric_jwt_exp: int = 0,
    session: requests.Session | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """按需查询指定行程的完整 GPS 轨迹点列表。"""
    cleaned_trip_id = str(trip_id or "").strip()
    if not cleaned_trip_id:
        raise ValueError("trip_id 不能为空")
    ref_ts = float(now_ts if now_ts is not None else time.time())
    checked_at = datetime.fromtimestamp(ref_ts, tz=_SHANGHAI_TZ).isoformat()
    jwt_updated = False
    new_jwt = ""
    new_exp = 0
    car_vin = ""
    try:
        boot = _bootstrap_gric_vehicle_session(
            token=token,
            device_id=device_id,
            secrets=secrets,
            gric_secret=gric_secret,
            lynkco_appsecret=lynkco_appsecret,
            cached_gric_jwt=cached_gric_jwt,
            cached_gric_jwt_exp=cached_gric_jwt_exp,
            session=session,
            now_ts=ref_ts,
        )
        jwt_updated = boot["gric_jwt_updated"]
        new_jwt = boot["new_gric_jwt"]
        new_exp = boot["new_gric_jwt_exp"]
        car_vin = boot["car_vin"]
        veh_client = boot["veh_client"]
        if veh_client is None:
            return {
                "ok": False,
                "message": "未查询到绑定车辆",
                "vin": "",
                "trip_id": cleaned_trip_id,
                "trackpoints": [],
                "raw_data": None,
                "checked_at": checked_at,
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }
        resp = veh_client.get_trip_trackpoints(cleaned_trip_id, trip_report_time=trip_report_time)
        if not is_api_ok(resp):
            ec, em = _extract_code_and_msg(resp)
            return {
                "ok": False,
                "message": redact_text(f"{ec}: {em}" if ec and em else (em or ec or "轨迹点查询失败"))[:180],
                "vin": car_vin,
                "trip_id": cleaned_trip_id,
                "trackpoints": [],
                "raw_data": resp.get("data"),
                "checked_at": checked_at,
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }
        raw_data = resp.get("data")
        points, _ = _extract_paged_items(raw_data, "trackpoints", "trackPoints", "points")
        norm_points = _normalize_trackpoint_list(points)
        return {
            "ok": True,
            "message": "行程轨迹查询成功",
            "vin": car_vin,
            "trip_id": cleaned_trip_id,
            "trackpoints": norm_points,
            "raw_data": raw_data,
            "checked_at": checked_at,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }
    except Exception as exc:
        return {
            "ok": False,
            "message": redact_text(str(exc))[:180],
            "vin": car_vin,
            "trip_id": cleaned_trip_id,
            "trackpoints": [],
            "raw_data": None,
            "checked_at": checked_at,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }


def fetch_gric_charging_records(
    *,
    token: str,
    device_id: str = "",
    secrets: Mapping[str, str] | None = None,
    gric_secret: str = "",
    lynkco_appsecret: str = "",
    cached_gric_jwt: str = "",
    cached_gric_jwt_exp: int = 0,
    page_num: int = 1,
    page_size: int = 20,
    session: requests.Session | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """按需查询 GRIC 充电记录分页列表。"""
    ref_ts = float(now_ts if now_ts is not None else time.time())
    checked_at = datetime.fromtimestamp(ref_ts, tz=_SHANGHAI_TZ).isoformat()
    pn, ps = max(1, int(page_num)), max(1, int(page_size))
    jwt_updated = False
    new_jwt = ""
    new_exp = 0
    car_vin = ""
    try:
        boot = _bootstrap_gric_vehicle_session(
            token=token,
            device_id=device_id,
            secrets=secrets,
            gric_secret=gric_secret,
            lynkco_appsecret=lynkco_appsecret,
            cached_gric_jwt=cached_gric_jwt,
            cached_gric_jwt_exp=cached_gric_jwt_exp,
            session=session,
            now_ts=ref_ts,
        )
        jwt_updated = boot["gric_jwt_updated"]
        new_jwt = boot["new_gric_jwt"]
        new_exp = boot["new_gric_jwt_exp"]
        car_vin = boot["car_vin"]
        veh_client = boot["veh_client"]
        if veh_client is None:
            return {
                "ok": False,
                "message": "未查询到绑定车辆",
                "vin": "",
                "page_num": pn,
                "page_size": ps,
                "total": 0,
                "records": [],
                "raw_data": None,
                "checked_at": checked_at,
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }
        resp = veh_client.get_charging_records(page_num=pn, page_size=ps, now_ts=ref_ts)
        if not is_api_ok(resp):
            ec, em = _extract_code_and_msg(resp)
            if (
                (ec.strip().upper() == "00A01" or "404" in em)
                and veh_client.base_url.rstrip("/") != GRIC_API_BASE_URL.rstrip("/")
            ):
                try:
                    hub_resp = veh_client.get_charging_records(
                        page_num=pn,
                        page_size=ps,
                        now_ts=ref_ts,
                        base_url=GRIC_API_BASE_URL,
                    )
                except Exception:
                    hub_resp = None
                if hub_resp is not None and is_api_ok(hub_resp):
                    resp = hub_resp
        if not is_api_ok(resp):
            ec, em = _extract_code_and_msg(resp)
            gric_err = f"{ec}: {em}" if ec and em else (em or ec or "充电记录查询失败")
            if ec.strip().upper() == "00A01" or "404" in gric_err:
                clean_msg = (
                    "当前车型 GRIC 网关未开放历史充电记录接口（00A01: 404 Not Found）；"
                    "家充桩与公共充电订单由浩瀚能源独立账户托管，暂不支持直连拉取。"
                )
            else:
                clean_msg = redact_text(gric_err)[:180]
            return {
                "ok": False,
                "message": clean_msg,
                "vin": car_vin,
                "page_num": pn,
                "page_size": ps,
                "total": None,
                "records": [],
                "raw_data": resp.get("data"),
                "checked_at": checked_at,
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }
        raw_data = resp.get("data")
        records, total = _extract_paged_items(raw_data, "chargeRecords", "chargingRecords")
        return {
            "ok": True,
            "message": "充电记录查询成功",
            "vin": car_vin,
            "page_num": pn,
            "page_size": ps,
            "total": total,
            "records": records,
            "raw_data": raw_data,
            "checked_at": checked_at,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }
    except Exception as exc:
        return {
            "ok": False,
            "message": redact_text(str(exc))[:180],
            "vin": car_vin,
            "page_num": pn,
            "page_size": ps,
            "total": None,
            "records": [],
            "raw_data": None,
            "checked_at": checked_at,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }


# ---------------------------------------------------------------- 远程车控引擎 ----
def _parse_strict_float(raw: Any, name: str, lo: float, hi: float) -> float:
    if isinstance(raw, bool):
        raise ValueError(f"参数 {name} 必须为数值，不能为布尔值")
    try:
        val = float(raw)
    except (TypeError, ValueError):
        raise ValueError(f"参数 {name} 必须为有效数值") from None
    if val != val or val < lo or val > hi:
        raise ValueError(f"参数 {name} 超出允许范围 [{lo}, {hi}]: {raw!r}")
    return round(val, 1)


def _parse_strict_int(raw: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"参数 {name} 必须为整数，不能为布尔值")
    if isinstance(raw, float):
        if not raw.is_integer():
            raise ValueError(f"参数 {name} 必须为整数: {raw!r}")
        val = int(raw)
    elif isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned or not cleaned.lstrip("+-").isdigit():
            raise ValueError(f"参数 {name} 必须为整数: {raw!r}")
        val = int(cleaned)
    else:
        raise ValueError(f"参数 {name} 必须为整数: {raw!r}")
    if val < lo or val > hi:
        raise ValueError(f"参数 {name} 超出允许范围 [{lo}, {hi}]: {raw!r}")
    return val


def _validate_remote_control_params(
    action: str,
    params: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not isinstance(action, str) or action not in REMOTE_CONTROL_ACTIONS:
        raise ValueError(f"不支持的远程车控动作: {action!r}")
    if params is None:
        raw_params: Mapping[str, Any] = {}
    elif isinstance(params, Mapping):
        raw_params = params
    else:
        raise ValueError("params 必须为字典对象")

    normalized: dict[str, Any] = {}
    if action == "climate_start":
        temp_raw = raw_params.get("temperature", 22.0)
        dur_raw = raw_params.get("duration_min", 15)
        normalized["temperature"] = _parse_strict_float(temp_raw, "temperature", 15.5, 30.0)
        normalized["duration_min"] = _parse_strict_int(dur_raw, "duration_min", 5, 30)
    elif action in ("seat_heat", "seat_ventilation"):
        seat_raw = raw_params.get("seat", "driver")
        if not isinstance(seat_raw, str) or seat_raw.strip() not in ("driver", "passenger"):
            raise ValueError(f"参数 seat 仅支持 'driver' 或 'passenger': {seat_raw!r}")
        level_raw = raw_params.get("level", 2)
        dur_raw = raw_params.get("duration_min", 15)
        normalized["seat"] = seat_raw.strip()
        normalized["level"] = _parse_strict_int(level_raw, "level", 0, 3)
        normalized["duration_min"] = _parse_strict_int(dur_raw, "duration_min", 5, 30)
    elif action in ("steering_heat", "cabin_ventilation", "defrost", "rapid_warm", "rapid_cool"):
        enable_raw = raw_params.get("enable", True)
        if not isinstance(enable_raw, bool):
            raise ValueError(f"参数 enable 必须为布尔值: {enable_raw!r}")
        dur_raw = raw_params.get("duration_min", 15)
        normalized["enable"] = enable_raw
        normalized["duration_min"] = _parse_strict_int(dur_raw, "duration_min", 5, 30)
    return normalized


def _is_rc_sync_dispatch_error(resp: Mapping[str, Any] | None) -> bool:
    """仅当网关同步拒绝且未生成任何 sessionId（指令绝未下发至车辆）时允许切换候选协议。"""
    if not isinstance(resp, Mapping) or is_api_ok(resp):
        return False
    data = resp.get("data")
    if isinstance(data, Mapping) and _first_present(data, "sessionId", "eventId", "commandId", "taskId"):
        return False
    if isinstance(data, str) and data.strip():
        return False
    ec, _ = _extract_code_and_msg(resp)
    ec_up = ec.strip().upper()
    return (
        ec_up in ("1000N001", "00A01", "400", "404", "500")
        or ec_up.startswith("1051P")
        or ec_up.startswith("1000P")
    )


def _is_rc_busy_error(resp: Mapping[str, Any] | None) -> bool:
    """判定网关是否因车辆仍有上一条指令执行中而同步拒绝（如 `1000B081`），此时应同协议重试而非切换候选。"""
    if not isinstance(resp, Mapping) or is_api_ok(resp):
        return False
    data = resp.get("data")
    if isinstance(data, Mapping) and _first_present(data, "sessionId", "eventId", "commandId", "taskId"):
        return False
    if isinstance(data, str) and data.strip():
        return False
    ec, em = _extract_code_and_msg(resp)
    return ec.strip().upper() == "1000B081" or ("已有指令在执行" in em) or ("command in progress" in em.lower())


def _build_remote_control_candidates(
    action: str,
    normalized_params: Mapping[str, Any],
    *,
    tsp_platform: str = "2",
    tbox_platform: str = "",
    pin_code: str = "",
) -> list[tuple[str, str, dict[str, Any]]]:
    """根据动作、`tspPlatform` 与 `tboxPlatform` 构造有序候选 `(endpoint, service_id, body_dict)` 列表。

    严格遵循 APK `RemoteControlReq(command, serviceId, setting)` / `EnergyBaseRequest` 契约：
    顶层禁止携带 `operationScheduling`（否则 GRIC 返回 `1000N001: 内部错误`），
    定时信息仅在 RCE/RCE_2/RSH/RCC 等需要时置于 `setting.operationScheduling`。
    """
    is_v3 = str(tsp_platform or "2").strip() not in ("1", "2")
    cleaned_pin = str(pin_code or "").strip()
    if cleaned_pin:
        register_secret_value(cleaned_pin)

    def _pack(
        endpoint: str,
        command: str,
        service_id: str,
        service_params: list[dict[str, Any]],
        setting_scheduling: dict[str, Any] | None = None,
    ) -> tuple[str, str, dict[str, Any]]:
        setting: dict[str, Any] = {}
        if setting_scheduling is not None:
            setting["operationScheduling"] = setting_scheduling
        setting["serviceParameters"] = service_params
        body: dict[str, Any] = {
            "command": command,
            "serviceId": service_id,
            "setting": setting,
        }
        if cleaned_pin:
            body["pinCode"] = cleaned_pin
        return endpoint, service_id, body

    rce_first, rce_second = (
        ("RCE_2", "RCE") if str(tbox_platform or "").strip() == "0" else ("RCE", "RCE_2")
    )

    if action == "lock_doors":
        return [_pack(EP_GRIC_REMOTE_CONTROL, "start", "RDL", [{"key": "door", "value": "all"}])]
    if action == "unlock_doors":
        return [_pack(EP_GRIC_REMOTE_CONTROL, "stop", "RDU", [{"key": "door", "value": "all"}])]
    if action == "find_car_horn_flash":
        return [_pack(EP_GRIC_REMOTE_CONTROL, "start", "RHL", [{"key": "rhl", "value": "horn-light-flash"}])]
    if action == "find_car_flash":
        return [_pack(EP_GRIC_REMOTE_CONTROL, "start", "RHL", [{"key": "rhl", "value": "light-flash"}])]
    if action == "close_windows":
        return [_pack(EP_GRIC_REMOTE_CONTROL, "stop", "RWS", [{"key": "target", "value": "window"}])]
    if action == "vent_windows":
        return [_pack(EP_GRIC_REMOTE_CONTROL, "start", "RWS", [{"key": "target", "value": "ventilate"}])]
    if action == "open_windows":
        # APK WindowSunshade.OPEN_WINDOW + QuickControlParams.getWindowSunshadeReq
        return [_pack(EP_GRIC_REMOTE_CONTROL, "start", "RWS", [{"key": "target", "value": "window"}])]
    if action == "unlock_trunk":
        sid = "RDU" if is_v3 else "RTU"
        return [_pack(EP_GRIC_REMOTE_CONTROL, "start", sid, [{"key": "target", "value": "trunk"}])]
    if action == "lock_trunk":
        if is_v3:
            return [_pack(EP_GRIC_REMOTE_CONTROL, "start", "RDL", [{"key": "door", "value": "all"}])]
        return [_pack(EP_GRIC_REMOTE_CONTROL, "start", "RTL", [{"key": "target", "value": "trunk"}])]
    if action == "climate_start":
        duration = int(normalized_params["duration_min"])
        temp = float(normalized_params["temperature"])
        zaf_std = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "S0",
            "ZAF",
            [
                {"key": "AC", "value": True},
                {"key": "AC.temp", "value": f"{temp:.1f}"},
                {"key": "AC.duration", "value": duration},
            ],
        )
        rce_1 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "start",
            rce_first,
            [
                {"key": "rce.conditioner", "value": "1"},
                {"key": "rce.temp", "value": f"{temp:.1f}"},
            ],
            {"duration": duration},
        )
        rce_2 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "start",
            rce_second,
            [
                {"key": "rce.conditioner", "value": "1"},
                {"key": "rce.temp", "value": f"{temp:.1f}"},
            ],
            {"duration": duration},
        )
        rcc = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "start",
            "RCC",
            [
                {"key": "rcc.conditioner", "value": "1"},
                {"key": "rcc.temp", "value": f"{temp:.1f}"},
            ],
            {"duration": duration},
        )
        if is_v3:
            return [zaf_std, rce_1, rce_2, rcc]
        return [rce_1, rce_2, rcc, zaf_std]
    if action == "climate_stop":
        zaf_stop = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "S0",
            "ZAF",
            [{"key": "AC", "value": False}],
        )
        rce_1_stop = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_first,
            [{"key": "rce.conditioner", "value": "1"}],
        )
        rce_1_stop_full = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_first,
            [{"key": "rce.conditioner", "value": "1"}, {"key": "rce.temp", "value": "22.0"}],
            {"duration": 0},
        )
        rce_2_stop = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_second,
            [{"key": "rce.conditioner", "value": "1"}],
        )
        rce_2_stop_full = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_second,
            [{"key": "rce.conditioner", "value": "1"}, {"key": "rce.temp", "value": "22.0"}],
            {"duration": 0},
        )
        rcc_stop = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            "RCC",
            [{"key": "rcc.conditioner", "value": "1"}],
        )
        if is_v3:
            return [zaf_stop, rce_1_stop, rce_1_stop_full, rce_2_stop, rce_2_stop_full, rcc_stop]
        return [rce_1_stop, rce_1_stop_full, rce_2_stop, rce_2_stop_full, rcc_stop, zaf_stop]
    if action == "seat_heat":
        level = int(normalized_params["level"])
        duration = int(normalized_params["duration_min"])
        seat = str(normalized_params["seat"])
        seat_code = "11" if seat == "driver" else "19"
        seat_pos = "front-left" if seat == "driver" else "front-right"
        level_word = {0: "off", 1: "low", 2: "middle", 3: "high"}.get(level, "middle")
        if level > 0:
            zaf_sp: list[dict[str, Any]] = [
                {"key": f"SH.{seat_code}", "value": True},
                {"key": f"SH.{seat_code}.level", "value": str(level)},
                {"key": f"SH.{seat_code}.duration", "value": duration},
            ]
        else:
            zaf_sp = [{"key": f"SH.{seat_code}", "value": False}]
        zaf_seat = _pack(EP_GRIC_REMOTE_CONTROL, "S0", "ZAF", zaf_sp)

        cmd = "start" if level > 0 else "stop"
        sched = {"duration": duration} if level > 0 else None
        # APK SeatReqParams (Mode 1): rce.conditioner="3" + rce.heat.<code>=<level>
        rce_1_code = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_first,
            [
                {"key": "rce.conditioner", "value": "3"},
                {"key": f"rce.heat.{seat_code}", "value": str(level)},
            ],
            sched,
        )
        rce_1_code_stop0 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_first,
            [
                {"key": "rce.conditioner", "value": "3"},
                {"key": f"rce.heat.{seat_code}", "value": "0"},
            ],
            {"duration": 0},
        )
        # APK EnvControlParamsManager.getSeatHeatParams (Mode 2): rce.conditioner="3" + rce.level + rce.heat
        rce_1_pos = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_first,
            [
                {"key": "rce.conditioner", "value": "3"},
                {"key": "rce.level", "value": str(level)},
                {"key": "rce.heat", "value": seat_pos},
            ],
            sched,
        )
        rce_1_pos_stop0 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_first,
            [
                {"key": "rce.conditioner", "value": "3"},
                {"key": "rce.level", "value": "0"},
                {"key": "rce.heat", "value": seat_pos},
            ],
            {"duration": 0},
        )
        rce_2_code = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_second,
            [
                {"key": "rce.conditioner", "value": "3"},
                {"key": f"rce.heat.{seat_code}", "value": str(level)},
            ],
            sched,
        )
        rce_2_pos = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_second,
            [
                {"key": "rce.conditioner", "value": "3"},
                {"key": "rce.level", "value": str(level)},
                {"key": "rce.heat", "value": seat_pos},
            ],
            sched,
        )
        # GEEA 1.0 getSeatHeatParams (RSH with rce.conditioner="3") & legacy RSH variants
        rsh_geea10 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RSH",
            [
                {"key": "rce.conditioner", "value": "3"},
                {"key": "rce.level", "value": str(level)},
                {"key": "rce.heat", "value": seat_pos},
            ],
            sched,
        )
        rsh_pos = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RSH",
            [{"key": "rsh.seat", "value": seat_pos}, {"key": "rsh.level", "value": str(level)}],
            sched,
        )
        rsh_pos_word = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RSH",
            [{"key": "rsh.seat", "value": seat_pos}, {"key": "rsh.level", "value": level_word}],
            sched,
        )
        rcc_pos = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RCC",
            [{"key": "rcc.target", "value": seat_pos}, {"key": "rcc.level", "value": str(level)}],
            sched,
        )
        rsh_legacy = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RSH",
            [{"key": "rsh.seat", "value": seat}, {"key": "rsh.level", "value": str(level)}],
            sched,
        )
        rce_fallbacks = (
            [rce_1_code]
            + ([rce_1_code_stop0] if level == 0 else [])
            + [rce_1_pos]
            + ([rce_1_pos_stop0] if level == 0 else [])
            + [
                rce_2_code,
                rce_2_pos,
                rsh_geea10,
                rsh_pos,
                rsh_pos_word,
                rcc_pos,
            ]
        )
        if is_v3:
            return [zaf_seat, *rce_fallbacks, rsh_legacy]
        return [rsh_legacy, *rce_fallbacks, zaf_seat]
    if action == "steering_heat":
        enable = bool(normalized_params["enable"])
        duration = int(normalized_params["duration_min"])
        if enable:
            # 07 EM-P C_ZAF_6="Y" (no level list) -> plain SW=True + SW.duration first
            zaf_sw_plain = _pack(
                EP_GRIC_REMOTE_CONTROL,
                "S0",
                "ZAF",
                [
                    {"key": "SW", "value": True},
                    {"key": "SW.duration", "value": duration},
                ],
            )
            zaf_sw_lvl = _pack(
                EP_GRIC_REMOTE_CONTROL,
                "S0",
                "ZAF",
                [
                    {"key": "SW", "value": True},
                    {"key": "SW.level", "value": "3"},
                    {"key": "SW.duration", "value": duration},
                ],
            )
            zaf_sw_list = [zaf_sw_plain, zaf_sw_lvl]
        else:
            zaf_sw_list = [
                _pack(
                    EP_GRIC_REMOTE_CONTROL,
                    "S0",
                    "ZAF",
                    [{"key": "SW", "value": False}],
                )
            ]

        cmd = "start" if enable else "stop"
        sched = {"duration": duration} if enable else None
        level_val = "3" if enable else "0"
        heat_flag = "1" if enable else "0"
        # APK EnvControlParamsManager.getStreelWheelParams: rce.conditioner="5" + rce.heat="steering_wheel"
        rce_1_official = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_first,
            [
                {"key": "rce.conditioner", "value": "5"},
                {"key": "rce.heat", "value": "steering_wheel"},
            ],
            sched,
        )
        rce_1_official_stop0 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_first,
            [
                {"key": "rce.conditioner", "value": "5"},
                {"key": "rce.heat", "value": "steering_wheel"},
            ],
            {"duration": 0},
        )
        rce_2_official = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_second,
            [
                {"key": "rce.conditioner", "value": "5"},
                {"key": "rce.heat", "value": "steering_wheel"},
            ],
            sched,
        )
        rcc_target_lvl = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RCC",
            [{"key": "rcc.target", "value": "steering_wheel"}, {"key": "rcc.level", "value": level_val}],
            sched,
        )
        rcc_alias_lvl = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RCC",
            [{"key": "rcc.target", "value": "steer_wheel"}, {"key": "rcc.level", "value": level_val}],
            sched,
        )
        rcc_sw_target = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RCC",
            [{"key": "rcc.target", "value": "steering_wheel"}, {"key": "rcc.heat", "value": heat_flag}],
            sched,
        )
        rcc_sw_heat = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RCC",
            [{"key": "rcc.heat", "value": "steering_wheel"}, {"key": "rcc.level", "value": level_val}],
            sched,
        )
        rwr_empty = _pack(EP_GRIC_REMOTE_CONTROL, cmd, "RWR", [], sched)
        rwr_heat = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RWR",
            [{"key": "rce.heat", "value": "steering_wheel"}],
            sched,
        )
        rcc_legacy = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RCC",
            [{"key": "rcc.target", "value": "steering"}, {"key": "rcc.heat", "value": heat_flag}],
            sched,
        )
        sw_fallbacks = (
            [rce_1_official]
            + ([rce_1_official_stop0] if not enable else [])
            + [
                rce_2_official,
                rcc_target_lvl,
                rcc_alias_lvl,
                rcc_sw_target,
                rcc_sw_heat,
                rwr_empty,
                rwr_heat,
            ]
        )
        if is_v3:
            return [*zaf_sw_list, *sw_fallbacks]
        return [rcc_legacy, *sw_fallbacks, *zaf_sw_list]
    if action == "seat_ventilation":
        level = int(normalized_params["level"])
        duration = int(normalized_params["duration_min"])
        seat = str(normalized_params["seat"])
        seat_code = "11" if seat == "driver" else "19"
        seat_pos = "front-left" if seat == "driver" else "front-right"
        if level > 0:
            zaf_sv_sp: list[dict[str, Any]] = [
                {"key": f"SV.{seat_code}", "value": True},
                {"key": f"SV.{seat_code}.level", "value": str(level)},
                {"key": f"SV.{seat_code}.duration", "value": duration},
            ]
        else:
            zaf_sv_sp = [{"key": f"SV.{seat_code}", "value": False}]
        zaf_sv = _pack(EP_GRIC_REMOTE_CONTROL, "S0", "ZAF", zaf_sv_sp)

        cmd = "start" if level > 0 else "stop"
        sched = {"duration": duration} if level > 0 else None
        # APK SeatReqParams.setSeatVent (rce.conditioner="4" + rce.ventilation.<code>=<level>)
        rce_1_code = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_first,
            [
                {"key": "rce.conditioner", "value": "4"},
                {"key": f"rce.ventilation.{seat_code}", "value": str(level)},
            ],
            sched,
        )
        rce_1_code_stop0 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_first,
            [
                {"key": "rce.conditioner", "value": "4"},
                {"key": f"rce.ventilation.{seat_code}", "value": "0"},
            ],
            {"duration": 0},
        )
        # APK EnvControlParamsManager.getSeatVentParams (rce.conditioner="4" + rce.level + rce.ventilation)
        rce_1_pos = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_first,
            [
                {"key": "rce.conditioner", "value": "4"},
                {"key": "rce.level", "value": str(level)},
                {"key": "rce.ventilation", "value": seat_pos},
            ],
            sched,
        )
        rce_1_pos_stop0 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_first,
            [
                {"key": "rce.conditioner", "value": "4"},
                {"key": "rce.level", "value": "0"},
                {"key": "rce.ventilation", "value": seat_pos},
            ],
            {"duration": 0},
        )
        rce_2_code = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_second,
            [
                {"key": "rce.conditioner", "value": "4"},
                {"key": f"rce.ventilation.{seat_code}", "value": str(level)},
            ],
            sched,
        )
        rce_2_pos = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_second,
            [
                {"key": "rce.conditioner", "value": "4"},
                {"key": "rce.level", "value": str(level)},
                {"key": "rce.ventilation", "value": seat_pos},
            ],
            sched,
        )
        rsv_geea10 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RSV",
            [
                {"key": "rce.conditioner", "value": "4"},
                {"key": "rce.level", "value": str(level)},
                {"key": "rce.ventilation", "value": seat_pos},
            ],
            sched,
        )
        rsv_pos = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RSV",
            [{"key": "rsv.seat", "value": seat_pos}, {"key": "rsv.level", "value": str(level)}],
            sched,
        )
        if is_v3:
            return (
                [zaf_sv, rce_1_code]
                + ([rce_1_code_stop0] if level == 0 else [])
                + [rce_1_pos]
                + ([rce_1_pos_stop0] if level == 0 else [])
                + [rce_2_code, rce_2_pos, rsv_geea10, rsv_pos]
            )
        return (
            [rce_1_pos]
            + ([rce_1_pos_stop0] if level == 0 else [])
            + [rce_1_code]
            + ([rce_1_code_stop0] if level == 0 else [])
            + [rce_2_pos, rce_2_code, rsv_geea10, rsv_pos, zaf_sv]
        )
    if action == "cabin_ventilation":
        enable = bool(normalized_params["enable"])
        duration = int(normalized_params["duration_min"])
        if enable:
            zaf_cv_list = [
                _pack(
                    EP_GRIC_REMOTE_CONTROL,
                    "S0",
                    "ZAF",
                    [
                        {"key": "CV", "value": True},
                        {"key": "CV.duration", "value": duration},
                    ],
                ),
                _pack(
                    EP_GRIC_REMOTE_CONTROL,
                    "S0",
                    "ZAF",
                    [
                        {"key": "CV", "value": True},
                        {"key": "CV.level", "value": "1"},
                        {"key": "CV.duration", "value": duration},
                    ],
                ),
            ]
        else:
            zaf_cv_list = [
                _pack(
                    EP_GRIC_REMOTE_CONTROL,
                    "S0",
                    "ZAF",
                    [{"key": "CV", "value": False}],
                )
            ]
        cmd = "start" if enable else "stop"
        sched = {"duration": duration} if enable else None
        # APK QuickControlParams.getCabinVentilationV1Req & EnvControlParamsManager.getRemoteCabinVentilationParams
        rce_1_cv = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_first,
            [{"key": "rce.conditioner", "value": "50"}, {"key": "rce.ventilation", "value": "cabin"}],
            sched,
        )
        rce_1_cv_stop0 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_first,
            [{"key": "rce.conditioner", "value": "50"}, {"key": "rce.ventilation", "value": "cabin"}],
            {"duration": 0},
        )
        rcc_cv = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            "RCC",
            [{"key": "rcc.conditioner", "value": "50"}, {"key": "rcc.ventilation", "value": "0"}],
            sched,
        )
        cv_legacy = [rce_1_cv] + ([rce_1_cv_stop0] if not enable else []) + [rcc_cv]
        if is_v3:
            return [*zaf_cv_list, *cv_legacy]
        return [*cv_legacy, *zaf_cv_list]
    if action == "defrost":
        enable = bool(normalized_params["enable"])
        duration = int(normalized_params["duration_min"])
        if enable:
            zaf_df = _pack(
                EP_GRIC_REMOTE_CONTROL,
                "S0",
                "ZAF",
                [
                    {"key": "DF", "value": True},
                    {"key": "DF.level", "value": "2"},
                    {"key": "DF.duration", "value": duration},
                ],
            )
        else:
            zaf_df = _pack(
                EP_GRIC_REMOTE_CONTROL,
                "S0",
                "ZAF",
                [{"key": "DF", "value": False}],
            )
        cmd = "start" if enable else "stop"
        sched = {"duration": duration} if enable else None
        # APK EnvironmentAdjustment.OPEN_DEFROST/CLOSE_DEFROST + QuickControlParams.getEnvironmentRequest
        rce_1_df = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_first,
            [{"key": "rce.conditioner", "value": "2"}],
            sched,
        )
        rce_1_df_stop0 = _pack(
            EP_GRIC_REMOTE_CONTROL,
            "stop",
            rce_first,
            [{"key": "rce.conditioner", "value": "2"}],
            {"duration": 0},
        )
        rce_2_df = _pack(
            EP_GRIC_REMOTE_CONTROL,
            cmd,
            rce_second,
            [{"key": "rce.conditioner", "value": "2"}],
            sched,
        )
        df_legacy = [rce_1_df] + ([rce_1_df_stop0] if not enable else []) + [rce_2_df]
        if is_v3:
            return [zaf_df, *df_legacy]
        return [*df_legacy, zaf_df]
    if action == "rapid_warm":
        enable = bool(normalized_params["enable"])
        duration = int(normalized_params["duration_min"])
        # APK ZAFReqParams.setRWParameters
        rw_sp: list[dict[str, Any]] = (
            [{"key": "RW", "value": True}, {"key": "RW.duration", "value": duration}]
            if enable
            else [{"key": "RW", "value": False}]
        )
        return [_pack(EP_GRIC_REMOTE_CONTROL, "S0", "ZAF", rw_sp)]
    if action == "rapid_cool":
        enable = bool(normalized_params["enable"])
        duration = int(normalized_params["duration_min"])
        # APK ZAFReqParams.setRCParameters
        rc_sp: list[dict[str, Any]] = (
            [{"key": "RC", "value": True}, {"key": "RC.duration", "value": duration}]
            if enable
            else [{"key": "RC", "value": False}]
        )
        return [_pack(EP_GRIC_REMOTE_CONTROL, "S0", "ZAF", rc_sp)]
    if action == "charge_start":
        return [_pack(EP_GRIC_CHARGE_CONTROL, "start", "RCS", [{"key": "rcs.restart", "value": "1"}])]
    if action == "charge_stop":
        return [_pack(EP_GRIC_CHARGE_CONTROL, "stop", "RCS", [{"key": "rcs.terminate", "value": "1"}])]
    raise ValueError(f"不支持的远程车控动作: {action!r}")


def _build_remote_control_request(
    action: str,
    normalized_params: Mapping[str, Any],
    *,
    tsp_platform: str = "2",
    tbox_platform: str = "",
    pin_code: str = "",
) -> tuple[str, str, dict[str, Any]]:
    """根据动作与车辆 `tspPlatform`（2 vs 3）返回首选 `(endpoint, service_id, body_dict)`。"""
    return _build_remote_control_candidates(
        action,
        normalized_params,
        tsp_platform=tsp_platform,
        tbox_platform=tbox_platform,
        pin_code=pin_code,
    )[0]


def _normalize_command_status(payload: Mapping[str, Any] | None) -> tuple[str, str, str]:
    """解析 `queryProcessResult` 响应，返回 `(normalized_status, raw_status, message)`。"""
    if not isinstance(payload, Mapping):
        return "failed", "", "无效的轮询响应"
    if not is_api_ok(payload):
        ec, em = _extract_code_and_msg(payload)
        return "failed", ec, redact_text(em or ec or "指令状态查询失败")[:160]

    data = payload.get("data")
    if not isinstance(data, Mapping):
        raw_val = _safe_str(data)
        return _classify_status_token(raw_val), raw_val, ""

    service_status = _safe_str(
        _first_present(data, "commandStatus", "serviceStatus", "processStatus", "status", "state", "cmdStatus")
    )
    service_result = _safe_str(_first_present(data, "serviceResult", "result", "cmdResult"))
    desc = _safe_str(
        _first_present(data, "message", "msg", "desc", "cmdDesc", "CMD_SUCCESS_DESC", "errorMsg")
    )

    # 先判断明确的终态结果（如 serviceStatus=serviceProcessingFinished 但 serviceResult=CMD_TIMEOUT/FAILED）
    if service_result:
        res_norm = _classify_status_token(service_result)
        if res_norm in ("failed", "timeout"):
            return res_norm, service_result, desc
        if res_norm == "success":
            return "success", service_result, desc

    if service_status:
        st_norm = _classify_status_token(service_status)
        if st_norm != "unknown":
            return st_norm, service_status, desc

    return "processing", service_status or service_result, desc


def _classify_status_token(raw: str) -> str:
    token = str(raw or "").strip().lower()
    if not token:
        return "unknown"
    if token in (
        "cmd_timeout",
        "timeout",
        "timed_out",
        "expired",
        "4",
    ) or "timeout" in token:
        return "timeout"
    if token in (
        "cmd_fail",
        "cmd_failed",
        "fail",
        "failed",
        "error",
        "rejected",
        "cancelled",
        "canceled",
        "3",
        "-1",
    ) or "fail" in token or "error" in token:
        return "failed"
    if token in (
        "cmd_success",
        "success",
        "succeeded",
        "serviceprocessingfinished",
        "finished",
        "completed",
        "ok",
        "2",
    ) or "success" in token or "finished" in token:
        return "success"
    if token in (
        "serviceprocessingstarted",
        "processing",
        "pending",
        "running",
        "in_progress",
        "submitted",
        "queued",
        "waiting",
        "1",
        "0",
    ) or "processing" in token or "pending" in token:
        return "processing"
    return "unknown"


def execute_gric_remote_control(
    *,
    token: str,
    device_id: str = "",
    secrets: Mapping[str, str] | None = None,
    gric_secret: str = "",
    action: str,
    params: Mapping[str, Any] | None = None,
    pin_code: str = "",
    lynkco_appsecret: str = "",
    cached_gric_jwt: str = "",
    cached_gric_jwt_exp: int = 0,
    poll_result: bool = True,
    poll_attempts: int = 3,
    poll_interval_sec: float = 2.0,
    busy_retries: int = 0,
    busy_retry_delay_sec: float = 3.0,
    preferred_service_id: str = "",
    session: requests.Session | None = None,
    sleep_fn: Callable[[float], Any] | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """
    执行受控 GRIC 远程车控指令并可选异步轮询 `queryProcessResult`。
    - 动作或参数越界直接抛出 `ValueError`（零外网）；
    - `pin_code` 立即登记至全局脱敏表且绝不写入返回体或日志。
    """
    normalized_params = _validate_remote_control_params(action, params)
    action_meta = REMOTE_CONTROL_ACTIONS[action]
    cleaned_pin = str(pin_code or "").strip()
    if cleaned_pin:
        register_secret_value(cleaned_pin)

    ref_ts = float(now_ts if now_ts is not None else time.time())
    executed_at = datetime.fromtimestamp(ref_ts, tz=_SHANGHAI_TZ).isoformat()
    jwt_updated = False
    new_jwt = ""
    new_exp = 0
    car_vin = ""
    service_id = ""
    session_id = ""
    poll_history: list[dict[str, Any]] = []

    try:
        boot = _bootstrap_gric_vehicle_session(
            token=token,
            device_id=device_id,
            secrets=secrets,
            gric_secret=gric_secret,
            lynkco_appsecret=lynkco_appsecret,
            cached_gric_jwt=cached_gric_jwt,
            cached_gric_jwt_exp=cached_gric_jwt_exp,
            session=session,
            now_ts=ref_ts,
        )
        jwt_updated = boot["gric_jwt_updated"]
        new_jwt = boot["new_gric_jwt"]
        new_exp = boot["new_gric_jwt_exp"]
        car_vin = boot["car_vin"]
        veh_client = boot["veh_client"]
        tsp_platform = boot["tsp_platform"]

        if veh_client is None:
            return {
                "ok": False,
                "action": action,
                "action_label": action_meta["label"],
                "service_id": "",
                "session_id": "",
                "command_status": "failed",
                "message": "未查询到绑定车辆，无法执行远程车控。",
                "vin": "",
                "executed_at": executed_at,
                "poll_history": poll_history,
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }

        tbox_platform = _safe_str(boot.get("tbox_platform"))
        candidates = _build_remote_control_candidates(
            action,
            normalized_params,
            tsp_platform=tsp_platform,
            tbox_platform=tbox_platform,
            pin_code=cleaned_pin,
        )
        pref_sid = str(preferred_service_id or "").strip().upper()
        if pref_sid:
            candidates = sorted(candidates, key=lambda item: 0 if item[1].upper() == pref_sid else 1)

        sleeper = sleep_fn if sleep_fn is not None else time.sleep
        max_busy_retries = max(0, int(busy_retries))
        busy_delay = max(0.0, float(busy_retry_delay_sec))
        tried_sids: list[str] = []
        tried_pairs: list[str] = []
        send_resp: dict[str, Any] | None = None
        for idx, (cand_ep, cand_sid, cand_body) in enumerate(candidates):
            service_id = cand_sid
            if cand_sid not in tried_sids:
                tried_sids.append(cand_sid)
            send_resp = veh_client.send_remote_control(cand_body, endpoint=cand_ep)
            if not is_api_ok(send_resp) and _is_rc_busy_error(send_resp) and max_busy_retries > 0:
                for _ in range(max_busy_retries):
                    if busy_delay > 0:
                        sleeper(busy_delay)
                    send_resp = veh_client.send_remote_control(cand_body, endpoint=cand_ep)
                    if is_api_ok(send_resp) or not _is_rc_busy_error(send_resp):
                        break
            if is_api_ok(send_resp):
                break
            cand_ec, _ = _extract_code_and_msg(send_resp)
            pair = f"{cand_sid}:{cand_ec or 'ERR'}"
            if pair not in tried_pairs:
                tried_pairs.append(pair)
            if _is_rc_busy_error(send_resp):
                break
            if idx + 1 < len(candidates) and _is_rc_sync_dispatch_error(send_resp):
                continue
            break
        if send_resp is None or not is_api_ok(send_resp):
            ec, em = _extract_code_and_msg(send_resp)
            base_err = f"{ec}: {em}" if ec and em else (em or ec or "远程车控指令下发失败")
            if len(tried_sids) > 1:
                base_err = f"{base_err}（已依次尝试 {' / '.join(tried_pairs)}）"
            err_text = _redact_pin(base_err, cleaned_pin)[:240]
            return {
                "ok": False,
                "action": action,
                "action_label": action_meta["label"],
                "service_id": service_id,
                "session_id": "",
                "command_status": "failed",
                "message": err_text,
                "vin": car_vin,
                "executed_at": executed_at,
                "poll_history": poll_history,
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }

        send_data = send_resp.get("data")
        if isinstance(send_data, Mapping):
            session_id = _safe_str(
                _first_present(send_data, "sessionId", "eventId", "commandId", "taskId")
            )
        elif isinstance(send_data, str):
            session_id = send_data.strip()

        command_status = "submitted"
        message = f"{action_meta['label']}指令已下发"
        cmd_ok = True

        attempts = max(0, int(poll_attempts))
        interval = max(0.0, float(poll_interval_sec))

        if poll_result and session_id and attempts > 0:
            command_status = "processing"
            for idx in range(1, attempts + 1):
                if idx > 1 and interval > 0:
                    sleeper(interval)
                try:
                    poll_resp = veh_client.query_remote_control_result(session_id)
                    polled_status, raw_status, polled_desc = _normalize_command_status(poll_resp)
                except Exception as exc:
                    polled_status = "processing"
                    raw_status = "poll_error"
                    polled_desc = _redact_pin(str(exc), cleaned_pin)[:140]
                poll_history.append(
                    {
                        "attempt": idx,
                        "status": polled_status,
                        "raw_status": raw_status,
                        "message": _redact_pin(polled_desc, cleaned_pin)[:140],
                    }
                )
                command_status = polled_status
                if polled_status == "success":
                    cmd_ok = True
                    message = _redact_pin(polled_desc, cleaned_pin) or f"{action_meta['label']}执行成功"
                    break
                if polled_status == "failed":
                    cmd_ok = False
                    message = _redact_pin(polled_desc, cleaned_pin) or f"{action_meta['label']}执行失败"
                    break
                if polled_status == "timeout":
                    cmd_ok = False
                    message = _redact_pin(polled_desc, cleaned_pin) or f"{action_meta['label']}执行超时"
                    break
                message = _redact_pin(polled_desc, cleaned_pin) or f"{action_meta['label']}指令处理中"

        return {
            "ok": cmd_ok,
            "action": action,
            "action_label": action_meta["label"],
            "service_id": service_id,
            "session_id": session_id,
            "command_status": command_status,
            "message": _redact_pin(message, cleaned_pin)[:180],
            "vin": car_vin,
            "executed_at": executed_at,
            "poll_history": poll_history,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }
    except Exception as exc:
        return {
            "ok": False,
            "action": action,
            "action_label": action_meta["label"],
            "service_id": service_id,
            "session_id": session_id,
            "command_status": "failed",
            "message": _redact_pin(str(exc), cleaned_pin)[:180],
            "vin": car_vin,
            "executed_at": executed_at,
            "poll_history": poll_history,
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }


def poll_gric_remote_control_result(
    *,
    token: str,
    device_id: str = "",
    secrets: Mapping[str, str] | None = None,
    gric_secret: str = "",
    session_id: str,
    lynkco_appsecret: str = "",
    cached_gric_jwt: str = "",
    cached_gric_jwt_exp: int = 0,
    session: requests.Session | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """按 `session_id` 单次轮询远程车控指令异步执行状态。"""
    cleaned_sid = str(session_id or "").strip()
    if not cleaned_sid:
        raise ValueError("session_id 不能为空")

    ref_ts = float(now_ts if now_ts is not None else time.time())
    checked_at = datetime.fromtimestamp(ref_ts, tz=_SHANGHAI_TZ).isoformat()
    jwt_updated = False
    new_jwt = ""
    new_exp = 0
    car_vin = ""

    try:
        boot = _bootstrap_gric_vehicle_session(
            token=token,
            device_id=device_id,
            secrets=secrets,
            gric_secret=gric_secret,
            lynkco_appsecret=lynkco_appsecret,
            cached_gric_jwt=cached_gric_jwt,
            cached_gric_jwt_exp=cached_gric_jwt_exp,
            session=session,
            now_ts=ref_ts,
        )
        jwt_updated = boot["gric_jwt_updated"]
        new_jwt = boot["new_gric_jwt"]
        new_exp = boot["new_gric_jwt_exp"]
        car_vin = boot["car_vin"]
        veh_client = boot["veh_client"]
        if veh_client is None:
            return {
                "ok": False,
                "action": "",
                "action_label": "",
                "service_id": "",
                "session_id": cleaned_sid,
                "command_status": "failed",
                "message": "未查询到绑定车辆",
                "vin": "",
                "executed_at": checked_at,
                "poll_history": [],
                "gric_jwt_updated": jwt_updated,
                "new_gric_jwt": new_jwt,
                "new_gric_jwt_exp": new_exp,
            }
        poll_resp = veh_client.query_remote_control_result(cleaned_sid)
        polled_status, raw_status, polled_desc = _normalize_command_status(poll_resp)
        cmd_ok = polled_status in ("success", "processing")
        if polled_status == "success":
            msg = polled_desc or "指令执行成功"
        elif polled_status == "processing":
            msg = polled_desc or "指令处理中"
        elif polled_status == "timeout":
            msg = polled_desc or "指令执行超时"
        else:
            msg = polled_desc or "指令执行失败"
        return {
            "ok": cmd_ok,
            "action": "",
            "action_label": "",
            "service_id": "",
            "session_id": cleaned_sid,
            "command_status": polled_status,
            "message": redact_text(msg)[:180],
            "vin": car_vin,
            "executed_at": checked_at,
            "poll_history": [
                {
                    "attempt": 1,
                    "status": polled_status,
                    "raw_status": raw_status,
                    "message": redact_text(polled_desc)[:140],
                }
            ],
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }
    except Exception as exc:
        return {
            "ok": False,
            "action": "",
            "action_label": "",
            "service_id": "",
            "session_id": cleaned_sid,
            "command_status": "failed",
            "message": redact_text(str(exc))[:180],
            "vin": car_vin,
            "executed_at": checked_at,
            "poll_history": [],
            "gric_jwt_updated": jwt_updated,
            "new_gric_jwt": new_jwt,
            "new_gric_jwt_exp": new_exp,
        }


def _run_cli_dry_run() -> int:
    dummy_token = "bearerDRY_RUN_TOKEN_PLACEHOLDER"
    dummy_key = "DRY_RUN_APP_KEY"
    dummy_secret = "DRY_RUN_APP_SECRET_VALUE"
    dummy_gric_secret = "DRY_RUN_GRIC_SECRET_VALUE"
    dummy_vin = "L6T79999X9P000001"
    register_secret_value(dummy_token)
    register_secret_value(dummy_secret)
    register_secret_value(dummy_gric_secret)
    register_secret_value(dummy_vin)

    direct_headers = build_ios_signature(
        "GET",
        EP_AFTERSALE_VEHICLE_FILE,
        token=dummy_token,
        accept="application/json",
        content_type="application/json; charset=UTF-8",
        app_key=dummy_key,
        app_secret=dummy_secret,
    )
    veh_enc = encrypt_vehicle_identifier(dummy_vin)
    gric_headers = _build_gric_headers(
        authorization="Bearer DRY_RUN_JWT",
        device_id="DRY_RUN_DEVICE",
        vehicle_identifier=veh_enc,
        vehicle_series=base64.b64encode(b"DCY11-A2").decode("ascii"),
    )
    gric_sig = build_gric_signature(
        "GET",
        EP_GRIC_VEHICLE_STATUS_LATEST,
        gric_headers,
        secret=dummy_gric_secret,
    )
    payload = {
        "mode": "vehicle_snapshot_dry_run",
        "networkCalls": 0,
        "directEndpoints": [
            EP_USER_INFO,
            EP_MEMBER_INFO,
            EP_ENERGY_EXPIRE,
            EP_ALL_COUNT,
            EP_CHECK_CAR_OWNER,
            EP_AFTERSALE_VEHICLE_FILE,
            EP_VEHICLE_FILE,
            EP_SIM_CERT_RECORD,
            EP_SIM_CERT_RECORD_DETAIL,
            EP_MALL_MESSAGE_PAGING,
            EP_MALL_MESSAGE_UNREAD_COUNT,
            EP_MEMBER_BIRTHDAY_REMINDER,
            EP_ORDER_DEALER_LIST,
        ],
        "gricEndpoints": [
            EP_OAUTH2_ACCESS_CODE,
            EP_GRIC_GET_TOKEN,
            EP_GRIC_FAVORITE_VEHICLES,
            EP_GRIC_VEHICLE_DETAIL,
            EP_GRIC_VEHICLE_STATUS_LATEST,
            EP_GRIC_MESSAGE_COUNT_V2,
            EP_GRIC_MESSAGE_COUNT,
            EP_GRIC_POWER_MODE,
            EP_GRIC_WIDGET_STATUS,
            EP_GRIC_CAPABILITY_AVAILABLE,
            EP_GRIC_PERMISSIONS,
            EP_GRIC_JOURNAL_LOG_ON_OFF,
            EP_GRIC_TRIP_LIST,
            EP_GRIC_TRACKPOINT_LIST,
            EP_GRIC_CHARGE_RECORD_QUERY,
            EP_GRIC_FLOW_QUERY,
            EP_GRIC_OTA_VERSION,
            EP_GRIC_SENTINEL_PHOTOS,
            EP_GRIC_FENCE_PAGE,
            EP_GRIC_DKBS_KEY_LIST,
            EP_GRIC_SHARE_LIST,
            EP_GRIC_REMOTE_CONTROL,
            EP_GRIC_REMOTE_CONTROL_QUERY,
            EP_GRIC_CHARGE_CONTROL,
        ],
        "remoteControlActionCount": len(REMOTE_CONTROL_ACTIONS),
        "directSignatureGenerated": bool(direct_headers.get("x-ca-signature")),
        "gricSignatureGenerated": bool(gric_sig),
        "vinMaskedPreview": mask_vin(dummy_vin),
        "vehicleIdentifierEncryptedLen": len(veh_enc),
        "hasGricSecretEnv": bool(env_value("GEELY_GRIC_SECRET")),
    }
    logger.info("车辆档案与 GRIC 车联离线 Dry-run 完成:\n{}", json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="领克车辆档案、账户扩展与 GRIC 实时车联只读采集 CLI")
    parser.add_argument("--dry-run", action="store_true", help="离线预演签名与 VIN 加密（零外网）")
    parser.add_argument("--no-gric", action="store_true", help="仅采集直连领克网关参数，跳过 GRIC")
    parser.add_argument("--no-extended", action="store_true", help="跳过扩展只读接口")
    parser.add_argument("--mask", action="store_true", help="启用个人数据脱敏与 GPS 坐标剥离")
    args = parser.parse_args(argv)

    load_project_env()
    setup_logging()
    if args.dry_run:
        return _run_cli_dry_run()

    sec_status = inspect_secrets_status()
    if (
        not (sec_status.get("NATIVE_APP_KEY") or {}).get("configured")
        or not (sec_status.get("NATIVE_APP_SECRET") or {}).get("configured")
    ):
        logger.error("缺少 NATIVE_APP_KEY / NATIVE_APP_SECRET（状态文件: {}）。", get_state_file())
        return 1
    try:
        token = load_token()
        creds = resolve_credentials()
    except RuntimeError as exc:
        logger.error("加载凭据失败: {}", redact_text(str(exc)))
        return 1

    res = fetch_vehicle_and_profile_snapshot(
        token=token,
        device_id=creds.get("deviceId") or "",
        gric_secret=env_value("GEELY_GRIC_SECRET"),
        lynkco_appsecret=env_value("GEELY_LYNKCO_APPSECRET"),
        include_gric=not args.no_gric,
        include_extended=not args.no_extended,
        mask_personal_data=bool(args.mask),
    )
    res.pop("new_gric_jwt", None)
    logger.info("采集结果:\n{}", json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
