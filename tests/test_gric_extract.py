# -*- coding: utf-8 -*-
"""GRIC 零抓包提取器、X25519 加密信封与短 Device ID 规范化离线单元测试。"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import MagicMock

from src.lynkco import common
from src.lynkco.gric_seal import (
    SEAL_PREFIX,
    generate_ephemeral_keypair,
    seal_gric_payload,
    unseal_gric_payload,
)
from src.lynkco.vehicle import _build_gric_headers

try:
    import cryptography  # noqa: F401

    _HAS_CRYPTOGRAPHY = True
except ImportError:
    _HAS_CRYPTOGRAPHY = False


def _load_extractor_module():
    mod_path = Path(__file__).resolve().parents[1] / "scripts" / "tools" / "extract_gric_secret.py"
    spec = importlib.util.spec_from_file_location("extract_gric_secret", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _mock_resp(payload: dict, status_code: int = 200) -> MagicMock:
    r = MagicMock()
    r.status_code = status_code
    r.json.return_value = payload
    r.text = json.dumps(payload, ensure_ascii=False)
    return r


class TestGricExtractAndSeal(unittest.TestCase):
    def setUp(self) -> None:
        common.clear_registered_secrets()
        self.ext = _load_extractor_module()

    def tearDown(self) -> None:
        common.clear_registered_secrets()

    def test_device_id_normalized_to_min_18_chars(self) -> None:
        h_short = _build_gric_headers(device_id="abc123")
        self.assertGreaterEqual(len(h_short["x-device-id"]), 18)
        h_short2 = _build_gric_headers(device_id="abc123")
        self.assertEqual(h_short["x-device-id"], h_short2["x-device-id"])

        h_empty = _build_gric_headers(device_id="")
        self.assertGreaterEqual(len(h_empty["x-device-id"]), 18)

        exact_id = "device-id-longer-than-18-chars"
        h_ok = _build_gric_headers(device_id=exact_id)
        self.assertEqual(h_ok["x-device-id"], exact_id)

    def test_anchor_window_candidate_extraction(self) -> None:
        real = "deadbeef0123456789abcdef01234567"
        far = "11111111222222223333333344444444"
        blob = (
            far.encode("ascii")
            + b"\x00" * 5000
            + real.encode("ascii")
            + b"\x00google\x00sdk_gphone64_x86_64\x00Android 13 (API 33)\x00"
        )
        cands = self.ext.collect_cfg_anchor_candidates([blob])
        self.assertIn(real, cands)
        self.assertNotIn(far, cands)

    def test_online_dual_probe_accepts_only_non_00a06_on_both_endpoints(self) -> None:
        bad = "00000000000000000000000000000001"
        flaky = "00000000000000000000000000000002"
        good = "00000000000000000000000000000003"
        sess = MagicMock()
        post_calls = []

        def _post(url, **kwargs):
            idx = len(post_calls)
            post_calls.append(url)
            if idx == 0:
                return _mock_resp({"code": "00A06", "msg": "Signature verification failed."}, 400)
            if idx == 1:
                return _mock_resp({"code": "INVALID_CODE", "msg": "bad authCode"}, 400)
            return _mock_resp({"code": "INVALID_CODE", "msg": "bad authCode"}, 400)

        get_calls = []

        def _get(url, **kwargs):
            idx = len(get_calls)
            get_calls.append(url)
            if idx == 0:
                # 第二个候选未通过第二次交叉验真
                return _mock_resp({"code": "00A06", "msg": "Signature verification failed."}, 400)
            # 第三个候选双接口均穿过签名校验层
            return _mock_resp({"code": "401", "msg": "invalid jwt"}, 401)

        sess.post.side_effect = _post
        sess.get.side_effect = _get
        res = self.ext.verify_candidates_online([bad, flaky, good], session=sess, delay_sec=0)
        self.assertTrue(res["found"])
        self.assertEqual(res["secret"], good)
        self.assertEqual(res["tested"], 3)
        self.assertEqual(res["verified_by"], "online_dual_probe_no_har")

    def test_online_dual_probe_stops_on_429(self) -> None:
        sess = MagicMock()
        sess.post.return_value = _mock_resp({"code": "429", "msg": "rate limit"}, 429)
        res = self.ext.verify_candidates_online(
            ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
            session=sess,
            delay_sec=0,
        )
        self.assertFalse(res["found"])
        self.assertTrue(res["risk_stopped"])
        self.assertEqual(sess.post.call_count, 1)

    @unittest.skipUnless(_HAS_CRYPTOGRAPHY, "cryptography 未安装在当前环境（已在 .venv-server 全量测试）")
    def test_x25519_seal_unseal_roundtrip_and_tamper_rejection(self) -> None:
        priv, pub = generate_ephemeral_keypair()
        other_priv, _ = generate_ephemeral_keypair()
        secret = "99887766554433221100aabbccddeeff"
        nonce = "test_nonce_12345"
        sealed = seal_gric_payload(pub, {"gricSecret": secret, "apkVersion": "4.3.3"}, job_nonce=nonce)
        self.assertTrue(sealed.startswith(SEAL_PREFIX))

        opened = unseal_gric_payload(priv, sealed, expected_nonce=nonce)
        self.assertEqual(opened["gricSecret"], secret)
        self.assertEqual(opened["apkVersion"], "4.3.3")

        with self.assertRaises(ValueError):
            unseal_gric_payload(other_priv, sealed, expected_nonce=nonce)
        with self.assertRaises(ValueError):
            unseal_gric_payload(priv, sealed, expected_nonce="wrong_nonce_99999")
        tampered = sealed[:-2] + ("AA" if not sealed.endswith("AA") else "BB")
        with self.assertRaises(ValueError):
            unseal_gric_payload(priv, tampered, expected_nonce=nonce)

    def test_cli_dry_run_zero_network(self) -> None:
        script = Path(__file__).resolve().parents[1] / "scripts" / "tools" / "extract_gric_secret.py"
        proc = subprocess.run(
            [sys.executable, str(script), "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["mode"], "gric_extract_dry_run")
        self.assertEqual(data["networkCalls"], 0)
        self.assertEqual(data["adbCalls"], 0)
        self.assertGreaterEqual(data["anchorCandidateCount"], 1)


if __name__ == "__main__":
    unittest.main()
