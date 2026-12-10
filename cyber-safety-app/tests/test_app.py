"""Automated unit and HTTP API tests for CyberShield."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

APP_DIR = Path(__file__).resolve().parents[1]
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from fraud_engine import analyze_content  # noqa: E402
from server import create_server  # noqa: E402


class TestFraudAnalyzer(unittest.TestCase):
    def test_empty_input_raises(self) -> None:
        with self.assertRaises(ValueError):
            analyze_content("   ")

    def test_phishing_kyc_sms_detected_critical(self) -> None:
        msg = (
            "URGENT: Your SBI account will be suspended today. Update PAN KYC at "
            "http://sbi-kyc-verify.xyz/login and share OTP."
        )
        res = analyze_content(msg)
        self.assertEqual(res["risk_level"], "Critical")
        self.assertGreaterEqual(res["risk_score"], 70)
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("credential_request", codes)
        self.assertIn("urgency_threat", codes)
        self.assertIn("suspicious_tld", codes)
        self.assertIn("brand_spoof_sbi", codes)

    def test_upi_qr_receive_trap_detected(self) -> None:
        msg = "Scan this QR code and enter your UPI PIN to receive your Rs 4500 refund."
        res = analyze_content(msg)
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("upi_receive_trap", codes)
        self.assertGreaterEqual(res["risk_score"], 40)

    def test_digital_arrest_detected(self) -> None:
        msg = "Mumbai Cyber Cell: illegal parcel seized, you are under digital arrest, transfer to RBI verification."
        res = analyze_content(msg)
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("authority_impersonation", codes)
        self.assertGreaterEqual(res["risk_score"], 45)

    def test_apk_and_remote_access_detected(self) -> None:
        msg = "Install Wedding_Card_2026.apk or open AnyDesk for support."
        res = analyze_content(msg)
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("apk_attachment", codes)
        self.assertIn("remote_access", codes)
        self.assertEqual(res["risk_level"], "Critical")

    def test_legitimate_transaction_alert_low_risk(self) -> None:
        msg = (
            "Rs 1,249.00 spent on HDFC Bank Card xx4821 at METRO GROCERS on 03-12-26. "
            "Not you? Call 18002586161 or block card via HDFC MobileBanking App."
        )
        res = analyze_content(msg)
        self.assertEqual(res["risk_level"], "Low")
        self.assertEqual(res["risk_score"], 0)
        self.assertEqual(res["findings"], [])


class TestCyberShieldAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test.db"
        self.server = create_server(host="127.0.0.1", port=0, db_path=self.db_path)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmpdir.cleanup()

    def _get(self, path: str) -> tuple[int, dict]:
        with urlopen(f"http://127.0.0.1:{self.port}{path}") as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _post(self, path: str, payload: dict) -> tuple[int, dict]:
        req = Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_static_and_health_endpoints(self) -> None:
        status, health = self._get("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")

        with urlopen(f"http://127.0.0.1:{self.port}/") as resp:
            html = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("CyberShield", html)

    def test_scams_quiz_and_emergency_endpoints(self) -> None:
        _, scams = self._get("/api/scams")
        self.assertGreaterEqual(len(scams["scams"]), 5)

        _, quiz = self._get("/api/quiz")
        self.assertGreaterEqual(len(quiz["scenarios"]), 5)

        _, emergency = self._get("/api/emergency")
        self.assertIn("helplines", emergency)
        self.assertIn("golden_hour_steps", emergency)

    def test_analyze_checklist_and_quiz_persistence(self) -> None:
        status, res = self._post("/api/analyze", {"text": "Click http://192.168.1.5/login to claim lottery"})
        self.assertEqual(status, 200)
        self.assertGreaterEqual(res["risk_score"], 70)

        status, state = self._post("/api/checklist", {"item_id": "mfa-enabled", "completed": True})
        self.assertEqual(status, 200)
        self.assertEqual(state["hygiene_completed"], 1)
        self.assertEqual(state["total_scans"], 1)

        status, state = self._post("/api/quiz/score", {"correct_count": 5, "total_count": 6})
        self.assertEqual(status, 200)
        self.assertEqual(state["best_quiz_pct"], 83)
        self.assertGreater(state["readiness_score"], 0)

    def test_invalid_payloads_rejected(self) -> None:
        for path, payload in (
            ("/api/analyze", {"text": ""}),
            ("/api/quiz/score", {"correct_count": True, "total_count": 6}),
            ("/api/checklist", {"item_id": "nonexistent", "completed": True}),
        ):
            req = Request(
                f"http://127.0.0.1:{self.port}{path}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req)
            self.assertIn(ctx.exception.code, (400, 404))
            ctx.exception.close()


if __name__ == "__main__":
    unittest.main()
