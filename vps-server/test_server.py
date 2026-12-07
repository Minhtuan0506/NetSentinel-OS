"""
Automated test suite for NetSentinel OS VPS SOC & OTA Hub (vps-server/server.py).
Covers:
  - Health & OTA manifest endpoints + APK SHA-256 (mtime_ns, size) caching & invalidation
  - Bearer authentication (401 missing, 403 wrong token, 200 valid token)
  - Snapshot ingest hardening (malformed JSON 400, non-dict 400, >512KB 413, non-numeric/out-of-range healthScore clamping)
  - Snapshot listing + GET /api/v1/sentinel/snapshots/{id} (200 & 404)
  - Policy rule validation (valid IP/Domain/Port/Range + reject bad type, control chars, invalid ports, URL scheme, whitespace)
  - Policy DELETE deleted=True vs deleted=False
  - APK GET & HEAD distribution (404 when absent, 200 + headers + exact content when present)
  - Web Dashboard HTML XSS escaping & v2.3.0 UI controls
"""
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient


SERVER_PATH = Path(__file__).resolve().parent / "server.py"


def load_isolated_server(data_dir: Path, token: str = "test-sentinel-token-v230"):
    os.environ["SENTINEL_DATA_DIR"] = str(data_dir)
    os.environ["SENTINEL_API_TOKEN"] = token
    os.environ["SENTINEL_PUBLIC_URL"] = "https://soc.example.test"
    spec = importlib.util.spec_from_file_location("sentinel_vps_server_isolated", SERVER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class VpsSocServerTestSuite(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="ns_vps_test_")
        self.data_dir = Path(self._tmp.name)
        self.token = "unit-test-secret-token-230"
        self.srv = load_isolated_server(self.data_dir, self.token)
        self.client = TestClient(self.srv.app)
        self.auth = {"Authorization": f"Bearer {self.token}"}

    def tearDown(self):
        self._tmp.cleanup()

    def test_01_health_and_update_manifest_defaults(self):
        r = self.client.get("/api/v1/sentinel/health")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["serverVersion"], "2.6.0")
        self.assertEqual(body["latestVersion"], "2.6.0-ai-command-os")
        self.assertEqual(body["latestVersionCode"], 21)
        self.assertFalse(body["apkAvailable"])

        m = self.client.get("/api/v1/sentinel/update.json")
        self.assertEqual(m.status_code, 200)
        mj = m.json()
        self.assertEqual(mj["versionCode"], 21)
        self.assertEqual(mj["versionName"], "2.6.0-ai-command-os")
        self.assertEqual(mj["apkUrl"], "https://soc.example.test/downloads/NetSentinelOS.apk")
        self.assertTrue(isinstance(mj.get("releaseNotes"), str) and mj["releaseNotes"].strip())
        self.assertTrue(isinstance(mj.get("changelog"), str) and mj["changelog"].strip())
        self.assertEqual(mj["releaseNotes"], mj["changelog"])
        self.assertIn("v2.6.0 AI Command OS", mj["releaseNotes"])

    def test_02_apk_sha256_cache_and_invalidation(self):
        apk_path = self.data_dir / "NetSentinelOS.apk"
        payload1 = b"PK\x03\x04fake-apk-build-1" * 2048
        apk_path.write_bytes(payload1)
        expected1 = hashlib.sha256(payload1).hexdigest()

        # First call computes & caches
        sha_a = self.srv.compute_apk_sha256()
        self.assertEqual(sha_a, expected1)

        # Second call MUST hit cache (file not re-opened)
        with mock.patch.object(Path, "open", side_effect=AssertionError("Should have used SHA-256 cache!")):
            sha_b = self.srv.compute_apk_sha256()
        self.assertEqual(sha_b, expected1)

        # Updating APK size invalidates cache automatically
        payload2 = b"PK\x03\x04fake-apk-build-2-larger" * 3000
        apk_path.write_bytes(payload2)
        expected2 = hashlib.sha256(payload2).hexdigest()
        sha_c = self.srv.compute_apk_sha256()
        self.assertEqual(sha_c, expected2)

        # When release.json already provides sha256, load_release_meta skips hashing
        (self.data_dir / "release.json").write_text(
            json.dumps({"versionCode": 16, "versionName": "2.3.0-test", "sha256": expected2}),
            encoding="utf-8",
        )
        with mock.patch.object(self.srv, "compute_apk_sha256", side_effect=AssertionError("Should skip hashing when release.json has sha256")):
            meta = self.srv.load_release_meta()
        self.assertEqual(meta["sha256"], expected2)

    def test_03_auth_enforcement_on_protected_routes(self):
        protected = [
            ("GET", "/api/v1/sentinel/snapshots"),
            ("GET", "/api/v1/sentinel/snapshots/1"),
            ("POST", "/api/v1/sentinel/snapshots"),
            ("GET", "/api/v1/sentinel/policy"),
            ("POST", "/api/v1/sentinel/policy"),
            ("DELETE", "/api/v1/sentinel/policy/1"),
        ]
        for method, path in protected:
            r_missing = self.client.request(method, path)
            self.assertEqual(r_missing.status_code, 401, f"{method} {path} should return 401 without token")
            r_wrong = self.client.request(method, path, headers={"Authorization": "Bearer wrong-token"})
            self.assertEqual(r_wrong.status_code, 403, f"{method} {path} should return 403 with wrong token")

    def test_04_snapshot_ingest_hardening_and_detail_lookup(self):
        # Malformed JSON -> 400
        r_bad = self.client.post("/api/v1/sentinel/snapshots", content="{not-json", headers=self.auth)
        self.assertEqual(r_bad.status_code, 400)

        # Non-object JSON -> 400
        r_arr = self.client.post("/api/v1/sentinel/snapshots", content="[1,2,3]", headers=self.auth)
        self.assertEqual(r_arr.status_code, 400)

        # Oversized (>512KB) -> 413 (including streaming generator body with no Content-Length)
        r_big = self.client.post("/api/v1/sentinel/snapshots", content=b"{" + b" " * (513 * 1024) + b"}", headers=self.auth)
        self.assertEqual(r_big.status_code, 413)

        def chunked_big_body():
            yield b'{"pad":"'
            for _ in range(90):
                yield b"A" * 8192
            yield b'"}'

        r_stream_big = self.client.post("/api/v1/sentinel/snapshots", content=chunked_big_body(), headers=self.auth)
        self.assertEqual(r_stream_big.status_code, 413)

        # Malformed healthScore string MUST NOT throw HTTP 500
        r_str_score = self.client.post(
            "/api/v1/sentinel/snapshots",
            json={"agentName": "Pixel-IT", "siteName": "HQ-VN", "healthScore": "not-an-int", "devices": [{"ip": "192.168.1.1"}]},
            headers=self.auth,
        )
        self.assertEqual(r_str_score.status_code, 200)
        self.assertEqual(r_str_score.json()["healthScore"], 100)

        # Out-of-range healthScore clamped to [0, 100]
        r_neg = self.client.post(
            "/api/v1/sentinel/snapshots",
            json={"agentName": "Redmi-NOC", "siteName": "Branch-2", "healthScore": -42, "wan": {"publicIp": "203.0.113.10"}, "alerts": [{"id": 1}]},
            headers=self.auth,
        )
        self.assertEqual(r_neg.status_code, 200)
        snap_id = r_neg.json()["id"]
        self.assertEqual(r_neg.json()["healthScore"], 0)

        # List snapshots
        r_list = self.client.get("/api/v1/sentinel/snapshots?limit=10", headers=self.auth)
        self.assertEqual(r_list.status_code, 200)
        snaps = r_list.json()["snapshots"]
        self.assertEqual(len(snaps), 2)
        self.assertEqual(snaps[0]["siteName"], "Branch-2")
        self.assertEqual(snaps[0]["publicIp"], "203.0.113.10")

        # Detail endpoint 200 + parsed payload
        r_det = self.client.get(f"/api/v1/sentinel/snapshots/{snap_id}", headers=self.auth)
        self.assertEqual(r_det.status_code, 200)
        det = r_det.json()
        self.assertEqual(det["id"], snap_id)
        self.assertEqual(det["payload"]["agentName"], "Redmi-NOC")

        # Missing detail -> 404
        r_404 = self.client.get("/api/v1/sentinel/snapshots/999999", headers=self.auth)
        self.assertEqual(r_404.status_code, 404)

    def test_05_policy_validation_and_crud(self):
        # Valid policies
        for payload in [
            {"type": "BLOCK_DOMAIN", "value": "*.malware.example", "reason": "C2 sinkhole"},
            {"type": "BLOCK_IP", "value": "198.51.100.0/24", "reason": "Bad ASN"},
            {"type": "BLOCK_PORT", "value": "23,445,6660-6669", "reason": "Cleartext & IRC"},
        ]:
            r = self.client.post("/api/v1/sentinel/policy", json=payload, headers=self.auth)
            self.assertEqual(r.status_code, 200, f"Expected 200 for {payload}, got {r.text}")

        # Invalid policies must be rejected with HTTP 400
        invalid_cases = [
            {"type": "DROP_ALL", "value": "1.2.3.4"},
            {"type": "BLOCK_DOMAIN", "value": "   "},
            {"type": "BLOCK_DOMAIN", "value": "https://evil.test"},
            {"type": "BLOCK_DOMAIN", "value": "bad domain.com"},
            {"type": "BLOCK_DOMAIN", "value": "a" * 181},
            {"type": "BLOCK_DOMAIN", "value": "evil.com\nX-Injected: 1"},
            {"type": "BLOCK_IP", "value": "10.0.0.1 10.0.0.2"},
            {"type": "BLOCK_IP", "value": "0.0.0.0/0"},
            {"type": "BLOCK_IP", "value": "10.0.0.0/7"},
            {"type": "BLOCK_IP", "value": "not-an-ip"},
            {"type": "BLOCK_PORT", "value": "0"},
            {"type": "BLOCK_PORT", "value": "70000"},
            {"type": "BLOCK_PORT", "value": "500-100"},
            {"type": "BLOCK_PORT", "value": "abc"},
        ]
        for bad in invalid_cases:
            r = self.client.post("/api/v1/sentinel/policy", json=bad, headers=self.auth)
            self.assertEqual(r.status_code, 400, f"Expected 400 for {bad}, got {r.status_code}")

        # List & delete
        r_get = self.client.get("/api/v1/sentinel/policy", headers=self.auth)
        self.assertEqual(r_get.status_code, 200)
        rules = r_get.json()["rules"]
        self.assertEqual(len(rules), 3)

        rule_id = rules[0]["id"]
        r_del = self.client.delete(f"/api/v1/sentinel/policy/{rule_id}", headers=self.auth)
        self.assertEqual(r_del.status_code, 200)
        self.assertTrue(r_del.json()["deleted"])

        # Deleting again reports deleted=False cleanly
        r_del2 = self.client.delete(f"/api/v1/sentinel/policy/{rule_id}", headers=self.auth)
        self.assertEqual(r_del2.status_code, 200)
        self.assertFalse(r_del2.json()["deleted"])

    def test_06_apk_download_get_head_and_dashboard_xss_escape(self):
        # Absent APK -> 404
        self.assertEqual(self.client.get("/downloads/NetSentinelOS.apk").status_code, 404)

        apk_bytes = b"PK\x03\x04NetSentinelTestAPK" * 512
        (self.data_dir / "NetSentinelOS.apk").write_bytes(apk_bytes)
        (self.data_dir / "release.json").write_text(
            json.dumps(
                {
                    "versionCode": 16,
                    "versionName": "2.3.0<script>alert(1)</script>",
                    "releaseNotes": "Safe notes <img src=x onerror=alert(2)>",
                }
            ),
            encoding="utf-8",
        )

        # HEAD check
        r_head = self.client.head("/downloads/NetSentinelOS.apk")
        self.assertEqual(r_head.status_code, 200)
        self.assertEqual(r_head.headers["content-length"], str(len(apk_bytes)))
        self.assertEqual(r_head.headers["x-apk-sha256"], hashlib.sha256(apk_bytes).hexdigest())

        # GET check
        r_get = self.client.get("/downloads/NetSentinelOS.apk")
        self.assertEqual(r_get.status_code, 200)
        self.assertEqual(r_get.content, apk_bytes)

        # Both releaseNotes & changelog stay synchronized when only one is supplied
        mj = self.client.get("/api/v1/sentinel/update.json").json()
        self.assertEqual(mj["releaseNotes"], "Safe notes <img src=x onerror=alert(2)>")
        self.assertEqual(mj["changelog"], mj["releaseNotes"])

        # Dashboard HTML must escape <script> and <img> while exposing v2.3.0 UI controls
        r_html = self.client.get("/")
        self.assertEqual(r_html.status_code, 200)
        html_text = r_html.text
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertNotIn("<img src=x onerror=alert(2)>", html_text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)
        self.assertIn("Copy SHA-256", html_text)
        self.assertIn("viewSnap(", html_text)
        self.assertIn("table-wrap", html_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
