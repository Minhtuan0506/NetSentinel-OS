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
        self.client.close()
        self._tmp.cleanup()

    def test_01_health_and_update_manifest_defaults(self):
        r = self.client.get("/api/v1/sentinel/health")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["serverVersion"], "2.6.1")
        self.assertEqual(body["latestVersion"], "2.6.1-superpowers-hardened")
        # Hardened v2.6.1: when APK is missing, never advertise an uninstallable update (versionCode=0, sha256="")
        self.assertEqual(body["latestVersionCode"], 0)
        self.assertFalse(body["apkAvailable"])

        m = self.client.get("/api/v1/sentinel/update.json")
        self.assertEqual(m.status_code, 200)
        mj = m.json()
        self.assertEqual(mj["versionCode"], 0)
        self.assertEqual(mj["sha256"], "")
        self.assertFalse(mj["apkAvailable"])
        self.assertEqual(mj["versionName"], "2.6.1-superpowers-hardened")
        self.assertEqual(mj["apkUrl"], "https://soc.example.test/downloads/NetSentinelOS.apk")
        self.assertTrue(isinstance(mj.get("releaseNotes"), str) and mj["releaseNotes"].strip())
        self.assertTrue(isinstance(mj.get("changelog"), str) and mj["changelog"].strip())
        self.assertEqual(mj["releaseNotes"], mj["changelog"])
        self.assertIn("v2.6.1-superpowers-hardened", mj["releaseNotes"])

    def test_02_apk_sha256_cache_and_invalidation(self):
        apk_path = self.data_dir / "NetSentinelOS.apk"
        payload1 = b"PK\x03\x04fake-apk-build-1" * 2048
        apk_path.write_bytes(payload1)
        expected1 = hashlib.sha256(payload1).hexdigest()

        # First call computes & caches
        sha_a = self.srv.compute_apk_sha256()
        self.assertEqual(sha_a, expected1)

        # Second call MUST hit cache via os.fstat(f.fileno()) without re-hashing
        with mock.patch.object(self.srv.hashlib, "sha256", side_effect=AssertionError("Should have used SHA-256 cache!")):
            sha_b = self.srv.compute_apk_sha256()
        self.assertEqual(sha_b, expected1)

        # Updating APK size invalidates cache automatically
        payload2 = b"PK\x03\x04fake-apk-build-2-larger" * 3000
        apk_path.write_bytes(payload2)
        expected2 = hashlib.sha256(payload2).hexdigest()
        sha_c = self.srv.compute_apk_sha256()
        self.assertEqual(sha_c, expected2)

        # When release.json provides matching sha256, load_release_meta cross-checks via cached compute_apk_sha256
        (self.data_dir / "release.json").write_text(
            json.dumps({"versionCode": 16, "versionName": "2.3.0-test", "sha256": expected2}),
            encoding="utf-8",
        )
        with mock.patch.object(self.srv.hashlib, "sha256", side_effect=AssertionError("Cross-check should use cached SHA-256 without re-hashing")):
            meta = self.srv.load_release_meta()
        self.assertEqual(meta["sha256"], expected2)
        self.assertTrue(meta["apkAvailable"])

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

    def test_07_policy_unique_per_rule_type_migration_and_max_500_cap(self):
        import sqlite3

        # 1. Verify safe migration when an existing DB has legacy `value TEXT NOT NULL UNIQUE`
        legacy_dir = Path(self._tmp.name) / "legacy_db"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        legacy_db = legacy_dir / "sentinel_soc.db"
        conn = sqlite3.connect(legacy_db)
        try:
            conn.execute(
                """
                CREATE TABLE policy_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_type TEXT NOT NULL,
                    value TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT INTO policy_rules (rule_type, value, reason, created_at) VALUES (?, ?, ?, ?)",
                ("BLOCK_PORT", "443", "Legacy port rule", 1700000000000),
            )
            conn.commit()
        finally:
            conn.close()

        migrated_srv = load_isolated_server(legacy_dir, self.token)
        with TestClient(migrated_srv.app) as mclient:
            # Must preserve legacy row AND allow distinct (rule_type, value) uniqueness
            r_list = mclient.get("/api/v1/sentinel/policy", headers=self.auth)
            self.assertEqual(r_list.status_code, 200)
            self.assertEqual(len(r_list.json()["rules"]), 1)

        # Verify schema uses UNIQUE(rule_type, value)
        with self.srv.open_db() as c:
            row = c.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='policy_rules'"
            ).fetchone()
            schema_sql = " ".join((row[0] or "").upper().split())
            self.assertIn("UNIQUE(RULE_TYPE, VALUE)", schema_sql)

        # 2. Enforce MAX_POLICY_RULES = 500 cap (inserting 501st distinct rule rejected with 400; updating existing succeeds)
        self.assertEqual(getattr(self.srv, "MAX_POLICY_RULES", None), 500)
        with self.srv.open_db() as c:
            for i in range(1, 501):
                c.execute(
                    "INSERT INTO policy_rules (rule_type, value, reason, created_at) VALUES (?, ?, ?, ?)",
                    ("BLOCK_PORT", str(1000 + i), f"Rule {i}", 1700000000000 + i),
                )
            c.commit()

        # 501st distinct rule MUST be rejected
        r_over = self.client.post(
            "/api/v1/sentinel/policy",
            json={"type": "BLOCK_PORT", "value": "9999", "reason": "Overflow"},
            headers=self.auth,
        )
        self.assertEqual(r_over.status_code, 400)

        # Updating an existing rule at capacity MUST succeed
        r_upd = self.client.post(
            "/api/v1/sentinel/policy",
            json={"type": "BLOCK_PORT", "value": "1001", "reason": "Updated reason"},
            headers=self.auth,
        )
        self.assertEqual(r_upd.status_code, 200)

        # GET /policy enforces LIMIT 500
        r_all = self.client.get("/api/v1/sentinel/policy", headers=self.auth)
        self.assertEqual(r_all.status_code, 200)
        self.assertEqual(len(r_all.json()["rules"]), 500)

    def test_08_missing_apk_manifest_and_sha256_crosscheck(self):
        # 1. Missing APK -> apkAvailable=False, versionCode=0, sha256="" (never advertise uninstallable update)
        m_missing = self.client.get("/api/v1/sentinel/update.json").json()
        self.assertFalse(m_missing.get("apkAvailable"))
        self.assertEqual(m_missing.get("versionCode"), 0)
        self.assertEqual(m_missing.get("sha256"), "")

        # 2. Present APK + mismatched release.json sha256 -> fail-closed (never serve mismatched hash or 200 APK)
        apk_bytes = b"PK\x03\x04RealSignedApkContent" * 256
        (self.data_dir / "NetSentinelOS.apk").write_bytes(apk_bytes)
        wrong_sha = "0" * 64
        (self.data_dir / "release.json").write_text(
            json.dumps({"versionCode": 25, "versionName": "2.6.1", "sha256": wrong_sha}),
            encoding="utf-8",
        )
        m_bad = self.client.get("/api/v1/sentinel/update.json").json()
        self.assertFalse(m_bad.get("apkAvailable"))
        self.assertEqual(m_bad.get("versionCode"), 0)
        self.assertEqual(m_bad.get("sha256"), "")
        self.assertIn(self.client.get("/downloads/NetSentinelOS.apk").status_code, (404, 503))
        self.assertIn(self.client.head("/downloads/NetSentinelOS.apk").status_code, (404, 503))

        # 2b. Present APK + malformed non-empty release.json sha256 (e.g. "corrupted") -> MUST fail closed (never fail open!)
        (self.data_dir / "release.json").write_text(
            json.dumps({"versionCode": 25, "versionName": "2.6.1", "sha256": "corrupted"}),
            encoding="utf-8",
        )
        m_corrupt = self.client.get("/api/v1/sentinel/update.json").json()
        self.assertFalse(m_corrupt.get("apkAvailable"))
        self.assertEqual(m_corrupt.get("versionCode"), 0)
        self.assertEqual(m_corrupt.get("sha256"), "")
        self.assertIn(self.client.get("/downloads/NetSentinelOS.apk").status_code, (404, 503))
        self.assertIn(self.client.head("/downloads/NetSentinelOS.apk").status_code, (404, 503))

        # 3. Matching release.json sha256 -> advertised cleanly
        real_sha = hashlib.sha256(apk_bytes).hexdigest()
        (self.data_dir / "release.json").write_text(
            json.dumps({"versionCode": 25, "versionName": "2.6.1", "sha256": real_sha}),
            encoding="utf-8",
        )
        m_ok = self.client.get("/api/v1/sentinel/update.json").json()
        self.assertTrue(m_ok.get("apkAvailable"))
        self.assertEqual(m_ok.get("versionCode"), 25)
        self.assertEqual(m_ok.get("sha256"), real_sha)

    def test_09_header_crlf_sanitization_get_sha256_and_invalid_versioncode(self):
        apk_bytes = b"PK\x03\x04HeaderSanitizeTest" * 256
        real_sha = hashlib.sha256(apk_bytes).hexdigest()
        (self.data_dir / "NetSentinelOS.apk").write_bytes(apk_bytes)
        (self.data_dir / "release.json").write_text(
            json.dumps(
                {
                    "versionCode": "not-an-integer",
                    "versionName": '2.6.1"\r\nX-Injected: pwned',
                    "releaseNotes": "ok",
                }
            ),
            encoding="utf-8",
        )

        # Dashboard must NOT crash with HTTP 500 on non-int versionCode
        r_dash = self.client.get("/")
        self.assertEqual(r_dash.status_code, 200)

        # HEAD & GET must sanitize Content-Disposition and both must return valid X-APK-SHA256
        r_head = self.client.head("/downloads/NetSentinelOS.apk")
        self.assertEqual(r_head.status_code, 200)
        self.assertNotIn("\r", r_head.headers.get("content-disposition", ""))
        self.assertNotIn("\n", r_head.headers.get("content-disposition", ""))
        self.assertNotIn("x-injected", {k.lower() for k in r_head.headers.keys()})
        self.assertEqual(r_head.headers.get("x-apk-sha256"), real_sha)

        r_get = self.client.get("/downloads/NetSentinelOS.apk")
        self.assertEqual(r_get.status_code, 200)
        self.assertEqual(r_get.headers.get("x-apk-sha256"), real_sha)
        self.assertNotIn("\r", r_get.headers.get("content-disposition", ""))
        self.assertNotIn("\n", r_get.headers.get("content-disposition", ""))

    def test_10_dashboard_security_headers_and_auth_rate_limiting(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("default-src", r.headers.get("content-security-policy", ""))
        self.assertEqual(r.headers.get("x-frame-options"), "DENY")
        self.assertEqual(r.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(r.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(r.headers.get("cache-control"), "no-store")

        # Repeated auth failures must trigger 429 rate limiting
        statuses = []
        for _ in range(30):
            resp = self.client.get("/api/v1/sentinel/policy", headers={"Authorization": "Bearer bad-tok"})
            statuses.append(resp.status_code)
            if resp.status_code == 429:
                break
        self.assertIn(429, statuses, f"Expected 429 rate limiting after repeated auth failures, got {statuses}")

    def test_11_android_aligned_policy_validation(self):
        # Valid Android-aligned port lists (semicolon + comma + ranges) and RFC domains (up to 253 chars)
        long_valid_domain = ("a" * 50 + ".") * 4 + "example.com"  # 215 chars (<= 253)
        long_invalid_domain = ("a" * 50 + ".") * 5 + "com"  # 258 chars (> 253)
        for ok_case in [
            {"type": "BLOCK_PORT", "value": "22; 8080-8090", "reason": "Semicolon ports"},
            {"type": "BLOCK_DOMAIN", "value": "*.sub-1.evil-domain.org", "reason": "Valid wildcard"},
            {"type": "BLOCK_DOMAIN", "value": "xn--example-9db.com", "reason": "Punycode domain"},
            {"type": "BLOCK_DOMAIN", "value": long_valid_domain, "reason": "Valid 215-char RFC domain"},
        ]:
            r = self.client.post("/api/v1/sentinel/policy", json=ok_case, headers=self.auth)
            self.assertEqual(r.status_code, 200, f"Expected 200 for {ok_case}, got {r.text}")

        # Strict invalid cases matching Android SentinelRepository.isValidFirewallRuleValue
        for bad_case in [
            {"type": "BLOCK_DOMAIN", "value": "*."},
            {"type": "BLOCK_DOMAIN", "value": "-leading-hyphen.com"},
            {"type": "BLOCK_DOMAIN", "value": "double..dot.com"},
            {"type": "BLOCK_DOMAIN", "value": "localhost"},
            {"type": "BLOCK_DOMAIN", "value": long_invalid_domain},
            {"type": "BLOCK_IP", "value": "0.0.0.0"},
            {"type": "BLOCK_IP", "value": "0.1.2.3/8"},
            {"type": "BLOCK_PORT", "value": "80,"},
            {"type": "BLOCK_PORT", "value": ";80"},
        ]:
            r = self.client.post("/api/v1/sentinel/policy", json=bad_case, headers=self.auth)
            self.assertEqual(r.status_code, 400, f"Expected 400 for {bad_case}, got {r.status_code}")

    def test_12_apk_stat_file_not_found_guard_in_head_and_dashboard(self):
        apk_bytes = b"PK\x03\x04StatRaceTest" * 128
        apk_path = self.data_dir / "NetSentinelOS.apk"
        apk_path.write_bytes(apk_bytes)
        real_sha = hashlib.sha256(apk_bytes).hexdigest()

        # 1. Simulate TOCTOU race in HEAD: exists() succeeds and load_release_meta() hashes APK,
        #    then APK_PATH.stat() inside the HEAD handler raises FileNotFoundError -> must return 404 (not 500)
        orig_exists = Path.exists
        orig_stat = Path.stat
        head_stat_calls = {"n": 0}

        def force_apk_exists(p, *args, **kwargs):
            if p == self.srv.APK_PATH:
                return True
            return orig_exists(p, *args, **kwargs)

        def disappearing_head_stat(p, *args, **kwargs):
            if p == self.srv.APK_PATH:
                head_stat_calls["n"] += 1
                raise FileNotFoundError("Simulated APK swap race during HEAD")
            return orig_stat(p, *args, **kwargs)

        with mock.patch.object(Path, "exists", autospec=True, side_effect=force_apk_exists), \
                mock.patch.object(Path, "stat", autospec=True, side_effect=disappearing_head_stat):
            r_head = self.client.head("/downloads/NetSentinelOS.apk")
            self.assertEqual(r_head.status_code, 404, "HEAD must return 404 (not 500) on FileNotFoundError")
            self.assertGreaterEqual(head_stat_calls["n"], 1, "HEAD test must reach the APK_PATH.stat() guard")

        # 2. Simulate race in dashboard GET /: APK_PATH.stat() raises FileNotFoundError after load_release_meta()
        def disappearing_dash_stat(p, *args, **kwargs):
            if p == self.srv.APK_PATH:
                raise FileNotFoundError("Simulated APK swap race during dashboard")
            return orig_stat(p, *args, **kwargs)

        with mock.patch.object(Path, "stat", autospec=True, side_effect=disappearing_dash_stat):
            r_dash = self.client.get("/")
            self.assertEqual(r_dash.status_code, 200, "Dashboard must return 200 (not 500) on FileNotFoundError")
            self.assertIn("Chưa upload APK", r_dash.text)
            self.assertIn(real_sha[:24], r_dash.text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
