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


def load_isolated_server(
    data_dir: Path,
    token: str = "test-sentinel-token-v230",
    admin_token: str = "",
    trusted_proxies: str = "127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16",
):
    os.environ["SENTINEL_DATA_DIR"] = str(data_dir)
    os.environ["SENTINEL_API_TOKEN"] = token
    if admin_token:
        os.environ["SENTINEL_ADMIN_TOKEN"] = admin_token
    else:
        os.environ.pop("SENTINEL_ADMIN_TOKEN", None)
    os.environ["SENTINEL_TRUSTED_PROXIES"] = trusted_proxies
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
        os.environ.pop("SENTINEL_ADMIN_TOKEN", None)
        os.environ.pop("SENTINEL_TRUSTED_PROXIES", None)
        self._tmp.cleanup()

    def test_01_health_and_update_manifest_defaults(self):
        r = self.client.get("/api/v1/sentinel/health")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["serverVersion"], "4.0.0")
        self.assertEqual(self.srv.DEFAULT_VERSION_CODE, 25)
        self.assertEqual(self.srv.DEFAULT_VERSION_NAME, "4.0.0-apex-2027")
        self.assertEqual(body["latestVersion"], "4.0.0-apex-2027")
        # Hardened v3.0.0+: when APK is missing, never advertise an uninstallable update (versionCode=0, sha256="")
        self.assertEqual(body["latestVersionCode"], 0)
        self.assertFalse(body["apkAvailable"])

        m = self.client.get("/api/v1/sentinel/update.json")
        self.assertEqual(m.status_code, 200)
        mj = m.json()
        self.assertEqual(mj["versionCode"], 0)
        self.assertEqual(mj["sha256"], "")
        self.assertFalse(mj["apkAvailable"])
        self.assertEqual(mj["versionName"], "4.0.0-apex-2027")
        self.assertEqual(mj["apkUrl"], "https://soc.example.test/downloads/NetSentinelOS.apk")
        self.assertTrue(isinstance(mj.get("releaseNotes"), str) and mj["releaseNotes"].strip())
        self.assertTrue(isinstance(mj.get("changelog"), str) and mj["changelog"].strip())
        self.assertEqual(mj["releaseNotes"], mj["changelog"])
        self.assertIn("v4.0.0-apex-2027", mj["releaseNotes"])

        # /update.json alias must match /api/v1/sentinel/update.json
        m_alias = self.client.get("/update.json")
        self.assertEqual(m_alias.status_code, 200)
        self.assertEqual(m_alias.json()["versionName"], "4.0.0-apex-2027")

        # When APK exists without release.json, defaults report versionCode=25 and versionName="4.0.0-apex-2027"
        apk_bytes = b"PK\x03\x04DefaultMetaCheck" * 64
        (self.data_dir / "NetSentinelOS.apk").write_bytes(apk_bytes)
        m_present = self.client.get("/api/v1/sentinel/update.json").json()
        self.assertTrue(m_present["apkAvailable"])
        self.assertEqual(m_present["versionCode"], 25)
        self.assertEqual(m_present["versionName"], "4.0.0-apex-2027")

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
                CREATE TABLE snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    received_at INTEGER NOT NULL,
                    agent_name TEXT NOT NULL,
                    site_name TEXT NOT NULL,
                    health_score INTEGER NOT NULL,
                    threat_level TEXT NOT NULL,
                    public_ip TEXT,
                    device_count INTEGER,
                    alert_count INTEGER,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                INSERT INTO snapshots (received_at, agent_name, site_name, health_score, threat_level, public_ip, device_count, alert_count, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (1700000000000, "Old-Agent", "Legacy-HQ", 91, "OK", "198.51.100.1", 4, 0, '{"siteName":"Legacy-HQ"}'),
            )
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
            r_snaps = mclient.get("/api/v1/sentinel/snapshots", headers=self.auth)
            self.assertEqual(r_snaps.status_code, 200)
            self.assertEqual(len(r_snaps.json()["snapshots"]), 1)
            self.assertEqual(r_snaps.json()["snapshots"][0]["networkProfileId"], "site:legacy-hq")

        # Verify schema uses UNIQUE(rule_type, value) and v2.6.1 legacy snapshots ALTER TABLE migration
        with migrated_srv.open_db() as c:
            row = c.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='policy_rules'"
            ).fetchone()
            schema_sql = " ".join((row[0] or "").upper().split())
            self.assertIn("UNIQUE(RULE_TYPE, VALUE)", schema_sql)
            snap_cols = {r[1] for r in c.execute("PRAGMA table_info(snapshots)").fetchall()}
            for col in ("network_profile_id", "network_key", "agent_id"):
                self.assertIn(col, snap_cols, f"Legacy snapshots table missing migrated column {col}")
            backfilled = c.execute("SELECT network_profile_id FROM snapshots WHERE id = 1").fetchone()
            self.assertEqual(backfilled[0], "site:legacy-hq")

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

    def test_trusted_proxy_isolates_real_client_ip_and_ignores_spoofed_left_xff(self):
        # Trusted Nginx loopback proxy (127.0.0.1) and Docker bridge proxy (172.18.0.5)
        with TestClient(self.srv.app, client=("127.0.0.1", 50000)) as proxy_client, \
                TestClient(self.srv.app, client=("172.18.0.5", 50000)) as docker_client, \
                TestClient(self.srv.app, client=("198.51.100.88", 50000)) as untrusted_direct:
            # Attacker 198.51.100.7 rotates forged leftmost XFF IPs while proxy appends real IP on the right
            statuses = []
            for i in range(25):
                r = proxy_client.get(
                    "/api/v1/sentinel/policy",
                    headers={
                        "Authorization": "Bearer wrong-token",
                        "X-Forwarded-For": f"8.8.8.{i + 1}, 198.51.100.7",
                    },
                )
                statuses.append(r.status_code)
            self.assertIn(429, statuses, f"Real attacker 198.51.100.7 must hit 429 despite forged left XFF: {statuses}")

            # Attacker still rate-limited even when adding another trusted Docker hop on the right
            r_blocked = docker_client.get(
                "/api/v1/sentinel/policy",
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "X-Forwarded-For": "1.1.1.1, 198.51.100.7, 172.17.0.2",
                },
            )
            self.assertEqual(r_blocked.status_code, 429)

            # Legitimate client 203.0.113.9 behind same Nginx proxy MUST NOT suffer global 429 DoS
            r_legit = proxy_client.get(
                "/api/v1/sentinel/policy",
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "X-Forwarded-For": "203.0.113.9",
                },
            )
            self.assertEqual(r_legit.status_code, 200)

            # Untrusted direct client trying to spoof X-Forwarded-For: 203.0.113.9 cannot frame 203.0.113.9
            direct_statuses = []
            for _ in range(25):
                r = untrusted_direct.get(
                    "/api/v1/sentinel/policy",
                    headers={
                        "Authorization": "Bearer bad-direct",
                        "X-Forwarded-For": "203.0.113.9",
                    },
                )
                direct_statuses.append(r.status_code)
            self.assertIn(429, direct_statuses)
            r_legit_after = docker_client.get(
                "/api/v1/sentinel/policy",
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "X-Forwarded-For": "203.0.113.9",
                },
            )
            self.assertEqual(r_legit_after.status_code, 200)

    def test_scoped_agent_token_allows_ingest_and_sync_bundle_but_forbids_admin_mutations(self):
        # 1. Create a roaming agent token via Admin
        r_create = self.client.post(
            "/api/v1/sentinel/agents",
            json={"label": "Roaming-Phone-1"},
            headers=self.auth,
        )
        self.assertEqual(r_create.status_code, 200, r_create.text)
        agent_data = r_create.json()
        agent_id = agent_data["agentId"]
        agent_hdr = {"Authorization": f"Bearer {agent_data['token']}"}

        # Allowed endpoints for scoped agent
        self.assertEqual(
            self.client.post(
                "/api/v1/sentinel/snapshots",
                json={"agentName": "P1", "siteName": "HQ", "networkProfileId": "prof-hq", "healthScore": 92},
                headers=agent_hdr,
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/sentinel/telemetry",
                json={"agentName": "P1", "siteName": "HQ", "networkProfileId": "prof-hq", "healthScore": 91},
                headers=agent_hdr,
            ).status_code,
            200,
        )
        self.assertEqual(self.client.get("/api/v1/sentinel/policy", headers=agent_hdr).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/sentinel/policies", headers=agent_hdr).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/sentinel/sync-bundle", headers=agent_hdr).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/sentinel/update.json", headers=agent_hdr).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/sentinel/health", headers=agent_hdr).status_code, 200)

        # Forbidden admin reads/mutations for scoped agent -> 403
        forbidden = [
            ("POST", "/api/v1/sentinel/policy", {"type": "BLOCK_DOMAIN", "value": "evil.example"}),
            ("PATCH", "/api/v1/sentinel/policy/1", {"enabled": False}),
            ("DELETE", "/api/v1/sentinel/policy/1", None),
            ("POST", "/api/v1/sentinel/incidents/1/status", {"status": "ACKED"}),
            ("POST", "/api/v1/sentinel/agents", {"label": "Rogue-Admin-Attempt"}),
            ("DELETE", f"/api/v1/sentinel/agents/{agent_id}", None),
            ("GET", "/api/v1/sentinel/snapshots", None),
            ("GET", "/api/v1/sentinel/fleet", None),
            ("GET", "/api/v1/sentinel/incidents", None),
            ("GET", "/api/v1/sentinel/agents", None),
        ]
        for method, path, body in forbidden:
            resp = self.client.request(method, path, json=body, headers=agent_hdr)
            self.assertEqual(resp.status_code, 403, f"Agent must get 403 on {method} {path}, got {resp.status_code}")

        # Site-pinned agent cannot push snapshots for a different networkProfileId
        r_pinned = self.client.post(
            "/api/v1/sentinel/agents",
            json={"label": "HQ-Fixed", "networkProfileId": "prof-hq"},
            headers=self.auth,
        )
        self.assertEqual(r_pinned.status_code, 200)
        pinned_hdr = {"Authorization": f"Bearer {r_pinned.json()['token']}"}
        self.assertEqual(
            self.client.post(
                "/api/v1/sentinel/snapshots",
                json={"agentName": "HQ", "siteName": "Other", "networkProfileId": "prof-branch", "healthScore": 80},
                headers=pinned_hdr,
            ).status_code,
            403,
        )

        # Revoking roaming agent immediately blocks further ingest
        r_rev = self.client.delete(f"/api/v1/sentinel/agents/{agent_id}", headers=self.auth)
        self.assertEqual(r_rev.status_code, 200)
        self.assertTrue(r_rev.json().get("revoked"))
        self.assertEqual(
            self.client.post(
                "/api/v1/sentinel/snapshots",
                json={"agentName": "P1", "siteName": "HQ", "networkProfileId": "prof-hq", "healthScore": 90},
                headers=agent_hdr,
            ).status_code,
            403,
        )

        # 2. When SENTINEL_ADMIN_TOKEN is set separately, SENTINEL_API_TOKEN downgrades to Agent-scoped
        rbac_dir = self.data_dir / "rbac_split"
        rbac_dir.mkdir(parents=True, exist_ok=True)
        rbac_srv = load_isolated_server(
            rbac_dir,
            token="legacy-agent-tok",
            admin_token="admin-master-tok",
        )
        with TestClient(rbac_srv.app) as rclient:
            leg_hdr = {"Authorization": "Bearer legacy-agent-tok"}
            adm_hdr = {"Authorization": "Bearer admin-master-tok"}
            self.assertEqual(
                rclient.post(
                    "/api/v1/sentinel/snapshots",
                    json={"agentName": "Mob", "siteName": "S1", "networkProfileId": "p1", "healthScore": 88},
                    headers=leg_hdr,
                ).status_code,
                200,
            )
            self.assertEqual(rclient.get("/api/v1/sentinel/sync-bundle", headers=leg_hdr).status_code, 200)
            self.assertEqual(
                rclient.post(
                    "/api/v1/sentinel/policy",
                    json={"type": "BLOCK_PORT", "value": "23"},
                    headers=leg_hdr,
                ).status_code,
                403,
            )
            self.assertEqual(
                rclient.post(
                    "/api/v1/sentinel/policy",
                    json={"type": "BLOCK_PORT", "value": "23"},
                    headers=adm_hdr,
                ).status_code,
                200,
            )

    def test_per_profile_retention_does_not_evict_quiet_site(self):
        for i in range(3):
            r = self.client.post(
                "/api/v1/sentinel/snapshots",
                json={
                    "agentName": "Quiet-Agent",
                    "siteName": "Quiet-Branch",
                    "networkProfileId": "prof-quiet",
                    "healthScore": 95 - i,
                },
                headers=self.auth,
            )
            self.assertEqual(r.status_code, 200)

        for i in range(210):
            r = self.client.post(
                "/api/v1/sentinel/snapshots",
                json={
                    "agentName": "Noisy-Agent",
                    "siteName": "Noisy-HQ",
                    "networkProfileId": "prof-noisy",
                    "healthScore": 80 + (i % 10),
                },
                headers=self.auth,
            )
            self.assertEqual(r.status_code, 200)

        with self.srv.open_db() as conn:
            quiet_cnt = conn.execute(
                "SELECT COUNT(*) FROM snapshots WHERE network_profile_id = ?",
                ("prof-quiet",),
            ).fetchone()[0]
            noisy_cnt = conn.execute(
                "SELECT COUNT(*) FROM snapshots WHERE network_profile_id = ?",
                ("prof-noisy",),
            ).fetchone()[0]
        self.assertEqual(quiet_cnt, 3, "Quiet site snapshots must NOT be evicted by noisy site!")
        self.assertEqual(noisy_cnt, 200, "Noisy site snapshots must cap at 200 per profile!")

    def test_incidents_dedup_ack_resolve_and_cross_site_ioc_correlation(self):
        # 1. Deduplication within a single site
        alert_payload = {
            "agentName": "Edge-1",
            "siteName": "Site-Alpha",
            "networkProfileId": "prof-alpha",
            "healthScore": 78,
            "alerts": [
                {
                    "severity": "HIGH",
                    "category": "ATTACK_INTRUSION",
                    "title": "SSH Brute Force",
                    "detail": "Repeated failures from 198.51.100.77",
                    "sourceIp": "198.51.100.77",
                }
            ],
        }
        self.assertEqual(self.client.post("/api/v1/sentinel/snapshots", json=alert_payload, headers=self.auth).status_code, 200)
        self.assertEqual(self.client.post("/api/v1/sentinel/snapshots", json=alert_payload, headers=self.auth).status_code, 200)

        r_inc = self.client.get("/api/v1/sentinel/incidents", headers=self.auth)
        self.assertEqual(r_inc.status_code, 200)
        incs = r_inc.json()["incidents"]
        ssh_incs = [x for x in incs if x["title"] == "SSH Brute Force"]
        self.assertEqual(len(ssh_incs), 1)
        self.assertEqual(ssh_incs[0]["occurrences"], 2)
        self.assertEqual(ssh_incs[0]["status"], "OPEN")

        # 2. Cross-site IOC correlation across 2 distinct profiles
        ioc_alert_b = {
            "agentName": "Edge-2",
            "siteName": "Site-Beta",
            "networkProfileId": "prof-beta",
            "healthScore": 70,
            "alerts": [
                {
                    "severity": "CRITICAL",
                    "category": "ATTACK_INTRUSION",
                    "title": "C2 Beacon to c2-drop.evil.example",
                    "detail": "Outbound connection to 198.51.100.77 and c2-drop.evil.example",
                    "sourceIp": "198.51.100.77",
                    "domain": "c2-drop.evil.example",
                }
            ],
        }
        self.assertEqual(self.client.post("/api/v1/sentinel/snapshots", json=ioc_alert_b, headers=self.auth).status_code, 200)

        r_inc2 = self.client.get("/api/v1/sentinel/incidents", headers=self.auth)
        self.assertEqual(r_inc2.status_code, 200)
        cross_incs = [x for x in r_inc2.json()["incidents"] if x["kind"] == "CROSS_SITE_IOC"]
        self.assertTrue(len(cross_incs) >= 1, f"Expected CROSS_SITE_IOC incident, got {r_inc2.json()}")

        # Sync bundle must expose fleetIocs with siteCount == 2
        r_sb = self.client.get("/api/v1/sentinel/sync-bundle?since_revision=0", headers=self.auth)
        self.assertEqual(r_sb.status_code, 200)
        iocs = r_sb.json()["fleetIocs"]
        ip_iocs = [x for x in iocs if x["value"] == "198.51.100.77"]
        self.assertEqual(len(ip_iocs), 1)
        self.assertEqual(ip_iocs[0]["siteCount"], 2)
        self.assertEqual(set(ip_iocs[0]["sites"]), {"Site-Alpha", "Site-Beta"})

        # 3. Ack / Resolve transitions
        target_id = cross_incs[0]["id"]
        r_ack = self.client.post(
            f"/api/v1/sentinel/incidents/{target_id}/status",
            json={"status": "ACKED"},
            headers=self.auth,
        )
        self.assertEqual(r_ack.status_code, 200)
        self.assertEqual(r_ack.json()["status"], "ACKED")

        r_res = self.client.post(
            f"/api/v1/sentinel/incidents/{target_id}/status",
            json={"status": "RESOLVED"},
            headers=self.auth,
        )
        self.assertEqual(r_res.status_code, 200)
        self.assertEqual(r_res.json()["status"], "RESOLVED")

        # 4. 2.5-sigma rolling 7-day health drift detector (n >= 6)
        for score in [96, 95, 97, 94, 96, 95]:
            self.assertEqual(
                self.client.post(
                    "/api/v1/sentinel/snapshots",
                    json={"agentName": "Edge-3", "siteName": "Site-Drift", "networkProfileId": "prof-drift", "healthScore": score},
                    headers=self.auth,
                ).status_code,
                200,
            )
        self.assertEqual(
            self.client.post(
                "/api/v1/sentinel/snapshots",
                json={"agentName": "Edge-3", "siteName": "Site-Drift", "networkProfileId": "prof-drift", "healthScore": 40},
                headers=self.auth,
            ).status_code,
            200,
        )
        r_inc3 = self.client.get("/api/v1/sentinel/incidents?network_profile_id=prof-drift", headers=self.auth)
        self.assertEqual(r_inc3.status_code, 200)
        drift_incs = [x for x in r_inc3.json()["incidents"] if x["kind"] == "HEALTH_DRIFT"]
        self.assertEqual(len(drift_incs), 1)

    def test_sync_bundle_etag_304_and_policy_allow_ipv6_toggle(self):
        # Create ALLOW_DOMAIN, ALLOW_IP (IPv6), and BLOCK_IP (IPv6 CIDR)
        for payload in [
            {"type": "ALLOW_DOMAIN", "value": "*.trusted-partner.org", "reason": "Allow partner CDN"},
            {"type": "ALLOW_IP", "value": "2001:db8:abcd::/48", "reason": "Corporate IPv6 block"},
            {"type": "BLOCK_IP", "value": "2001:db8:dead::/48", "reason": "Blocked IPv6 C2"},
        ]:
            r = self.client.post("/api/v1/sentinel/policy", json=payload, headers=self.auth)
            self.assertEqual(r.status_code, 200, f"Expected 200 for {payload}, got {r.text}")

        # Invalid IPv6 rules rejected
        for bad in [
            {"type": "BLOCK_IP", "value": "::/0"},
            {"type": "ALLOW_IP", "value": "fe80::1%eth0"},
        ]:
            self.assertEqual(self.client.post("/api/v1/sentinel/policy", json=bad, headers=self.auth).status_code, 400)

        # Fetch sync-bundle
        r1 = self.client.get("/api/v1/sentinel/sync-bundle?since_revision=0", headers=self.auth)
        self.assertEqual(r1.status_code, 200)
        etag1 = r1.headers.get("etag", "")
        self.assertTrue(etag1, "ETag header must be present on /sync-bundle")
        b1 = r1.json()
        self.assertEqual(b1["etag"], etag1)
        rev1 = b1["revision"]
        self.assertGreaterEqual(rev1, 3)
        self.assertEqual(len(b1["policies"]), 3)
        for p in b1["policies"]:
            for req_key in ("id", "type", "value", "reason", "enabled", "createdAt"):
                self.assertIn(req_key, p)
        for meta_key in ("versionCode", "versionName", "apkUrl", "sha256", "apkAvailable"):
            self.assertIn(meta_key, b1["updateMeta"])

        # If-None-Match matching ETag -> 304 Not Modified
        r_304 = self.client.get(
            f"/api/v1/sentinel/sync-bundle?since_revision={rev1}",
            headers={**self.auth, "If-None-Match": etag1},
        )
        self.assertEqual(r_304.status_code, 304)
        self.assertEqual(r_304.content, b"")

        # Toggle one rule disabled via PATCH /api/v1/sentinel/policy/{id}
        rule_id = b1["policies"][0]["id"]
        r_patch = self.client.patch(
            f"/api/v1/sentinel/policy/{rule_id}",
            json={"enabled": False},
            headers=self.auth,
        )
        self.assertEqual(r_patch.status_code, 200)
        self.assertFalse(r_patch.json()["enabled"])
        self.assertEqual(r_patch.json()["revision"], rev1 + 1)

        # Stale ETag MUST now return 200 with updated revision & enabled=False
        r2 = self.client.get(
            f"/api/v1/sentinel/sync-bundle?since_revision={rev1}",
            headers={**self.auth, "If-None-Match": etag1},
        )
        self.assertEqual(r2.status_code, 200)
        self.assertNotEqual(r2.headers.get("etag"), etag1)
        b2 = r2.json()
        self.assertEqual(b2["revision"], rev1 + 1)
        toggled = next(p for p in b2["policies"] if str(p["id"]) == str(rule_id))
        self.assertFalse(toggled["enabled"])

    def test_fleet_endpoint_and_dashboard_html_csp_headers(self):
        for score in (95, 88, 92):
            self.assertEqual(
                self.client.post(
                    "/api/v1/sentinel/snapshots",
                    json={
                        "agentName": "Alpha-Agent",
                        "siteName": "Branch-Alpha",
                        "networkProfileId": "prof-alpha",
                        "healthScore": score,
                        "alerts": [{"severity": "HIGH", "title": "Port Scan", "sourceIp": "203.0.113.55"}],
                    },
                    headers=self.auth,
                ).status_code,
                200,
            )
        self.assertEqual(
            self.client.post(
                "/api/v1/sentinel/snapshots",
                json={
                    "agentName": "Beta-Agent",
                    "siteName": "Branch-Beta",
                    "networkProfileId": "prof-beta",
                    "healthScore": 74,
                    "alerts": [{"severity": "HIGH", "title": "Port Scan", "sourceIp": "203.0.113.55"}],
                },
                headers=self.auth,
            ).status_code,
            200,
        )

        r_fleet = self.client.get("/api/v1/sentinel/fleet", headers=self.auth)
        self.assertEqual(r_fleet.status_code, 200)
        fj = r_fleet.json()
        self.assertEqual(len(fj["profiles"]), 2)
        alpha = next(p for p in fj["profiles"] if p["networkProfileId"] == "prof-alpha")
        self.assertEqual(alpha["healthScore"], 92)
        self.assertEqual(len(alpha["sparkline24h"]), 3)
        self.assertGreaterEqual(alpha["openIncidents"], 1)
        self.assertTrue(any(i["value"] == "203.0.113.55" for i in fj["crossSiteIocs"]))

        r_html = self.client.get("/")
        self.assertEqual(r_html.status_code, 200)
        self.assertIn("default-src 'self'", r_html.headers.get("content-security-policy", ""))
        self.assertEqual(r_html.headers.get("x-frame-options"), "DENY")
        self.assertEqual(r_html.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(r_html.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(r_html.headers.get("cache-control"), "no-store")
        html_text = r_html.text
        self.assertIn("/api/v1/sentinel/fleet", html_text)
        self.assertIn("/api/v1/sentinel/incidents", html_text)
        self.assertIn("/api/v1/sentinel/agents", html_text)
        self.assertIn("ALLOW_DOMAIN", html_text)
        self.assertIn("ALLOW_IP", html_text)
        self.assertIn("<svg", html_text)

    def test_ioc_extraction_ignores_info_filenames_dns_and_canonicalizes_ipv6(self):
        # (a) INFO/LOW alerts, filenames (NetSentinelOS.apk, config.json, app.db, trace.pcap),
        # public DNS resolvers (8.8.8.8, 1.1.1.1, 2606:4700:4700::1111), and core safe domains
        # MUST NOT promote into fleet_iocs or CROSS_SITE_IOC across two profiles.
        noise_alerts = [
            {
                "severity": "INFO",
                "title": "Check 198.51.100.99 and evil-info.example",
                "detail": "Informational scan mentioning 198.51.100.99 and evil-info.example",
                "sourceIp": "198.51.100.99",
                "domain": "evil-info.example",
            },
            {
                "severity": "LOW",
                "title": "Low notice for low-noise.example",
                "detail": "Mentioning 198.51.100.98",
            },
            {
                "severity": "HIGH",
                "title": "High alert referencing NetSentinelOS.apk and config.json",
                "detail": "Files server.py, index.html, sentinel.db, trace.pcap, icon.png, payload.so, Main.kt checked via 8.8.8.8, 1.1.1.1, 2606:4700:4700::1111, and soc.tuannguyenminh.com / github.com",
                "sourceIp": "8.8.8.8",
            },
            {
                "severity": "WARNING",
                "title": "Resolver check 1.1.1.1",
                "detail": "Upstream 2001:4860:4860::8888 and 9.9.9.9 with update.zip",
                "sourceIp": "1.1.1.1",
            },
        ]
        for pid, sname in (("prof-noise-a", "Noise-A"), ("prof-noise-b", "Noise-B")):
            r = self.client.post(
                "/api/v1/sentinel/snapshots",
                json={
                    "agentName": "Agent-Noise",
                    "siteName": sname,
                    "networkProfileId": pid,
                    "healthScore": 85,
                    "alerts": noise_alerts,
                },
                headers=self.auth,
            )
            self.assertEqual(r.status_code, 200)

        sb_noise = self.client.get("/api/v1/sentinel/sync-bundle", headers=self.auth)
        self.assertEqual(sb_noise.status_code, 200)
        self.assertEqual(
            sb_noise.json()["fleetIocs"],
            [],
            f"Noise alerts/filenames/DNS must NOT promote fleetIocs, got: {sb_noise.json()['fleetIocs']}",
        )
        inc_noise = self.client.get("/api/v1/sentinel/incidents?kind=CROSS_SITE_IOC", headers=self.auth)
        self.assertEqual(inc_noise.status_code, 200)
        self.assertEqual(inc_noise.json()["incidents"], [])

        # (b) IPv6 IOCs in non-canonical forms across two profiles MUST canonicalize and correlate into 2001:db8::1
        r_v6_a = self.client.post(
            "/api/v1/sentinel/snapshots",
            json={
                "agentName": "Agent-V6-A",
                "siteName": "V6-Site-A",
                "networkProfileId": "prof-v6-a",
                "healthScore": 72,
                "alerts": [
                    {
                        "severity": "WARNING",
                        "title": "Suspicious IPv6 C2 flow",
                        "detail": "Observed outbound handshake",
                        "sourceIp": "2001:db8::1",
                    },
                    {
                        "severity": "WARNING",
                        "title": "Prose-only IPv6 indicator",
                        "detail": "Matched 2001:db8::2",
                    },
                ],
            },
            headers=self.auth,
        )
        self.assertEqual(r_v6_a.status_code, 200)

        r_v6_b = self.client.post(
            "/api/v1/sentinel/snapshots",
            json={
                "agentName": "Agent-V6-B",
                "siteName": "V6-Site-B",
                "networkProfileId": "prof-v6-b",
                "healthScore": 68,
                "alerts": [
                    {
                        "severity": "HIGH",
                        "title": "Repeated IPv6 beacon",
                        "detail": "Target 2001:0DB8:0000::0001 flagged.",
                        "sourceIp": "2001:0DB8:0000::0001",
                    },
                    {
                        "severity": "HIGH",
                        "title": "Prose-only IPv6 C2 indicator",
                        "detail": "Observed 2001:0DB8:0000::0002.",
                    },
                ],
            },
            headers=self.auth,
        )
        self.assertEqual(r_v6_b.status_code, 200)

        sb_v6 = self.client.get("/api/v1/sentinel/sync-bundle", headers=self.auth)
        self.assertEqual(sb_v6.status_code, 200)
        iocs = sb_v6.json()["fleetIocs"]
        v6_iocs = sorted([x for x in iocs if x["type"] == "BLOCK_IP"], key=lambda x: x["value"])
        self.assertEqual(len(v6_iocs), 2, f"Expected canonical IPv6 IOCs, got {v6_iocs}")
        self.assertEqual([x["value"] for x in v6_iocs], ["2001:db8::1", "2001:db8::2"])
        self.assertEqual(v6_iocs[0]["siteCount"], 2)
        self.assertEqual(set(v6_iocs[0]["sites"]), {"V6-Site-A", "V6-Site-B"})
        self.assertEqual(v6_iocs[1]["siteCount"], 2)

        inc_v6 = self.client.get("/api/v1/sentinel/incidents?kind=CROSS_SITE_IOC", headers=self.auth)
        self.assertEqual(inc_v6.status_code, 200)
        cross_v6 = [x for x in inc_v6.json()["incidents"] if x["iocValue"] == "2001:db8::1"]
        self.assertEqual(len(cross_v6), 1)

    def test_ipv6_prose_redos_and_bounded_scan_and_iocs_severity_gate(self):
        import time

        # 1. ReDoS guard: 10 KB colon-hex non-IPv6 string across two profiles must finish < 0.5s with 0 IOCs
        adversarial = "a:" * 5000 + "z"
        for pid, sname in (("prof-redos-a", "ReDoS-Site-A"), ("prof-redos-b", "ReDoS-Site-B")):
            t0 = time.perf_counter()
            r_redos = self.client.post(
                "/api/v1/sentinel/snapshots",
                json={
                    "agentName": "ReDoS-Agent",
                    "siteName": sname,
                    "networkProfileId": pid,
                    "healthScore": 80,
                    "alerts": [
                        {
                            "severity": "HIGH",
                            "title": "Adversarial colon-hex payload",
                            "detail": adversarial,
                        }
                    ],
                },
                headers=self.auth,
            )
            elapsed = time.perf_counter() - t0
            self.assertEqual(r_redos.status_code, 200)
            self.assertLess(elapsed, 0.5, f"Prose IOC scan took too long ({elapsed:.3f}s) — ReDoS risk!")
        sb_pre = self.client.get("/api/v1/sentinel/sync-bundle", headers=self.auth)
        self.assertEqual(sb_pre.status_code, 200)
        self.assertEqual(sb_pre.json()["fleetIocs"], [])

        # 2. Top-level iocs / threatIocs with INFO or LOW severity must NOT promote fleet_iocs
        for pid, sname in (("prof-top-a", "Top-A"), ("prof-top-b", "Top-B")):
            r_top = self.client.post(
                "/api/v1/sentinel/snapshots",
                json={
                    "agentName": "TopIoc-Agent",
                    "siteName": sname,
                    "networkProfileId": pid,
                    "healthScore": 90,
                    "iocs": [{"value": "198.51.100.201", "severity": "INFO"}],
                    "threatIocs": [{"value": "low-top.evil.example", "severity": "LOW"}],
                },
                headers=self.auth,
            )
            self.assertEqual(r_top.status_code, 200)

        # 3. Bracketed IPv6:port ([2001:db8::3]:443) and IPv4-mapped IPv6 (::ffff:198.51.100.1.) extract & canonicalize
        self.assertEqual(
            self.client.post(
                "/api/v1/sentinel/snapshots",
                json={
                    "agentName": "V6-Edge-A",
                    "siteName": "V6-Edge-A",
                    "networkProfileId": "prof-edge-a",
                    "healthScore": 75,
                    "alerts": [
                        {
                            "severity": "HIGH",
                            "title": "Bracketed IPv6 & mapped IPv6",
                            "detail": "Hit [2001:db8::3]:443 and ::ffff:198.51.100.1.",
                        }
                    ],
                },
                headers=self.auth,
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/sentinel/snapshots",
                json={
                    "agentName": "V6-Edge-B",
                    "siteName": "V6-Edge-B",
                    "networkProfileId": "prof-edge-b",
                    "healthScore": 74,
                    "alerts": [
                        {
                            "severity": "WARNING",
                            "title": "Matching IPv6 & IPv4",
                            "detail": "Saw 2001:0DB8:0000::0003 and 198.51.100.1.",
                        }
                    ],
                },
                headers=self.auth,
            ).status_code,
            200,
        )

        sb = self.client.get("/api/v1/sentinel/sync-bundle", headers=self.auth)
        self.assertEqual(sb.status_code, 200)
        vals = {x["value"] for x in sb.json()["fleetIocs"]}
        self.assertIn("2001:db8::3", vals)
        self.assertIn("198.51.100.1", vals)
        self.assertNotIn("198.51.100.201", vals)
        self.assertNotIn("low-top.evil.example", vals)

    def test_unicode_superscript_validation_and_duplicate_xff_headers(self):
        # 1. Unicode superscripts and non-ASCII digits must return HTTP 400 cleanly (never 500)
        unicode_bad_policies = [
            {"type": "BLOCK_IP", "value": "2001:db8::/²"},
            {"type": "BLOCK_IP", "value": "2001:db8::/\u0662\u0664"},
            {"type": "BLOCK_IP", "value": "198.51.100.1/\u0662\u0664"},
            {"type": "BLOCK_PORT", "value": "²"},
            {"type": "BLOCK_PORT", "value": "80-²"},
            {"type": "BLOCK_PORT", "value": "\u0668\u0660"},
            {"type": "BLOCK_PORT", "value": "\u0668\u0660-\u0669\u0660"},
        ]
        for bad in unicode_bad_policies:
            r = self.client.post("/api/v1/sentinel/policy", json=bad, headers=self.auth)
            self.assertEqual(r.status_code, 400, f"Expected 400 for {bad}, got {r.status_code}")

        # _parse_ip_addr must also ignore non-ASCII port tokens safely without ValueError
        self.assertIsNone(self.srv._parse_ip_addr("203.0.113.5:²"))

        # 2. Duplicate X-Forwarded-For headers must be combined so forged first header cannot bypass rate limit
        with TestClient(self.srv.app, client=("127.0.0.1", 50000)) as proxy_client:
            statuses = []
            for i in range(25):
                r = proxy_client.get(
                    "/api/v1/sentinel/policy",
                    headers=[
                        ("Authorization", "Bearer wrong-token"),
                        ("X-Forwarded-For", f"198.51.100.{10 + i}"),
                        ("X-Forwarded-For", "203.0.113.66"),
                    ],
                )
                statuses.append(r.status_code)
            self.assertIn(429, statuses, f"Real client 203.0.113.66 across duplicate XFF headers must hit 429: {statuses}")

            # Innocent user whose IP was spoofed in the first XFF header must NOT be blocked
            r_innocent = proxy_client.get(
                "/api/v1/sentinel/policy",
                headers=[
                    ("Authorization", f"Bearer {self.token}"),
                    ("X-Forwarded-For", "198.51.100.10"),
                ],
            )
            self.assertEqual(r_innocent.status_code, 200)

    def test_v4_docs_disabled_security_headers_and_rate_limit_spray_immunity(self):
        # 1. Public Swagger / ReDoc / OpenAPI endpoints MUST return 404 by default (closes scanner exposure)
        for path in ("/docs", "/redoc", "/openapi.json"):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 404, f"{path} must be disabled by default")

        # 2. Global security headers middleware covers JSON APIs + HSTS on HTTPS forwarded proto
        r_h = self.client.get("/api/v1/sentinel/health", headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(r_h.status_code, 200)
        self.assertEqual(r_h.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(r_h.headers.get("x-frame-options"), "DENY")
        self.assertIn("camera=()", r_h.headers.get("permissions-policy", ""))
        self.assertIn("max-age=31536000", r_h.headers.get("strict-transport-security", ""))

        # 3. IP spraying > MAX_RATE_TRACKED_IPS must NOT evict an actively blocked attacker IP
        attacker = "198.51.100.250"
        for _ in range(self.srv.AUTH_FAIL_LIMIT + 2):
            self.srv._record_auth_failure(attacker)
        self.assertFalse(
            self.srv._prune_and_check_bucket(
                self.srv._AUTH_FAIL_BUCKETS, attacker, self.srv.AUTH_FAIL_LIMIT, self.srv.AUTH_FAIL_WINDOW_SEC, False
            )
        )
        for i in range(self.srv.MAX_RATE_TRACKED_IPS + 50):
            spray_ip = f"203.0.{(i // 250) + 1}.{(i % 250) + 1}"
            self.srv._record_auth_failure(spray_ip)
        self.assertFalse(
            self.srv._prune_and_check_bucket(
                self.srv._AUTH_FAIL_BUCKETS, attacker, self.srv.AUTH_FAIL_LIMIT, self.srv.AUTH_FAIL_WINDOW_SEC, False
            ),
            "Spraying >1024 single-fail IPs must NOT evict an actively blocked attacker IP!",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
