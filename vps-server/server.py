"""
NetSentinel OS — VPS SOC Telemetry Server, Web Dashboard & OTA Auto-Update Hub (v2.6.1 hardened)
Deployed at https://soc.tuannguyenminh.com
Endpoints:
  GET       /                                 -> HyperOS 4 Dark Web SOC Portal + Fleet + Policy + APK Download
  GET       /api/v1/sentinel/health           -> Health check
  GET       /api/v1/sentinel/update.json      -> Public OTA update manifest (versionCode, versionName, apkUrl, sha256)
  POST      /api/v1/sentinel/snapshots        -> Receive redacted LAN/WAN/SOC snapshots (Bearer auth, 400 JSON guard, WAL pruning)
  GET       /api/v1/sentinel/snapshots        -> List recent snapshots (Bearer auth)
  GET       /api/v1/sentinel/snapshots/{id}   -> Read a single stored snapshot detail (Bearer auth)
  GET       /api/v1/sentinel/policy           -> Pull centralized Firewall blocklist rules (Bearer auth, LIMIT 500)
  POST      /api/v1/sentinel/policy           -> Add centralized Firewall blocklist rule (Bearer auth, Android-aligned validation, MAX 500)
  DELETE    /api/v1/sentinel/policy/{id}      -> Delete centralized Firewall rule (Bearer auth)
  GET/HEAD  /downloads/NetSentinelOS.apk      -> Direct HTTPS APK distribution + OTA target (sanitized headers + X-APK-SHA256)
"""
from collections import deque
from contextlib import contextmanager
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Deque, Dict, Iterator, Optional

import anyio
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

SERVER_VERSION = "2.6.1"
DATA_DIR = Path(os.getenv("SENTINEL_DATA_DIR", "/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "sentinel_soc.db"
APK_PATH = DATA_DIR / "NetSentinelOS.apk"
RELEASE_META_PATH = DATA_DIR / "release.json"
PUBLIC_BASE_URL = os.getenv("SENTINEL_PUBLIC_URL", "https://soc.tuannguyenminh.com").rstrip("/")
API_TOKEN = os.getenv("SENTINEL_API_TOKEN", "").strip()
MAX_SNAPSHOTS_KEPT = 500
MAX_POLICY_RULES = 500
MAX_SNAPSHOT_BODY_BYTES = 512 * 1024

AUTH_FAIL_LIMIT = 20
AUTH_FAIL_WINDOW_SEC = 60.0
API_RATE_LIMIT = 600
API_RATE_WINDOW_SEC = 60.0
MAX_RATE_TRACKED_IPS = 1024

_SHA256_LOCK = threading.Lock()
_SHA256_CACHE: Dict[str, Any] = {"mtime_ns": -1, "size": -1, "sha256": ""}
_RATE_LOCK = threading.Lock()
_AUTH_FAIL_BUCKETS: Dict[str, Deque[float]] = {}
_API_REQ_BUCKETS: Dict[str, Deque[float]] = {}

_PORT_TOKEN_RE = re.compile(r"^\d{1,5}(-\d{1,5})?$")
_STRICT_IPV4_CIDR_RE = re.compile(r"^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}(?:/(?:[1-9]|[12]\d|3[0-2]))?$")
_STRICT_DOMAIN_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$"
)
_SAFE_VERSION_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SAFE_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

DASHBOARD_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'unsafe-inline'; "
        "style-src 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

if not API_TOKEN:
    raise RuntimeError("SENTINEL_API_TOKEN environment variable MUST be set before starting server!")

app = FastAPI(title="NetSentinel OS SOC & OTA Hub", version=SERVER_VERSION)


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return str(request.client.host)
    return "unknown"


def _prune_and_check_bucket(
    store: Dict[str, Deque[float]],
    key: str,
    limit: int,
    window_sec: float,
    record_hit: bool,
) -> bool:
    """Returns True if allowed, False if rate limit exceeded."""
    now = time.monotonic()
    with _RATE_LOCK:
        dq = store.get(key)
        if dq is None:
            if len(store) >= MAX_RATE_TRACKED_IPS:
                oldest_key = next(iter(store))
                store.pop(oldest_key, None)
            dq = deque()
            store[key] = dq
        cutoff = now - window_sec
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= limit:
            return False
        if record_hit:
            dq.append(now)
        return True


def _record_auth_failure(ip: str) -> bool:
    """Records an auth failure and returns True if the IP has now exceeded AUTH_FAIL_LIMIT."""
    now = time.monotonic()
    with _RATE_LOCK:
        dq = _AUTH_FAIL_BUCKETS.get(ip)
        if dq is None:
            if len(_AUTH_FAIL_BUCKETS) >= MAX_RATE_TRACKED_IPS:
                oldest_key = next(iter(_AUTH_FAIL_BUCKETS))
                _AUTH_FAIL_BUCKETS.pop(oldest_key, None)
            dq = deque()
            _AUTH_FAIL_BUCKETS[ip] = dq
        cutoff = now - AUTH_FAIL_WINDOW_SEC
        while dq and dq[0] <= cutoff:
            dq.popleft()
        dq.append(now)
        return len(dq) > AUTH_FAIL_LIMIT


@contextmanager
def open_db() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH, timeout=10.0, isolation_level=None)
    try:
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        yield conn
    finally:
        conn.close()


@contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[None]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise


def init_db() -> None:
    with open_db() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        with write_tx(conn):
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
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
                CREATE TABLE IF NOT EXISTS policy_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    UNIQUE(rule_type, value)
                )
                """
            )
            # Safely migrate legacy policy_rules tables that had `value TEXT NOT NULL UNIQUE`
            row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='policy_rules'"
            ).fetchone()
            schema_norm = " ".join((row[0] or "").upper().split()) if row and row[0] else ""
            if "UNIQUE(RULE_TYPE, VALUE)" not in schema_norm:
                conn.execute(
                    """
                    CREATE TABLE policy_rules_v2 (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        rule_type TEXT NOT NULL,
                        value TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        UNIQUE(rule_type, value)
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO policy_rules_v2 (id, rule_type, value, reason, created_at)
                    SELECT id, rule_type, value, reason, created_at FROM policy_rules
                    """
                )
                conn.execute("DROP TABLE policy_rules")
                conn.execute("ALTER TABLE policy_rules_v2 RENAME TO policy_rules")


init_db()


def _sanitize_header_version(raw: Any) -> str:
    text = str(raw or "").strip()
    if _SAFE_VERSION_NAME_RE.match(text):
        return text[:64]
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip(".-_")
    return (cleaned[:64]) if cleaned else "release"


def _sanitize_sha256(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    return text if _SAFE_SHA256_RE.match(text) else ""


def _safe_version_code(raw: Any, default: int = 0) -> int:
    try:
        val = int(raw)
        return val if val >= 0 else default
    except (TypeError, ValueError):
        return default


def compute_apk_sha256() -> str:
    try:
        with APK_PATH.open("rb") as f:
            st = os.fstat(f.fileno())
            with _SHA256_LOCK:
                if (
                    _SHA256_CACHE["mtime_ns"] == st.st_mtime_ns
                    and _SHA256_CACHE["size"] == st.st_size
                    and _SHA256_CACHE["sha256"]
                ):
                    return _SHA256_CACHE["sha256"]
            h = hashlib.sha256()
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
            digest = h.hexdigest()
            with _SHA256_LOCK:
                _SHA256_CACHE["mtime_ns"] = st.st_mtime_ns
                _SHA256_CACHE["size"] = st.st_size
                _SHA256_CACHE["sha256"] = digest
            return digest
    except FileNotFoundError:
        with _SHA256_LOCK:
            _SHA256_CACHE["mtime_ns"] = -1
            _SHA256_CACHE["size"] = -1
            _SHA256_CACHE["sha256"] = ""
        return ""


def load_release_meta() -> Dict[str, Any]:
    notes = (
        "v2.6.1-superpowers-hardened: Tăng cường toàn diện AI Command OS, bảo vệ phân quyền ReAct 3 tầng, "
        "cách ly atomic profileScope & chống rò rỉ dữ liệu liên Profile, kiểm chứng khép kín trung thực sau xử lý, "
        "siết TLS/Manifest/R8 và đồng bộ an toàn OTA."
    )
    default_meta: Dict[str, Any] = {
        "versionCode": 22,
        "versionName": "2.6.1-superpowers-hardened",
        "apkUrl": f"{PUBLIC_BASE_URL}/downloads/NetSentinelOS.apk",
        "sha256": "",
        "releaseNotes": notes,
        "changelog": notes,
        "mandatory": False,
        "apkAvailable": False,
    }
    loaded_notes = ""
    loaded_changelog = ""
    if RELEASE_META_PATH.exists():
        try:
            loaded = json.loads(RELEASE_META_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                loaded_notes = str(loaded.get("releaseNotes") or "").strip()
                loaded_changelog = str(loaded.get("changelog") or "").strip()
                default_meta.update(loaded)
        except Exception:
            pass
    if loaded_notes and not loaded_changelog:
        default_meta["releaseNotes"] = loaded_notes
        default_meta["changelog"] = loaded_notes
    elif loaded_changelog and not loaded_notes:
        default_meta["releaseNotes"] = loaded_changelog
        default_meta["changelog"] = loaded_changelog
    else:
        if not str(default_meta.get("releaseNotes") or "").strip():
            default_meta["releaseNotes"] = str(default_meta.get("changelog") or "").strip() or notes
        if not str(default_meta.get("changelog") or "").strip():
            default_meta["changelog"] = str(default_meta.get("releaseNotes") or "").strip() or notes

    default_meta["versionCode"] = _safe_version_code(default_meta.get("versionCode"), default=22)
    raw_declared = str(default_meta.get("sha256") or "").strip()
    declared_sha = _sanitize_sha256(raw_declared)
    actual_sha = compute_apk_sha256()

    if not actual_sha:
        # Missing APK: never advertise an uninstallable update
        default_meta["apkAvailable"] = False
        default_meta["versionCode"] = 0
        default_meta["sha256"] = ""
    elif raw_declared and declared_sha != actual_sha:
        # Fail closed when release.json sha256 is malformed OR disagrees with the actual APK on disk
        default_meta["apkAvailable"] = False
        default_meta["versionCode"] = 0
        default_meta["sha256"] = ""
    else:
        default_meta["apkAvailable"] = True
        default_meta["sha256"] = actual_sha
    return default_meta


def _is_valid_port_spec(val: str) -> bool:
    raw_tokens = re.split(r"[,;]", val)
    if not raw_tokens or len(raw_tokens) > 32:
        return False
    for raw_part in raw_tokens:
        part = raw_part.strip()
        if not part or not _PORT_TOKEN_RE.match(part):
            return False
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi > 65535 or lo > hi:
                return False
        else:
            port = int(part)
            if port < 1 or port > 65535:
                return False
    return True


def _is_valid_ip_or_cidr(val: str) -> bool:
    if any(ch.isspace() for ch in val):
        return False
    if not _STRICT_IPV4_CIDR_RE.match(val):
        return False
    try:
        net = ipaddress.ip_network(val, strict=False)
        if net.version != 4 or net.prefixlen < 8:
            return False
        # Reject 0.0.0.0 and any 0.0.0.0/8 network (matches Android SentinelRepository)
        if (int(net.network_address) >> 24) == 0:
            return False
        return True
    except ValueError:
        return False


def _is_valid_domain_pattern(val: str) -> bool:
    if any(ch.isspace() for ch in val) or "://" in val:
        return False
    core = val[2:] if val.startswith("*.") else val
    if not core or len(core) > 253 or "*" in core:
        return False
    return bool(_STRICT_DOMAIN_RE.match(core))


def verify_token(request: Request, authorization: Optional[str] = Header(default=None)) -> None:
    ip = _client_ip(request)
    if not _prune_and_check_bucket(_AUTH_FAIL_BUCKETS, ip, AUTH_FAIL_LIMIT, AUTH_FAIL_WINDOW_SEC, record_hit=False):
        raise HTTPException(status_code=429, detail="Too many authentication failures")
    if not _prune_and_check_bucket(_API_REQ_BUCKETS, ip, API_RATE_LIMIT, API_RATE_WINDOW_SEC, record_hit=True):
        raise HTTPException(status_code=429, detail="API rate limit exceeded")
    if not authorization or not authorization.startswith("Bearer "):
        if _record_auth_failure(ip):
            raise HTTPException(status_code=429, detail="Too many authentication failures")
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    if not secrets.compare_digest(token, API_TOKEN):
        if _record_auth_failure(ip):
            raise HTTPException(status_code=429, detail="Too many authentication failures")
        raise HTTPException(status_code=403, detail="Invalid Bearer token")


class PolicyRuleIn(BaseModel):
    type: str
    value: str
    reason: str = "Chính sách bảo mật công ty"


@app.get("/api/v1/sentinel/health")
def health() -> Dict[str, Any]:
    meta = load_release_meta()
    return {
        "status": "ok",
        "service": "NetSentinel OS SOC & OTA Hub",
        "serverVersion": SERVER_VERSION,
        "domain": PUBLIC_BASE_URL,
        "latestVersion": meta["versionName"],
        "latestVersionCode": meta["versionCode"],
        "apkAvailable": bool(meta.get("apkAvailable")),
        "timestampMs": int(time.time() * 1000),
    }


@app.get("/api/v1/sentinel/update.json")
def update_manifest() -> Dict[str, Any]:
    return load_release_meta()


def _insert_snapshot_sync(
    now_ms: int, agent: str, site: str, score: int, threat: str, pub_ip: str, dev_cnt: int, alert_cnt: int, payload_text: str
) -> Optional[int]:
    with open_db() as conn:
        with write_tx(conn):
            cur = conn.execute(
                """
                INSERT INTO snapshots (received_at, agent_name, site_name, health_score, threat_level, public_ip, device_count, alert_count, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now_ms, agent, site, score, threat, pub_ip, dev_cnt, alert_cnt, payload_text),
            )
            conn.execute(
                "DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT ?)",
                (MAX_SNAPSHOTS_KEPT,),
            )
            return cur.lastrowid


@app.post("/api/v1/sentinel/snapshots", dependencies=[Depends(verify_token)])
async def receive_snapshot(request: Request) -> Dict[str, Any]:
    cl_hdr = request.headers.get("content-length")
    if cl_hdr:
        try:
            if int(cl_hdr) > MAX_SNAPSHOT_BODY_BYTES:
                raise HTTPException(status_code=413, detail="Payload exceeds 512 KB")
        except ValueError:
            pass
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > MAX_SNAPSHOT_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Payload exceeds 512 KB")
    raw = bytes(buf)
    try:
        payload_text = raw.decode("utf-8")
        data = json.loads(payload_text)
        if not isinstance(data, dict):
            raise ValueError("JSON root must be an object")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}")

    now_ms = int(time.time() * 1000)
    agent = str(data.get("agentName", "unknown"))[:80]
    site = str(data.get("siteName", "Default Site"))[:80]
    try:
        score = max(0, min(100, int(data.get("healthScore", 100))))
    except (TypeError, ValueError):
        score = 100
    threat = str(data.get("threatLevel", "OK"))[:60]
    wan_obj = data.get("wan") if isinstance(data.get("wan"), dict) else {}
    pub_ip = str(wan_obj.get("publicIp", ""))[:64]
    dev_cnt = len(data.get("devices", [])) if isinstance(data.get("devices"), list) else 0
    alert_cnt = len(data.get("alerts", [])) if isinstance(data.get("alerts"), list) else 0

    snap_id = await anyio.to_thread.run_sync(
        _insert_snapshot_sync, now_ms, agent, site, score, threat, pub_ip, dev_cnt, alert_cnt, payload_text
    )
    return {"ok": True, "id": snap_id, "receivedAt": now_ms, "healthScore": score}


@app.get("/api/v1/sentinel/snapshots", dependencies=[Depends(verify_token)])
def list_snapshots(limit: int = 30) -> Dict[str, Any]:
    lim = max(1, min(limit, 100))
    with open_db() as conn:
        rows = conn.execute(
            "SELECT id, received_at, agent_name, site_name, health_score, threat_level, public_ip, device_count, alert_count FROM snapshots ORDER BY id DESC LIMIT ?",
            (lim,),
        ).fetchall()
    return {
        "snapshots": [
            {
                "id": r[0],
                "receivedAt": r[1],
                "agentName": r[2],
                "siteName": r[3],
                "healthScore": r[4],
                "threatLevel": r[5],
                "publicIp": r[6],
                "deviceCount": r[7],
                "alertCount": r[8],
            }
            for r in rows
        ]
    }


@app.get("/api/v1/sentinel/snapshots/{snapshot_id}", dependencies=[Depends(verify_token)])
def get_snapshot_detail(snapshot_id: int) -> Dict[str, Any]:
    with open_db() as conn:
        row = conn.execute(
            "SELECT id, received_at, agent_name, site_name, health_score, threat_level, public_ip, device_count, alert_count, payload_json FROM snapshots WHERE id = ?",
            (snapshot_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    try:
        parsed_payload: Any = json.loads(row[9])
    except Exception:
        parsed_payload = row[9]
    return {
        "id": row[0],
        "receivedAt": row[1],
        "agentName": row[2],
        "siteName": row[3],
        "healthScore": row[4],
        "threatLevel": row[5],
        "publicIp": row[6],
        "deviceCount": row[7],
        "alertCount": row[8],
        "payload": parsed_payload,
    }


@app.get("/api/v1/sentinel/policy", dependencies=[Depends(verify_token)])
def get_policy() -> Dict[str, Any]:
    with open_db() as conn:
        rows = conn.execute(
            "SELECT id, rule_type, value, reason FROM policy_rules ORDER BY id DESC LIMIT ?",
            (MAX_POLICY_RULES,),
        ).fetchall()
    return {"rules": [{"id": r[0], "type": r[1], "value": r[2], "reason": r[3]} for r in rows]}


@app.post("/api/v1/sentinel/policy", dependencies=[Depends(verify_token)])
def add_policy(rule: PolicyRuleIn) -> Dict[str, Any]:
    rtype = rule.type.upper().strip()
    val = rule.value.strip()
    if (
        rtype not in {"BLOCK_IP", "BLOCK_DOMAIN", "BLOCK_PORT"}
        or not val
        or len(val) > 253
        or any(ord(c) < 32 or ord(c) == 127 for c in val)
    ):
        raise HTTPException(status_code=400, detail="Invalid rule type or value")
    if rtype == "BLOCK_PORT" and not _is_valid_port_spec(val):
        raise HTTPException(status_code=400, detail="Invalid port or port range (expected 1-65535)")
    if rtype == "BLOCK_IP" and not _is_valid_ip_or_cidr(val):
        raise HTTPException(status_code=400, detail="Invalid IPv4/CIDR policy target (requires IPv4 /8../32, non-zero)")
    if rtype == "BLOCK_DOMAIN" and not _is_valid_domain_pattern(val):
        raise HTTPException(status_code=400, detail="Invalid domain pattern (RFC domain or *.domain required)")

    clean_reason = rule.reason.strip()[:160]
    now_ms = int(time.time() * 1000)
    with open_db() as conn:
        with write_tx(conn):
            existing = conn.execute(
                "SELECT id FROM policy_rules WHERE rule_type = ? AND value = ?",
                (rtype, val),
            ).fetchone()
            if existing is not None:
                conn.execute(
                    "UPDATE policy_rules SET reason = ?, created_at = ? WHERE id = ?",
                    (clean_reason, now_ms, existing[0]),
                )
            else:
                cnt_row = conn.execute("SELECT COUNT(*) FROM policy_rules").fetchone()
                total_count = int(cnt_row[0]) if cnt_row else 0
                if total_count >= MAX_POLICY_RULES:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Policy rule limit reached (max {MAX_POLICY_RULES})",
                    )
                conn.execute(
                    "INSERT INTO policy_rules (rule_type, value, reason, created_at) VALUES (?, ?, ?, ?)",
                    (rtype, val, clean_reason, now_ms),
                )
    return {"ok": True}


@app.delete("/api/v1/sentinel/policy/{rule_id}", dependencies=[Depends(verify_token)])
def delete_policy(rule_id: int) -> Dict[str, Any]:
    with open_db() as conn:
        with write_tx(conn):
            cur = conn.execute("DELETE FROM policy_rules WHERE id = ?", (rule_id,))
            deleted = cur.rowcount > 0
    return {"ok": True, "deletedId": rule_id, "deleted": deleted}


@app.api_route("/downloads/NetSentinelOS.apk", methods=["GET", "HEAD"])
def download_apk(request: Request):
    if not APK_PATH.exists():
        raise HTTPException(status_code=404, detail="APK chưa được tải lên /data/NetSentinelOS.apk")
    meta = load_release_meta()
    if not meta.get("apkAvailable"):
        raise HTTPException(
            status_code=503,
            detail="APK hiện không khả dụng do lỗi xác thực toàn vẹn SHA-256 trong release.json",
        )
    safe_ver = _sanitize_header_version(meta.get("versionName"))
    safe_sha = _sanitize_sha256(meta.get("sha256"))
    filename = f"NetSentinelOS-v{safe_ver}.apk"
    common_headers = {
        "X-APK-SHA256": safe_sha,
        "X-Content-Type-Options": "nosniff",
    }
    if request.method == "HEAD":
        try:
            apk_size = APK_PATH.stat().st_size
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="APK chưa được tải lên /data/NetSentinelOS.apk")
        return Response(
            status_code=200,
            headers={
                "Content-Type": "application/vnd.android.package-archive",
                "Content-Length": str(apk_size),
                "Content-Disposition": f'attachment; filename="{filename}"',
                **common_headers,
            },
        )
    return FileResponse(
        path=APK_PATH,
        media_type="application/vnd.android.package-archive",
        filename=filename,
        headers=common_headers,
    )


@app.get("/", response_class=HTMLResponse)
def web_dashboard() -> HTMLResponse:
    meta = load_release_meta()
    try:
        apk_size_bytes = APK_PATH.stat().st_size
        apk_exists = True
        size_mb = f"{apk_size_bytes / (1024 * 1024):.2f} MB"
    except FileNotFoundError:
        apk_exists = False
        size_mb = "N/A"
    sha_full = _sanitize_sha256(meta.get("sha256"))
    sha_short = sha_full[:24] + "..." if sha_full else "N/A"
    safe_sha_full = html.escape(sha_full, quote=True)
    safe_ver = html.escape(str(meta.get("versionName") or ""))
    safe_ver_code = _safe_version_code(meta.get("versionCode"), default=0)
    safe_notes = html.escape(str(meta.get("releaseNotes", "")))
    apk_btn = (
        f'<a class="btn" href="/downloads/NetSentinelOS.apk">Tải APK v{safe_ver} ({size_mb})</a>'
        if apk_exists
        else '<span class="pill warn">Chưa upload APK vào /data/NetSentinelOS.apk</span>'
    )
    copy_sha_btn = (
        ' <button class="btn btn-subtle" onclick="copySha()">Copy SHA-256</button>'
        if sha_full
        else ""
    )
    html_body = f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>NetSentinel OS • Enterprise SOC Hub</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#0A0D13; color:#F5F7FB; margin:0; padding:24px; }}
  .wrap {{ max-width:980px; margin:0 auto; }}
  .card {{ background:#141A24; border:1px solid #263144; border-radius:24px; padding:22px; margin-bottom:16px; }}
  h1 {{ margin:0 0 6px; font-size:24px; letter-spacing:-0.4px; }}
  h2 {{ margin:0 0 10px; font-size:17px; }}
  .muted {{ color:#94A3B8; font-size:13px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; color:#7DD3FC; }}
  .btn {{ display:inline-block; background:#0D84FF; color:#fff; text-decoration:none; padding:10px 18px; border-radius:14px; font-weight:600; margin-top:10px; border:0; cursor:pointer; font-size:13px; }}
  .btn-subtle {{ background:#1E293B; color:#93C5FD; padding:6px 11px; font-size:11.5px; margin-top:0; border:1px solid #334155; }}
  .btn-danger {{ background:#EF4444; padding:6px 10px; font-size:11px; margin-top:0; }}
  .pill {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; background:#1E293B; color:#34D399; margin-right:6px; margin-bottom:4px; }}
  .warn {{ color:#FBBF24; }}
  input, select {{ background:#0D131D; border:1px solid #263144; color:#fff; padding:9px 12px; border-radius:12px; font-size:13px; }}
  .table-wrap {{ overflow-x:auto; -webkit-overflow-scrolling:touch; margin-top:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; min-width:620px; }}
  th,td {{ text-align:left; padding:10px; border-bottom:1px solid #1F2838; }}
  th {{ color:#94A3B8; }}
  pre.snap-box {{ background:#0B1018; border:1px solid #263144; border-radius:14px; padding:12px; overflow:auto; max-height:360px; font-size:11.5px; color:#A7F3D0; white-space:pre-wrap; word-break:break-word; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <span class="pill">HyperOS 4 SOC</span>
    <span class="pill">v{safe_ver} (Build {safe_ver_code})</span>
    <span class="pill">Hub v{SERVER_VERSION}</span>
    <span class="pill">OTA Online Ready</span>
    <h1>NetSentinel OS • Enterprise LAN/WAN SOC</h1>
    <div class="muted">{safe_notes}</div>
    <div class="mono" style="margin-top:8px">SHA-256: <span id="shaVal" data-full="{safe_sha_full}">{html.escape(sha_short)}</span> • Manifest: /api/v1/sentinel/update.json{copy_sha_btn}</div>
    {apk_btn}
  </div>
  <div class="card">
    <h2>Giám sát Chi nhánh (Fleet) & Chính sách Tường lửa Tập trung</h2>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
      <input id="tok" type="password" style="width:280px" placeholder="Nhập SENTINEL_API_TOKEN..." onkeydown="if(event.key==='Enter')loadAll()"/>
      <button class="btn" style="margin-top:0" onclick="loadAll()">Tải Fleet & Policy</button>
    </div>
    <div id="out" class="muted" style="margin-top:12px">Nhập token để xem các chi nhánh đồng bộ và quản trị danh sách chặn chung.</div>
    <div id="snapDetail" style="margin-top:12px"></div>
  </div>
  <div class="card">
    <h2>Thêm luật chặn tập trung (Đồng bộ về điện thoại IT)</h2>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <select id="rtype"><option value="BLOCK_DOMAIN">BLOCK_DOMAIN</option><option value="BLOCK_IP">BLOCK_IP</option><option value="BLOCK_PORT">BLOCK_PORT</option></select>
      <input id="rval" placeholder="VD: *.evil.xyz hoặc 185.220.0.0/16" onkeydown="if(event.key==='Enter')addRule()"/>
      <input id="rreason" placeholder="Lý do chặn" onkeydown="if(event.key==='Enter')addRule()"/>
      <button class="btn" style="margin-top:0" onclick="addRule()">Thêm Policy</button>
    </div>
    <div id="polOut" class="muted" style="margin-top:10px"></div>
  </div>
</div>
<script>
function tok(){{ return document.getElementById('tok').value.trim(); }}
function esc(v){{ return String(v ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c])); }}
async function copySha(){{
  const full = document.getElementById('shaVal')?.dataset?.full || '';
  if(!full) return;
  try {{ await navigator.clipboard.writeText(full); alert('Đã copy SHA-256: ' + full.slice(0, 16) + '...'); }}
  catch(_) {{ prompt('SHA-256:', full); }}
}}
async function loadAll(){{
  if(!tok()){{ document.getElementById('out').innerText = 'Vui lòng nhập SENTINEL_API_TOKEN trước.'; return; }}
  const h = {{ 'Authorization': 'Bearer ' + tok() }};
  const r1 = await fetch('/api/v1/sentinel/snapshots', {{ headers: h }});
  if(!r1.ok){{ document.getElementById('out').innerText = 'Lỗi xác thực HTTP ' + r1.status; return; }}
  const d1 = await r1.json();
  let html = d1.snapshots.length ? '<div class="table-wrap"><table><tr><th>Site</th><th>Agent</th><th>SOC Score</th><th>WAN IP</th><th>Thiết bị</th><th>Cảnh báo</th><th>Thời gian</th><th></th></tr>' : 'Chưa có snapshot nào gửi lên.';
  for(const s of d1.snapshots){{
    html += `<tr><td><b>${{esc(s.siteName)}}</b></td><td>${{esc(s.agentName)}}</td><td><span class="pill">${{Number(s.healthScore)}}/100</span></td><td class="mono">${{esc(s.publicIp)}}</td><td>${{Number(s.deviceCount)}}</td><td>${{Number(s.alertCount)}}</td><td>${{esc(new Date(s.receivedAt).toLocaleString())}}</td><td><button class="btn btn-subtle" onclick="viewSnap(${{Number(s.id)}})">Xem</button></td></tr>`;
  }}
  if(d1.snapshots.length) html += '</table></div>';
  document.getElementById('out').innerHTML = html;

  const r2 = await fetch('/api/v1/sentinel/policy', {{ headers: h }});
  if(r2.ok){{
    const d2 = await r2.json();
    let phtml = d2.rules.length ? '<div class="table-wrap"><table><tr><th>Loại</th><th>Giá trị</th><th>Lý do</th><th></th></tr>' : 'Chưa có luật chặn tập trung nào.';
    for(const r of d2.rules){{
      phtml += `<tr><td><span class="pill">${{esc(r.type)}}</span></td><td class="mono">${{esc(r.value)}}</td><td>${{esc(r.reason)}}</td><td><button class="btn btn-danger" onclick="delRule(${{Number(r.id)}})">Xóa</button></td></tr>`;
    }}
    if(d2.rules.length) phtml += '</table></div>';
    document.getElementById('polOut').innerHTML = phtml;
  }}
}}
async function viewSnap(id){{
  const r = await fetch('/api/v1/sentinel/snapshots/' + id, {{ headers: {{ 'Authorization': 'Bearer ' + tok() }} }});
  if(!r.ok){{ document.getElementById('snapDetail').innerText = 'Không tải được chi tiết snapshot #' + id + ' (HTTP ' + r.status + ')'; return; }}
  const d = await r.json();
  const pretty = JSON.stringify(d, null, 2);
  document.getElementById('snapDetail').innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px"><b>Chi tiết Snapshot #${{Number(d.id)}} — ${{esc(d.siteName)}} (${{esc(d.agentName)}})</b><button class="btn btn-subtle" onclick="document.getElementById('snapDetail').innerHTML=''">Đóng</button></div><pre class="snap-box">${{esc(pretty)}}</pre>`;
}}
async function addRule(){{
  if(!tok()){{ alert('Vui lòng nhập SENTINEL_API_TOKEN trước.'); return; }}
  const val = document.getElementById('rval').value.trim();
  if(!val){{ alert('Vui lòng nhập IP, Domain hoặc Cổng cần chặn.'); return; }}
  const res = await fetch('/api/v1/sentinel/policy', {{
    method:'POST',
    headers:{{ 'Authorization':'Bearer '+tok(), 'Content-Type':'application/json' }},
    body: JSON.stringify({{ type:document.getElementById('rtype').value, value:val, reason:document.getElementById('rreason').value }})
  }});
  if(res.ok){{ document.getElementById('rval').value=''; document.getElementById('rreason').value=''; loadAll(); }}
  else {{ const err = await res.json().catch(() => ({{}})); alert('Lỗi HTTP ' + res.status + ': ' + (err.detail || 'Không hợp lệ')); }}
}}
async function delRule(id){{
  if(!confirm('Bạn có chắc muốn xóa luật chặn #' + id + ' không?')) return;
  const res = await fetch('/api/v1/sentinel/policy/' + id, {{ method:'DELETE', headers:{{ 'Authorization':'Bearer '+tok() }} }});
  if(res.ok) loadAll();
  else alert('Xóa thất bại (HTTP ' + res.status + ')');
}}
</script>
</body>
</html>"""
    return HTMLResponse(content=html_body, headers=DASHBOARD_SECURITY_HEADERS)
