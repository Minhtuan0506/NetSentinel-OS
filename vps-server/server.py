"""
NetSentinel OS — VPS SOC Fleet Console v3, Multi-Site Correlation & OTA Hub (v3.0.0)
Deployed at https://soc.tuannguyenminh.com
Endpoints:
  GET       /                                       -> Obsidian Glass Fleet SOC Portal + Inline SVG Sparklines + Policy + Incidents + Agents + OTA
  GET       /api/v1/sentinel/health                 -> Health check
  GET       /api/v1/sentinel/update.json            -> Public OTA update manifest
  POST      /api/v1/sentinel/snapshots              -> Receive redacted LAN/WAN/SOC snapshots (Agent or Admin, per-profile retention, IOC + 2.5σ drift)
  POST      /api/v1/sentinel/telemetry              -> Alias for POST /snapshots
  GET       /api/v1/sentinel/snapshots              -> List recent snapshots (Admin only, optional network_profile_id filter)
  GET       /api/v1/sentinel/snapshots/{id}         -> Read single snapshot detail (Admin only)
  GET       /api/v1/sentinel/policy                 -> Pull active firewall block/allow rules (Agent or Admin, LIMIT 500)
  GET       /api/v1/sentinel/policies               -> Alias for policy list (Agent or Admin, includes disabled rules by default)
  POST      /api/v1/sentinel/policy                 -> Create/upsert policy rule (Admin only, IPv4/IPv6/Domain/Port + ALLOW_*, monotonic revision)
  PATCH     /api/v1/sentinel/policy/{id}            -> Toggle enabled or update reason on policy rule (Admin only, monotonic revision)
  DELETE    /api/v1/sentinel/policy/{id}            -> Delete policy rule (Admin only, monotonic revision)
  GET       /api/v1/sentinel/sync-bundle            -> 1-RTT sync bundle with ETag / 304 Not Modified, policies, fleetIocs, updateMeta (Agent or Admin)
  GET       /api/v1/sentinel/fleet                  -> Per-profile summary cards + 24h health sparklines + cross-site IOCs (Admin only)
  GET       /api/v1/sentinel/incidents              -> Deduplicated security & cross-site/drift incidents (Admin only)
  POST      /api/v1/sentinel/incidents/{id}/status  -> Transition incident status OPEN/ACKED/RESOLVED (Admin only)
  GET       /api/v1/sentinel/agents                 -> List scoped fleet agent tokens (Admin only)
  POST      /api/v1/sentinel/agents                 -> Provision scoped agent token (Admin only)
  DELETE    /api/v1/sentinel/agents/{agent_id}      -> Revoke scoped agent token (Admin only)
  GET/HEAD  /downloads/NetSentinelOS.apk            -> Direct HTTPS APK distribution + OTA target (sanitized headers + X-APK-SHA256)
"""
from collections import OrderedDict, deque
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
import hashlib
import html
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Deque, Dict, Iterator, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import urlparse

import anyio
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

SERVER_VERSION = "4.0.0"
DEFAULT_VERSION_CODE = 25
DEFAULT_VERSION_NAME = "4.0.0-apex-2027"
ENABLE_PUBLIC_DOCS = os.getenv("SENTINEL_ENABLE_DOCS", "false").strip().lower() in {"1", "true", "yes"}

DATA_DIR = Path(os.getenv("SENTINEL_DATA_DIR", "/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "sentinel_soc.db"
APK_PATH = DATA_DIR / "NetSentinelOS.apk"
RELEASE_META_PATH = DATA_DIR / "release.json"
PUBLIC_BASE_URL = os.getenv("SENTINEL_PUBLIC_URL", "https://soc.tuannguyenminh.com").rstrip("/")
API_TOKEN = os.getenv("SENTINEL_API_TOKEN", "").strip()
ADMIN_TOKEN = os.getenv("SENTINEL_ADMIN_TOKEN", "").strip()
TRUSTED_PROXIES_RAW = os.getenv(
    "SENTINEL_TRUSTED_PROXIES",
    "127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16",
)

MAX_SNAPSHOTS_PER_PROFILE = 200
MAX_SNAPSHOTS_TOTAL = 20_000
MAX_POLICY_RULES = 500
MAX_INCIDENTS = 2_000
MAX_FLEET_IOCS = 2_000
MAX_SNAPSHOT_BODY_BYTES = 512 * 1024
SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000
THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000
ONE_DAY_MS = 24 * 60 * 60 * 1000
AGENT_LAST_SEEN_THROTTLE_MS = 60_000

AUTH_FAIL_LIMIT = 20
AUTH_FAIL_WINDOW_SEC = 60.0
API_RATE_LIMIT = 600
API_RATE_WINDOW_SEC = 60.0
MAX_RATE_TRACKED_IPS = 1024

_SHA256_LOCK = threading.Lock()
_SHA256_CACHE: Dict[str, Any] = {"mtime_ns": -1, "size": -1, "sha256": ""}
_RATE_LOCK = threading.Lock()
_AUTH_FAIL_BUCKETS: "OrderedDict[str, Deque[float]]" = OrderedDict()
_API_REQ_BUCKETS: "OrderedDict[str, Deque[float]]" = OrderedDict()

_PORT_TOKEN_RE = re.compile(r"^\d{1,5}(-\d{1,5})?$", re.ASCII)
_STRICT_IPV4_CIDR_RE = re.compile(r"^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}(?:/(?:[1-9]|[12]\d|3[0-2]))?$", re.ASCII)
_STRICT_DOMAIN_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$"
)
_SAFE_VERSION_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SAFE_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_TEXT_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_TEXT_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:.])([0-9A-Fa-f:.]{2,45})(?<![.])(?![A-Za-z0-9:])"
)
_TEXT_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})\b"
)

_LOCAL_NON_IOC_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("ff00::/8"),
)
_PUBLIC_DNS_RESOLVER_IPS = frozenset(
    ipaddress.ip_address(ip)
    for ip in (
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
        "8.8.8.8", "8.8.4.4",
        "9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11",
        "208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",
        "94.140.14.14", "94.140.15.15",
        "4.2.2.1", "4.2.2.2", "77.88.8.8", "77.88.8.1",
        "2606:4700:4700::1111", "2606:4700:4700::1001",
        "2606:4700:4700::1112", "2606:4700:4700::1002",
        "2606:4700:4700::1113", "2606:4700:4700::1003",
        "2001:4860:4860::8888", "2001:4860:4860::8844",
        "2620:fe::fe", "2620:fe::9",
        "2620:119:35::35", "2620:119:53::53",
    )
)
_IGNORED_DOMAIN_SUFFIXES = (".local", ".lan", ".internal", ".home.arpa", ".arpa", ".localhost")
_NON_DOMAIN_FILE_EXTENSIONS = frozenset({
    ".apk", ".json", ".py", ".html", ".htm", ".css", ".js", ".ts", ".db", ".sqlite",
    ".txt", ".xml", ".yml", ".yaml", ".toml", ".ini", ".env", ".csv", ".md",
    ".log", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    ".jar", ".aar", ".dex", ".so", ".dll", ".exe", ".bin", ".sh", ".bat", ".ps1",
    ".kt", ".java", ".cpp", ".pcap", ".pcapng", ".cap", ".key", ".pem", ".crt", ".cer", ".enc",
    ".tmp", ".bak", ".old", ".swp", ".lock", ".pid", ".conf", ".cfg",
})
_PUBLIC_HOST = (urlparse(PUBLIC_BASE_URL).hostname or "").strip().lower()
_CORE_SAFE_DOMAINS = frozenset(
    d for d in (
        "tuannguyenminh.com",
        "soc.tuannguyenminh.com",
        "github.com",
        "githubusercontent.com",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "apple.com",
        "icloud.com",
        "android.com",
        "cloudflare.com",
        "cloudflare-dns.com",
        "dns.google",
        "microsoft.com",
        "windows.com",
        "ubuntu.com",
        "debian.org",
        "pypi.org",
        "docker.com",
        _PUBLIC_HOST,
    ) if d
)
_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "WARNING": 2, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_IOC_ELIGIBLE_SEVERITIES = frozenset({"WARNING", "MEDIUM", "HIGH", "CRITICAL"})
_VALID_POLICY_TYPES = {"BLOCK_IP", "BLOCK_DOMAIN", "BLOCK_PORT", "ALLOW_IP", "ALLOW_DOMAIN"}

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

if not API_TOKEN and not ADMIN_TOKEN:
    raise RuntimeError("SENTINEL_API_TOKEN or SENTINEL_ADMIN_TOKEN environment variable MUST be set before starting server!")


def _parse_trusted_proxy_nets(raw: str) -> Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...]:
    nets: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = []
    for token in (raw or "").split(","):
        part = token.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
    return tuple(nets)


TRUSTED_PROXY_NETS = _parse_trusted_proxy_nets(TRUSTED_PROXIES_RAW)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="NetSentinel OS SOC Fleet Console & OTA Hub",
    version=SERVER_VERSION,
    docs_url="/docs" if ENABLE_PUBLIC_DOCS else None,
    redoc_url="/redoc" if ENABLE_PUBLIC_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_PUBLIC_DOCS else None,
    lifespan=_lifespan,
)


@app.middleware("http")
async def _security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=(), usb=()")
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "").lower()
    if proto == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@dataclass(frozen=True)
class AuthContext:
    role: str  # "admin" or "agent"
    agent_id: Optional[str] = None
    bound_profile_id: Optional[str] = None
    label: str = ""


def _parse_ip_addr(raw: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    text = (raw or "").strip()
    if not text:
        return None
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        host_part, port_part = text.rsplit(":", 1)
        if port_part.isascii() and port_part.isdigit():
            text = host_part
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _is_trusted_proxy_ip(addr: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    return any(addr.version == net.version and addr in net for net in TRUSTED_PROXY_NETS)


def _client_ip(request: Request) -> str:
    """Extracts real client IP safely behind trusted reverse proxies (C3 / Review Focus #5).

    - If peer IP is NOT inside `TRUSTED_PROXY_NETS`, proxy headers are ignored completely.
    - If peer IP IS inside `TRUSTED_PROXY_NETS`, walks `X-Forwarded-For` from right to left and
      returns the rightmost non-trusted hop so forged leftmost headers cannot evade rate limits.
    """
    peer_raw = str(request.client.host).strip() if (request.client and request.client.host) else ""
    if not peer_raw:
        return "unknown"
    peer_addr = _parse_ip_addr(peer_raw)
    if peer_addr is None or not _is_trusted_proxy_ip(peer_addr):
        return str(peer_addr) if peer_addr is not None else peer_raw

    xff_raw = ",".join(request.headers.getlist("x-forwarded-for"))
    valid_hops: List[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]] = []
    for hop in xff_raw.split(","):
        parsed = _parse_ip_addr(hop)
        if parsed is not None:
            valid_hops.append(parsed)

    for addr in reversed(valid_hops):
        if not _is_trusted_proxy_ip(addr):
            return str(addr)

    x_real = _parse_ip_addr(request.headers.get("x-real-ip", ""))
    if x_real is not None and not _is_trusted_proxy_ip(x_real):
        return str(x_real)

    if valid_hops:
        return str(valid_hops[0])
    if x_real is not None:
        return str(x_real)
    return str(peer_addr)


def _evict_rate_bucket_locked(
    store: "OrderedDict[str, Deque[float]]",
    now: float,
    window_sec: float,
    protect_limit: int,
) -> None:
    """TTL-aware LRU eviction that prefers expired or non-blocked IPs so IP spraying cannot evict blocked attackers."""
    cutoff = now - window_sec
    expired_keys = [k for k, v in store.items() if not v or v[-1] <= cutoff]
    for k in expired_keys:
        store.pop(k, None)
    if len(store) < MAX_RATE_TRACKED_IPS:
        return
    # Prefer evicting the oldest non-blocked entry first
    for k in list(store.keys()):
        dq = store[k]
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) < protect_limit:
            store.pop(k, None)
            return
    # All tracked IPs are actively rate-limited: evict least-recently-updated
    store.popitem(last=False)


def _prune_and_check_bucket(
    store: "OrderedDict[str, Deque[float]]",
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
                _evict_rate_bucket_locked(store, now, window_sec, protect_limit=limit)
            dq = deque()
            store[key] = dq
        else:
            store.move_to_end(key)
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
                _evict_rate_bucket_locked(_AUTH_FAIL_BUCKETS, now, AUTH_FAIL_WINDOW_SEC, protect_limit=AUTH_FAIL_LIMIT)
            dq = deque()
            _AUTH_FAIL_BUCKETS[ip] = dq
        else:
            _AUTH_FAIL_BUCKETS.move_to_end(ip)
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


def _table_columns(conn: sqlite3.Connection, table_name: str) -> Set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}


def _get_policy_revision(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT v FROM sync_meta WHERE k = 'policy_revision'").fetchone()
    if row and row[0] is not None:
        try:
            return int(row[0])
        except (TypeError, ValueError):
            pass
    return 0


def _bump_policy_revision(conn: sqlite3.Connection) -> int:
    next_rev = _get_policy_revision(conn) + 1
    conn.execute(
        "INSERT OR REPLACE INTO sync_meta (k, v) VALUES ('policy_revision', ?)",
        (str(next_rev),),
    )
    return next_rev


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
                    payload_json TEXT NOT NULL,
                    network_profile_id TEXT NOT NULL DEFAULT '',
                    network_key TEXT NOT NULL DEFAULT '',
                    agent_id TEXT NOT NULL DEFAULT ''
                )
                """
            )
            snap_cols = _table_columns(conn, "snapshots")
            if "network_profile_id" not in snap_cols:
                conn.execute("ALTER TABLE snapshots ADD COLUMN network_profile_id TEXT NOT NULL DEFAULT ''")
            if "network_key" not in snap_cols:
                conn.execute("ALTER TABLE snapshots ADD COLUMN network_key TEXT NOT NULL DEFAULT ''")
            if "agent_id" not in snap_cols:
                conn.execute("ALTER TABLE snapshots ADD COLUMN agent_id TEXT NOT NULL DEFAULT ''")
            conn.execute(
                "UPDATE snapshots SET network_profile_id = 'site:' || lower(site_name) WHERE network_profile_id = ''"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_snapshots_profile_received ON snapshots(network_profile_id, received_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_snapshots_agent_received ON snapshots(agent_id, received_at DESC)"
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS policy_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    revision INTEGER NOT NULL DEFAULT 1,
                    updated_at INTEGER NOT NULL DEFAULT 0,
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
                        enabled INTEGER NOT NULL DEFAULT 1,
                        revision INTEGER NOT NULL DEFAULT 1,
                        updated_at INTEGER NOT NULL DEFAULT 0,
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

            pol_cols = _table_columns(conn, "policy_rules")
            if "enabled" not in pol_cols:
                conn.execute("ALTER TABLE policy_rules ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")
            if "revision" not in pol_cols:
                conn.execute("ALTER TABLE policy_rules ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")
            if "updated_at" not in pol_cols:
                conn.execute("ALTER TABLE policy_rules ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sync_meta (
                    k TEXT PRIMARY KEY NOT NULL,
                    v TEXT NOT NULL
                )
                """
            )
            rev_row = conn.execute("SELECT v FROM sync_meta WHERE k = 'policy_revision'").fetchone()
            if not rev_row:
                max_rev_row = conn.execute("SELECT COALESCE(MAX(revision), 0), COUNT(*) FROM policy_rules").fetchone()
                seed_rev = max(int(max_rev_row[0] or 0), int(max_rev_row[1] or 0))
                conn.execute(
                    "INSERT OR REPLACE INTO sync_meta (k, v) VALUES ('policy_revision', ?)",
                    (str(seed_rev),),
                )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY NOT NULL,
                    label TEXT NOT NULL,
                    network_profile_id TEXT,
                    token_hash TEXT NOT NULL UNIQUE,
                    created_at INTEGER NOT NULL,
                    last_seen_at INTEGER,
                    revoked_at INTEGER
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_agents_token_hash ON agents(token_hash)")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network_profile_id TEXT NOT NULL,
                    incident_key TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'ALERT',
                    severity TEXT NOT NULL DEFAULT 'HIGH',
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    ioc_type TEXT NOT NULL DEFAULT '',
                    ioc_value TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    first_seen_at INTEGER NOT NULL,
                    last_seen_at INTEGER NOT NULL,
                    acked_at INTEGER,
                    resolved_at INTEGER,
                    UNIQUE(network_profile_id, incident_key)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_status_seen ON incidents(status, last_seen_at DESC)"
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fleet_ioc_sightings (
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL,
                    network_profile_id TEXT NOT NULL,
                    site_name TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'HIGH',
                    last_seen_at INTEGER NOT NULL,
                    PRIMARY KEY (ioc_type, ioc_value, network_profile_id)
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fleet_iocs (
                    id TEXT PRIMARY KEY NOT NULL,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'HIGH',
                    sites_json TEXT NOT NULL DEFAULT '[]',
                    profiles_json TEXT NOT NULL DEFAULT '[]',
                    site_count INTEGER NOT NULL DEFAULT 0,
                    first_seen_at INTEGER NOT NULL,
                    last_seen_at INTEGER NOT NULL,
                    UNIQUE(ioc_type, ioc_value)
                )
                """
            )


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
        f"v{DEFAULT_VERSION_NAME}: Android 16 (API 36) Apex Upgrade, Event-Driven Dual-Stack VPN/DPI/QUIC-PQ, "
        "Zero-Root Multi-Device Discovery, Autonomous AI Network OS 24/7 & Hardened VPS SOC Fleet Console v4."
    )
    default_meta: Dict[str, Any] = {
        "versionCode": DEFAULT_VERSION_CODE,
        "versionName": DEFAULT_VERSION_NAME,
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

    default_meta["versionCode"] = _safe_version_code(default_meta.get("versionCode"), default=DEFAULT_VERSION_CODE)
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
            if not (lo_s.isascii() and lo_s.isdigit() and hi_s.isascii() and hi_s.isdigit()):
                return False
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi > 65535 or lo > hi:
                return False
        else:
            if not (part.isascii() and part.isdigit()):
                return False
            port = int(part)
            if port < 1 or port > 65535:
                return False
    return True


def _is_valid_ip_or_cidr(val: str) -> bool:
    """Matches Android SentinelRepository.isValidFirewallRuleValue for IPv4 & IPv6 CIDRs."""
    if not val or any(ch.isspace() for ch in val):
        return False
    parts = val.split("/")
    if len(parts) > 2:
        return False
    addr_part = parts[0]
    if not addr_part:
        return False

    if _STRICT_IPV4_CIDR_RE.match(val):
        try:
            net = ipaddress.ip_network(val, strict=False)
            if net.version != 4 or net.prefixlen < 8:
                return False
            if (int(net.network_address) >> 24) == 0:
                return False
            return True
        except ValueError:
            return False

    if ":" in addr_part:
        if not all(c in "0123456789abcdefABCDEF:." for c in addr_part):
            return False
        try:
            addr = ipaddress.IPv6Address(addr_part)
        except ValueError:
            return False
        if addr.is_unspecified:
            return False
        if len(parts) == 2:
            if not (parts[1].isascii() and parts[1].isdigit()):
                return False
            prefix = int(parts[1])
            if prefix < 8 or prefix > 128:
                return False
        return True

    return False


def _is_valid_domain_pattern(val: str) -> bool:
    if any(ch.isspace() for ch in val) or "://" in val:
        return False
    core = val[2:] if val.startswith("*.") else val
    if not core or len(core) > 253 or "*" in core:
        return False
    return bool(_STRICT_DOMAIN_RE.match(core))


def _canonicalize_ioc_ip(raw: str) -> Optional[str]:
    val = (raw or "").strip()
    if not val or "/" in val or not _is_valid_ip_or_cidr(val):
        return None
    addr = _parse_ip_addr(val)
    if addr is None:
        return None
    if any(addr.version == net.version and addr in net for net in _LOCAL_NON_IOC_NETS):
        return None
    if addr in _PUBLIC_DNS_RESOLVER_IPS:
        return None
    return str(addr)


def _is_external_ioc_ip(raw: str) -> bool:
    return _canonicalize_ioc_ip(raw) is not None


def _is_ioc_domain(raw: str) -> bool:
    val = (raw or "").strip().lower()
    if not _is_valid_domain_pattern(val) or val.startswith("*."):
        return False
    if any(val == sfx.lstrip(".") or val.endswith(sfx) for sfx in _IGNORED_DOMAIN_SUFFIXES):
        return False
    ext = "." + val.rsplit(".", 1)[-1]
    if ext in _NON_DOMAIN_FILE_EXTENSIONS:
        return False
    if any(val == safe_dom or val.endswith("." + safe_dom) for safe_dom in _CORE_SAFE_DOMAINS):
        return False
    return True


def _resolve_auth_context(token: str) -> Optional[AuthContext]:
    if ADMIN_TOKEN:
        if secrets.compare_digest(token, ADMIN_TOKEN):
            return AuthContext(role="admin", agent_id=None, bound_profile_id=None, label="admin")
        if API_TOKEN and secrets.compare_digest(token, API_TOKEN):
            return AuthContext(
                role="agent",
                agent_id="legacy-api-token",
                bound_profile_id=None,
                label="legacy-agent",
            )
    else:
        if API_TOKEN and secrets.compare_digest(token, API_TOKEN):
            return AuthContext(role="admin", agent_id=None, bound_profile_id=None, label="admin")

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now_ms = int(time.time() * 1000)
    with open_db() as conn:
        row = conn.execute(
            "SELECT agent_id, label, network_profile_id, last_seen_at, revoked_at FROM agents WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        agent_id, label, profile_id, last_seen_at, revoked_at = row
        if revoked_at is not None:
            return None
        if last_seen_at is None or (now_ms - int(last_seen_at)) >= AGENT_LAST_SEEN_THROTTLE_MS:
            with write_tx(conn):
                conn.execute(
                    "UPDATE agents SET last_seen_at = ? WHERE agent_id = ?",
                    (now_ms, agent_id),
                )
        return AuthContext(
            role="agent",
            agent_id=str(agent_id),
            bound_profile_id=str(profile_id) if profile_id else None,
            label=str(label),
        )


def verify_agent_or_admin(request: Request, authorization: Optional[str] = Header(default=None)) -> AuthContext:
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
    if not token:
        if _record_auth_failure(ip):
            raise HTTPException(status_code=429, detail="Too many authentication failures")
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    ctx = _resolve_auth_context(token)
    if ctx is None:
        if _record_auth_failure(ip):
            raise HTTPException(status_code=429, detail="Too many authentication failures")
        raise HTTPException(status_code=403, detail="Invalid or revoked Bearer token")
    return ctx


def verify_admin(auth: AuthContext = Depends(verify_agent_or_admin)) -> AuthContext:
    if auth.role != "admin":
        raise HTTPException(status_code=403, detail="Admin token required for this operation")
    return auth


class PolicyRuleIn(BaseModel):
    type: str
    value: str
    reason: str = "Chính sách bảo mật công ty"


class PolicyPatchIn(BaseModel):
    enabled: Optional[bool] = None
    reason: Optional[str] = None


class IncidentStatusIn(BaseModel):
    status: str


class AgentCreateIn(BaseModel):
    label: str
    networkProfileId: Optional[str] = None
    network_profile_id: Optional[str] = None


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


@app.get("/update.json")
@app.get("/api/v1/sentinel/update.json")
def update_manifest() -> Dict[str, Any]:
    return load_release_meta()


def _max_severity(sev_a: str, sev_b: str) -> str:
    a = (sev_a or "MEDIUM").upper()
    b = (sev_b or "MEDIUM").upper()
    return a if _SEVERITY_RANK.get(a, 0) >= _SEVERITY_RANK.get(b, 0) else b


def _extract_iocs_from_payload(data: Dict[str, Any]) -> Dict[Tuple[str, str], str]:
    found: Dict[Tuple[str, str], str] = {}

    def record(ioc_type: str, ioc_val: str, sev: str) -> None:
        if ioc_type == "BLOCK_IP":
            canon = _canonicalize_ioc_ip(ioc_val)
            if canon is None:
                return
            key = ("BLOCK_IP", canon)
        else:
            if not _is_ioc_domain(ioc_val):
                return
            key = ("BLOCK_DOMAIN", ioc_val.strip().lower())
        prev = found.get(key)
        found[key] = _max_severity(prev, sev) if prev else sev

    alerts = data.get("alerts") if isinstance(data.get("alerts"), list) else []
    for raw_alert in alerts[:64]:
        if not isinstance(raw_alert, dict):
            continue
        sev = str(raw_alert.get("severity") or "HIGH").strip().upper()
        if sev not in _SEVERITY_RANK:
            sev = "HIGH"
        if sev not in _IOC_ELIGIBLE_SEVERITIES:
            continue
        for ip_key in ("sourceIp", "source_ip", "targetIp", "target_ip", "ip"):
            cand_ip = str(raw_alert.get(ip_key) or "").strip()
            if cand_ip:
                record("BLOCK_IP", cand_ip, sev)
        for dom_key in ("domain", "iocDomain", "hostname"):
            cand_dom = str(raw_alert.get(dom_key) or "").strip()
            if cand_dom:
                record("BLOCK_DOMAIN", cand_dom, sev)
        explicit_ioc = str(raw_alert.get("iocValue") or raw_alert.get("ioc") or "").strip()
        if explicit_ioc:
            if _canonicalize_ioc_ip(explicit_ioc) is not None:
                record("BLOCK_IP", explicit_ioc, sev)
            elif _is_ioc_domain(explicit_ioc):
                record("BLOCK_DOMAIN", explicit_ioc, sev)

        text_blob = f"{str(raw_alert.get('title') or '')[:256]} {str(raw_alert.get('detail') or '')[:1024]}"
        for ip_match in _TEXT_IPV4_RE.findall(text_blob):
            record("BLOCK_IP", ip_match, sev)
        for ip6_match in _TEXT_IPV6_RE.findall(text_blob):
            if ip6_match.count(":") >= 2:
                record("BLOCK_IP", ip6_match, sev)
        for dom_match in _TEXT_DOMAIN_RE.findall(text_blob):
            record("BLOCK_DOMAIN", dom_match, sev)

    for list_key in ("iocs", "threatIocs"):
        items = data.get(list_key) if isinstance(data.get(list_key), list) else []
        for item in items[:64]:
            if isinstance(item, dict):
                val = str(item.get("value") or item.get("ioc") or "").strip()
                sev = str(item.get("severity") or "HIGH").strip().upper()
                if sev not in _SEVERITY_RANK:
                    sev = "HIGH"
                if sev not in _IOC_ELIGIBLE_SEVERITIES:
                    continue
                if _canonicalize_ioc_ip(val) is not None:
                    record("BLOCK_IP", val, sev)
                elif _is_ioc_domain(val):
                    record("BLOCK_DOMAIN", val, sev)

    return found


def _upsert_incident(
    conn: sqlite3.Connection,
    profile_id: str,
    incident_key: str,
    kind: str,
    severity: str,
    title: str,
    detail: str,
    ioc_type: str,
    ioc_value: str,
    now_ms: int,
) -> None:
    existing = conn.execute(
        "SELECT id, status, occurrences, severity FROM incidents WHERE network_profile_id = ? AND incident_key = ?",
        (profile_id, incident_key),
    ).fetchone()
    if existing is None:
        conn.execute(
            """
            INSERT INTO incidents (
                network_profile_id, incident_key, kind, severity, title, detail,
                ioc_type, ioc_value, status, occurrences, first_seen_at, last_seen_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', 1, ?, ?)
            """,
            (profile_id, incident_key, kind, severity, title, detail, ioc_type, ioc_value, now_ms, now_ms),
        )
    else:
        inc_id, cur_status, cur_occ, cur_sev = existing
        next_status = "OPEN" if cur_status == "RESOLVED" else cur_status
        next_sev = _max_severity(cur_sev, severity)
        if next_status == "OPEN" and cur_status == "RESOLVED":
            conn.execute(
                """
                UPDATE incidents
                SET kind = ?, severity = ?, title = ?, detail = ?, ioc_type = ?, ioc_value = ?,
                    status = 'OPEN', occurrences = ?, last_seen_at = ?, acked_at = NULL, resolved_at = NULL
                WHERE id = ?
                """,
                (kind, next_sev, title, detail, ioc_type, ioc_value, int(cur_occ) + 1, now_ms, inc_id),
            )
        else:
            conn.execute(
                """
                UPDATE incidents
                SET kind = ?, severity = ?, title = ?, detail = ?, ioc_type = ?, ioc_value = ?,
                    occurrences = ?, last_seen_at = ?
                WHERE id = ?
                """,
                (kind, next_sev, title, detail, ioc_type, ioc_value, int(cur_occ) + 1, now_ms, inc_id),
            )


def _insert_snapshot_sync(
    now_ms: int,
    agent: str,
    site: str,
    profile_id: str,
    network_key: str,
    agent_id: str,
    score: int,
    threat: str,
    pub_ip: str,
    dev_cnt: int,
    alert_cnt: int,
    payload_text: str,
    data: Dict[str, Any],
) -> Optional[int]:
    iocs_found = _extract_iocs_from_payload(data)
    alerts = data.get("alerts") if isinstance(data.get("alerts"), list) else []

    with open_db() as conn:
        with write_tx(conn):
            cutoff_7d = now_ms - SEVEN_DAYS_MS
            hist_rows = conn.execute(
                """
                SELECT health_score FROM snapshots
                WHERE network_profile_id = ? AND received_at >= ?
                ORDER BY received_at DESC, id DESC LIMIT 200
                """,
                (profile_id, cutoff_7d),
            ).fetchall()

            cur = conn.execute(
                """
                INSERT INTO snapshots (
                    received_at, agent_name, site_name, health_score, threat_level,
                    public_ip, device_count, alert_count, payload_json,
                    network_profile_id, network_key, agent_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_ms, agent, site, score, threat, pub_ip, dev_cnt, alert_cnt,
                    payload_text, profile_id, network_key, agent_id,
                ),
            )
            snap_id = cur.lastrowid

            # Per-profile retention (200/profile) + global ceiling (20,000)
            conn.execute(
                """
                DELETE FROM snapshots
                WHERE network_profile_id = ?
                  AND id NOT IN (
                      SELECT id FROM snapshots
                      WHERE network_profile_id = ?
                      ORDER BY received_at DESC, id DESC
                      LIMIT ?
                  )
                """,
                (profile_id, profile_id, MAX_SNAPSHOTS_PER_PROFILE),
            )
            total_row = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()
            if total_row and int(total_row[0]) > MAX_SNAPSHOTS_TOTAL:
                conn.execute(
                    """
                    DELETE FROM snapshots
                    WHERE id NOT IN (
                        SELECT id FROM snapshots ORDER BY received_at DESC, id DESC LIMIT ?
                    )
                    """,
                    (MAX_SNAPSHOTS_TOTAL,),
                )

            # 2.5-sigma rolling 7-day health drift detector (requires n >= 6 baseline samples)
            if len(hist_rows) >= 6:
                scores = [float(r[0]) for r in hist_rows]
                mean_score = sum(scores) / len(scores)
                variance = sum((s - mean_score) ** 2 for s in scores) / len(scores)
                std_dev = math.sqrt(variance)
                eff_std = max(std_dev, 2.0)
                drop = mean_score - float(score)
                if drop > 2.5 * eff_std and drop >= 5.0:
                    z_score = drop / eff_std
                    drift_sev = "CRITICAL" if score < 50 else "HIGH"
                    _upsert_incident(
                        conn=conn,
                        profile_id=profile_id,
                        incident_key=f"health-drift:{profile_id}",
                        kind="HEALTH_DRIFT",
                        severity=drift_sev,
                        title=f"Health Drift ({site}): score {score}/100 (-{z_score:.1f}σ vs 7d mean {mean_score:.1f})",
                        detail=f"Site {site} ({profile_id}) dropped {drop:.1f} pts below 7-day rolling mean {mean_score:.1f} (n={len(scores)}).",
                        ioc_type="",
                        ioc_value="",
                        now_ms=now_ms,
                    )

            # Deduplicated alert incidents
            for raw_alert in alerts[:50]:
                if not isinstance(raw_alert, dict):
                    continue
                sev = str(raw_alert.get("severity") or "HIGH").strip().upper()
                if sev not in _SEVERITY_RANK:
                    sev = "HIGH"
                if sev in {"INFO", "LOW"} and not (raw_alert.get("sourceIp") or raw_alert.get("domain")):
                    continue
                cat = str(raw_alert.get("category") or "ALERT").strip().upper()[:32]
                title = str(raw_alert.get("title") or cat or "Security Alert").strip()[:160]
                detail = str(raw_alert.get("detail") or "").strip()[:400]
                src_ip = str(
                    raw_alert.get("sourceIp") or raw_alert.get("source_ip") or raw_alert.get("targetIp") or ""
                ).strip()[:64]
                dom_val = str(raw_alert.get("domain") or "").strip()[:253]
                ioc_t = "BLOCK_IP" if _is_external_ioc_ip(src_ip) else ("BLOCK_DOMAIN" if _is_ioc_domain(dom_val) else "")
                ioc_v = (_canonicalize_ioc_ip(src_ip) or src_ip) if ioc_t == "BLOCK_IP" else (dom_val.lower() if ioc_t == "BLOCK_DOMAIN" else "")
                canon_src = _canonicalize_ioc_ip(src_ip) or src_ip.lower()
                inc_key = hashlib.sha256(
                    f"{cat}|{title.lower()}|{canon_src}|{dom_val.lower()}".encode("utf-8")
                ).hexdigest()[:24]
                _upsert_incident(
                    conn=conn,
                    profile_id=profile_id,
                    incident_key=inc_key,
                    kind="ALERT",
                    severity=sev,
                    title=title,
                    detail=detail,
                    ioc_type=ioc_t,
                    ioc_value=ioc_v,
                    now_ms=now_ms,
                )

            # Cross-site IOC index & correlation (>= 2 distinct profiles -> CROSS_SITE_IOC)
            for (ioc_type, ioc_value), sev in iocs_found.items():
                conn.execute(
                    """
                    INSERT INTO fleet_ioc_sightings (
                        ioc_type, ioc_value, network_profile_id, site_name, severity, last_seen_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ioc_type, ioc_value, network_profile_id) DO UPDATE SET
                        site_name = excluded.site_name,
                        severity = CASE
                            WHEN excluded.severity = 'CRITICAL' THEN 'CRITICAL'
                            WHEN fleet_ioc_sightings.severity = 'CRITICAL' THEN 'CRITICAL'
                            WHEN excluded.severity = 'HIGH' THEN 'HIGH'
                            WHEN fleet_ioc_sightings.severity = 'HIGH' THEN 'HIGH'
                            ELSE excluded.severity
                        END,
                        last_seen_at = excluded.last_seen_at
                    """,
                    (ioc_type, ioc_value, profile_id, site, sev, now_ms),
                )
                sightings = conn.execute(
                    """
                    SELECT network_profile_id, site_name, severity, last_seen_at
                    FROM fleet_ioc_sightings
                    WHERE ioc_type = ? AND ioc_value = ?
                    ORDER BY last_seen_at DESC
                    """,
                    (ioc_type, ioc_value),
                ).fetchall()
                site_count = len(sightings)
                sites_list = list(dict.fromkeys([(s[1] or s[0]) for s in sightings]))[:20]
                profiles_list = [s[0] for s in sightings][:50]
                agg_sev = sev
                for s in sightings:
                    agg_sev = _max_severity(agg_sev, s[2])

                ioc_id = f"ioc-{ioc_type.lower()}-{hashlib.sha256(ioc_value.lower().encode('utf-8')).hexdigest()[:12]}"
                existing_ioc = conn.execute(
                    "SELECT first_seen_at FROM fleet_iocs WHERE ioc_type = ? AND ioc_value = ?",
                    (ioc_type, ioc_value),
                ).fetchone()
                first_seen = int(existing_ioc[0]) if existing_ioc else now_ms
                conn.execute(
                    """
                    INSERT INTO fleet_iocs (
                        id, ioc_type, ioc_value, severity, sites_json, profiles_json,
                        site_count, first_seen_at, last_seen_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ioc_type, ioc_value) DO UPDATE SET
                        severity = excluded.severity,
                        sites_json = excluded.sites_json,
                        profiles_json = excluded.profiles_json,
                        site_count = excluded.site_count,
                        last_seen_at = excluded.last_seen_at
                    """,
                    (
                        ioc_id, ioc_type, ioc_value, agg_sev,
                        json.dumps(sites_list), json.dumps(profiles_list),
                        site_count, first_seen, now_ms,
                    ),
                )
                if site_count >= 2:
                    _upsert_incident(
                        conn=conn,
                        profile_id="fleet",
                        incident_key=f"cross-site-ioc:{ioc_type}:{ioc_value.lower()}",
                        kind="CROSS_SITE_IOC",
                        severity=_max_severity(agg_sev, "HIGH"),
                        title=f"Cross-Site IOC ({site_count} sites): {ioc_value}",
                        detail=f"Indicator {ioc_value} ({ioc_type}) observed across sites: {', '.join(sites_list)}.",
                        ioc_type=ioc_type,
                        ioc_value=ioc_value,
                        now_ms=now_ms,
                    )

            # Bound incident & fleet IOC table retention to prevent unbounded disk growth
            prune_cutoff = now_ms - THIRTY_DAYS_MS
            conn.execute("DELETE FROM fleet_ioc_sightings WHERE last_seen_at < ?", (prune_cutoff,))
            conn.execute(
                """
                DELETE FROM fleet_iocs WHERE id NOT IN (
                    SELECT id FROM fleet_iocs ORDER BY last_seen_at DESC LIMIT ?
                )
                """,
                (MAX_FLEET_IOCS,),
            )
            conn.execute(
                """
                DELETE FROM incidents WHERE id NOT IN (
                    SELECT id FROM incidents ORDER BY last_seen_at DESC LIMIT ?
                )
                """,
                (MAX_INCIDENTS,),
            )

            return snap_id


async def _handle_snapshot_ingest(request: Request, auth: AuthContext) -> Dict[str, Any]:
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
    raw_profile = str(data.get("networkProfileId") or data.get("network_profile_id") or "").strip()[:64]
    network_key = str(data.get("networkKey") or data.get("network_key") or "").strip()[:160]

    if auth.bound_profile_id:
        if raw_profile and raw_profile != auth.bound_profile_id:
            raise HTTPException(
                status_code=403,
                detail="Scoped agent token is restricted to a different networkProfileId",
            )
        profile_id = auth.bound_profile_id
    else:
        profile_id = (
            raw_profile
            or (f"key:{network_key[:56]}" if network_key else (f"site:{site.lower()}" if site else "default"))
        )

    try:
        score = max(0, min(100, int(data.get("healthScore", 100))))
    except (TypeError, ValueError):
        score = 100
    threat = str(data.get("threatLevel", "OK"))[:60]
    wan_obj = data.get("wan") if isinstance(data.get("wan"), dict) else {}
    pub_ip = str(wan_obj.get("publicIp", ""))[:64]
    dev_cnt = len(data.get("devices", [])) if isinstance(data.get("devices"), list) else 0
    alert_cnt = len(data.get("alerts", [])) if isinstance(data.get("alerts"), list) else 0
    resolved_agent_id = auth.agent_id or "admin"

    snap_id = await anyio.to_thread.run_sync(
        _insert_snapshot_sync,
        now_ms, agent, site, profile_id, network_key, resolved_agent_id,
        score, threat, pub_ip, dev_cnt, alert_cnt, payload_text, data,
    )
    return {
        "ok": True,
        "id": snap_id,
        "receivedAt": now_ms,
        "healthScore": score,
        "networkProfileId": profile_id,
    }


@app.post("/api/v1/sentinel/snapshots")
async def receive_snapshot(request: Request, auth: AuthContext = Depends(verify_agent_or_admin)) -> Dict[str, Any]:
    return await _handle_snapshot_ingest(request, auth)


@app.post("/api/v1/sentinel/telemetry")
async def receive_telemetry_alias(request: Request, auth: AuthContext = Depends(verify_agent_or_admin)) -> Dict[str, Any]:
    return await _handle_snapshot_ingest(request, auth)


@app.get("/api/v1/sentinel/snapshots", dependencies=[Depends(verify_admin)])
def list_snapshots(limit: int = 30, network_profile_id: Optional[str] = None) -> Dict[str, Any]:
    lim = max(1, min(limit, 100))
    clean_pid = (network_profile_id or "").strip()
    with open_db() as conn:
        if clean_pid:
            rows = conn.execute(
                """
                SELECT id, received_at, agent_name, site_name, health_score, threat_level,
                       public_ip, device_count, alert_count, network_profile_id, network_key, agent_id
                FROM snapshots
                WHERE network_profile_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (clean_pid, lim),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, received_at, agent_name, site_name, health_score, threat_level,
                       public_ip, device_count, alert_count, network_profile_id, network_key, agent_id
                FROM snapshots
                ORDER BY id DESC LIMIT ?
                """,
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
                "networkProfileId": r[9],
                "networkKey": r[10],
                "agentId": r[11],
            }
            for r in rows
        ]
    }


@app.get("/api/v1/sentinel/snapshots/{snapshot_id}", dependencies=[Depends(verify_admin)])
def get_snapshot_detail(snapshot_id: int) -> Dict[str, Any]:
    with open_db() as conn:
        row = conn.execute(
            """
            SELECT id, received_at, agent_name, site_name, health_score, threat_level,
                   public_ip, device_count, alert_count, payload_json, network_profile_id, network_key, agent_id
            FROM snapshots WHERE id = ?
            """,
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
        "networkProfileId": row[10],
        "networkKey": row[11],
        "agentId": row[12],
        "payload": parsed_payload,
    }


def _fetch_policy_rows(conn: sqlite3.Connection, include_disabled: bool) -> List[Dict[str, Any]]:
    where = "" if include_disabled else "WHERE enabled = 1"
    rows = conn.execute(
        f"""
        SELECT id, rule_type, value, reason, enabled, created_at, revision
        FROM policy_rules
        {where}
        ORDER BY id DESC LIMIT ?
        """,
        (MAX_POLICY_RULES,),
    ).fetchall()
    return [
        {
            "id": r[0],
            "type": r[1],
            "value": r[2],
            "reason": r[3],
            "enabled": bool(r[4]),
            "createdAt": r[5],
            "revision": r[6],
        }
        for r in rows
    ]


@app.get("/api/v1/sentinel/policy", dependencies=[Depends(verify_agent_or_admin)])
def get_policy(include_disabled: bool = False) -> Dict[str, Any]:
    with open_db() as conn:
        rules = _fetch_policy_rows(conn, include_disabled=include_disabled)
        rev = _get_policy_revision(conn)
    return {"revision": rev, "rules": rules}


@app.get("/api/v1/sentinel/policies", dependencies=[Depends(verify_agent_or_admin)])
def get_policies_alias(include_disabled: bool = True) -> Dict[str, Any]:
    with open_db() as conn:
        rules = _fetch_policy_rows(conn, include_disabled=include_disabled)
        rev = _get_policy_revision(conn)
    return {"revision": rev, "rules": rules}


@app.post("/api/v1/sentinel/policy", dependencies=[Depends(verify_admin)])
def add_policy(rule: PolicyRuleIn) -> Dict[str, Any]:
    rtype = rule.type.upper().strip()
    val = rule.value.strip()
    if (
        rtype not in _VALID_POLICY_TYPES
        or not val
        or len(val) > 253
        or any(ord(c) < 32 or ord(c) == 127 for c in val)
    ):
        raise HTTPException(status_code=400, detail="Invalid rule type or value")
    if rtype == "BLOCK_PORT" and not _is_valid_port_spec(val):
        raise HTTPException(status_code=400, detail="Invalid port or port range (expected 1-65535)")
    if rtype in {"BLOCK_IP", "ALLOW_IP"} and not _is_valid_ip_or_cidr(val):
        raise HTTPException(
            status_code=400,
            detail="Invalid IP/CIDR policy target (requires IPv4 /8../32 or IPv6 /8../128, non-zero)",
        )
    if rtype in {"BLOCK_DOMAIN", "ALLOW_DOMAIN"} and not _is_valid_domain_pattern(val):
        raise HTTPException(status_code=400, detail="Invalid domain pattern (RFC domain or *.domain required)")

    clean_reason = rule.reason.strip()[:160]
    now_ms = int(time.time() * 1000)
    with open_db() as conn:
        with write_tx(conn):
            new_rev = _bump_policy_revision(conn)
            existing = conn.execute(
                "SELECT id FROM policy_rules WHERE rule_type = ? AND value = ?",
                (rtype, val),
            ).fetchone()
            if existing is not None:
                rule_id = existing[0]
                conn.execute(
                    "UPDATE policy_rules SET reason = ?, enabled = 1, revision = ?, updated_at = ? WHERE id = ?",
                    (clean_reason, new_rev, now_ms, rule_id),
                )
            else:
                cnt_row = conn.execute("SELECT COUNT(*) FROM policy_rules").fetchone()
                total_count = int(cnt_row[0]) if cnt_row else 0
                if total_count >= MAX_POLICY_RULES:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Policy rule limit reached (max {MAX_POLICY_RULES})",
                    )
                cur = conn.execute(
                    """
                    INSERT INTO policy_rules (rule_type, value, reason, created_at, enabled, revision, updated_at)
                    VALUES (?, ?, ?, ?, 1, ?, ?)
                    """,
                    (rtype, val, clean_reason, now_ms, new_rev, now_ms),
                )
                rule_id = cur.lastrowid
    return {"ok": True, "id": rule_id, "revision": new_rev}


@app.patch("/api/v1/sentinel/policy/{rule_id}", dependencies=[Depends(verify_admin)])
def patch_policy(rule_id: int, patch: PolicyPatchIn) -> Dict[str, Any]:
    now_ms = int(time.time() * 1000)
    with open_db() as conn:
        with write_tx(conn):
            row = conn.execute(
                "SELECT enabled, reason FROM policy_rules WHERE id = ?",
                (rule_id,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Policy rule not found")
            cur_enabled = int(row[0])
            cur_reason = str(row[1])
            if patch.enabled is not None:
                next_enabled = 1 if patch.enabled else 0
            elif patch.reason is None:
                next_enabled = 0 if cur_enabled else 1
            else:
                next_enabled = cur_enabled
            next_reason = patch.reason.strip()[:160] if patch.reason is not None else cur_reason
            new_rev = _bump_policy_revision(conn)
            conn.execute(
                "UPDATE policy_rules SET enabled = ?, reason = ?, revision = ?, updated_at = ? WHERE id = ?",
                (next_enabled, next_reason, new_rev, now_ms, rule_id),
            )
    return {
        "ok": True,
        "id": rule_id,
        "enabled": bool(next_enabled),
        "reason": next_reason,
        "revision": new_rev,
    }


@app.delete("/api/v1/sentinel/policy/{rule_id}", dependencies=[Depends(verify_admin)])
def delete_policy(rule_id: int) -> Dict[str, Any]:
    with open_db() as conn:
        with write_tx(conn):
            cur = conn.execute("DELETE FROM policy_rules WHERE id = ?", (rule_id,))
            deleted = cur.rowcount > 0
            rev = _bump_policy_revision(conn) if deleted else _get_policy_revision(conn)
    return {"ok": True, "deletedId": rule_id, "deleted": deleted, "revision": rev}


def _normalize_etag_token(raw: str) -> str:
    tok = raw.strip()
    if tok.startswith("W/"):
        tok = tok[2:].strip()
    if len(tok) >= 2 and tok.startswith('"') and tok.endswith('"'):
        tok = tok[1:-1]
    return tok


def _etag_matches(if_none_match: Optional[str], current_etag: str) -> bool:
    if not if_none_match:
        return False
    target_norm = _normalize_etag_token(current_etag)
    for part in if_none_match.split(","):
        cand = part.strip()
        if cand == "*" or _normalize_etag_token(cand) == target_norm:
            return True
    return False


@app.get("/api/v1/sentinel/sync-bundle", dependencies=[Depends(verify_agent_or_admin)])
def get_sync_bundle(
    since_revision: int = 0,
    if_none_match: Optional[str] = Header(default=None),
) -> Response:
    _ = max(0, since_revision)
    meta = load_release_meta()
    update_meta = {
        "versionCode": meta["versionCode"],
        "versionName": meta["versionName"],
        "apkUrl": meta["apkUrl"],
        "sha256": meta["sha256"],
        "apkAvailable": bool(meta.get("apkAvailable")),
    }
    with open_db() as conn:
        revision = _get_policy_revision(conn)
        pol_rows = conn.execute(
            """
            SELECT id, rule_type, value, reason, enabled, created_at
            FROM policy_rules
            ORDER BY id DESC LIMIT ?
            """,
            (MAX_POLICY_RULES,),
        ).fetchall()
        ioc_rows = conn.execute(
            """
            SELECT id, ioc_type, ioc_value, site_count, sites_json, severity, last_seen_at
            FROM fleet_iocs
            WHERE site_count >= 2
            ORDER BY last_seen_at DESC LIMIT 100
            """
        ).fetchall()

    policies = [
        {
            "id": str(r[0]),
            "type": r[1],
            "value": r[2],
            "reason": r[3],
            "enabled": bool(r[4]),
            "createdAt": r[5],
        }
        for r in pol_rows
    ]
    fleet_iocs = []
    for r in ioc_rows:
        try:
            sites_list = json.loads(r[4])
            if not isinstance(sites_list, list):
                sites_list = []
        except Exception:
            sites_list = []
        fleet_iocs.append(
            {
                "id": r[0],
                "type": r[1],
                "value": r[2],
                "siteCount": r[3],
                "sites": sites_list,
                "severity": r[5],
                "lastSeenMs": r[6],
            }
        )

    fingerprint_src = json.dumps(
        {
            "revision": revision,
            "policies": policies,
            "fleetIocs": fleet_iocs,
            "updateMeta": update_meta,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(fingerprint_src).hexdigest()[:16]
    etag = f'"v3-r{revision}-{digest}"'

    if _etag_matches(if_none_match, etag):
        return Response(status_code=304, headers={"ETag": etag, "Cache-Control": "no-cache"})

    payload = {
        "revision": revision,
        "etag": etag,
        "policiesUnchanged": since_revision > 0 and since_revision >= revision,
        "policies": policies,
        "fleetIocs": fleet_iocs,
        "updateMeta": update_meta,
    }
    return JSONResponse(content=payload, headers={"ETag": etag, "Cache-Control": "no-cache"})


@app.get("/api/v1/sentinel/fleet", dependencies=[Depends(verify_admin)])
def get_fleet_summary() -> Dict[str, Any]:
    now_ms = int(time.time() * 1000)
    cutoff_24h = now_ms - ONE_DAY_MS
    with open_db() as conn:
        latest_rows = conn.execute(
            """
            SELECT s.network_profile_id, s.site_name, s.agent_name, s.network_key,
                   s.health_score, s.threat_level, s.public_ip, s.device_count,
                   s.alert_count, s.received_at
            FROM snapshots s
            INNER JOIN (
                SELECT network_profile_id, MAX(id) AS max_id
                FROM snapshots
                GROUP BY network_profile_id
            ) latest ON s.id = latest.max_id
            ORDER BY s.received_at DESC
            """
        ).fetchall()

        spark_rows = conn.execute(
            """
            SELECT network_profile_id, received_at, health_score
            FROM snapshots
            WHERE received_at >= ?
            ORDER BY received_at ASC, id ASC
            """,
            (cutoff_24h,),
        ).fetchall()

        open_inc_rows = conn.execute(
            """
            SELECT network_profile_id, COUNT(*), MAX(CASE WHEN kind = 'HEALTH_DRIFT' THEN 1 ELSE 0 END)
            FROM incidents
            WHERE status != 'RESOLVED'
            GROUP BY network_profile_id
            """
        ).fetchall()

        ioc_rows = conn.execute(
            """
            SELECT id, ioc_type, ioc_value, site_count, sites_json, profiles_json, severity, last_seen_at
            FROM fleet_iocs
            WHERE site_count >= 2
            ORDER BY last_seen_at DESC LIMIT 100
            """
        ).fetchall()

        total_open_row = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE status != 'RESOLVED'"
        ).fetchone()

    spark_by_profile: Dict[str, List[Dict[str, Any]]] = {}
    for pid, ts, sc in spark_rows:
        lst = spark_by_profile.setdefault(pid, [])
        lst.append({"timestampMs": ts, "healthScore": sc})
    for pid in list(spark_by_profile.keys()):
        if len(spark_by_profile[pid]) > 48:
            spark_by_profile[pid] = spark_by_profile[pid][-48:]

    inc_counts: Dict[str, Tuple[int, bool]] = {
        r[0]: (int(r[1]), bool(r[2])) for r in open_inc_rows
    }

    cross_site_iocs: List[Dict[str, Any]] = []
    iocs_by_profile: Dict[str, List[str]] = {}
    for r in ioc_rows:
        try:
            sites_list = json.loads(r[4])
        except Exception:
            sites_list = []
        try:
            profs_list = json.loads(r[5])
        except Exception:
            profs_list = []
        cross_site_iocs.append(
            {
                "id": r[0],
                "type": r[1],
                "value": r[2],
                "siteCount": r[3],
                "sites": sites_list,
                "severity": r[6],
                "lastSeenMs": r[7],
            }
        )
        for pid in profs_list:
            iocs_by_profile.setdefault(pid, []).append(r[2])

    profiles = []
    for r in latest_rows:
        pid = r[0]
        open_cnt, has_drift = inc_counts.get(pid, (0, False))
        spark = spark_by_profile.get(pid, [])
        delta = (spark[-1]["healthScore"] - spark[0]["healthScore"]) if len(spark) >= 2 else 0
        profiles.append(
            {
                "networkProfileId": pid,
                "siteName": r[1],
                "agentName": r[2],
                "networkKey": r[3],
                "healthScore": r[4],
                "threatLevel": r[5],
                "publicIp": r[6],
                "deviceCount": r[7],
                "alertCount": r[8],
                "lastSeenAt": r[9],
                "openIncidents": open_cnt,
                "healthDriftActive": has_drift,
                "healthDelta24h": delta,
                "sparkline24h": spark,
                "crossSiteIocs": iocs_by_profile.get(pid, []),
            }
        )

    return {
        "profiles": profiles,
        "crossSiteIocs": cross_site_iocs,
        "openIncidentCount": int(total_open_row[0]) if total_open_row else 0,
        "serverVersion": SERVER_VERSION,
        "generatedAtMs": now_ms,
    }


@app.get("/api/v1/sentinel/incidents", dependencies=[Depends(verify_admin)])
def list_incidents(
    status: Optional[str] = None,
    kind: Optional[str] = None,
    network_profile_id: Optional[str] = None,
    limit: int = 50,
) -> Dict[str, Any]:
    lim = max(1, min(limit, 200))
    clauses: List[str] = []
    params: List[Any] = []
    if status:
        st_up = status.strip().upper()
        if st_up not in {"OPEN", "ACKED", "RESOLVED"}:
            raise HTTPException(status_code=400, detail="Invalid incident status filter")
        clauses.append("status = ?")
        params.append(st_up)
    if kind:
        clauses.append("kind = ?")
        params.append(kind.strip().upper())
    if network_profile_id:
        clauses.append("network_profile_id = ?")
        params.append(network_profile_id.strip())
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(lim)

    with open_db() as conn:
        rows = conn.execute(
            f"""
            SELECT id, network_profile_id, incident_key, kind, severity, title, detail,
                   ioc_type, ioc_value, status, occurrences, first_seen_at, last_seen_at,
                   acked_at, resolved_at
            FROM incidents
            {where}
            ORDER BY CASE status WHEN 'OPEN' THEN 0 WHEN 'ACKED' THEN 1 ELSE 2 END, last_seen_at DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    return {
        "incidents": [
            {
                "id": r[0],
                "networkProfileId": r[1],
                "incidentKey": r[2],
                "kind": r[3],
                "severity": r[4],
                "title": r[5],
                "detail": r[6],
                "iocType": r[7],
                "iocValue": r[8],
                "status": r[9],
                "occurrences": r[10],
                "firstSeenAt": r[11],
                "lastSeenAt": r[12],
                "ackedAt": r[13],
                "resolvedAt": r[14],
            }
            for r in rows
        ]
    }


@app.post("/api/v1/sentinel/incidents/{incident_id}/status", dependencies=[Depends(verify_admin)])
def update_incident_status(incident_id: int, body: IncidentStatusIn) -> Dict[str, Any]:
    next_status = body.status.strip().upper()
    if next_status not in {"OPEN", "ACKED", "RESOLVED"}:
        raise HTTPException(status_code=400, detail="Status must be OPEN, ACKED, or RESOLVED")
    now_ms = int(time.time() * 1000)
    with open_db() as conn:
        with write_tx(conn):
            row = conn.execute(
                "SELECT acked_at, resolved_at FROM incidents WHERE id = ?",
                (incident_id,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            acked_at, resolved_at = row
            if next_status == "ACKED":
                acked_at = acked_at or now_ms
                resolved_at = None
            elif next_status == "RESOLVED":
                resolved_at = now_ms
            else:
                acked_at = None
                resolved_at = None
            conn.execute(
                "UPDATE incidents SET status = ?, acked_at = ?, resolved_at = ? WHERE id = ?",
                (next_status, acked_at, resolved_at, incident_id),
            )
    return {
        "ok": True,
        "id": incident_id,
        "status": next_status,
        "ackedAt": acked_at,
        "resolvedAt": resolved_at,
    }


@app.get("/api/v1/sentinel/agents", dependencies=[Depends(verify_admin)])
def list_agents() -> Dict[str, Any]:
    with open_db() as conn:
        rows = conn.execute(
            """
            SELECT agent_id, label, network_profile_id, created_at, last_seen_at, revoked_at
            FROM agents
            ORDER BY created_at DESC
            LIMIT 200
            """
        ).fetchall()
    return {
        "agents": [
            {
                "agentId": r[0],
                "label": r[1],
                "networkProfileId": r[2],
                "createdAt": r[3],
                "lastSeenAt": r[4],
                "revokedAt": r[5],
                "active": r[5] is None,
            }
            for r in rows
        ]
    }


@app.post("/api/v1/sentinel/agents", dependencies=[Depends(verify_admin)])
def create_agent(body: AgentCreateIn) -> Dict[str, Any]:
    clean_label = body.label.strip()[:80]
    if not clean_label:
        raise HTTPException(status_code=400, detail="Agent label is required")
    raw_profile = (body.networkProfileId if body.networkProfileId is not None else body.network_profile_id) or ""
    clean_profile: Optional[str] = raw_profile.strip()[:64] or None

    agent_id = f"agt-{secrets.token_hex(6)}"
    raw_token = f"nsagt_{secrets.token_urlsafe(24)}"
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now_ms = int(time.time() * 1000)

    with open_db() as conn:
        with write_tx(conn):
            conn.execute(
                """
                INSERT INTO agents (agent_id, label, network_profile_id, token_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (agent_id, clean_label, clean_profile, token_hash, now_ms),
            )
    return {
        "ok": True,
        "agentId": agent_id,
        "label": clean_label,
        "networkProfileId": clean_profile,
        "token": raw_token,
        "createdAt": now_ms,
    }


@app.delete("/api/v1/sentinel/agents/{agent_id}", dependencies=[Depends(verify_admin)])
def revoke_agent(agent_id: str) -> Dict[str, Any]:
    now_ms = int(time.time() * 1000)
    clean_id = agent_id.strip()[:64]
    with open_db() as conn:
        with write_tx(conn):
            cur = conn.execute(
                "UPDATE agents SET revoked_at = ? WHERE agent_id = ? AND revoked_at IS NULL",
                (now_ms, clean_id),
            )
            revoked = cur.rowcount > 0
    return {"ok": True, "agentId": clean_id, "revoked": revoked}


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
<title>NetSentinel OS • Obsidian Fleet SOC v3</title>
<style>
  :root {{
    --bg: #070B12;
    --surface: #101723;
    --elevated: #182233;
    --border: #293750;
    --text: #F8FAFC;
    --muted: #9FB0C7;
    --dim: #8294AE;
    --blue: #38BDF8;
    --emerald: #34D399;
    --amber: #FBBF24;
    --crimson: #F87171;
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: radial-gradient(circle at top right, #0F1B2E 0%, var(--bg) 52%); color:var(--text); margin:0; padding:24px; line-height:1.45; }}
  .wrap {{ max-width:1120px; margin:0 auto; }}
  .card {{ background: linear-gradient(180deg, rgba(24,34,51,0.92), rgba(16,23,35,0.96)); border:1px solid var(--border); border-radius:22px; padding:22px; margin-bottom:16px; box-shadow: 0 12px 32px rgba(0,0,0,0.35); }}
  h1 {{ margin:6px 0; font-size:24px; letter-spacing:-0.4px; }}
  h2 {{ margin:0 0 10px; font-size:17px; display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; }}
  .muted {{ color:var(--muted); font-size:13px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; color:#7DD3FC; font-variant-numeric: tabular-nums; }}
  .tnum {{ font-variant-numeric: tabular-nums; }}
  .btn {{ display:inline-flex; align-items:center; justify-content:center; min-height:38px; background:#0D84FF; color:#fff; text-decoration:none; padding:8px 16px; border-radius:12px; font-weight:600; margin-top:10px; border:0; cursor:pointer; font-size:13px; }}
  .btn-subtle {{ background:#1E293B; color:#93C5FD; padding:6px 12px; min-height:32px; font-size:12px; margin-top:0; border:1px solid #334155; }}
  .btn-warn {{ background:#78350F; color:#FDE68A; padding:6px 10px; min-height:32px; font-size:11.5px; margin-top:0; border:1px solid #B45309; }}
  .btn-ok {{ background:#065F46; color:#A7F3D0; padding:6px 10px; min-height:32px; font-size:11.5px; margin-top:0; border:1px solid #059669; }}
  .btn-danger {{ background:#991B1B; color:#FECACA; padding:6px 10px; min-height:32px; font-size:11.5px; margin-top:0; border:1px solid #DC2626; }}
  .pill {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; background:#1E293B; color:var(--emerald); margin-right:6px; margin-bottom:4px; border:1px solid #293750; }}
  .pill.warn {{ color:var(--amber); }}
  .pill.crit {{ color:var(--crimson); background:rgba(127,29,29,0.45); border-color:#991B1B; }}
  .pill.info {{ color:var(--blue); }}
  input, select {{ background:#0B111C; border:1px solid var(--border); color:#fff; padding:9px 12px; border-radius:12px; font-size:13px; min-height:38px; }}
  .fleet-grid {{ display:grid; grid-template-columns:repeat(auto-fill, minmax(260px, 1fr)); gap:12px; margin-top:12px; }}
  .site-card {{ background:var(--elevated); border:1px solid var(--border); border-radius:16px; padding:14px; }}
  .site-head {{ display:flex; justify-content:space-between; align-items:flex-start; gap:8px; }}
  .site-score {{ font-size:24px; font-weight:700; font-variant-numeric: tabular-nums; }}
  .spark-wrap {{ margin:10px 0 6px; background:#0B111C; border:1px solid #1F2B3F; border-radius:10px; padding:6px; }}
  .banner {{ background:rgba(127,29,29,0.28); border:1px solid #B91C1C; border-radius:14px; padding:12px 14px; margin-top:12px; display:none; }}
  .table-wrap {{ overflow-x:auto; -webkit-overflow-scrolling:touch; margin-top:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; min-width:640px; }}
  th,td {{ text-align:left; padding:10px; border-bottom:1px solid #1F2838; vertical-align:middle; }}
  th {{ color:var(--muted); font-weight:600; }}
  pre.snap-box {{ background:#0B1018; border:1px solid var(--border); border-radius:14px; padding:12px; overflow:auto; max-height:360px; font-size:11.5px; color:#A7F3D0; white-space:pre-wrap; word-break:break-word; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <span class="pill info">Obsidian Glass SOC</span>
    <span class="pill">v{safe_ver} (Build {safe_ver_code})</span>
    <span class="pill">Hub v{SERVER_VERSION}</span>
    <span class="pill">Multi-Site Fleet + RBAC</span>
    <h1>NetSentinel OS • Enterprise Fleet SOC Console</h1>
    <div class="muted">{safe_notes}</div>
    <div class="mono" style="margin-top:8px">SHA-256: <span id="shaVal" data-full="{safe_sha_full}">{html.escape(sha_short)}</span> • Manifest: /api/v1/sentinel/update.json • Sync: /api/v1/sentinel/sync-bundle{copy_sha_btn}</div>
    {apk_btn}
  </div>

  <div class="card">
    <h2>
      <span>Fleet Overview (24h Health Sparklines &amp; Cross-Site IOCs)</span>
      <span id="revBadge" class="pill info tnum">Sync Rev: -</span>
    </h2>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
      <input id="tok" type="password" style="width:300px" placeholder="Nhập SENTINEL_ADMIN_TOKEN hoặc SENTINEL_API_TOKEN..." onkeydown="if(event.key==='Enter')loadAll()"/>
      <button class="btn" style="margin-top:0" onclick="loadAll()">Tải Fleet Console</button>
      <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true" style="opacity:0.75"><path fill="none" stroke="#38BDF8" stroke-width="2" d="M3 12h4l3-7 4 14 3-7h4"/></svg>
    </div>
    <div id="iocBanner" class="banner"></div>
    <div id="fleetGrid" class="fleet-grid"><div class="muted">Nhập Admin token để tải trạng thái các chi nhánh, sparkline 24h và cảnh báo Cross-Site IOC.</div></div>
  </div>

  <div class="card">
    <h2>Deduplicated Incidents &amp; Drift Triage</h2>
    <div id="incOut" class="muted">Chưa tải danh sách sự cố.</div>
  </div>

  <div class="card">
    <h2>Chính sách Tường lửa Tập trung (Allowlist &amp; Blocklist IPv4/IPv6/Domain/Port)</h2>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <select id="rtype">
        <option value="BLOCK_DOMAIN">BLOCK_DOMAIN</option>
        <option value="BLOCK_IP">BLOCK_IP</option>
        <option value="BLOCK_PORT">BLOCK_PORT</option>
        <option value="ALLOW_DOMAIN">ALLOW_DOMAIN</option>
        <option value="ALLOW_IP">ALLOW_IP</option>
      </select>
      <input id="rval" style="min-width:240px" placeholder="VD: *.evil.xyz, 2001:db8:dead::/48, 445" onkeydown="if(event.key==='Enter')addRule()"/>
      <input id="rreason" style="min-width:200px" placeholder="Lý do áp dụng" onkeydown="if(event.key==='Enter')addRule()"/>
      <button class="btn" style="margin-top:0" onclick="addRule()">Thêm Policy</button>
    </div>
    <div id="polOut" class="muted" style="margin-top:10px"></div>
  </div>

  <div class="card">
    <h2>Scoped Agent Tokens (Least-Privilege RBAC)</h2>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <input id="agtLabel" placeholder="Tên Agent (VD: Branch-HN-Phone)" onkeydown="if(event.key==='Enter')createAgent()"/>
      <input id="agtProf" placeholder="networkProfileId (để trống = roaming)" onkeydown="if(event.key==='Enter')createAgent()"/>
      <button class="btn" style="margin-top:0" onclick="createAgent()">Tạo Agent Token</button>
    </div>
    <div id="newAgentTokenBox" class="mono" style="margin-top:10px"></div>
    <div id="agtOut" class="muted" style="margin-top:10px"></div>
  </div>

  <div class="card">
    <h2>Recent Telemetry Snapshots</h2>
    <div id="out" class="muted">Nhập Admin token để xem các snapshot chi nhánh.</div>
    <div id="snapDetail" style="margin-top:12px"></div>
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
function sparkSvg(points, scoreNow){{
  const vals = (points && points.length) ? points.map(p => Number(p.healthScore || 0)) : [Number(scoreNow || 100)];
  const w = 220, h = 42, pad = 4;
  const min = Math.min(...vals, 0), max = Math.max(...vals, 100);
  const span = Math.max(1, max - min);
  const coords = vals.map((v, idx) => {{
    const x = vals.length === 1 ? w / 2 : pad + (idx / (vals.length - 1)) * (w - pad * 2);
    const y = h - pad - ((v - min) / span) * (h - pad * 2);
    return `${{x.toFixed(1)}},${{y.toFixed(1)}}`;
  }}).join(' ');
  const stroke = scoreNow >= 80 ? '#34D399' : (scoreNow >= 55 ? '#FBBF24' : '#F87171');
  return `<svg width="${{w}}" height="${{h}}" viewBox="0 0 ${{w}} ${{h}}" style="width:100%;height:42px;display:block"><polyline fill="none" stroke="${{stroke}}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="${{coords}}"/></svg>`;
}}
async function loadAll(){{
  if(!tok()){{ document.getElementById('out').innerText = 'Vui lòng nhập Admin token trước.'; return; }}
  const h = {{ 'Authorization': 'Bearer ' + tok() }};

  const rf = await fetch('/api/v1/sentinel/fleet', {{ headers: h }});
  if(!rf.ok){{
    const msg = 'Lỗi xác thực/quyền truy cập Fleet HTTP ' + rf.status;
    document.getElementById('fleetGrid').innerText = msg;
    document.getElementById('out').innerText = msg;
    return;
  }}
  const df = await rf.json();
  const banner = document.getElementById('iocBanner');
  if(df.crossSiteIocs && df.crossSiteIocs.length){{
    banner.style.display = 'block';
    banner.innerHTML = '<b>Cảnh báo Cross-Site IOC (' + df.crossSiteIocs.length + '):</b> ' +
      df.crossSiteIocs.map(i => `<span class="pill crit">${{esc(i.type)}} ${{esc(i.value)}} (${{Number(i.siteCount)}} site)</span>`).join(' ');
  }} else {{
    banner.style.display = 'none';
    banner.innerHTML = '';
  }}
  if(df.profiles && df.profiles.length){{
    document.getElementById('fleetGrid').innerHTML = df.profiles.map(p => {{
      const sc = Number(p.healthScore || 0);
      const cls = sc >= 80 ? '' : (sc >= 55 ? 'warn' : 'crit');
      return `<div class="site-card">
        <div class="site-head">
          <div><b>${{esc(p.siteName)}}</b><div class="mono">${{esc(p.networkProfileId)}}</div></div>
          <div class="site-score"><span class="pill ${{cls}}">${{sc}}/100</span></div>
        </div>
        <div class="spark-wrap">${{sparkSvg(p.sparkline24h, sc)}}</div>
        <div class="muted tnum">Agent: ${{esc(p.agentName)}} • WAN: <span class="mono">${{esc(p.publicIp)}}</span></div>
        <div class="muted tnum">Thiết bị: ${{Number(p.deviceCount)}} • Sự cố mở: ${{Number(p.openIncidents)}} • ${{esc(new Date(p.lastSeenAt).toLocaleString())}}</div>
      </div>`;
    }}).join('');
  }} else {{
    document.getElementById('fleetGrid').innerHTML = '<div class="muted">Chưa có chi nhánh nào đồng bộ.</div>';
  }}

  const ri = await fetch('/api/v1/sentinel/incidents', {{ headers: h }});
  if(ri.ok){{
    const di = await ri.json();
    let ihtml = di.incidents.length ? '<div class="table-wrap"><table><tr><th>Trạng thái</th><th>Mức độ</th><th>Loại</th><th>Profile</th><th>Tiêu đề</th><th>Lần</th><th>Thao tác</th></tr>' : 'Không có sự cố nào.';
    for(const inc of di.incidents){{
      const sc = inc.severity === 'CRITICAL' ? 'crit' : (inc.severity === 'HIGH' ? 'warn' : '');
      ihtml += `<tr><td><span class="pill">${{esc(inc.status)}}</span></td><td><span class="pill ${{sc}}">${{esc(inc.severity)}}</span></td><td class="mono">${{esc(inc.kind)}}</td><td class="mono">${{esc(inc.networkProfileId)}}</td><td><b>${{esc(inc.title)}}</b><div class="muted">${{esc(inc.detail)}}</div></td><td class="tnum">${{Number(inc.occurrences)}}</td><td><button class="btn btn-warn" onclick="setIncStatus(${{Number(inc.id)}},'ACKED')">Ack</button> <button class="btn btn-ok" onclick="setIncStatus(${{Number(inc.id)}},'RESOLVED')">Resolve</button></td></tr>`;
    }}
    if(di.incidents.length) ihtml += '</table></div>';
    document.getElementById('incOut').innerHTML = ihtml;
  }}

  const r1 = await fetch('/api/v1/sentinel/snapshots', {{ headers: h }});
  if(r1.ok){{
    const d1 = await r1.json();
    let html = d1.snapshots.length ? '<div class="table-wrap"><table><tr><th>Site</th><th>Profile</th><th>Agent</th><th>SOC Score</th><th>WAN IP</th><th>Thiết bị</th><th>Cảnh báo</th><th>Thời gian</th><th></th></tr>' : 'Chưa có snapshot nào gửi lên.';
    for(const s of d1.snapshots){{
      html += `<tr><td><b>${{esc(s.siteName)}}</b></td><td class="mono">${{esc(s.networkProfileId)}}</td><td>${{esc(s.agentName)}}</td><td><span class="pill tnum">${{Number(s.healthScore)}}/100</span></td><td class="mono">${{esc(s.publicIp)}}</td><td class="tnum">${{Number(s.deviceCount)}}</td><td class="tnum">${{Number(s.alertCount)}}</td><td class="tnum">${{esc(new Date(s.receivedAt).toLocaleString())}}</td><td><button class="btn btn-subtle" onclick="viewSnap(${{Number(s.id)}})">Xem</button></td></tr>`;
    }}
    if(d1.snapshots.length) html += '</table></div>';
    document.getElementById('out').innerHTML = html;
  }}

  const r2 = await fetch('/api/v1/sentinel/policies?include_disabled=true', {{ headers: h }});
  if(r2.ok){{
    const d2 = await r2.json();
    document.getElementById('revBadge').innerText = 'Sync Rev: ' + Number(d2.revision || 0);
    let phtml = d2.rules.length ? '<div class="table-wrap"><table><tr><th>Trạng thái</th><th>Loại</th><th>Giá trị</th><th>Lý do</th><th>Thao tác</th></tr>' : 'Chưa có luật tập trung nào.';
    for(const r of d2.rules){{
      const st = r.enabled ? '<span class="pill">ON</span>' : '<span class="pill warn">OFF</span>';
      phtml += `<tr><td>${{st}}</td><td><span class="pill info">${{esc(r.type)}}</span></td><td class="mono">${{esc(r.value)}}</td><td>${{esc(r.reason)}}</td><td><button class="btn btn-subtle" onclick="toggleRule(${{Number(r.id)}},${{!r.enabled}})">${{r.enabled ? 'Tắt' : 'Bật'}}</button> <button class="btn btn-danger" onclick="delRule(${{Number(r.id)}})">Xóa</button></td></tr>`;
    }}
    if(d2.rules.length) phtml += '</table></div>';
    document.getElementById('polOut').innerHTML = phtml;
  }}

  const r3 = await fetch('/api/v1/sentinel/agents', {{ headers: h }});
  if(r3.ok){{
    const d3 = await r3.json();
    let ahtml = d3.agents.length ? '<div class="table-wrap"><table><tr><th>Agent ID</th><th>Tên</th><th>Profile</th><th>Trạng thái</th><th>Thao tác</th></tr>' : 'Chưa cấp Scoped Agent Token nào.';
    for(const a of d3.agents){{
      const st = a.active ? '<span class="pill">ACTIVE</span>' : '<span class="pill crit">REVOKED</span>';
      const btn = a.active ? `<button class="btn btn-danger" onclick="revokeAgent('${{esc(a.agentId)}}')">Thu hồi</button>` : '';
      ahtml += `<tr><td class="mono">${{esc(a.agentId)}}</td><td>${{esc(a.label)}}</td><td class="mono">${{esc(a.networkProfileId || 'roaming')}}</td><td>${{st}}</td><td>${{btn}}</td></tr>`;
    }}
    if(d3.agents.length) ahtml += '</table></div>';
    document.getElementById('agtOut').innerHTML = ahtml;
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
  if(!tok()){{ alert('Vui lòng nhập Admin token trước.'); return; }}
  const val = document.getElementById('rval').value.trim();
  if(!val){{ alert('Vui lòng nhập IP, Domain hoặc Cổng.'); return; }}
  const res = await fetch('/api/v1/sentinel/policy', {{
    method:'POST',
    headers:{{ 'Authorization':'Bearer '+tok(), 'Content-Type':'application/json' }},
    body: JSON.stringify({{ type:document.getElementById('rtype').value, value:val, reason:document.getElementById('rreason').value }})
  }});
  if(res.ok){{ document.getElementById('rval').value=''; document.getElementById('rreason').value=''; loadAll(); }}
  else {{ const err = await res.json().catch(() => ({{}})); alert('Lỗi HTTP ' + res.status + ': ' + (err.detail || 'Không hợp lệ')); }}
}}
async function toggleRule(id, enabled){{
  const res = await fetch('/api/v1/sentinel/policy/' + id, {{
    method:'PATCH',
    headers:{{ 'Authorization':'Bearer '+tok(), 'Content-Type':'application/json' }},
    body: JSON.stringify({{ enabled }})
  }});
  if(res.ok) loadAll();
  else alert('Cập nhật thất bại (HTTP ' + res.status + ')');
}}
async function delRule(id){{
  if(!confirm('Bạn có chắc muốn xóa luật #' + id + ' không?')) return;
  const res = await fetch('/api/v1/sentinel/policy/' + id, {{ method:'DELETE', headers:{{ 'Authorization':'Bearer '+tok() }} }});
  if(res.ok) loadAll();
  else alert('Xóa thất bại (HTTP ' + res.status + ')');
}}
async function setIncStatus(id, status){{
  const res = await fetch('/api/v1/sentinel/incidents/' + id + '/status', {{
    method:'POST',
    headers:{{ 'Authorization':'Bearer '+tok(), 'Content-Type':'application/json' }},
    body: JSON.stringify({{ status }})
  }});
  if(res.ok) loadAll();
  else alert('Cập nhật sự cố thất bại (HTTP ' + res.status + ')');
}}
async function createAgent(){{
  if(!tok()){{ alert('Vui lòng nhập Admin token trước.'); return; }}
  const label = document.getElementById('agtLabel').value.trim();
  const networkProfileId = document.getElementById('agtProf').value.trim();
  if(!label){{ alert('Nhập tên Agent.'); return; }}
  const res = await fetch('/api/v1/sentinel/agents', {{
    method:'POST',
    headers:{{ 'Authorization':'Bearer '+tok(), 'Content-Type':'application/json' }},
    body: JSON.stringify({{ label, networkProfileId: networkProfileId || null }})
  }});
  if(res.ok){{
    const d = await res.json();
    document.getElementById('newAgentTokenBox').innerText = 'Token mới cho ' + d.agentId + ' (chỉ hiển thị 1 lần): ' + d.token;
    document.getElementById('agtLabel').value = '';
    document.getElementById('agtProf').value = '';
    loadAll();
  }} else {{
    const err = await res.json().catch(() => ({{}}));
    alert('Lỗi tạo Agent HTTP ' + res.status + ': ' + (err.detail || 'Lỗi'));
  }}
}}
async function revokeAgent(id){{
  if(!confirm('Thu hồi Agent token ' + id + '?')) return;
  const res = await fetch('/api/v1/sentinel/agents/' + encodeURIComponent(id), {{ method:'DELETE', headers:{{ 'Authorization':'Bearer '+tok() }} }});
  if(res.ok) loadAll();
  else alert('Thu hồi thất bại (HTTP ' + res.status + ')');
}}
</script>
</body>
</html>"""
    return HTMLResponse(content=html_body, headers=DASHBOARD_SECURITY_HEADERS)
