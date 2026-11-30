"""
NetSentinel OS — VPS SOC Telemetry Server, Web Dashboard & OTA Auto-Update Hub
Deployed at https://soc.tuannguyenminh.com
Endpoints:
  GET  /                              -> HyperOS 4 Dark Web SOC Portal + 1-tap APK Download
  GET  /api/v1/sentinel/health        -> Health check
  GET  /api/v1/sentinel/update.json   -> Public OTA update manifest (versionCode, versionName, apkUrl, sha256)
  POST /api/v1/sentinel/snapshots     -> Receive redacted LAN/WAN/SOC snapshots (Bearer auth)
  GET  /api/v1/sentinel/snapshots     -> List recent snapshots (Bearer auth)
  GET  /api/v1/sentinel/policy        -> Pull centralized Firewall blocklist rules (Bearer auth)
  POST /api/v1/sentinel/policy        -> Add centralized Firewall blocklist rule (Bearer auth)
  GET  /downloads/NetSentinelOS.apk   -> Direct HTTPS APK distribution + OTA target
"""
import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

DATA_DIR = Path(os.getenv("SENTINEL_DATA_DIR", "/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "sentinel_soc.db"
APK_PATH = DATA_DIR / "NetSentinelOS.apk"
RELEASE_META_PATH = DATA_DIR / "release.json"
PUBLIC_BASE_URL = os.getenv("SENTINEL_PUBLIC_URL", "https://soc.tuannguyenminh.com").rstrip("/")
API_TOKEN = os.getenv("SENTINEL_API_TOKEN", "").strip()

if not API_TOKEN:
    raise RuntimeError("SENTINEL_API_TOKEN environment variable MUST be set before starting server!")

app = FastAPI(title="NetSentinel OS SOC & OTA Hub", version="1.3.0")


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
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
                value TEXT NOT NULL UNIQUE,
                reason TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.commit()


init_db()


def compute_apk_sha256() -> str:
    if not APK_PATH.exists():
        return ""
    h = hashlib.sha256()
    with APK_PATH.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_release_meta() -> Dict[str, Any]:
    default_meta = {
        "versionCode": 4,
        "versionName": "1.3.0-hyper4-soc",
        "apkUrl": f"{PUBLIC_BASE_URL}/downloads/NetSentinelOS.apk",
        "sha256": compute_apk_sha256(),
        "releaseNotes": "Sửa lỗi crash khởi chạy (FragmentActivity 1.8.5), bật cập nhật OTA online, đồng bộ SOC soc.tuannguyenminh.com.",
        "mandatory": False,
    }
    if RELEASE_META_PATH.exists():
        try:
            loaded = json.loads(RELEASE_META_PATH.read_text(encoding="utf-8"))
            default_meta.update(loaded)
        except Exception:
            pass
    if not default_meta.get("sha256"):
        default_meta["sha256"] = compute_apk_sha256()
    return default_meta


def verify_token(authorization: Optional[str] = Header(default=None)) -> None:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    if not secrets.compare_digest(token, API_TOKEN):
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
        "domain": PUBLIC_BASE_URL,
        "latestVersion": meta["versionName"],
        "latestVersionCode": meta["versionCode"],
        "apkAvailable": APK_PATH.exists(),
        "timestampMs": int(time.time() * 1000),
    }


@app.get("/api/v1/sentinel/update.json")
def update_manifest() -> Dict[str, Any]:
    return load_release_meta()


@app.post("/api/v1/sentinel/snapshots", dependencies=[Depends(verify_token)])
async def receive_snapshot(request: Request) -> Dict[str, Any]:
    raw = await request.body()
    if len(raw) > 512 * 1024:
        raise HTTPException(status_code=413, detail="Payload exceeds 512 KB")
    data = json.loads(raw.decode("utf-8"))
    now_ms = int(time.time() * 1000)
    agent = str(data.get("agentName", "unknown"))[:80]
    site = str(data.get("siteName", "Default Site"))[:80]
    score = int(data.get("healthScore", 100))
    threat = str(data.get("threatLevel", "OK"))[:60]
    pub_ip = str(data.get("wan", {}).get("publicIp", ""))[:64]
    dev_cnt = len(data.get("devices", []))
    alert_cnt = len(data.get("alerts", []))

    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            """
            INSERT INTO snapshots (received_at, agent_name, site_name, health_score, threat_level, public_ip, device_count, alert_count, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now_ms, agent, site, score, threat, pub_ip, dev_cnt, alert_cnt, raw.decode("utf-8")),
        )
        conn.commit()
        snap_id = cur.lastrowid
    return {"ok": True, "id": snap_id, "receivedAt": now_ms}


@app.get("/api/v1/sentinel/snapshots", dependencies=[Depends(verify_token)])
def list_snapshots(limit: int = 30) -> Dict[str, Any]:
    lim = max(1, min(limit, 100))
    with sqlite3.connect(DB_PATH) as conn:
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


@app.get("/api/v1/sentinel/policy", dependencies=[Depends(verify_token)])
def get_policy() -> Dict[str, Any]:
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute("SELECT rule_type, value, reason FROM policy_rules ORDER BY id DESC").fetchall()
    return {"rules": [{"type": r[0], "value": r[1], "reason": r[2]} for r in rows]}


@app.post("/api/v1/sentinel/policy", dependencies=[Depends(verify_token)])
def add_policy(rule: PolicyRuleIn) -> Dict[str, Any]:
    rtype = rule.type.upper().strip()
    if rtype not in {"BLOCK_IP", "BLOCK_DOMAIN", "BLOCK_PORT"}:
        raise HTTPException(status_code=400, detail="Invalid rule type")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO policy_rules (rule_type, value, reason, created_at) VALUES (?, ?, ?, ?)",
            (rtype, rule.value.strip(), rule.reason.strip(), int(time.time() * 1000)),
        )
        conn.commit()
    return {"ok": True}


@app.get("/downloads/NetSentinelOS.apk")
def download_apk():
    if not APK_PATH.exists():
        raise HTTPException(status_code=404, detail="APK chưa được tải lên /data/NetSentinelOS.apk")
    meta = load_release_meta()
    return FileResponse(
        path=APK_PATH,
        media_type="application/vnd.android.package-archive",
        filename=f"NetSentinelOS-v{meta['versionName']}.apk",
    )


@app.get("/", response_class=HTMLResponse)
def web_dashboard() -> str:
    meta = load_release_meta()
    size_mb = f"{APK_PATH.stat().st_size / (1024 * 1024):.2f} MB" if APK_PATH.exists() else "N/A"
    sha_short = meta["sha256"][:20] + "..." if meta.get("sha256") else "N/A"
    apk_btn = (
        f'<a class="btn" href="/downloads/NetSentinelOS.apk">Tải APK v{meta["versionName"]} ({size_mb})</a>'
        if APK_PATH.exists()
        else '<span class="pill warn">Chưa upload APK vào /data/NetSentinelOS.apk</span>'
    )
    return f"""<!DOCTYPE html>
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
  .muted {{ color:#94A3B8; font-size:13px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; color:#7DD3FC; }}
  .btn {{ display:inline-block; background:#0D84FF; color:#fff; text-decoration:none; padding:11px 20px; border-radius:16px; font-weight:600; margin-top:12px; border:0; cursor:pointer; }}
  .pill {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; background:#1E293B; color:#34D399; margin-right:6px; }}
  .warn {{ color:#FBBF24; }}
  input {{ background:#0D131D; border:1px solid #263144; color:#fff; padding:10px 12px; border-radius:12px; width:280px; }}
  table {{ width:100%; border-collapse:collapse; margin-top:12px; font-size:13px; }}
  th,td {{ text-align:left; padding:10px; border-bottom:1px solid #1F2838; }}
  th {{ color:#94A3B8; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <span class="pill">HyperOS 4 SOC</span>
    <span class="pill">Build {meta['versionCode']}</span>
    <span class="pill">OTA Online Ready</span>
    <h1>NetSentinel OS • Enterprise LAN/WAN SOC</h1>
    <div class="muted">{meta['releaseNotes']}</div>
    <div class="mono" style="margin-top:8px">SHA-256: {sha_short} • Manifest: /api/v1/sentinel/update.json</div>
    {apk_btn}
  </div>
  <div class="card">
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
      <input id="tok" type="password" placeholder="Nhập SENTINEL_API_TOKEN để xem Fleet SOC..."/>
      <button class="btn" style="margin-top:0" onclick="loadFleet()">Xem Giám sát Đa chi nhánh</button>
    </div>
    <div id="out" class="muted" style="margin-top:12px">Dán token đã cấu hình trên VPS để xem các chi nhánh đồng bộ từ điện thoại IT.</div>
  </div>
</div>
<script>
async function loadFleet(){{
  const t = document.getElementById('tok').value.trim();
  const res = await fetch('/api/v1/sentinel/snapshots', {{ headers: {{ 'Authorization': 'Bearer ' + t }} }});
  if(!res.ok){{ document.getElementById('out').innerText = 'Lỗi xác thực HTTP ' + res.status; return; }}
  const data = await res.json();
  if(!data.snapshots.length){{ document.getElementById('out').innerText = 'Chưa có snapshot nào gửi lên.'; return; }}
  let html = '<table><tr><th>Site</th><th>Agent</th><th>SOC Score</th><th>WAN IP</th><th>Thiết bị</th><th>Cảnh báo</th><th>Thời gian</th></tr>';
  for(const s of data.snapshots){{
    html += `<tr><td><b>${{s.siteName}}</b></td><td>${{s.agentName}}</td><td><span class="pill">${{s.healthScore}}/100</span></td><td class="mono">${{s.publicIp}}</td><td>${{s.deviceCount}}</td><td>${{s.alertCount}}</td><td>${{new Date(s.receivedAt).toLocaleString()}}</td></tr>`;
  }}
  html += '</table>';
  document.getElementById('out').innerHTML = html;
}}
</script>
</body>
</html>"""
