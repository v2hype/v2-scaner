"""Auto-detection and direct API/DB connectors for all major VPN panels."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sqlite3
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiohttp

from v2scaner.config import ScannerConfig

logger = logging.getLogger(__name__)

COMMON_ACCESS_LOGS = [
    "/var/lib/pg-node/access.log",
    "/usr/local/x-ui/access.log",
    "/var/log/x-ui/access.log",
    "/var/log/xray/access.log",
    "/var/lib/marzban/access.log",
    "/var/lib/pasarguard/access.log",
    "/opt/marzban/access.log",
    "/opt/pasarguard/access.log",
]

COMMON_XUI_DBS = [
    "/etc/x-ui/x-ui.db",
    "/etc/x-ui-yg/x-ui.db",
    "/usr/local/x-ui/x-ui.db",
]


@dataclass
class DetectedPanel:
    panel_type: str  # xui | nova | marzban | pasarguard | hmpanel
    title: str
    url: str
    access_log: str = ""
    docker_container: str = ""
    db_path: str = ""


def _run_cmd(cmd: list[str]) -> str:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=4)
        return out.decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def detect_panels() -> list[DetectedPanel]:
    """Scan local services, Docker containers, and standard paths for installed VPN panels."""
    found: list[DetectedPanel] = []
    seen_types: set[str] = set()

    # 1. Inspect Docker containers
    docker_ps = _run_cmd(["docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Ports}}"])
    for line in docker_ps.splitlines():
        parts = line.split("|")
        if len(parts) < 2:
            continue
        name, image = parts[0].strip(), parts[1].strip().lower()
        low = f"{name.lower()} {image}"
        if "marzban" in low and "marzban" not in seen_types:
            seen_types.add("marzban")
            log_p = next((p for p in ("/var/lib/marzban/access.log", "/opt/marzban/access.log") if Path(p).is_file()), "")
            found.append(DetectedPanel("marzban", "Marzban", "http://127.0.0.1:8000", access_log=log_p, docker_container=name))
        elif "pasarguard" in low and "pasarguard" not in seen_types:
            seen_types.add("pasarguard")
            log_p = next((p for p in ("/var/lib/pasarguard/access.log", "/opt/pasarguard/access.log") if Path(p).is_file()), "")
            found.append(DetectedPanel("pasarguard", "Pasarguard", "http://127.0.0.1:8000", access_log=log_p, docker_container=name))
        elif ("nova" in low or "3x-ui" in low or "x-ui" in low) and "xui" not in seen_types:
            ptype = "nova" if "nova" in low else "xui"
            seen_types.add("xui")
            log_p = next((p for p in COMMON_ACCESS_LOGS if Path(p).is_file()), "")
            found.append(DetectedPanel(ptype, "Nova-X" if ptype == "nova" else "3x-ui / Sanaei", "http://127.0.0.1:2053", access_log=log_p, docker_container=name))

    # 2. Check local 3x-ui / Nova-X SQLite DB
    for dbp in COMMON_XUI_DBS:
        if Path(dbp).is_file() and "xui" not in seen_types:
            seen_types.add("xui")
            port = 2053
            with contextlib.suppress(Exception):
                con = sqlite3.connect(dbp)
                row = con.execute("SELECT value FROM settings WHERE key='webPort'").fetchone()
                if row and str(row[0]).isdigit():
                    port = int(row[0])
                con.close()
            log_p = next((p for p in COMMON_ACCESS_LOGS if Path(p).is_file()), "")
            found.append(DetectedPanel("xui", "3x-ui / Nova-X (Local DB)", f"http://127.0.0.1:{port}", access_log=log_p, db_path=dbp))

    # 3. Check systemd services (Marzban / Pasarguard / HMPanel / x-ui)
    for svc, ptype, title, url in (
        ("x-ui", "xui", "3x-ui / Sanaei", "http://127.0.0.1:2053"),
        ("marzban", "marzban", "Marzban", "http://127.0.0.1:8000"),
        ("pasarguard", "pasarguard", "Pasarguard", "http://127.0.0.1:8000"),
        ("hmpanel", "hmpanel", "HMPanel", "http://127.0.0.1:8080"),
    ):
        if ptype in seen_types:
            continue
        state = _run_cmd(["systemctl", "is-active", svc])
        if state == "active":
            seen_types.add(ptype)
            log_p = next((p for p in COMMON_ACCESS_LOGS if Path(p).is_file()), "")
            found.append(DetectedPanel(ptype, title, url, access_log=log_p))

    # 4. Fallback: if any access.log exists on disk
    if not found:
        for lp in COMMON_ACCESS_LOGS:
            if Path(lp).is_file():
                found.append(DetectedPanel("xui", "Xray Access Log", "", access_log=lp))
                break

    return found


def ensure_xray_access_logging(*, restart_services: bool = False) -> list[str]:
    """Ensure Xray access log (info) + sniffing are enabled on local 3x-ui/Marzban/Pasarguard configs."""
    updated: list[str] = []
    restart_xui = False
    restart_marzban = False
    pg_containers: set[str] = set()

    # 1. Local 3x-ui / Nova-X SQLite xrayTemplateConfig
    for dbp in COMMON_XUI_DBS:
        if not Path(dbp).is_file():
            continue
        try:
            con = sqlite3.connect(dbp)
            row = con.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()
            if row and row[0]:
                tpl = json.loads(row[0])
                changed = False
                log_cfg = tpl.setdefault("log", {})
                if log_cfg.get("loglevel") in (None, "", "none", "warning", "error"):
                    log_cfg["loglevel"] = "info"
                    changed = True
                if not log_cfg.get("access") or log_cfg.get("access") == "none":
                    log_cfg["access"] = "/var/log/x-ui/access.log"
                    Path("/var/log/x-ui").mkdir(parents=True, exist_ok=True)
                    changed = True
                for inb in tpl.get("inbounds") or []:
                    if isinstance(inb, dict) and not inb.get("sniffing", {}).get("enabled"):
                        inb["sniffing"] = {"enabled": True, "destOverride": ["http", "tls", "quic"]}
                        changed = True
                if changed:
                    con.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (json.dumps(tpl),))
                    con.commit()
                    updated.append(dbp)
                    restart_xui = True
            con.close()
        except Exception as exc:
            logger.debug("xrayTemplateConfig patch skipped for %s: %s", dbp, exc)

    # 2. Marzban / Pasarguard xray_config.json
    for cfg_path, log_target in (
        ("/var/lib/marzban/xray_config.json", "/var/lib/marzban/access.log"),
        ("/var/lib/pasarguard/xray_config.json", "/var/lib/pasarguard/access.log"),
    ):
        p = Path(cfg_path)
        if not p.is_file():
            continue
        try:
            tpl = json.loads(p.read_text(encoding="utf-8"))
            changed = False
            log_cfg = tpl.setdefault("log", {})
            if log_cfg.get("loglevel") in (None, "", "none", "warning", "error"):
                log_cfg["loglevel"] = "info"
                changed = True
            if not log_cfg.get("access") or log_cfg.get("access") == "none":
                log_cfg["access"] = log_target
                changed = True
            if changed:
                p.write_text(json.dumps(tpl, indent=2), encoding="utf-8")
                updated.append(cfg_path)
                restart_marzban = True
        except Exception as exc:
            logger.debug("xray_config patch skipped for %s: %s", cfg_path, exc)

    # 3. Pasarguard PostgreSQL core_configs
    for container in ("pasarguard-timescaledb-1", "pasarguard-postgres-1"):
        raw = _run_cmd(
            ["docker", "exec", container, "psql", "-U", "pasarguard", "-d", "pasarguard", "-t", "-A", "-F", "\t", "-c", "SELECT id, config::text FROM core_configs;"]
        )
        if not raw:
            continue
        for line in raw.splitlines():
            if "\t" not in line:
                continue
            cid, cfg_json = line.split("\t", 1)
            try:
                tpl = json.loads(cfg_json)
            except Exception:
                continue
            changed = False
            log_cfg = tpl.setdefault("log", {})
            if log_cfg.get("loglevel") in (None, "", "none", "warning", "error"):
                log_cfg["loglevel"] = "info"
                changed = True
            if not log_cfg.get("access") or log_cfg.get("access") == "none":
                log_cfg["access"] = "/var/lib/pg-node/access.log"
                Path("/var/lib/pg-node").mkdir(parents=True, exist_ok=True)
                changed = True
            for inb in tpl.get("inbounds") or []:
                if isinstance(inb, dict) and not inb.get("sniffing", {}).get("enabled"):
                    inb["sniffing"] = {"enabled": True, "destOverride": ["http", "tls", "quic"]}
                    changed = True
            if changed:
                escaped = json.dumps(tpl).replace("'", "''")
                _run_cmd(
                    ["docker", "exec", container, "psql", "-U", "pasarguard", "-d", "pasarguard", "-c", f"UPDATE core_configs SET config='{escaped}'::jsonb WHERE id={int(cid)};"]
                )
                updated.append(f"{container}:core_configs#{cid}")
                pg_containers.add(container)

    if restart_services:
        if restart_xui:
            _run_cmd(["systemctl", "restart", "x-ui"])
        if restart_marzban:
            _run_cmd(["marzban", "restart"])
        if pg_containers:
            _run_cmd(["docker", "restart", "pasarguard-pasarguard-1", "node"])

    return updated


class PanelSyncClient:
    """Fetches live user & config inventory from the connected VPN panel."""

    def __init__(self, cfg: ScannerConfig) -> None:
        self.cfg = cfg

    async def fetch_users(self) -> tuple[str, list[dict[str, Any]], bool]:
        """Return `(panel_type, users_list, connected_ok)`."""
        ptype = (self.cfg.panel_type or "auto").lower()
        if ptype == "auto":
            detected = detect_panels()
            if detected:
                ptype = detected[0].panel_type
                if not self.cfg.panel_url and detected[0].url:
                    self.cfg.panel_url = detected[0].url

        # 1. Try local 3x-ui / Nova-X SQLite DB only if it actually contains users
        if ptype in ("xui", "nova", "auto"):
            for dbp in COMMON_XUI_DBS:
                if Path(dbp).is_file():
                    users = self._read_local_xui_db(dbp)
                    if users:
                        return ptype if ptype != "auto" else "xui", users, True

        # 1b. Try local Pasarguard PostgreSQL container if running on this server
        if ptype in ("pasarguard", "auto"):
            pg_users = self._read_local_pasarguard_db()
            if pg_users:
                return "pasarguard", pg_users, True

        base = (self.cfg.panel_url or "").strip().rstrip("/")
        if not base:
            return ptype, [], False

        ssl_opt: Any = None if self.cfg.panel_verify_ssl else False
        timeout = aiohttp.ClientTimeout(total=10)
        try:
            async with aiohttp.ClientSession(timeout=timeout) as http:
                if ptype in ("marzban", "pasarguard"):
                    users = await self._fetch_marzban_like(http, base, ssl_opt)
                    return ptype, users, True
                if ptype in ("xui", "nova"):
                    users = await self._fetch_xui_like(http, base, ssl_opt)
                    return ptype, users, True
                if ptype == "hmpanel":
                    users = await self._fetch_hmpanel(http, base, ssl_opt)
                    return ptype, users, True
        except Exception as exc:
            logger.debug("Panel sync failed (%s @ %s): %s", ptype, base, exc)
        return ptype, [], False

    @staticmethod
    def _read_local_xui_db(dbp: str) -> list[dict[str, Any]] | None:
        try:
            con = sqlite3.connect(dbp)
            con.row_factory = sqlite3.Row
            rows = con.execute("SELECT id, remark, protocol, settings FROM inbounds").fetchall()
            stats_rows = con.execute("SELECT email, up, down, total, expiry_time, enable FROM client_traffics").fetchall()
            con.close()
        except Exception:
            return None

        stats = {str(r["email"]): dict(r) for r in stats_rows if r["email"]}
        seen: dict[str, dict[str, Any]] = {}
        for r in rows:
            inb_name = str(r["remark"] or r["protocol"] or f"inbound-{r['id']}")
            try:
                settings = json.loads(r["settings"] or "{}")
            except Exception:
                settings = {}
            for c in settings.get("clients") or []:
                if not isinstance(c, dict):
                    continue
                uname = str(c.get("email") or c.get("id") or "").strip()
                if not uname or uname in seen:
                    continue
                st = stats.get(uname) or {}
                used = int(st.get("up") or 0) + int(st.get("down") or 0)
                total = int(c.get("totalGB") or st.get("total") or 0)
                exp_ms = int(c.get("expiryTime") or st.get("expiry_time") or 0)
                exp_sec = exp_ms // 1000 if exp_ms > 0 else 0
                en = bool(c.get("enable", True)) and bool(st.get("enable", True))
                seen[uname] = {
                    "username": uname,
                    "status": "active" if en else "disabled",
                    "used_bytes": used,
                    "total_bytes": total,
                    "expire_at": exp_sec,
                    "sub_url": "",
                    "inbound": f"{r['protocol']} · {inb_name}",
                }
        return list(seen.values()) if seen else None

    @staticmethod
    def _read_local_pasarguard_db() -> list[dict[str, Any]] | None:
        import time as _time

        for container in ("pasarguard-timescaledb-1", "pasarguard-postgres-1"):
            sql = (
                "SELECT u.id, u.username, u.status, COALESCE(u.used_traffic, 0), COALESCE(u.data_limit, 0), "
                "COALESCE(EXTRACT(EPOCH FROM u.expire)::bigint, 0), "
                "COALESCE(EXTRACT(EPOCH FROM u.online_at)::bigint, 0), "
                "COALESCE(s.ip, ''), COALESCE(s.user_agent, ''), "
                "COALESCE(h.device_os, ''), COALESCE(h.os_version, ''), COALESCE(h.device_model, '') "
                "FROM users u "
                "LEFT JOIN LATERAL ("
                "  SELECT ip, user_agent FROM user_subscription_updates "
                "  WHERE user_id = u.id ORDER BY id DESC LIMIT 1"
                ") s ON TRUE "
                "LEFT JOIN LATERAL ("
                "  SELECT device_os, os_version, device_model FROM user_hwids "
                "  WHERE user_id = u.id ORDER BY last_used_at DESC NULLS LAST, id DESC LIMIT 1"
                ") h ON TRUE "
                "ORDER BY u.id DESC LIMIT 2000;"
            )
            out = _run_cmd(["docker", "exec", container, "psql", "-U", "pasarguard", "-d", "pasarguard", "-t", "-A", "-F", "\t", "-c", sql])
            if not out:
                continue
            now = int(_time.time())
            users: list[dict[str, Any]] = []
            for line in out.splitlines():
                parts = line.split("\t")
                if len(parts) < 12 or not parts[1].strip():
                    continue
                uid = parts[0].strip()
                uname = parts[1].strip()
                online_ts = int(parts[6]) if parts[6].strip().lstrip("-").isdigit() else 0
                sub_ip = parts[7].strip()
                ua = parts[8].strip()
                d_os = parts[9].strip()
                d_ver = parts[10].strip()
                d_mod = parts[11].strip()
                dev_parts = [p for p in (d_mod, f"{d_os} {d_ver}".strip(), ua) if p]
                dev_str = " · ".join(dict.fromkeys(dev_parts))
                users.append(
                    {
                        "xray_id": uid,
                        "username": uname,
                        "status": parts[2].strip() or "active",
                        "used_bytes": int(parts[3]) if parts[3].strip().isdigit() else 0,
                        "total_bytes": int(parts[4]) if parts[4].strip().isdigit() else 0,
                        "expire_at": int(parts[5]) if parts[5].strip().lstrip("-").isdigit() else 0,
                        "sub_url": "",
                        "inbound": "pasarguard",
                        "is_online": online_ts > 0 and (now - online_ts) <= 180,
                        "last_ip": sub_ip,
                        "device_info": dev_str,
                    }
                )
            if users:
                return users
        return None

    async def _fetch_marzban_like(self, http: aiohttp.ClientSession, base: str, ssl_opt: Any) -> list[dict[str, Any]]:
        token = self.cfg.panel_token.strip()
        if not token and self.cfg.panel_user:
            async with http.post(
                f"{base}/api/admin/token",
                data={"username": self.cfg.panel_user, "password": self.cfg.panel_pass},
                ssl=ssl_opt,
            ) as resp:
                resp.raise_for_status()
                token = str((await resp.json()).get("access_token") or "")
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        async with http.get(f"{base}/api/users?limit=1000", headers=headers, ssl=ssl_opt) as resp:
            resp.raise_for_status()
            data = await resp.json()
        out: list[dict[str, Any]] = []
        for u in data.get("users") or []:
            out.append(
                {
                    "username": str(u.get("username") or ""),
                    "status": str(u.get("status") or "active"),
                    "used_bytes": int(u.get("used_traffic") or 0),
                    "total_bytes": int(u.get("data_limit") or 0),
                    "expire_at": int(u.get("expire") or 0),
                    "sub_url": str(u.get("subscription_url") or ""),
                    "inbound": ", ".join((u.get("proxies") or {}).keys())[:48],
                }
            )
        return [u for u in out if u["username"]]

    async def _fetch_xui_like(self, http: aiohttp.ClientSession, base: str, ssl_opt: Any) -> list[dict[str, Any]]:
        headers: dict[str, str] = {}
        if self.cfg.panel_token:
            headers["Authorization"] = f"Bearer {self.cfg.panel_token}"
        elif self.cfg.panel_user:
            with contextlib.suppress(Exception):
                async with http.get(f"{base}/csrf-token", ssl=ssl_opt) as csrf_resp:
                    if csrf_resp.status == 200:
                        cj = await csrf_resp.json()
                        tok = cj.get("token") or cj.get("csrfToken") or (cj.get("obj") if isinstance(cj.get("obj"), str) else "")
                        if tok:
                            headers["X-CSRF-Token"] = str(tok)
            async with http.post(
                f"{base}/login",
                data={"username": self.cfg.panel_user, "password": self.cfg.panel_pass},
                headers=headers,
                ssl=ssl_opt,
            ) as resp:
                resp.raise_for_status()

        seen: dict[str, dict[str, Any]] = {}
        onlines: set[str] = set()
        for opath in ("/panel/api/clients/onlines", "/panel/api/inbounds/onlines"):
            with contextlib.suppress(Exception):
                async with http.post(f"{base}{opath}", headers=headers, ssl=ssl_opt) as resp:
                    if resp.status == 200:
                        pl = await resp.json()
                        obj = pl.get("obj") if isinstance(pl, dict) else pl
                        if isinstance(obj, list):
                            for item in obj:
                                onlines.add(str(item).split("-")[0].strip().lower())
                            if onlines:
                                break

        for path in ("/panel/api/clients/list", "/panel/api/inbounds/list"):
            with contextlib.suppress(Exception):
                async with http.get(f"{base}{path}", headers=headers, ssl=ssl_opt) as resp:
                    if resp.status != 200:
                        continue
                    payload = await resp.json()
                    obj = payload.get("obj") if isinstance(payload, dict) else payload
                    if path.endswith("/clients/list"):
                        clist = obj.get("clients") if isinstance(obj, dict) else obj
                        if not isinstance(clist, list):
                            continue
                        for c in clist:
                            uname = str(c.get("email") or "").strip()
                            if uname and uname not in seen:
                                seen[uname] = {
                                    "username": uname,
                                    "status": "active" if c.get("enable", True) else "disabled",
                                    "used_bytes": int(c.get("usedTraffic") or 0),
                                    "total_bytes": int(c.get("totalGB") or 0),
                                    "expire_at": int(c.get("expiryTime") or 0) // 1000,
                                    "sub_url": "",
                                    "inbound": "modern-clients",
                                    "is_online": uname.lower() in onlines,
                                }
                    elif isinstance(obj, list):
                        for inb in obj:
                            proto = str(inb.get("protocol") or "")
                            remark = str(inb.get("remark") or proto)
                            try:
                                settings = json.loads(inb.get("settings") or "{}")
                            except Exception:
                                settings = {}
                            stats_map = {
                                str(cs.get("email") or "").lower(): cs
                                for cs in (inb.get("clientStats") or [])
                                if isinstance(cs, dict) and cs.get("email")
                            }
                            for c in settings.get("clients") or []:
                                uname = str(c.get("email") or "").strip()
                                if uname and uname not in seen:
                                    st = stats_map.get(uname.lower()) or {}
                                    used = int(st.get("up") or 0) + int(st.get("down") or 0)
                                    seen[uname] = {
                                        "username": uname,
                                        "status": "active" if c.get("enable", True) else "disabled",
                                        "used_bytes": used,
                                        "total_bytes": int(c.get("totalGB") or st.get("total") or 0),
                                        "expire_at": int(c.get("expiryTime") or 0) // 1000,
                                        "sub_url": "",
                                        "inbound": f"{proto} · {remark}",
                                        "is_online": uname.lower() in onlines,
                                    }
                            for uname_low, st in stats_map.items():
                                uname = str(st.get("email") or uname_low).strip()
                                if uname and uname not in seen:
                                    used = int(st.get("up") or 0) + int(st.get("down") or 0)
                                    seen[uname] = {
                                        "username": uname,
                                        "status": "active" if st.get("enable", True) else "disabled",
                                        "used_bytes": used,
                                        "total_bytes": int(st.get("total") or 0),
                                        "expire_at": int(st.get("expiryTime") or 0) // 1000,
                                        "sub_url": "",
                                        "inbound": f"{proto} · {remark}",
                                        "is_online": uname.lower() in onlines,
                                    }
        return list(seen.values())

    async def _fetch_hmpanel(self, http: aiohttp.ClientSession, base: str, ssl_opt: Any) -> list[dict[str, Any]]:
        headers = {"Authorization": f"Bearer {self.cfg.panel_token}"} if self.cfg.panel_token else {}
        async with http.get(f"{base}/api/users", headers=headers, ssl=ssl_opt) as resp:
            resp.raise_for_status()
            data = await resp.json()
        return [
            {
                "username": str(u.get("username") or u.get("email") or ""),
                "status": str(u.get("status") or "active"),
                "used_bytes": int(u.get("used_bytes") or 0),
                "total_bytes": int(u.get("total_bytes") or 0),
                "expire_at": int(u.get("expire_at") or 0),
                "sub_url": str(u.get("sub_url") or ""),
                "inbound": "hmpanel",
            }
            for u in (data if isinstance(data, list) else data.get("users") or [])
            if (u.get("username") or u.get("email"))
        ]
