"""Real-time Xray/Docker access log parser, GeoIP resolver & sensitive-site alerter."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiohttp

from v2scaner.config import ScannerConfig
from v2scaner.db import ScannerDB
from v2scaner.panels import COMMON_ACCESS_LOGS, PanelSyncClient

logger = logging.getLogger(__name__)

# Matches standard Xray / 3x-ui / Marzban / Pasarguard access log lines:
# 2026/12/17 13:10:05 from 5.120.44.12:51234 accepted tcp:instagram.com:443 [vless-in -> direct] email: ali_1
_XRAY_LOG_RE = re.compile(
    r"from\s+(?:(?:tcp|udp):)?(?:\[)?([0-9a-fA-F:.]+?)(?:\])?:(\d+)\s+accepted\s+"
    r"(tcp|udp):([^\s:]+):(\d+)\s*(?:\[([^\]]+)\])?.*?\bemail:\s*([^\s]+)",
    re.IGNORECASE,
)


@dataclass
class ParsedAccessEvent:
    username: str
    domain: str
    dest_port: int
    client_ip: str
    protocol: str
    inbound: str


def _clean_ip(raw_ip: str) -> str:
    ip = raw_ip.strip()
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_private:
            return ""
        return str(ip_obj)
    except ValueError:
        return ""


def parse_access_line(line: str) -> ParsedAccessEvent | None:
    """Parse one Xray access log line into a `ParsedAccessEvent`, or None if irrelevant."""
    m = _XRAY_LOG_RE.search(line)
    if not m:
        return None
    raw_src_ip, _src_port, proto, dest_host, dest_port_s, route_tag, email = m.groups()
    domain = dest_host.strip().strip(".").lower()
    # Skip pure local/internal targets or truncated IPv6 fragments
    if not domain or domain in ("localhost", "127.0.0.1", "::1") or domain.startswith("["):
        return None
    inbound = ""
    if route_tag:
        for sep in (">>", "->"):
            if sep in route_tag:
                inbound = route_tag.split(sep, 1)[0].strip()
                break
    return ParsedAccessEvent(
        username=email.strip(),
        domain=domain,
        dest_port=int(dest_port_s) if dest_port_s.isdigit() else 443,
        client_ip=_clean_ip(raw_src_ip),
        protocol=proto.lower(),
        inbound=inbound,
    )


class TrafficCollector:
    """Background async collector: syncs panel users, tails Xray logs, resolves GeoIP, and fires alerts."""

    def __init__(self, cfg: ScannerConfig, db: ScannerDB) -> None:
        self.cfg = cfg
        self.db = db
        self.panel_connected: bool = False
        self.panel_type_active: str = cfg.panel_type
        self.log_active: bool = False
        self._stop = asyncio.Event()
        self._http: aiohttp.ClientSession | None = None
        self._geo_inflight: dict[str, asyncio.Task[dict[str, str]]] = {}
        self._alias_map: dict[str, str] = {}

    async def _sync_once(self, client: PanelSyncClient) -> None:
        ptype, users, ok = await client.fetch_users()
        self.panel_connected = ok
        if ptype:
            self.panel_type_active = ptype
        if users:
            # Resolve GeoIP for users that have a panel-reported IP (cached in SQLite geo_cache)
            ips_to_fetch = list({str(u.get("last_ip") or "") for u in users if u.get("last_ip")})[:30]
            if ips_to_fetch:
                geos = await asyncio.gather(*(self.resolve_geo(ip) for ip in ips_to_fetch), return_exceptions=True)
                geo_map = {ip: (g if isinstance(g, dict) else {}) for ip, g in zip(ips_to_fetch, geos)}
            else:
                geo_map = {}
            for u in users:
                if u.get("xray_id"):
                    self._alias_map[str(u["xray_id"])] = u["username"]
                ip = str(u.get("last_ip") or "")
                if ip and ip in geo_map:
                    u["geo"] = geo_map[ip]
            await self.db.upsert_panel_users(users, self.panel_type_active)

    async def start(self) -> list[asyncio.Task[Any]]:
        self._http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8))
        with contextlib.suppress(Exception):
            await self._sync_once(PanelSyncClient(self.cfg))
        return [
            asyncio.create_task(self._panel_sync_loop(), name="v2scaner-panel-sync"),
            asyncio.create_task(self._log_tail_loop(), name="v2scaner-log-tail"),
            asyncio.create_task(self._prune_loop(), name="v2scaner-prune"),
        ]

    async def stop(self) -> None:
        self._stop.set()
        if self._http and not self._http.closed:
            await self._http.close()

    async def resolve_geo(self, ip: str) -> dict[str, str]:
        if not ip:
            return {}
        cached = await self.db.get_geo(ip)
        if cached is not None:
            return cached
        if ip in self._geo_inflight:
            return await self._geo_inflight[ip]

        async def _lookup() -> dict[str, Any]:
            geo: dict[str, Any] = {}
            if self._http and not self._http.closed:
                with contextlib.suppress(Exception):
                    url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,as,mobile"
                    async with self._http.get(url) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            if data.get("status") == "success":
                                as_raw = str(data.get("as") or "")
                                geo = {
                                    "country": str(data.get("country") or ""),
                                    "country_code": str(data.get("countryCode") or ""),
                                    "city": str(data.get("city") or ""),
                                    "isp": str(data.get("isp") or ""),
                                    "asn": as_raw.split()[0] if as_raw else "",
                                    "lat": float(data.get("lat") or 0),
                                    "lon": float(data.get("lon") or 0),
                                    "is_mobile": 1 if data.get("mobile") else 0,
                                }
            if geo:
                with contextlib.suppress(Exception):
                    await self.db.set_geo(ip, geo)
            return geo

        task = asyncio.create_task(_lookup())
        self._geo_inflight[ip] = task
        try:
            return await task
        finally:
            self._geo_inflight.pop(ip, None)

    async def _send_telegram_alert(self, alert: dict[str, Any]) -> None:
        token = (self.cfg.tg_bot_token or "").strip()
        chat_id = (self.cfg.tg_chat_id or "").strip()
        if not token or not chat_id or not self._http or self._http.closed:
            return
        ts_str = datetime.fromtimestamp(alert["seen_at"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        text = (
            "🚨 <b>هشدار سایت حساس (v2-scaner)</b>\n\n"
            f"👤 <b>کاربر / کانفیگ:</b> <code>{alert['username']}</code>\n"
            f"🌐 <b>سایت بازدیدشده:</b> <code>{alert['domain']}</code>\n"
            f"🎯 <b>قانون حساس:</b> <code>{alert['pattern']}</code>\n"
            f"📡 <b>اینباند / پنل:</b> <code>{alert['inbound'] or '—'}</code> ({alert['panel_type'] or 'xray'})\n"
            f"📱 <b>آی‌پی دستگاه:</b> <code>{alert['client_ip'] or '—'}</code>\n"
            f"📍 <b>موقعیت دستگاه:</b> {alert['location'] or '—'}\n"
            f"🏢 <b>اپراتور / ISP:</b> {alert['isp'] or '—'}\n"
            f"🕒 <b>زمان:</b> {ts_str}"
        )
        with contextlib.suppress(Exception):
            await self._http.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True},
            )

    @staticmethod
    def _infer_device(domain: str, geo: dict[str, Any]) -> str:
        d = domain.lower()
        os_hint = ""
        if any(k in d for k in ("apple.com", "icloud.com", "mzstatic.com", "itunes.apple")):
            os_hint = "iOS / Apple"
        elif any(k in d for k in ("googleapis.com", "gstatic.com", "gvt2.com", "android.com")):
            os_hint = "Android"
        elif any(k in d for k in ("microsoft.com", "windowsupdate.com", "msftconnecttest")):
            os_hint = "Windows"
        net_kind = "Mobile (Cellular)" if geo.get("is_mobile") else "Wi-Fi / Broadband"
        return f"{os_hint} · {net_kind}" if os_hint else net_kind

    async def process_line(self, line: str) -> None:
        ev = parse_access_line(line)
        if ev is None:
            return
        real_username = self._alias_map.get(ev.username, ev.username)
        geo = await self.resolve_geo(ev.client_ip) if ev.client_ip else {}
        dev = self._infer_device(ev.domain, geo) if (geo or ev.domain) else ""
        alerts = await self.db.record_visit(
            username=real_username,
            domain=ev.domain,
            dest_port=ev.dest_port,
            client_ip=ev.client_ip,
            geo=geo,
            protocol=ev.protocol,
            inbound=ev.inbound,
            panel_type=self.panel_type_active,
            device_info=dev,
        )
        for al in alerts:
            await self._send_telegram_alert(al)

    async def _panel_sync_loop(self) -> None:
        client = PanelSyncClient(self.cfg)
        while not self._stop.is_set():
            try:
                ptype, users, ok = await client.fetch_users()
                self.panel_connected = ok
                if ptype:
                    self.panel_type_active = ptype
                if users:
                    for u in users:
                        if u.get("xray_id"):
                            self._alias_map[str(u["xray_id"])] = u["username"]
                    await self.db.upsert_panel_users(users, self.panel_type_active)
            except Exception as exc:
                logger.debug("Panel sync error: %s", exc)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=30)
            except asyncio.TimeoutError:
                pass

    def _resolve_log_path(self) -> Path | None:
        if self.cfg.access_log_path:
            p = Path(self.cfg.access_log_path)
            if p.is_file():
                return p
        for cand in COMMON_ACCESS_LOGS:
            p = Path(cand)
            if p.is_file():
                return p
        return None

    async def _log_tail_loop(self) -> None:
        pos = 0
        current_path: Path | None = None
        while not self._stop.is_set():
            lp = self._resolve_log_path()
            if lp is None:
                self.log_active = False
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=5)
                except asyncio.TimeoutError:
                    pass
                continue
            self.log_active = True
            if current_path != lp:
                current_path = lp
                pos = max(0, lp.stat().st_size - 65536)  # read last 64KB on startup
            try:
                size = lp.stat().st_size
                if size < pos:
                    pos = 0  # file rotated
                if size > pos:
                    with lp.open("r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(pos)
                        chunk = fh.read(262_144)
                        pos = fh.tell()
                    for line in chunk.splitlines():
                        await self.process_line(line)
                    if pos > 50 * 1024 * 1024:
                        with contextlib.suppress(Exception):
                            with lp.open("w", encoding="utf-8"):
                                pass
                            pos = 0
            except Exception as exc:
                logger.debug("Log tail read error: %s", exc)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=1.0)
            except asyncio.TimeoutError:
                pass

    async def _prune_loop(self) -> None:
        while not self._stop.is_set():
            with contextlib.suppress(Exception):
                await self.db.prune_old(self.cfg.retention_days)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=3600)
            except asyncio.TimeoutError:
                pass
