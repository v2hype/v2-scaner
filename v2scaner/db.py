"""Async SQLite WAL database for v2-scaner."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import aiosqlite


class ScannerDB:
    """Fast indexed SQLite WAL store for live users, domain visits, GeoIP cache & sensitive alerts."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._conn: aiosqlite.Connection | None = None

    async def open(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL")
        await self._conn.execute("PRAGMA synchronous=NORMAL")
        await self._conn.execute("PRAGMA busy_timeout=10000")
        await self._conn.execute("PRAGMA cache_size=-16000")
        await self._migrate()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        assert self._conn is not None, "ScannerDB not opened"
        return self._conn

    async def _migrate(self) -> None:
        await self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS visits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                domain TEXT NOT NULL,
                dest_port INTEGER DEFAULT 443,
                client_ip TEXT DEFAULT '',
                country TEXT DEFAULT '',
                country_code TEXT DEFAULT '',
                city TEXT DEFAULT '',
                isp TEXT DEFAULT '',
                protocol TEXT DEFAULT '',
                inbound TEXT DEFAULT '',
                seen_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_visits_user ON visits(username, seen_at DESC);
            CREATE INDEX IF NOT EXISTS idx_visits_domain ON visits(domain, seen_at DESC);
            CREATE INDEX IF NOT EXISTS idx_visits_seen ON visits(seen_at DESC);

            CREATE TABLE IF NOT EXISTS users_live (
                username TEXT PRIMARY KEY,
                panel_type TEXT DEFAULT '',
                status TEXT DEFAULT 'active',
                used_bytes INTEGER DEFAULT 0,
                total_bytes INTEGER DEFAULT 0,
                expire_at INTEGER DEFAULT 0,
                sub_url TEXT DEFAULT '',
                inbound TEXT DEFAULT '',
                last_ip TEXT DEFAULT '',
                last_country TEXT DEFAULT '',
                last_country_code TEXT DEFAULT '',
                last_city TEXT DEFAULT '',
                last_isp TEXT DEFAULT '',
                last_domain TEXT DEFAULT '',
                last_seen INTEGER DEFAULT 0,
                total_hits INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS sensitive_domains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern TEXT UNIQUE NOT NULL,
                note TEXT DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                domain TEXT NOT NULL,
                pattern TEXT NOT NULL,
                client_ip TEXT DEFAULT '',
                location TEXT DEFAULT '',
                isp TEXT DEFAULT '',
                inbound TEXT DEFAULT '',
                panel_type TEXT DEFAULT '',
                seen_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_seen ON alerts(seen_at DESC);

            CREATE TABLE IF NOT EXISTS geo_cache (
                ip TEXT PRIMARY KEY,
                country TEXT DEFAULT '',
                country_code TEXT DEFAULT '',
                city TEXT DEFAULT '',
                isp TEXT DEFAULT '',
                asn TEXT DEFAULT '',
                lat REAL DEFAULT 0,
                lon REAL DEFAULT 0,
                is_mobile INTEGER DEFAULT 0,
                updated_at INTEGER NOT NULL
            );
            """
        )
        for tbl, col_def in (
            ("visits", "asn TEXT DEFAULT ''"),
            ("visits", "lat REAL DEFAULT 0"),
            ("visits", "lon REAL DEFAULT 0"),
            ("visits", "is_mobile INTEGER DEFAULT 0"),
            ("visits", "device_info TEXT DEFAULT ''"),
            ("users_live", "last_asn TEXT DEFAULT ''"),
            ("users_live", "last_lat REAL DEFAULT 0"),
            ("users_live", "last_lon REAL DEFAULT 0"),
            ("users_live", "last_is_mobile INTEGER DEFAULT 0"),
            ("users_live", "device_info TEXT DEFAULT ''"),
            ("geo_cache", "asn TEXT DEFAULT ''"),
            ("geo_cache", "lat REAL DEFAULT 0"),
            ("geo_cache", "lon REAL DEFAULT 0"),
            ("geo_cache", "is_mobile INTEGER DEFAULT 0"),
        ):
            try:
                await self.conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col_def}")
            except Exception:
                pass
        await self.conn.commit()

    async def get_geo(self, ip: str) -> dict[str, Any] | None:
        async with self.conn.execute(
            "SELECT country, country_code, city, isp, asn, lat, lon, is_mobile, updated_at FROM geo_cache WHERE ip = ?", (ip,)
        ) as cur:
            row = await cur.fetchone()
        if not row:
            return None
        if int(time.time()) - int(row["updated_at"]) > 7 * 86400:
            return None
        return {
            "country": row["country"] or "",
            "country_code": row["country_code"] or "",
            "city": row["city"] or "",
            "isp": row["isp"] or "",
            "asn": row["asn"] or "",
            "lat": float(row["lat"] or 0),
            "lon": float(row["lon"] or 0),
            "is_mobile": int(row["is_mobile"] or 0),
        }

    async def set_geo(self, ip: str, geo: dict[str, Any]) -> None:
        await self.conn.execute(
            """
            INSERT INTO geo_cache (ip, country, country_code, city, isp, asn, lat, lon, is_mobile, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
              country=excluded.country,
              country_code=excluded.country_code,
              city=excluded.city,
              isp=excluded.isp,
              asn=excluded.asn,
              lat=excluded.lat,
              lon=excluded.lon,
              is_mobile=excluded.is_mobile,
              updated_at=excluded.updated_at
            """,
            (
                ip,
                geo.get("country", ""),
                geo.get("country_code", ""),
                geo.get("city", ""),
                geo.get("isp", ""),
                geo.get("asn", ""),
                float(geo.get("lat") or 0),
                float(geo.get("lon") or 0),
                int(geo.get("is_mobile") or 0),
                int(time.time()),
            ),
        )
        await self.conn.commit()

    async def upsert_panel_users(self, users: list[dict[str, Any]], panel_type: str) -> None:
        if not users:
            return
        now = int(time.time())
        for u in users:
            online_ts = now if u.get("is_online") else 0
            g = u.get("geo") or {}
            await self.conn.execute(
                """
                INSERT INTO users_live (
                    username, panel_type, status, used_bytes, total_bytes, expire_at, sub_url, inbound, last_seen,
                    last_ip, device_info, last_country, last_country_code, last_city, last_isp, last_asn, last_lat, last_lon, last_is_mobile
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    panel_type=excluded.panel_type,
                    status=excluded.status,
                    used_bytes=excluded.used_bytes,
                    total_bytes=excluded.total_bytes,
                    expire_at=excluded.expire_at,
                    sub_url=CASE WHEN excluded.sub_url != '' THEN excluded.sub_url ELSE users_live.sub_url END,
                    inbound=CASE WHEN excluded.inbound != '' THEN excluded.inbound ELSE users_live.inbound END,
                    last_seen=CASE WHEN excluded.last_seen > users_live.last_seen THEN excluded.last_seen ELSE users_live.last_seen END,
                    last_ip=CASE WHEN excluded.last_ip != '' THEN excluded.last_ip ELSE users_live.last_ip END,
                    device_info=CASE WHEN excluded.device_info != '' THEN excluded.device_info ELSE users_live.device_info END,
                    last_country=CASE WHEN excluded.last_country != '' THEN excluded.last_country ELSE users_live.last_country END,
                    last_country_code=CASE WHEN excluded.last_country_code != '' THEN excluded.last_country_code ELSE users_live.last_country_code END,
                    last_city=CASE WHEN excluded.last_city != '' THEN excluded.last_city ELSE users_live.last_city END,
                    last_isp=CASE WHEN excluded.last_isp != '' THEN excluded.last_isp ELSE users_live.last_isp END,
                    last_asn=CASE WHEN excluded.last_asn != '' THEN excluded.last_asn ELSE users_live.last_asn END,
                    last_lat=CASE WHEN excluded.last_lat != 0 THEN excluded.last_lat ELSE users_live.last_lat END,
                    last_lon=CASE WHEN excluded.last_lon != 0 THEN excluded.last_lon ELSE users_live.last_lon END,
                    last_is_mobile=CASE WHEN excluded.last_ip != '' THEN excluded.last_is_mobile ELSE users_live.last_is_mobile END
                """,
                (
                    u["username"],
                    panel_type,
                    u.get("status", "active"),
                    int(u.get("used_bytes") or 0),
                    int(u.get("total_bytes") or 0),
                    int(u.get("expire_at") or 0),
                    u.get("sub_url") or "",
                    u.get("inbound") or "",
                    online_ts,
                    u.get("last_ip") or "",
                    u.get("device_info") or "",
                    str(g.get("country") or ""),
                    str(g.get("country_code") or ""),
                    str(g.get("city") or ""),
                    str(g.get("isp") or ""),
                    str(g.get("asn") or ""),
                    float(g.get("lat") or 0),
                    float(g.get("lon") or 0),
                    int(g.get("is_mobile") or 0),
                ),
            )
        await self.conn.commit()

    async def record_visit(
        self,
        *,
        username: str,
        domain: str,
        dest_port: int = 443,
        client_ip: str = "",
        geo: dict[str, Any] | None = None,
        protocol: str = "",
        inbound: str = "",
        panel_type: str = "",
        device_info: str = "",
        seen_at: int | None = None,
    ) -> list[dict[str, Any]]:
        ts = int(seen_at or time.time())
        g = geo or {}
        country = str(g.get("country") or "")
        cc = str(g.get("country_code") or "")
        city = str(g.get("city") or "")
        isp = str(g.get("isp") or "")
        asn = str(g.get("asn") or "")
        lat = float(g.get("lat") or 0)
        lon = float(g.get("lon") or 0)
        is_mob = int(g.get("is_mobile") or 0)

        await self.conn.execute(
            """
            INSERT INTO visits (username, domain, dest_port, client_ip, country, country_code, city, isp, asn, lat, lon, is_mobile, device_info, protocol, inbound, seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (username, domain, dest_port, client_ip, country, cc, city, isp, asn, lat, lon, is_mob, device_info, protocol, inbound, ts),
        )
        await self.conn.execute(
            """
            INSERT INTO users_live (
                username, panel_type, last_ip, last_country, last_country_code, last_city, last_isp,
                last_asn, last_lat, last_lon, last_is_mobile, device_info,
                last_domain, last_seen, total_hits, inbound
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            ON CONFLICT(username) DO UPDATE SET
                last_ip=CASE WHEN excluded.last_ip != '' THEN excluded.last_ip ELSE users_live.last_ip END,
                last_country=CASE WHEN excluded.last_country != '' THEN excluded.last_country ELSE users_live.last_country END,
                last_country_code=CASE WHEN excluded.last_country_code != '' THEN excluded.last_country_code ELSE users_live.last_country_code END,
                last_city=CASE WHEN excluded.last_city != '' THEN excluded.last_city ELSE users_live.last_city END,
                last_isp=CASE WHEN excluded.last_isp != '' THEN excluded.last_isp ELSE users_live.last_isp END,
                last_asn=CASE WHEN excluded.last_asn != '' THEN excluded.last_asn ELSE users_live.last_asn END,
                last_lat=CASE WHEN excluded.last_lat != 0 THEN excluded.last_lat ELSE users_live.last_lat END,
                last_lon=CASE WHEN excluded.last_lon != 0 THEN excluded.last_lon ELSE users_live.last_lon END,
                last_is_mobile=CASE WHEN excluded.last_ip != '' THEN excluded.last_is_mobile ELSE users_live.last_is_mobile END,
                device_info=CASE WHEN excluded.device_info != '' THEN excluded.device_info ELSE users_live.device_info END,
                last_domain=excluded.last_domain,
                last_seen=MAX(users_live.last_seen, excluded.last_seen),
                total_hits=users_live.total_hits + 1,
                inbound=CASE WHEN excluded.inbound != '' THEN excluded.inbound ELSE users_live.inbound END
            """,
            (username, panel_type, client_ip, country, cc, city, isp, asn, lat, lon, is_mob, device_info, domain, ts, inbound),
        )

        matched = await self.match_sensitive(domain)
        created_alerts: list[dict[str, Any]] = []
        loc = f"{cc} · {country} ({city})".strip(" ·()") if (country or city) else "—"
        for pat in matched:
            # Avoid duplicate alert flood for same user+domain within 60 seconds
            async with self.conn.execute(
                "SELECT id FROM alerts WHERE username = ? AND domain = ? AND seen_at > ? LIMIT 1",
                (username, domain, ts - 60),
            ) as cur:
                if await cur.fetchone():
                    continue
            await self.conn.execute(
                """
                INSERT INTO alerts (username, domain, pattern, client_ip, location, isp, inbound, panel_type, seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (username, domain, pat, client_ip, loc, isp, inbound, panel_type, ts),
            )
            created_alerts.append(
                {
                    "username": username,
                    "domain": domain,
                    "pattern": pat,
                    "client_ip": client_ip,
                    "location": loc,
                    "isp": isp,
                    "inbound": inbound,
                    "panel_type": panel_type,
                    "seen_at": ts,
                }
            )
        await self.conn.commit()
        return created_alerts

    async def match_sensitive(self, domain: str) -> list[str]:
        d = domain.strip().lower()
        if not d:
            return []
        async with self.conn.execute("SELECT pattern FROM sensitive_domains") as cur:
            rows = await cur.fetchall()
        hits: list[str] = []
        for r in rows:
            pat = str(r["pattern"] or "").strip().lower()
            if not pat:
                continue
            if pat.startswith("*."):
                base = pat[2:]
                if d == base or d.endswith("." + base):
                    hits.append(pat)
            elif pat in d:
                hits.append(pat)
        return hits

    async def add_sensitive(self, pattern: str, note: str = "") -> None:
        pat = pattern.strip().lower()
        if not pat:
            return
        await self.conn.execute(
            """
            INSERT INTO sensitive_domains (pattern, note, created_at)
            VALUES (?, ?, ?)
            ON CONFLICT(pattern) DO UPDATE SET note=excluded.note
            """,
            (pat, note.strip(), int(time.time())),
        )
        await self.conn.commit()

    async def remove_sensitive(self, pattern_id: int) -> None:
        await self.conn.execute("DELETE FROM sensitive_domains WHERE id = ?", (pattern_id,))
        await self.conn.commit()

    async def list_sensitive(self) -> list[dict[str, Any]]:
        async with self.conn.execute(
            "SELECT id, pattern, note, created_at FROM sensitive_domains ORDER BY id DESC"
        ) as cur:
            rows = await cur.fetchall()
        return [dict(r) for r in rows]

    async def list_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        async with self.conn.execute(
            "SELECT * FROM alerts ORDER BY seen_at DESC, id DESC LIMIT ?", (max(1, min(limit, 500)),)
        ) as cur:
            rows = await cur.fetchall()
        return [dict(r) for r in rows]

    async def list_users(
        self,
        *,
        search: str = "",
        online_only: bool = False,
        online_window: int = 120,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        cutoff = int(time.time()) - max(15, online_window)
        q = search.strip().lower()
        where_parts: list[str] = []
        params: list[Any] = []
        if q:
            where_parts.append(
                "(LOWER(username) LIKE ? OR LOWER(last_domain) LIKE ? OR LOWER(last_ip) LIKE ? OR LOWER(last_country) LIKE ?)"
            )
            like = f"%{q}%"
            params.extend([like, like, like, like])
        if online_only:
            where_parts.append("last_seen >= ?")
            params.append(cutoff)
        where_sql = ("WHERE " + " AND ".join(where_parts)) if where_parts else ""

        async with self.conn.execute(f"SELECT COUNT(*) AS c FROM users_live {where_sql}", params) as cur:
            total = int((await cur.fetchone())["c"])

        sql = (
            f"SELECT *, (CASE WHEN last_seen >= ? THEN 1 ELSE 0 END) AS is_online "
            f"FROM users_live {where_sql} "
            f"ORDER BY is_online DESC, last_seen DESC, LOWER(username) ASC LIMIT ? OFFSET ?"
        )
        async with self.conn.execute(sql, [cutoff, *params, limit, offset]) as cur:
            rows = await cur.fetchall()
        return [dict(r) for r in rows], total

    async def get_user_detail(self, username: str, online_window: int = 120) -> dict[str, Any] | None:
        cutoff = int(time.time()) - max(15, online_window)
        async with self.conn.execute(
            "SELECT *, (CASE WHEN last_seen >= ? THEN 1 ELSE 0 END) AS is_online FROM users_live WHERE username = ?",
            (cutoff, username),
        ) as cur:
            row = await cur.fetchone()
        if not row:
            return None
        user = dict(row)
        async with self.conn.execute(
            """
            SELECT domain, COUNT(*) AS hits, MAX(seen_at) AS last_seen,
                   MAX(client_ip) AS client_ip, MAX(country) AS country, MAX(country_code) AS country_code,
                   MAX(city) AS city, MAX(isp) AS isp
            FROM visits WHERE username = ?
            GROUP BY domain
            ORDER BY last_seen DESC LIMIT 100
            """,
            (username,),
        ) as cur:
            user["top_domains"] = [dict(r) for r in await cur.fetchall()]
        async with self.conn.execute(
            "SELECT * FROM visits WHERE username = ? ORDER BY seen_at DESC LIMIT 80", (username,)
        ) as cur:
            user["recent_visits"] = [dict(r) for r in await cur.fetchall()]
        async with self.conn.execute(
            "SELECT * FROM alerts WHERE username = ? ORDER BY seen_at DESC LIMIT 30", (username,)
        ) as cur:
            user["alerts"] = [dict(r) for r in await cur.fetchall()]
        return user

    async def list_visits(
        self, *, search: str = "", limit: int = 100
    ) -> list[dict[str, Any]]:
        q = search.strip().lower()
        if q:
            like = f"%{q}%"
            sql = (
                "SELECT * FROM visits WHERE LOWER(username) LIKE ? OR LOWER(domain) LIKE ? OR LOWER(client_ip) LIKE ? "
                "ORDER BY seen_at DESC, id DESC LIMIT ?"
            )
            params: list[Any] = [like, like, like, limit]
        else:
            sql = "SELECT * FROM visits ORDER BY seen_at DESC, id DESC LIMIT ?"
            params = [limit]
        async with self.conn.execute(sql, params) as cur:
            rows = await cur.fetchall()
        return [dict(r) for r in rows]

    async def get_overview(self, online_window: int = 120) -> dict[str, Any]:
        now = int(time.time())
        cutoff = now - max(15, online_window)
        day_ago = now - 86400
        async with self.conn.execute("SELECT COUNT(*) AS c FROM users_live") as cur:
            total_users = int((await cur.fetchone())["c"])
        async with self.conn.execute("SELECT COUNT(*) AS c FROM users_live WHERE last_seen >= ?", (cutoff,)) as cur:
            online_users = int((await cur.fetchone())["c"])
        async with self.conn.execute("SELECT COUNT(*) AS c FROM visits WHERE seen_at >= ?", (day_ago,)) as cur:
            visits_24h = int((await cur.fetchone())["c"])
        async with self.conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE seen_at >= ?", (day_ago,)) as cur:
            alerts_24h = int((await cur.fetchone())["c"])
        async with self.conn.execute("SELECT COUNT(*) AS c FROM sensitive_domains") as cur:
            sensitive_count = int((await cur.fetchone())["c"])
        async with self.conn.execute(
            "SELECT domain, COUNT(*) AS hits, COUNT(DISTINCT username) AS uniq_users "
            "FROM visits WHERE seen_at >= ? GROUP BY domain ORDER BY hits DESC LIMIT 12",
            (day_ago,),
        ) as cur:
            top_domains = [dict(r) for r in await cur.fetchall()]
        return {
            "total_users": total_users,
            "online_users": online_users,
            "offline_users": max(0, total_users - online_users),
            "visits_24h": visits_24h,
            "alerts_24h": alerts_24h,
            "sensitive_count": sensitive_count,
            "top_domains": top_domains,
        }

    async def prune_old(self, retention_days: int = 14) -> int:
        cutoff = int(time.time()) - max(1, retention_days) * 86400
        res = await self.conn.execute("DELETE FROM visits WHERE seen_at < ?", (cutoff,))
        await self.conn.commit()
        return int(res.rowcount or 0)
