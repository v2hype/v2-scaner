"""Tests for v2-scaner log parser, SQLite store, sensitive alerts, and Web API."""

from __future__ import annotations

import asyncio
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from v2scaner.collector import TrafficCollector, parse_access_line
from v2scaner.config import ScannerConfig, hash_password
from v2scaner.db import ScannerDB
from v2scaner.web import create_web_app


def test_parse_access_line():
    line1 = "2026/12/17 13:10:05 from 5.120.44.12:51234 accepted tcp:instagram.com:443 [vless-in -> direct] email: ali_1"
    ev1 = parse_access_line(line1)
    assert ev1 is not None
    assert ev1.username == "ali_1"
    assert ev1.domain == "instagram.com"
    assert ev1.dest_port == 443
    assert ev1.client_ip == "5.120.44.12"
    assert ev1.protocol == "tcp"
    assert ev1.inbound == "vless-in"

    line2 = "2026/12/17 13:11:00 from [::ffff:91.107.142.18]:44112 accepted udp:api.binance.com:443 [vmess-ws -> direct] email: sara"
    ev2 = parse_access_line(line2)
    assert ev2 is not None
    assert ev2.client_ip == "91.107.142.18"
    assert ev2.domain == "api.binance.com"
    assert ev2.username == "sara"


def test_db_and_web_api(tmp_path: Path):
    async def _run() -> None:
        cfg = ScannerConfig(
            username="admin",
            password_hash=hash_password("secret123"),
            db_path=str(tmp_path / "scanner.db"),
        )
        db = ScannerDB(cfg.db_path)
        await db.open()
        collector = TrafficCollector(cfg, db)
        try:
            await db.upsert_panel_users(
                [{"username": "ali_1", "status": "active", "used_bytes": 1024**3, "total_bytes": 10 * 1024**3, "inbound": "vless-in"}],
                "nova",
            )
            await db.add_sensitive("*.binance.com", "Crypto exchange")
            alerts = await db.record_visit(
                username="ali_1",
                domain="api.binance.com",
                client_ip="5.120.44.12",
                geo={"country": "Iran", "country_code": "IR", "city": "Tehran", "isp": "MCI"},
                inbound="vless-in",
                panel_type="nova",
            )
            assert len(alerts) == 1
            assert alerts[0]["domain"] == "api.binance.com"

            users, total = await db.list_users(search="ali")
            assert total == 1
            assert users[0]["is_online"] == 1
            assert users[0]["last_domain"] == "api.binance.com"

            app = create_web_app(cfg, db, collector)
            async with TestClient(TestServer(app)) as client:
                r_unauth = await client.get("/api/overview")
                assert r_unauth.status == 401

                r_login = await client.post("/api/login", json={"username": "admin", "password": "secret123"})
                assert r_login.status == 200

                r_ov = await client.get("/api/overview")
                ov = await r_ov.json()
                assert ov["data"]["online_users"] == 1
                assert ov["data"]["alerts_24h"] == 1

                r_u = await client.get("/api/users/ali_1")
                assert r_u.status == 200
                ud = await r_u.json()
                assert ud["user"]["top_domains"][0]["domain"] == "api.binance.com"

                r_s = await client.get("/api/sensitive")
                assert r_s.status == 200
                sd = await r_s.json()
                assert len(sd["alerts"]) == 1
        finally:
            await db.close()

    asyncio.run(_run())
