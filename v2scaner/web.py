"""Async aiohttp Web Server & REST API for v2-scaner."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import ssl
from pathlib import Path
from typing import Any

from aiohttp import web

from v2scaner import __version__
from v2scaner.collector import TrafficCollector
from v2scaner.config import ScannerConfig, hash_password, verify_password
from v2scaner.db import ScannerDB
from v2scaner.panels import PanelSyncClient, detect_panels, ensure_xray_access_logging

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent / "static"
COOKIE_NAME = "v2scaner_session"


def create_web_app(cfg: ScannerConfig, db: ScannerDB, collector: TrafficCollector) -> web.Application:
    app = web.Application()
    app["cfg"] = cfg
    app["db"] = db
    app["collector"] = collector

    def _authed(request: web.Request) -> str | None:
        return cfg.verify_session(request.cookies.get(COOKIE_NAME))

    def _require_auth(handler):
        async def _wrapper(request: web.Request) -> web.Response:
            if not _authed(request):
                return web.json_response({"ok": False, "error": "unauthorized"}, status=401)
            return await handler(request)

        return _wrapper

    async def index(request: web.Request) -> web.Response:
        html_path = STATIC_DIR / "index.html"
        return web.Response(
            text=html_path.read_text(encoding="utf-8"),
            content_type="text/html",
            charset="utf-8",
            headers={"Cache-Control": "no-store"},
        )

    async def api_health(request: web.Request) -> web.Response:
        return web.json_response({"ok": True, "version": __version__, "author": "SpeediT"})

    async def api_me(request: web.Request) -> web.Response:
        user = _authed(request)
        if not user:
            return web.json_response({"ok": False, "authenticated": False}, status=401)
        return web.json_response({"ok": True, "authenticated": True, "username": user, "version": __version__})

    async def api_login(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
        uname = str(body.get("username") or "").strip()
        pwd = str(body.get("password") or "")
        if uname != cfg.username or not verify_password(pwd, cfg.password_hash):
            return web.json_response({"ok": False, "error": "نام کاربری یا رمز عبور اشتباه است."}, status=401)
        resp = web.json_response({"ok": True, "username": uname})
        resp.set_cookie(
            COOKIE_NAME,
            cfg.sign_session(uname),
            httponly=True,
            samesite="Lax",
            max_age=7 * 86400,
        )
        return resp

    async def api_logout(request: web.Request) -> web.Response:
        resp = web.json_response({"ok": True})
        resp.del_cookie(COOKIE_NAME)
        return resp

    @_require_auth
    async def api_overview(request: web.Request) -> web.Response:
        ov = await db.get_overview(online_window=cfg.online_window_seconds)
        ov.update(
            {
                "version": __version__,
                "panel_type": collector.panel_type_active,
                "panel_connected": collector.panel_connected,
                "log_active": collector.log_active,
                "ssl_enabled": cfg.ssl_enabled,
            }
        )
        return web.json_response({"ok": True, "data": ov})

    @_require_auth
    async def api_users(request: web.Request) -> web.Response:
        search = request.query.get("q", "")
        online_only = request.query.get("online", "") in ("1", "true")
        try:
            limit = max(1, min(int(request.query.get("limit", "150")), 500))
            offset = max(0, int(request.query.get("offset", "0")))
        except ValueError:
            limit, offset = 150, 0
        users, total = await db.list_users(
            search=search,
            online_only=online_only,
            online_window=cfg.online_window_seconds,
            limit=limit,
            offset=offset,
        )
        return web.json_response({"ok": True, "users": users, "total": total})

    @_require_auth
    async def api_user_detail(request: web.Request) -> web.Response:
        uname = request.match_info["username"]
        detail = await db.get_user_detail(uname, online_window=cfg.online_window_seconds)
        if not detail:
            return web.json_response({"ok": False, "error": "not_found"}, status=404)
        return web.json_response({"ok": True, "user": detail})

    @_require_auth
    async def api_visits(request: web.Request) -> web.Response:
        q = request.query.get("q", "")
        try:
            limit = max(1, min(int(request.query.get("limit", "100")), 300))
        except ValueError:
            limit = 100
        rows = await db.list_visits(search=q, limit=limit)
        return web.json_response({"ok": True, "visits": rows})

    @_require_auth
    async def api_sensitive_list(request: web.Request) -> web.Response:
        return web.json_response(
            {
                "ok": True,
                "rules": await db.list_sensitive(),
                "alerts": await db.list_alerts(limit=100),
            }
        )

    @_require_auth
    async def api_sensitive_add(request: web.Request) -> web.Response:
        body = await request.json()
        pattern = str(body.get("pattern") or "").strip().lower()
        note = str(body.get("note") or "").strip()
        if not pattern:
            return web.json_response({"ok": False, "error": "دامنه نمی‌تواند خالی باشد."}, status=400)
        await db.add_sensitive(pattern, note)
        return web.json_response({"ok": True})

    @_require_auth
    async def api_sensitive_del(request: web.Request) -> web.Response:
        try:
            rid = int(request.match_info["id"])
        except ValueError:
            return web.json_response({"ok": False, "error": "invalid_id"}, status=400)
        await db.remove_sensitive(rid)
        return web.json_response({"ok": True})

    @_require_auth
    async def api_settings_get(request: web.Request) -> web.Response:
        detected = [
            {"panel_type": d.panel_type, "title": d.title, "url": d.url, "access_log": d.access_log}
            for d in detect_panels()
        ]
        return web.json_response(
            {
                "ok": True,
                "settings": {
                    "username": cfg.username,
                    "panel_type": cfg.panel_type,
                    "panel_url": cfg.panel_url,
                    "panel_user": cfg.panel_user,
                    "access_log_path": cfg.access_log_path,
                    "tg_bot_token_set": bool(cfg.tg_bot_token),
                    "tg_chat_id": cfg.tg_chat_id,
                    "retention_days": cfg.retention_days,
                    "online_window_seconds": cfg.online_window_seconds,
                    "ssl_enabled": cfg.ssl_enabled,
                    "ssl_domain": cfg.ssl_domain,
                },
                "detected_panels": detected,
            }
        )

    @_require_auth
    async def api_settings_save(request: web.Request) -> web.Response:
        body = await request.json()
        if "panel_type" in body:
            cfg.panel_type = str(body["panel_type"] or "auto").strip()
        if "panel_url" in body:
            cfg.panel_url = str(body["panel_url"] or "").strip()
        if "panel_user" in body:
            cfg.panel_user = str(body["panel_user"] or "").strip()
        if body.get("panel_pass"):
            cfg.panel_pass = str(body["panel_pass"])
        if body.get("panel_token"):
            cfg.panel_token = str(body["panel_token"]).strip()
        if "access_log_path" in body:
            cfg.access_log_path = str(body["access_log_path"] or "").strip()
        if body.get("tg_bot_token"):
            cfg.tg_bot_token = str(body["tg_bot_token"]).strip()
        if "tg_chat_id" in body:
            cfg.tg_chat_id = str(body["tg_chat_id"] or "").strip()
        if body.get("new_username"):
            cfg.username = str(body["new_username"]).strip()
        if body.get("new_password"):
            cfg.password_hash = hash_password(str(body["new_password"]))
        cfg.save()

        # Trigger immediate panel sync
        ptype, users, ok = await PanelSyncClient(cfg).fetch_users()
        collector.panel_connected = ok
        if ptype:
            collector.panel_type_active = ptype
        if users:
            await db.upsert_panel_users(users, collector.panel_type_active)
        return web.json_response({"ok": True, "panel_connected": ok, "synced_users": len(users)})

    @_require_auth
    async def api_auto_connect(request: web.Request) -> web.Response:
        patched = ensure_xray_access_logging(restart_services=True)
        detected = detect_panels()
        if detected:
            d = detected[0]
            cfg.panel_type = d.panel_type
            if d.url:
                cfg.panel_url = d.url
            if d.access_log:
                cfg.access_log_path = d.access_log
            cfg.save()
        ptype, users, ok = await PanelSyncClient(cfg).fetch_users()
        collector.panel_connected = ok
        if ptype:
            collector.panel_type_active = ptype
        if users:
            await db.upsert_panel_users(users, collector.panel_type_active)
        return web.json_response(
            {
                "ok": True,
                "detected": len(detected),
                "patched_configs": patched,
                "panel_type": collector.panel_type_active,
                "panel_connected": ok,
                "synced_users": len(users),
            }
        )

    app.router.add_get("/", index)
    app.router.add_get("/api/health", api_health)
    app.router.add_get("/api/me", api_me)
    app.router.add_post("/api/login", api_login)
    app.router.add_post("/api/logout", api_logout)
    app.router.add_get("/api/overview", api_overview)
    app.router.add_get("/api/users", api_users)
    app.router.add_get("/api/users/{username}", api_user_detail)
    app.router.add_get("/api/visits", api_visits)
    app.router.add_get("/api/sensitive", api_sensitive_list)
    app.router.add_post("/api/sensitive", api_sensitive_add)
    app.router.add_delete("/api/sensitive/{id}", api_sensitive_del)
    app.router.add_get("/api/settings", api_settings_get)
    app.router.add_post("/api/settings", api_settings_save)
    app.router.add_post("/api/auto-connect", api_auto_connect)
    return app


async def serve_forever(cfg: ScannerConfig) -> None:
    db = ScannerDB(cfg.db_path)
    await db.open()
    collector = TrafficCollector(cfg, db)
    tasks = await collector.start()
    app = create_web_app(cfg, db, collector)
    runner = web.AppRunner(app)
    await runner.setup()

    ssl_ctx = None
    if cfg.ssl_enabled and cfg.ssl_cert and cfg.ssl_key and Path(cfg.ssl_cert).is_file() and Path(cfg.ssl_key).is_file():
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(cfg.ssl_cert, cfg.ssl_key)

    site = web.TCPSite(runner, cfg.host, cfg.port, ssl_context=ssl_ctx)
    await site.start()
    logger.info("v2-scaner listening on %s://%s:%d", "https" if ssl_ctx else "http", cfg.host, cfg.port)

    try:
        await asyncio.Event().wait()
    finally:
        await collector.stop()
        for t in tasks:
            t.cancel()
            with contextlib.suppress(Exception):
                await t
        await runner.cleanup()
        await db.close()
