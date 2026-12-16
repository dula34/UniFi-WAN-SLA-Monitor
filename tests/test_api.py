"""Tests for the UniFi OS API client against a fake gateway."""

from __future__ import annotations

import pytest
from aiohttp import ClientSession, web
from aiohttp.test_utils import TestServer

from custom_components.unifi_wan_sla.api import (
    UnifiWanSlaApi,
    UnifiWanSlaAuthError,
    UnifiWanSlaSiteError,
)
from custom_components.unifi_wan_sla.const import AUTH_API_KEY, AUTH_LOCAL_USER


def _app(state: dict) -> web.Application:
    async def login(request: web.Request) -> web.Response:
        body = await request.json()
        if body.get("password") != "secret":
            return web.json_response({}, status=401)
        state["logins"] += 1
        resp = web.json_response({"username": "ha"})
        resp.set_cookie("TOKEN", f"tok{state['logins']}")
        resp.headers["X-CSRF-Token"] = "csrf1"
        return resp

    async def devices(request: web.Request) -> web.Response:
        if request.match_info["site"] != "default":
            return web.json_response({"meta": {"rc": "error", "msg": "api.err.NoSiteContext"}}, status=400)
        key_ok = request.headers.get("X-API-KEY") == "key"
        token = request.cookies.get("TOKEN")
        if not key_ok and token != state["valid_token"]:
            return web.json_response({}, status=401)
        return web.json_response({"meta": {"rc": "ok"}, "data": [{"type": "udm", "name": "GW", "wan1": {}}]})

    app = web.Application()
    app.router.add_post("/api/auth/login", login)
    app.router.add_get("/proxy/network/api/s/{site}/stat/device", devices)
    return app


@pytest.fixture
async def server(socket_enabled):
    state = {"logins": 0, "valid_token": "tok1"}
    srv = TestServer(_app(state), host="127.0.0.1")
    await srv.start_server()
    yield srv, state
    await srv.close()


async def test_local_user_login_and_reauth(server) -> None:
    srv, state = server
    async with ClientSession() as session:
        api = UnifiWanSlaApi(
            session, f"http://127.0.0.1:{srv.port}", "default", AUTH_LOCAL_USER, username="ha", password="secret"
        )
        assert await api.validate() == "GW"
        assert state["logins"] == 1
        # session expires -> client re-logs in transparently (cookie from an IP host)
        state["valid_token"] = "tok2"
        assert await api.validate() == "GW"
        assert state["logins"] == 2


async def test_bad_password_and_site(server) -> None:
    srv, _ = server
    async with ClientSession() as session:
        bad = UnifiWanSlaApi(
            session, f"http://127.0.0.1:{srv.port}", "default", AUTH_LOCAL_USER, username="ha", password="nope"
        )
        with pytest.raises(UnifiWanSlaAuthError):
            await bad.validate()
        site = UnifiWanSlaApi(session, f"http://127.0.0.1:{srv.port}", "other", AUTH_API_KEY, api_key="key")
        with pytest.raises(UnifiWanSlaSiteError):
            await site.validate()
        good = UnifiWanSlaApi(session, f"http://127.0.0.1:{srv.port}", "default", AUTH_API_KEY, api_key="key")
        assert await good.validate() == "GW"
