"""Async client for the local UniFi OS / UniFi Network API."""

from __future__ import annotations

import asyncio
import json
import logging
from http import HTTPStatus
from http.cookies import SimpleCookie
from typing import Any

import aiohttp

from .const import (
    AUTH_API_KEY,
    AUTH_LOCAL_USER,
    DASHBOARD_HISTORY_SECONDS,
    PATH_DASHBOARD,
    PATH_DEVICES,
    PATH_HEALTH,
    PATH_LOAD_BALANCING,
    PATH_LOGIN,
    PATH_NETWORKCONF,
    REQUEST_TIMEOUT,
)
from .normalizer import find_gateway

_LOGGER = logging.getLogger(__name__)


class UnifiWanSlaError(Exception):
    """Base error."""


class UnifiWanSlaConnectionError(UnifiWanSlaError):
    """Gateway unreachable or returned an unexpected response."""


class UnifiWanSlaAuthError(UnifiWanSlaError):
    """Invalid credentials / API key, or access denied."""


class UnifiWanSlaSiteError(UnifiWanSlaError):
    """The configured site does not exist."""


class UnifiWanSlaNotFoundError(UnifiWanSlaError):
    """The endpoint does not exist on this UniFi Network version."""


class UnifiWanSlaNoGatewayError(UnifiWanSlaError):
    """No UniFi gateway found in the site."""


def normalize_host(host: str) -> str:
    """Return ``https://host[:port]`` without trailing slash."""
    host = host.strip().rstrip("/")
    if not host.startswith(("http://", "https://")):
        host = f"https://{host}"
    return host


class UnifiWanSlaApi:
    """Minimal UniFi OS client supporting local user sessions and API keys."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        host: str,
        site: str,
        auth_type: str,
        *,
        username: str | None = None,
        password: str | None = None,
        api_key: str | None = None,
        timeout: float = REQUEST_TIMEOUT,
    ) -> None:
        """Initialize the client. ``session`` must already handle SSL verification."""
        self._session = session
        self._base = normalize_host(host)
        self._site = site
        self._auth_type = auth_type
        self._username = username
        self._password = password
        self._api_key = api_key
        self._timeout = timeout
        self._token: str | None = None
        self._csrf: str | None = None
        self._login_lock = asyncio.Lock()

    @property
    def base_url(self) -> str:
        """Return the gateway base URL."""
        return self._base

    # ------------------------------------------------------------------ auth

    async def login(self) -> None:
        """Log in with a local UniFi OS user and store the session token + CSRF."""
        if self._auth_type != AUTH_LOCAL_USER:
            return
        async with self._login_lock:
            payload = {
                "username": self._username,
                "password": self._password,
                "remember": True,
                "rememberMe": True,
            }
            try:
                async with asyncio.timeout(self._timeout):
                    async with self._session.post(
                        f"{self._base}{PATH_LOGIN}",
                        json=payload,
                        headers={"Accept": "application/json"},
                        allow_redirects=False,
                    ) as resp:
                        status = resp.status
                        headers = resp.headers
                        token = self._extract_token(resp)
                        await resp.read()
            except (aiohttp.ClientError, TimeoutError) as err:
                raise UnifiWanSlaConnectionError(f"Login request failed: {err}") from err

            if status in (HTTPStatus.BAD_REQUEST, HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN):
                raise UnifiWanSlaAuthError("Invalid username or password")
            if status == HTTPStatus.TOO_MANY_REQUESTS:
                raise UnifiWanSlaConnectionError("Login rate limited by UniFi OS, retry later")
            if status != HTTPStatus.OK:
                raise UnifiWanSlaConnectionError(f"Unexpected login response HTTP {status}")
            if not token:
                raise UnifiWanSlaConnectionError(
                    "Login succeeded but no TOKEN cookie was returned (is this a UniFi OS gateway?)"
                )
            self._token = token
            self._csrf = headers.get("X-Updated-CSRF-Token") or headers.get("X-CSRF-Token")
            _LOGGER.debug("Logged in to %s (csrf=%s)", self._base, bool(self._csrf))

    @staticmethod
    def _extract_token(resp: aiohttp.ClientResponse) -> str | None:
        # Read the cookie directly: aiohttp's cookie jar ignores cookies from IP hosts.
        morsel = resp.cookies.get("TOKEN")
        if morsel is not None and morsel.value:
            return morsel.value
        for header in resp.headers.getall("Set-Cookie", []):
            cookie = SimpleCookie()
            cookie.load(header)
            if "TOKEN" in cookie and cookie["TOKEN"].value:
                return cookie["TOKEN"].value
        return None

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._auth_type == AUTH_API_KEY:
            headers["X-API-KEY"] = self._api_key or ""
        else:
            if self._token:
                headers["Cookie"] = f"TOKEN={self._token}"
            if self._csrf:
                headers["X-CSRF-Token"] = self._csrf
        return headers

    # ------------------------------------------------------------------ requests

    async def _get(self, path: str, params: dict[str, Any] | None = None, *, retry: bool = True) -> Any:
        if self._auth_type == AUTH_LOCAL_USER and not self._token:
            await self.login()

        url = f"{self._base}{path.format(site=self._site)}"
        try:
            async with asyncio.timeout(self._timeout):
                async with self._session.get(
                    url, headers=self._headers(), params=params, allow_redirects=False
                ) as resp:
                    status = resp.status
                    if new_csrf := resp.headers.get("X-Updated-CSRF-Token"):
                        self._csrf = new_csrf
                    text = await resp.text()
        except (aiohttp.ClientError, TimeoutError) as err:
            raise UnifiWanSlaConnectionError(f"GET {path} failed: {err}") from err

        if status in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN) or (
            status == HTTPStatus.FOUND and self._auth_type == AUTH_LOCAL_USER
        ):
            if self._auth_type == AUTH_LOCAL_USER and retry:
                _LOGGER.debug("Session expired (HTTP %s) on %s, re-authenticating", status, path)
                self._token = None
                await self.login()
                return await self._get(path, params, retry=False)
            raise UnifiWanSlaAuthError(f"Access denied (HTTP {status}) for {path}")
        if status == HTTPStatus.NOT_FOUND:
            raise UnifiWanSlaNotFoundError(f"{path} not available (HTTP 404)")
        if status == HTTPStatus.BAD_REQUEST and "NoSiteContext" in text:
            raise UnifiWanSlaSiteError(f"Site '{self._site}' not found")
        if status >= HTTPStatus.BAD_REQUEST:
            raise UnifiWanSlaConnectionError(f"GET {path} returned HTTP {status}: {text[:200]}")

        try:
            data = json.loads(text) if text else None
        except ValueError as err:
            raise UnifiWanSlaConnectionError(f"GET {path} returned non-JSON content") from err

        if isinstance(data, dict) and isinstance(data.get("meta"), dict):
            meta = data["meta"]
            if meta.get("rc") == "error":
                msg = str(meta.get("msg", ""))
                if "NoSiteContext" in msg:
                    raise UnifiWanSlaSiteError(f"Site '{self._site}' not found")
                if "LoginRequired" in msg:
                    raise UnifiWanSlaAuthError(msg)
                raise UnifiWanSlaConnectionError(f"GET {path} error: {msg}")
        return data

    # ------------------------------------------------------------------ endpoints

    async def get_devices(self) -> Any:
        """Return ``stat/device`` (required)."""
        return await self._get(PATH_DEVICES)

    async def get_health(self) -> Any:
        """Return ``stat/health``."""
        return await self._get(PATH_HEALTH)

    async def get_network_conf(self) -> Any:
        """Return ``rest/networkconf`` (WAN names + ISP capacity)."""
        return await self._get(PATH_NETWORKCONF)

    async def get_load_balancing(self) -> Any:
        """Return v2 ``wan/load-balancing``."""
        return await self._get(PATH_LOAD_BALANCING)

    async def get_aggregated_dashboard(self) -> Any:
        """Return v2 ``aggregated-dashboard`` for the last 24 hours."""
        return await self._get(PATH_DASHBOARD, {"historySeconds": DASHBOARD_HISTORY_SECONDS})

    async def validate(self) -> str:
        """Validate credentials + site and return the gateway name."""
        devices = await self.get_devices()
        gateway = find_gateway(devices)
        if gateway is None:
            raise UnifiWanSlaNoGatewayError("No UniFi gateway found in this site")
        return str(gateway.get("name") or gateway.get("model") or "UniFi Gateway")
