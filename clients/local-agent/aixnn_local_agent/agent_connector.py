"""AIXNN's provider-neutral local agent connector client."""

from __future__ import annotations

from collections.abc import Mapping
import math
from urllib.parse import urlparse

import requests


class AgentConnectorError(Exception):
    """Base class for local agent connector errors."""


class AgentConnectorHTTPError(AgentConnectorError):
    """The connector returned a non-success HTTP status."""

    def __init__(self, method: str, path: str, status_code: int):
        self.method = method
        self.path = path
        self.status_code = status_code
        super().__init__(f"Agent connector HTTP error: {method} {path} returned {status_code}")


class AgentConnectorTransportError(AgentConnectorError):
    """The request could not be completed."""


class AgentConnectorProtocolError(AgentConnectorError):
    """The connector returned malformed or non-JSON data."""


class AgentConnectorClient:
    """In-memory client for AIXNN's provider-neutral local agent surface.

    The token is held only by the requests session headers. It is deliberately
    not included in ``repr`` or client-generated exception messages.
    """

    _prefix = "/agent/v1"

    def __init__(self, base_url: str, token: str, *, timeout: float = 15.0,
                 session: requests.Session | None = None):
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("base_url must be a non-empty URL")
        base_url = base_url.strip()
        parsed = urlparse(base_url)
        if (parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.query or
                parsed.fragment or parsed.username is not None or parsed.password is not None):
            raise ValueError("base_url must be an HTTP(S) URL without credentials, query, or fragment")
        if not isinstance(token, str) or not token:
            raise ValueError("token must be a non-empty string")
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or
                not math.isfinite(timeout) or timeout <= 0):
            raise ValueError("timeout must be a finite positive number")

        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._session = session if session is not None else requests.Session()
        self._session.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/json"})

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base_url={self._base_url!r}, timeout={self._timeout!r})"

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "AgentConnectorClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def health(self) -> dict | list:
        return self._request("GET", "/health")

    def connection(self) -> dict | list:
        return self._request("GET", "/connection")

    def descriptor(self) -> dict | list:
        # Expose connector capabilities and exec approval state from /agent/v1/descriptor.
        return self._request("GET", "/descriptor")

    def roots(self) -> dict | list:
        return self._request("GET", "/roots")

    def search(self, name: str, *, root: str | None = None, limit: int | None = None) -> dict | list:
        payload: dict[str, object] = {"name": self._string(name, "name")}
        if root is not None:
            payload["root"] = self._string(root, "root")
        if limit is not None:
            if type(limit) is not int or limit <= 0:
                raise ValueError("limit must be a positive integer")
            payload["limit"] = limit
        return self._request("POST", "/search", json=payload)

    def list(self, root: str, path: str = "") -> dict | list:
        return self._request("GET", "/list", params={
            "root": self._string(root, "root"), "path": self._string(path, "path") if path else "",
        })

    def read(self, root: str, path: str, *, offset: int | None = None,
             limit: int | None = None, raw: bool = False) -> dict | list:
        params: dict[str, str | int] = {
            "root": self._string(root, "root"), "path": self._string(path, "path"),
        }
        if offset is not None:
            if type(offset) is not int or offset < 0:
                raise ValueError("offset must be a non-negative integer")
            params["offset"] = offset
        if limit is not None:
            if type(limit) is not int or limit <= 0:
                raise ValueError("limit must be a positive integer")
            params["limit"] = limit
        if raw:
            params["raw"] = "1"
        return self._request("GET", "/read", params=params)

    def write(self, root: str, path: str, content: str | bytes, *, encoding: str = "text") -> dict | list:
        if isinstance(content, bytes):
            content = content.decode("utf-8")
        if not isinstance(content, str):
            raise TypeError("content must be text or UTF-8 bytes")
        if encoding not in {"text", "base64"}:
            raise ValueError("encoding must be text or base64")
        return self._request("POST", "/write", json={
            "root": self._string(root, "root"), "path": self._string(path, "path"),
            "content": content, "encoding": encoding,
        })

    def mkdir(self, root: str, path: str) -> dict | list:
        return self._request("POST", "/mkdir", json={
            "root": self._string(root, "root"), "path": self._string(path, "path"),
        })

    def exec(self, root: str, command: str, *, cwd: str | None = None,
             wait_ms: int | None = None) -> dict | list:
        payload: dict[str, object] = {"root": self._string(root, "root"),
                                     "command": self._string(command, "command")}
        if cwd is not None:
            payload["cwd"] = self._string(cwd, "cwd")
        if wait_ms is not None:
            if type(wait_ms) is not int or wait_ms < 0:
                raise ValueError("wait_ms must be a non-negative integer")
            payload["wait_ms"] = wait_ms
        return self._request("POST", "/exec", json=payload)

    @staticmethod
    def _string(value: str, name: str) -> str:
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a non-empty string")
        return value

    def _request(self, method: str, suffix: str, *, params: Mapping[str, str | int] | None = None,
                 json: Mapping[str, object] | None = None) -> dict | list:
        path = self._prefix + suffix
        try:
            response = self._session.request(method, self._base_url + path, params=params,
                                              json=json, timeout=self._timeout)
        except requests.RequestException:
            raise AgentConnectorTransportError(f"Agent connector request failed: {method} {path}") from None
        if not 200 <= response.status_code < 300:
            raise AgentConnectorHTTPError(method, path, response.status_code)
        try:
            value = response.json()
        except (ValueError, requests.exceptions.JSONDecodeError):
            raise AgentConnectorProtocolError(f"Agent connector response was not valid JSON: {method} {path}") from None
        if not isinstance(value, (dict, list)):
            raise AgentConnectorProtocolError(f"Agent connector response JSON must be an object or array: {method} {path}")
        return value
