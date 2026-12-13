"""Minimal Okta Management API client: GET with pagination and rate-limit retries.

Uses only the standard library. The HTTP call is a swappable `transport`
function so tests can run against a fake Okta without a network.
"""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol


@dataclass
class Response:
    status: int
    headers: dict[str, str]  # lower-cased header names
    body: bytes


Transport = Callable[[str, dict[str, str]], Response]


class OktaError(Exception):
    """Raised when Okta returns an error the client can't recover from."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status  # the HTTP status, when Okta answered with one


class OktaForbidden(OktaError):
    """Okta returned 403: this admin or token isn't allowed to read the endpoint."""


class OktaFeatureUnavailable(OktaForbidden):
    """Okta says the org doesn't have the feature (errorCode E0000015), e.g. group
    owners without Identity Governance. Okta sends this as a 401 or a 403."""


FEATURE_UNAVAILABLE = "E0000015"


def _denied(resp: Response, url: str) -> OktaForbidden | None:
    """The exception for a response that refuses access, or None."""
    if resp.status not in (401, 403):
        return None
    try:
        code = json.loads(resp.body).get("errorCode")
    except (ValueError, AttributeError):
        code = None
    if code == FEATURE_UNAVAILABLE:
        return OktaFeatureUnavailable(_error_message(resp, url))
    return OktaForbidden(_error_message(resp, url)) if resp.status == 403 else None


class Auth(Protocol):
    def headers(self, url: str) -> dict[str, str]:
        """Auth headers for a GET of `url`."""
        ...

    def should_retry(self, resp: Response) -> bool:
        """True if `resp` is an auth challenge this object has just answered (e.g. a DPoP nonce)."""
        ...


class TokenAuth:
    """An SSWS API token."""

    def __init__(self, token: str) -> None:
        self._token = token

    def headers(self, url: str) -> dict[str, str]:
        return {"Authorization": f"SSWS {self._token}"}

    def should_retry(self, resp: Response) -> bool:
        return False


def urllib_transport(url: str, headers: dict[str, str]) -> Response:
    """Default transport: a plain GET with urllib."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as e:
        return Response(e.code, {k.lower(): v for k, v in e.headers.items()}, e.read())


def next_link(link_header: str | None) -> str | None:
    """Return the rel="next" URL from an Okta Link header, if any.

    Okta sends e.g.: <https://x.okta.com/api/v1/groups?after=abc>; rel="next"
    Several links can be comma-separated, or sent as repeated headers that
    urllib joins with ", ".
    """
    if not link_header:
        return None
    for part in link_header.split(","):
        url_part, _, rel_part = part.partition(";")
        if 'rel="next"' in rel_part.replace(" ", ""):
            return url_part.strip().strip("<>")
    return None


class OktaClient:
    def __init__(
        self,
        org_url: str,
        token: str | None = None,
        transport: Transport = urllib_transport,
        sleep: Callable[[float], None] = time.sleep,
        now: Callable[[], float] = time.time,
        max_retries: int = 5,
        auth: Auth | None = None,
    ) -> None:
        """Authenticate with an SSWS API `token`, or `auth`, which supplies
        headers per request (see oauth.PrivateKeyJWTAuth)."""
        if (token is None) == (auth is None):
            raise ValueError("Pass exactly one of token or auth")
        self.org_url = org_url.rstrip("/")
        self._auth: Auth = auth or TokenAuth(token)  # type: ignore[arg-type]
        self._headers = {
            "Accept": "application/json",
            "User-Agent": "okta-tf-import",
        }
        self._transport = transport
        self._sleep = sleep
        self._now = now
        self._max_retries = max_retries

    def _send(self, url: str) -> Response:
        resp = self._transport(url, {**self._headers, **self._auth.headers(url)})
        if self._auth.should_retry(resp):  # e.g. Okta asked for a new DPoP nonce
            resp = self._transport(url, {**self._headers, **self._auth.headers(url)})
        return resp

    def _get(self, url: str) -> Response:
        for attempt in range(self._max_retries + 1):
            try:
                resp = self._send(url)
            # Connection reset, TLS or read timeout, DNS hiccup, body cut off mid-read.
            except (OSError, http.client.HTTPException) as e:
                # GETs are safe to repeat.
                if attempt == self._max_retries:
                    raise OktaError(f"Could not reach {url}: {e}") from e
                self._sleep(2.0**attempt)
                continue
            if resp.status != 429:
                return resp
            if attempt == self._max_retries:
                break
            # Okta says when the rate-limit window resets (epoch seconds).
            reset = resp.headers.get("x-rate-limit-reset")
            wait = float(reset) - self._now() if reset else 2.0**attempt
            self._sleep(min(max(wait, 1.0), 60.0))
        raise OktaError(f"Rate limited too many times: {url}")

    def get_one(self, path: str, forbidden_ok: bool = True) -> dict | None:
        """GET a single object; None if Okta says it's missing (404) or, unless
        `forbidden_ok` is False, hidden from this admin (403)."""
        url = self.org_url + path
        resp = self._get(url)
        denied = _denied(resp, url)
        if denied is not None and not forbidden_ok:
            raise denied
        if denied is not None or resp.status == 404:
            return None
        if resp.status >= 400:
            raise OktaError(_error_message(resp, url), resp.status)
        return json.loads(resp.body)

    def get_all(self, path: str, params: dict[str, str] | None = None, key: str | None = None) -> list[dict]:
        """GET every page of a list endpoint and return all items.

        Most endpoints return a JSON list and page with a Link header. The IAM
        endpoints (/api/v1/iam/...) return an object with the list under `key`
        and the next page in `_links.next.href`.
        """
        url: str | None = self.org_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        items: list[dict] = []
        while url:
            resp = self._get(url)
            denied = _denied(resp, url)
            if denied is not None:
                raise denied
            if resp.status >= 400:
                raise OktaError(_error_message(resp, url), resp.status)
            page = json.loads(resp.body or b"[]")
            nxt = next_link(resp.headers.get("link"))
            if key is not None and isinstance(page, dict):
                nxt = nxt or page.get("_links", {}).get("next", {}).get("href")
                page = page.get(key, [])
            if not isinstance(page, list):
                raise OktaError(f"Expected a list from {url}, got {type(page).__name__}")
            items.extend(page)
            url = nxt
        return items

    def path_of(self, href: str) -> str:
        """The path of an absolute URL Okta returned in `_links`, for get_one/get_all."""
        return urllib.parse.urlsplit(href).path


def _error_message(resp: Response, url: str) -> str:
    try:
        body = json.loads(resp.body)
        summary = body.get("errorSummary") or body
    except (ValueError, AttributeError):
        summary = resp.body[:200].decode(errors="replace")
    return f"Okta returned {resp.status} for {url}: {summary}"
