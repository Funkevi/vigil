"""Shared HTTP client with retries and size-limited downloads."""
from __future__ import annotations

import asyncio
import hashlib

import httpx

from ..config import USER_AGENT, settings


class RegistryError(Exception):
    pass


class NotFound(RegistryError):
    pass


_client: httpx.AsyncClient | None = None


def client() -> httpx.AsyncClient:
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            timeout=httpx.Timeout(settings.http_timeout, connect=10.0),
            follow_redirects=True,
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
        )
    return _client


async def close() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


async def request(method: str, url: str, *, retries: int = 3, **kw) -> httpx.Response:
    if settings.offline:
        raise RegistryError("Offline mode: network access disabled")
    last: Exception | None = None
    for attempt in range(retries):
        try:
            r = await client().request(method, url, **kw)
            if r.status_code == 404:
                raise NotFound(url)
            if r.status_code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                await asyncio.sleep(0.6 * (attempt + 1) * (3 if r.status_code == 429 else 1))
                continue
            return r
        except (httpx.TransportError, httpx.TimeoutException) as e:
            last = e
            await asyncio.sleep(0.5 * (attempt + 1))
    raise RegistryError(f"Request failed: {url}: {last}")


async def get_json(url: str, **kw) -> dict:
    r = await request("GET", url, **kw)
    if r.status_code >= 400:
        raise RegistryError(f"HTTP {r.status_code} for {url}")
    return r.json()


async def download(url: str, max_bytes: int | None = None) -> bytes:
    """Stream a download, refusing anything larger than the configured limit."""
    if settings.offline:
        raise RegistryError("Offline mode: network access disabled")
    max_bytes = max_bytes or settings.max_artifact_mb * 1024 * 1024
    buf = bytearray()
    async with client().stream("GET", url) as r:
        if r.status_code == 404:
            raise NotFound(url)
        if r.status_code >= 400:
            raise RegistryError(f"HTTP {r.status_code} downloading {url}")
        declared = int(r.headers.get("content-length") or 0)
        if declared and declared > max_bytes:
            raise RegistryError(f"Artifact is {declared // 1048576} MB, over the {max_bytes // 1048576} MB limit")
        async for chunk in r.aiter_bytes():
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise RegistryError(f"Artifact exceeds the {max_bytes // 1048576} MB limit")
    return bytes(buf)


def digests(data: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
    }
