"""Tiny HTTP client with a content-addressed response cache.

Every network answer Rollguard uses (OSV, EPSS, KEV, PyPI, npm, Docker Hub) goes
through `Fetcher`. In online mode responses are written to the cache. In
offline mode only the cache is read, and a miss raises `OfflineMiss`, so a
scan never silently reaches the network. The test fixtures are simply a
recorded cache directory.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

USER_AGENT = "rollguard/0.1 (+https://github.com/Saivignesh-1177/rollguard)"


class OfflineMiss(RuntimeError):
    pass


def cache_key(method: str, url: str, body: bytes | None = None) -> str:
    h = hashlib.sha256()
    h.update(method.upper().encode())
    h.update(b"\0" + url.encode())
    if body:
        h.update(b"\0" + body)
    return h.hexdigest()[:32]


class Fetcher:
    def __init__(self, cache_dir: str | os.PathLike | None, offline: bool = False, timeout: float = 30.0):
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.offline = offline
        self.timeout = timeout
        self.hits = 0
        self.misses = 0

    # -- cache helpers
    def _path(self, key: str) -> Path | None:
        if not self.cache_dir:
            return None
        return self.cache_dir / "http" / key[:2] / f"{key}.json"

    def cached(self, key: str) -> tuple[bool, object]:
        p = self._path(key)
        if p and p.exists():
            self.hits += 1
            return True, json.loads(p.read_text(encoding="utf-8"))["body"]
        return False, None

    def store(self, key: str, label: str, body) -> None:
        p = self._path(key)
        if not p:
            return
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"request": label, "body": body}, sort_keys=True, indent=1), encoding="utf-8")

    # -- public
    def json(self, url: str, payload: dict | None = None, shape=None):
        """GET (or POST when payload is given) JSON. `shape` trims the body before it is cached."""
        body = json.dumps(payload, sort_keys=True).encode() if payload is not None else None
        method = "POST" if body is not None else "GET"
        key = cache_key(method, url, body)
        found, hit = self.cached(key)
        if found:
            return hit
        if self.offline:
            raise OfflineMiss(f"offline and not cached: {method} {url}")
        self.misses += 1
        req = urllib.request.Request(url, data=body, method=method, headers={
            "User-Agent": USER_AGENT, "Accept": "application/json",
            **({"Content-Type": "application/json"} if body else {}),
        })
        data = self._get_with_retry(req)
        if shape is not None and data is not None:
            data = shape(data)
        self.store(key, f"{method} {url}" + (f" {body.decode()}" if body else ""), data)
        return data

    def _get_with_retry(self, req, attempts: int = 4):
        """404 means "no data" and is cached as null. 429, 5xx and network errors are retried."""
        for i in range(attempts):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (https only, fixed hosts)
                    return json.loads(r.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                if e.code != 429 and e.code < 500 or i == attempts - 1:
                    raise
            except (urllib.error.URLError, TimeoutError):
                if i == attempts - 1:
                    raise
            time.sleep(1.5 * 2 ** i)
        return None

    def download(self, url: str, dest: Path) -> Path:
        if self.offline:
            raise OfflineMiss(f"offline, cannot download {url}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=300) as r, open(tmp, "wb") as f:  # noqa: S310
            while chunk := r.read(1 << 20):
                f.write(chunk)
        tmp.replace(dest)
        return dest

    def memo(self, label: str, producer):
        """Cache an arbitrary JSON-able value (used for docker image inventories)."""
        key = cache_key("MEMO", label)
        found, hit = self.cached(key)
        if found:
            return hit
        if self.offline:
            raise OfflineMiss(f"offline and not cached: {label}")
        value = producer()
        self.store(key, label, value)
        return value
