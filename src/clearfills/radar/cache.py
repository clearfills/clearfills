"""Polite HTTP + on-disk cache for the Opportunity Radar.

Defaults to /tmp/radar-cache (override with RADAR_CACHE env var) so large caches
never bloat the git repo or fill /workspace.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SEC_UA = os.environ.get("CLEARFILLS_SEC_UA", "ClearFillsResearch/1.0 (research@clearfills.com)")
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36"

MIN_INTERVAL: dict[str, float] = {
    "data.sec.gov": 0.15,
    "www.sec.gov": 0.15,
    "efts.sec.gov": 0.20,
    "clinicaltrials.gov": 0.20,
    "api.fda.gov": 0.25,
    "www.fda.gov": 0.50,
    "www.nasdaqtrader.com": 0.50,
    "api.nasdaq.com": 1.00,
    "api.x.ai": 0.20,
}
_last_req: dict[str, float] = {}


def cache_root() -> Path:
    root = Path(os.environ.get("RADAR_CACHE", "/tmp/radar-cache"))
    root.mkdir(parents=True, exist_ok=True)
    return root


def _wait(host: str) -> None:
    gap = MIN_INTERVAL.get(host, 0.25)
    now = time.monotonic()
    dt = now - _last_req.get(host, 0.0)
    if dt < gap:
        time.sleep(gap - dt)
    _last_req[host] = time.monotonic()


def _cache_file(ns: str, key: str) -> Path:
    h = hashlib.sha256(key.encode("utf-8")).hexdigest()
    p = cache_root() / ns / h[:2] / f"{h}.gz"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def fetch_text(
    url: str,
    *,
    ns: str = "http",
    cache_key: str | None = None,
    ttl_days: int = 1,
    ua: str = SEC_UA,
    extra_headers: dict[str, str] | None = None,
    timeout: int = 20,
    retries: int = 2,
) -> str:
    """Polite cached GET returning UTF-8 text. Returns empty string on permanent failure."""
    bucket = date.today().isoformat() if ttl_days <= 1 else f"{date.today().toordinal() // ttl_days}"
    key = cache_key or f"{url}#{bucket}"
    cp = _cache_file(ns, key)
    if cp.exists():
        return gzip.decompress(cp.read_bytes()).decode("utf-8", errors="replace")

    host = urlparse(url).netloc
    headers = {"User-Agent": ua, "Accept": "*/*"}
    if extra_headers:
        headers.update(extra_headers)

    for attempt in range(retries + 1):
        _wait(host)
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
            tmp = cp.with_suffix(".tmp")
            tmp.write_bytes(gzip.compress(raw))
            tmp.replace(cp)
            return raw.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(1.5 * (2 ** attempt))
                continue
            return ""
        except Exception:
            if attempt < retries:
                time.sleep(1.0 * (2 ** attempt))
                continue
            return ""
    return ""


def fetch_json(
    url: str,
    *,
    ns: str = "json",
    cache_key: str | None = None,
    ttl_days: int = 1,
    ua: str = SEC_UA,
    extra_headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> Any:
    text = fetch_text(
        url,
        ns=ns,
        cache_key=cache_key,
        ttl_days=ttl_days,
        ua=ua,
        extra_headers=extra_headers,
        timeout=timeout,
    )
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {}
