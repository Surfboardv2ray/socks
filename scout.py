#!/usr/bin/env python3
"""scout.py — Iran SOCKS proxy scout for GitHub Actions (runs every 6 hours).

One cycle, four stages:

  1. GATHER   Fetch the free proxy lists (same 20 sources as the
              Proxy Scout Chrome extension) and parse every line.
  2. SEPARATE Keep only the proxies whose IP is in Iran, using the local
              database/dbip-country-lite.mmdb (databases/dbip-country-lite.mmdb).
              API fallback is OFF by default (USE_API_FALLBACK=False):
              an IP not found in the local database is skipped, never
              looked up online. Save the Iran list to latest/ir.txt
              ("IP:PORT - TYPE", one per line).
  3. CONVERT  Build the v2ray share-link list from the Iran SOCKS5
              proxies only — socks://IP:PORT#IR-IP, one per line —
              and save it to latest/ir2ray.txt. (HTTP proxies are left
              out: v2rayN says not to use http:// links.)
  4. TEST     Run every socks:// config from ir2ray.txt through Xray,
              using the same test logic as the Surfboardv2ray phoenix
              script.py:
                * 3 base connectivity endpoints (1 s timeout) -> working.txt
                * Gemini homepage, not geo-blocked              -> gpass.txt
                * Reddit homepage, not network-security blocked -> grpass.txt
                  (only configs that passed BOTH Gemini and Reddit)
                * Speedtest post-stage: one 100 KB download, pass if the
                  full payload arrives within 3.0 s; passing configs
                  ranked fastest-first with a
                  FLAG-CC-@Surfboardv2ray-NNN-SPEEDKB remark -> speedtest.txt

Outputs (all beside this script):

  latest/ir.txt, latest/ir2ray.txt, latest/working.txt,
  latest/gpass.txt, latest/grpass.txt, latest/speedtest.txt
      Always rewritten each run (empty when nothing passed), so a
      stale result never looks current.

  archive/<YYYY-MM-DD_HH-MM-SS>/ir2ray.txt
  archive/<YYYY-MM-DD_HH-MM-SS>/gpass.txt
  archive/<YYYY-MM-DD_HH-MM-SS>/grpass.txt
  archive/<YYYY-MM-DD_HH-MM-SS>/speedtest.txt
  archive/<YYYY-MM-DD_HH-MM-SS>/working.txt
      Timestamped snapshot of the same run — but ONLY for files that
      are non-empty. An empty result is never archived, so empty
      files cannot pile up. If every result is empty, no timestamped
      folder is created at all.

  logs/<stamp>_detailed_failures.txt, logs/<stamp>_gemini_reddit_checks.txt,
  logs/<stamp>_speedtest.txt
      Diagnostics, only written when they have content.

Setup (once, in the repository):

  * Commit the MaxMind-format country database as
        databases/dbip-country-lite.mmdb
    (the free db-ip country-lite database). Without it — and with
    API fallback off — the Iran separation cannot run and the script
    exits with a clear error instead of guessing.
  * GitHub Actions installs Xray itself (see .github/workflows/workflow.yml).
  * Run:  python3 scout.py --once

Environment overrides (same "true"/"false" style as script.py):

  USE_API_FALLBACK   default False — look IPs up online when the local
                     database has no answer (slow on large lists).
  ENABLE_SPEEDTEST   default True  — set "false" to skip the speedtest
                     stage (latest/speedtest.txt is then cleared).
"""

import argparse
import ipaddress
import json
import os
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from html import unescape
from pathlib import Path
from urllib.parse import unquote, urlparse

import requests

# ---------------------------------------------------------------- config
# The 20 free proxy list sources (same as the Proxy Scout extension).
# `type` is the kind of proxy the file claims to hold: "mixed" means the
# file holds several kinds; "http"/"https" are plain HTTP proxies
# ("https" = HTTP proxies that support HTTPS via CONNECT, not TLS to the
# proxy); "socks4"/"socks5" as named.
SOURCES: list[tuple[str, str]] = [
    ("https://raw.githubusercontent.com/FusionProxies/free-proxy-list/main/proxies/all.txt", "mixed"),
    ("https://raw.githubusercontent.com/MADEVAL/free-proxy-list/main/mix.txt", "mixed"),
    ("https://raw.githubusercontent.com/MADEVAL/free-proxy-list/main/http.txt", "http"),
    ("https://raw.githubusercontent.com/MADEVAL/free-proxy-list/main/https.txt", "https"),
    ("https://raw.githubusercontent.com/MADEVAL/free-proxy-list/main/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/MADEVAL/free-proxy-list/main/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/Dahono-com/free-proxy-list/main/proxies/http.txt", "http"),
    ("https://raw.githubusercontent.com/Dahono-com/free-proxy-list/main/proxies/https.txt", "https"),
    ("https://raw.githubusercontent.com/Dahono-com/free-proxy-list/main/proxies/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/Dahono-com/free-proxy-list/main/proxies/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/all.txt", "mixed"),
    ("https://raw.githubusercontent.com/Moleway/Free-Proxy-List/main/all.txt", "mixed"),
    ("https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt", "mixed"),
    ("https://raw.githubusercontent.com/proxio-io/proxy-list/main/http.txt", "http"),
    ("https://raw.githubusercontent.com/proxio-io/proxy-list/main/https.txt", "https"),
    ("https://raw.githubusercontent.com/proxio-io/proxy-list/main/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/proxio-io/proxy-list/main/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/r00tee/Proxy-List/main/Https.txt", "https"),
    ("https://raw.githubusercontent.com/r00tee/Proxy-List/main/Socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/r00tee/Proxy-List/main/Socks5.txt", "socks5"),
]

FETCH_TIMEOUT = 25
FETCH_WORKERS = 10
HEADERS = {"User-Agent": "Mozilla/5.0"}

# Local country database (db-ip country-lite, MaxMind format), resolved
# relative to this script so the workflow's working directory doesn't matter.
DB_PATH = Path(__file__).resolve().parent / "databases" / "dbip-country-lite.mmdb"

TARGET_COUNTRY = "IR"
GEO_WORKERS = 20
API_DELAY = 0.25
# Free no-key IP geolocation services, tried in order, first 2-letter
# answer wins. Only used when USE_API_FALLBACK is on.
API_SERVICES = [
    ("ipwho.is", "https://ipwho.is/{ip}", "country_code"),
    ("ip-api.com", "http://ip-api.com/json/{ip}?fields=countryCode", "countryCode"),
    ("ipapi.co", "https://ipapi.co/{ip}/json/", "country_code"),
    ("ipinfo.io", "https://ipinfo.io/{ip}/json", "country"),
    ("freeipapi.com", "https://freeipapi.com/api/json/{ip}", "countryCode"),
    ("geolocation-db.com", "https://geolocation-db.com/json/{ip}", "country_code"),
    ("ipapi.is", "https://api.ipapi.is/?q={ip}", "country_code"),
]

ARCHIVE_DIR = Path("./archive")
LATEST_DIR = Path("./latest")
LOG_DIR = Path("./logs")

XRAY_BINARY = "xray"
TEST_ENDPOINTS = [
    "https://cp.cloudflare.com",
    "https://www.gstatic.com",
    "https://captive.apple.com",
]
TEST_TIMEOUT = 1
TEST_WORKERS = 200

# ---- Gemini and Reddit compatibility checks (same as script.py) ----
# Only run against configs that already passed all TEST_ENDPOINTS above.
GEMINI_TEST_URL = "https://gemini.google.com/"
GEMINI_TIMEOUT = 5
# The page tells us the country is blocked with this sentence.
# Apostrophes (curly vs straight) and case are normalized before comparing.
GEMINI_BLOCKED_MARKER = "Gemini isn't currently supported in your country. Stay tuned!"

REDDIT_TEST_URL = "https://www.reddit.com/"
# Separate connect/read limits: Reddit can respond more slowly than the simple
# connectivity endpoints. No automatic retry is used, to avoid amplifying blocks.
REDDIT_TIMEOUT = (5, 8)
REDDIT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
}
# Avoid producing a burst of Reddit requests while the main Xray tests use
# multiple workers. These limits affect only the Reddit check.
REDDIT_MAX_CONCURRENT = 3
REDDIT_MIN_INTERVAL_SECONDS = 0.5
REDDIT_BODY_PREVIEW_CHARS = 350
REDDIT_BLOCKED_MARKERS = (
    "you've been blocked by network security",
    "you have been blocked by network security",
    "blocked by network security",
    "if you think you've been blocked by mistake",
)


# ---- Optional speedtest stage (same as script.py) ----
# Master switch. Default ON. Overridable from the environment: set
# ENABLE_SPEEDTEST to "true"/"false" (case-insensitive); when set, the
# env var takes precedence over this constant, so the GitHub workflow
# can toggle it per run. When OFF, the speedtest does zero extra work:
# no trace request, no download probe, no speedtest output content,
# and latest/speedtest.txt is cleared.
def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


# API fallback for the Iran separation. Default OFF: an IP the local
# database cannot place is skipped, never looked up online.
# Overridable the same way: USE_API_FALLBACK=true.
USE_API_FALLBACK = _env_bool("USE_API_FALLBACK", False)

ENABLE_SPEEDTEST = _env_bool("ENABLE_SPEEDTEST", True)

# Single 100 KB probe, exactly as in script.py. PASS = the full
# payload arrives within the wall-clock budget. Raw KB/s is logged but is
# NOT a gate. No retry, no mirror fallback.
SPEEDTEST_URL = "https://speed.cloudflare.com/__down?bytes=100000"
SPEEDTEST_BYTES = 100_000
SPEEDTEST_DEADLINE = 3.0
SPEEDTEST_READ_TIMEOUT = 1.0
SPEEDTEST_CHUNK = 8192
# Post-stage speedtest runs its own Xray session per config, in parallel
# with this many workers.
SPEEDTEST_WORKERS = 20
# Country for the speedtest remark, fetched through the same proxy tunnel.
SPEEDTEST_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
SPEEDTEST_TRACE_TIMEOUT = 5

_REDDIT_SEMAPHORE = threading.BoundedSemaphore(REDDIT_MAX_CONCURRENT)
_REDDIT_RATE_LOCK = threading.Lock()
_REDDIT_LAST_REQUEST_START = 0.0

IS_TTY = sys.stdout.isatty()


# ---------------------------------------------------------------- helpers
def ensure_dirs() -> None:
    """mkdir -p for every folder the run needs (created each run)."""
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    LATEST_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)


def ts_now() -> str:
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def log(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")


def save_uri_list(path: Path, uris: list[str]) -> None:
    """Write one URI per line (empty list -> empty file, clearing stale data)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(uris) + ("\n" if uris else ""), encoding="utf-8")


def _append_line(path: Path, line: str) -> None:
    """Append one line, creating the file (and its parent folder) on first use.

    Files are never pre-created empty: a result file only comes into
    existence once its first passing config is recorded, which is what
    keeps empty results out of archive/.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())


def archive_if_non_empty(run_dir: Path, name: str, uris: list[str]) -> None:
    """Archive one result file — only when it actually has content."""
    if not uris:
        log(f"  archive: {name} is empty — not saved (no empty files).")
        return
    save_uri_list(run_dir / name, uris)
    log(f"  archive: {name} saved ({len(uris)} lines).")


# ---------------------------------------------------------------- gather
def _valid_ip(value: str) -> str | None:
    """Return the IP if it is a usable public address, else None."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_unspecified or ip.is_reserved):
        return None
    return str(ip)


def parse_proxy_line(line: str, list_type: str) -> tuple[str, int, str] | None:
    """Parse one source line into (ip, port, type).

    Accepts `ip:port` and `scheme://ip:port` (the scheme wins over the
    list type). Entries with `user:pass@` are skipped — there is no
    proxy-auth support.
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if "://" in line:
        try:
            parsed = urlparse(line)
        except Exception:
            return None
        if parsed.username or parsed.password:
            return None
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname
        port = parsed.port
        if not host or not port:
            return None
        ip = _valid_ip(host)
        if ip is None:
            return None
        if scheme in ("http", "https", "socks4", "socks5", "socks"):
            ptype = "socks5" if scheme == "socks" else scheme
        else:
            ptype = list_type
        if not 1 <= port <= 65535:
            return None
        return (ip, port, ptype)
    if "@" in line:  # user:pass@host:port — no auth support
        return None
    if ":" not in line:
        return None
    host, _, port_s = line.rpartition(":")
    try:
        port = int(port_s)
    except ValueError:
        return None
    if not 1 <= port <= 65535:
        return None
    ip = _valid_ip(host)
    if ip is None:
        return None
    return (ip, port, list_type)


def fetch_source(url: str) -> tuple[bool, str]:
    """Fetch one proxy list; return (ok, text-or-error)."""
    try:
        r = requests.get(url, headers=HEADERS, timeout=FETCH_TIMEOUT)
        r.raise_for_status()
        text = r.text.strip()
        if text:
            return True, text
        return False, "Empty response"
    except Exception as e:
        return False, str(e)


def fetch_all_proxies() -> list[tuple[str, int, str]]:
    """Fetch all sources in parallel; dedupe by IP:PORT.

    The same endpoint often appears under several type labels. One
    entry survives: the first concrete type in source order wins;
    "mixed" only if the endpoint never appears in a typed list.
    Different ports on one IP stay separate entries.
    """
    raw: list[tuple[str, int, str]] = []
    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
        futures = {ex.submit(fetch_source, url): (url, ptype)
                   for url, ptype in SOURCES}
        for fut in as_completed(futures):
            url, ptype = futures[fut]
            try:
                ok, content = fut.result()
            except Exception as e:
                log(f"  FAILED {url}: {e}")
                continue
            if not ok:
                log(f"  FAILED {url}: {content}")
                continue
            count = 0
            for line in content.splitlines():
                parsed = parse_proxy_line(line, ptype)
                if parsed:
                    raw.append(parsed)
                    count += 1
            log(f"  {count} proxies from {url}")
    log(f"Fetched {len(raw)} proxy entries from {len(SOURCES)} sources.")

    deduped: dict[tuple[str, int], tuple[str, int, str]] = {}
    for ip, port, ptype in raw:
        key = (ip, port)
        prev = deduped.get(key)
        if prev is None:
            deduped[key] = (ip, port, ptype)
        elif prev[2] == "mixed" and ptype != "mixed":
            deduped[key] = (ip, port, ptype)
    result = list(deduped.values())
    log(f"Unique endpoints: {len(result)}")
    return result


# ---------------------------------------------------------------- geo
class GeoLocator:
    """Country lookup: local MaxMind database first, free APIs only as fallback.

    With USE_API_FALLBACK off (the default), an IP missing from the local
    database has no answer and is skipped — never looked up online.
    """

    def __init__(self) -> None:
        self._reader = None
        self._cache: dict[str, str | None] = {}
        if DB_PATH.exists():
            try:
                import maxminddb
                self._reader = maxminddb.open_database(str(DB_PATH))
            except Exception as e:
                log(f"  WARNING: could not open {DB_PATH}: {e}")
        elif USE_API_FALLBACK:
            log(f"  WARNING: local database not found at {DB_PATH} — API-only mode.")
        else:
            log(f"  ERROR: local database not found at {DB_PATH}")
            log("         Commit databases/dbip-country-lite.mmdb to the repository,")
            log("         or set USE_API_FALLBACK=true to look IPs up online instead.")
            raise SystemExit(2)

    def _local(self, ip: str) -> str | None:
        if not self._reader:
            return None
        try:
            record = self._reader.get(ip)
        except Exception:
            return None
        if not isinstance(record, dict):
            return None
        country = record.get("country") or {}
        code = country.get("iso_code") if isinstance(country, dict) else None
        if isinstance(code, str) and len(code) == 2:
            return code.upper()
        return None

    def _api(self, ip: str) -> str | None:
        for name, template, field in API_SERVICES:
            try:
                r = requests.get(template.format(ip=ip), timeout=8,
                                 headers={"User-Agent": "curl/8.0"})
                if r.status_code != 200:
                    continue
                data = r.json()
                code = data.get(field) if isinstance(data, dict) else None
                if isinstance(code, str) and len(code) == 2:
                    return code.upper()
            except Exception:
                continue
            finally:
                time.sleep(API_DELAY)
        return None

    def country(self, ip: str) -> str | None:
        if ip in self._cache:
            return self._cache[ip]
        code = self._local(ip)
        if code is None and USE_API_FALLBACK:
            code = self._api(ip)
        self._cache[ip] = code
        return code

    def close(self) -> None:
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass


def filter_iran(proxies: list[tuple[str, int, str]]) -> list[tuple[str, int, str]]:
    """Keep only the proxies whose IP the database places in Iran."""
    geo = GeoLocator()
    unique_ips = sorted({ip for ip, _, _ in proxies})
    log(f"Geolocating {len(unique_ips)} unique IPs "
        f"(local DB{' + API fallback' if USE_API_FALLBACK else ', API fallback OFF'})...")
    results: dict[str, str | None] = {}
    with ThreadPoolExecutor(max_workers=GEO_WORKERS) as ex:
        futures = {ex.submit(geo.country, ip): ip for ip in unique_ips}
        for fut in as_completed(futures):
            results[futures[fut]] = fut.result()
    geo.close()
    iran = [p for p in proxies if results.get(p[0]) == TARGET_COUNTRY]
    log(f"Iran proxies: {len(iran)} of {len(proxies)}")
    return iran


# ---------------------------------------------------------------- socks parsing
def parse_socks(uri: str) -> dict | None:
    """Parse a socks:// or socks5:// share link.

    Accepts `socks://host:port#remark` and
    `socks://user:pass@host:port#remark`. Returns None for anything else.
    """
    uri = uri.strip()
    if not (uri.startswith("socks://") or uri.startswith("socks5://")):
        return None
    try:
        p = urlparse(uri)
        return {
            "protocol": "socks",
            "address": p.hostname or "",
            "port": p.port or 0,
            "username": unquote(p.username or ""),
            "password": unquote(p.password or ""),
            "remark": unquote(p.fragment or ""),
        }
    except Exception:
        return None


def parse_config(uri: str) -> dict | None:
    """Parse one v2ray share link. Only SOCKS5 is supported here.

    Xray's socks outbound is SOCKS5, so socks4:// links are rejected
    (they can never be tested this way) and everything that is not a
    socks:// or socks5:// link is rejected too.
    """
    uri = uri.strip()
    try:
        if uri.startswith("socks://") or uri.startswith("socks5://"):
            return parse_socks(uri)
    except Exception:
        return None
    return None


def fingerprint(p: dict) -> tuple:
    return (
        p.get("protocol"),
        (p.get("address") or "").lower(),
        p.get("port"),
        p.get("username") or "",
        p.get("password") or "",
    )


# ---------------------------------------------------------------- xray test
def build_outbound(p: dict) -> dict | None:
    """Build the Xray outbound for a SOCKS5 proxy (no auth when none given)."""
    if p.get("protocol") != "socks":
        return None
    if not p.get("address") or not p.get("port"):
        return None
    try:
        port = int(p["port"])
    except (TypeError, ValueError):
        return None
    server: dict = {"address": p["address"], "port": port}
    user = p.get("username") or ""
    password = p.get("password") or ""
    if user or password:
        server["users"] = [{"user": user, "pass": password}]
    return {
        "protocol": "socks",
        "settings": {"servers": [server]},
    }


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port: int, timeout: float = 5.0) -> bool:
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                return True
        except OSError:
            time.sleep(0.1)
    return False


# ---------------------------------------------------------------- gemini check
def _normalize_for_match(s: str) -> str:
    """Lowercase + unify apostrophes so we match the marker regardless of typography."""
    return (
        s.replace("\u2018", "'")      # left single quote
         .replace("\u2019", "'")      # right single quote
         .replace("\u02BC", "'")      # modifier letter apostrophe
         .lower()
    )


def is_gemini_blocked(body: str) -> bool:
    """True when the page tells us this IP's country can't use Gemini."""
    return _normalize_for_match(GEMINI_BLOCKED_MARKER) in _normalize_for_match(body)


def find_reddit_block_marker(body: str) -> str | None:
    """Return the known Reddit security-block phrase found in a response."""
    normalized = _normalize_for_match(unescape(body or ""))
    for marker in REDDIT_BLOCKED_MARKERS:
        normalized_marker = _normalize_for_match(marker)
        if normalized_marker in normalized:
            return marker
    return None


def is_reddit_blocked(body: str) -> bool:
    """True only for a response containing a recognized Reddit block marker."""
    return find_reddit_block_marker(body) is not None


def _reddit_rate_limit() -> None:
    """Space request starts globally across worker threads."""
    global _REDDIT_LAST_REQUEST_START
    with _REDDIT_RATE_LOCK:
        now = time.monotonic()
        delay = REDDIT_MIN_INTERVAL_SECONDS - (now - _REDDIT_LAST_REQUEST_START)
        if delay > 0:
            time.sleep(delay)
        _REDDIT_LAST_REQUEST_START = time.monotonic()


def _response_excerpt(body: str, marker: str | None = None) -> str:
    """Return a short, single-line diagnostic excerpt without dumping HTML."""
    text = re.sub(r"\s+", " ", unescape(body or "")).strip()
    if not text:
        return "<empty response body>"
    if marker:
        lower_text = _normalize_for_match(text)
        lower_marker = _normalize_for_match(marker)
        pos = lower_text.find(lower_marker)
        if pos >= 0:
            start = max(0, pos - 100)
            end = min(len(text), pos + len(marker) + 180)
            return text[start:end][:REDDIT_BODY_PREVIEW_CHARS]
    return text[:REDDIT_BODY_PREVIEW_CHARS]


def classify_reddit_response(response: requests.Response) -> tuple[bool, str, str, str]:
    """Return (allowed, status, details, category) for an HTTP response.

    A generic HTTP 403 is deliberately NOT called a confirmed network-security
    block unless the response body contains one of Reddit's known block markers.
    """
    body = response.text or ""
    marker = find_reddit_block_marker(body)
    status_code = response.status_code
    content_type = response.headers.get("Content-Type", "unknown")
    final_url = response.url
    elapsed = getattr(getattr(response, "elapsed", None), "total_seconds", lambda: 0.0)()
    body_bytes = len(response.content or b"")

    history = getattr(response, "history", []) or []
    redirect_chain = " -> ".join([item.url for item in history] + [final_url])
    detail_parts = [
        f"HTTP {status_code}",
        f"redirect_chain={redirect_chain}",
        f"final_url={final_url}",
        f"content_type={content_type}",
        f"elapsed={elapsed:.2f}s",
        f"body_bytes={body_bytes}",
    ]
    for header in ("Server", "Retry-After", "X-Ratelimit-Used", "X-Ratelimit-Remaining", "X-Ratelimit-Reset", "X-Reddit-Request-Id"):
        value = response.headers.get(header)
        if value:
            detail_parts.append(f"{header}={value}")
    if marker:
        detail_parts.append(f"matched_marker={marker!r}")
    detail_parts.append(f"body_excerpt={_response_excerpt(body, marker)!r}")
    details = " | ".join(detail_parts)

    if marker:
        return False, f"Confirmed network-security block (HTTP {status_code})", details, "security_block"
    if status_code == 429:
        return False, "Rate limited (HTTP 429; no known security marker)", details, "rate_limited"
    if status_code == 403:
        return False, "HTTP 403 (no recognized Reddit security marker)", details, "unclassified_403"
    if status_code == 401:
        return False, "Authentication required (HTTP 401)", details, "login_required"
    if status_code >= 500:
        return False, f"Reddit server error (HTTP {status_code})", details, "http_error"
    if status_code >= 400:
        return False, f"HTTP error {status_code}", details, "http_error"
    if 200 <= status_code < 300:
        if not body.strip():
            return False, f"Empty response body (HTTP {status_code})", details, "other"
        final_path = urlparse(final_url).path.lower().rstrip("/")
        if final_path.startswith(("/login", "/account/login", "/register")):
            return False, f"Login page returned (HTTP {status_code})", details, "login_required"
        normalized_content_type = content_type.lower()
        if normalized_content_type != "unknown" and not any(
            kind in normalized_content_type for kind in ("text/html", "application/xhtml+xml")
        ):
            return False, f"Unexpected content type ({content_type})", details, "other"
        return True, f"Allowed (HTTP {status_code})", details, "allowed"
    if 300 <= status_code < 400:
        return False, f"Unresolved redirect (HTTP {status_code})", details, "other"
    return False, f"Unexpected HTTP status {status_code}", details, "other"


def reddit_request(proxies: dict | None = None) -> tuple[bool, str, str, str]:
    """Make one paced Reddit homepage request through the supplied proxy."""
    with _REDDIT_SEMAPHORE:
        _reddit_rate_limit()
        response = requests.get(
            REDDIT_TEST_URL,
            headers=REDDIT_HEADERS,
            proxies=proxies,
            timeout=REDDIT_TIMEOUT,
            allow_redirects=True,
        )
    return classify_reddit_response(response)


def reddit_direct_control() -> tuple[str, str]:
    """Probe Reddit once directly (not through Xray) as a runner/network control."""
    try:
        # Disable environment proxies so this is a genuine direct-runner control.
        with requests.Session() as session:
            session.trust_env = False
            response = session.get(
                REDDIT_TEST_URL,
                headers=REDDIT_HEADERS,
                timeout=REDDIT_TIMEOUT,
                allow_redirects=True,
            )
        _, status, details, _ = classify_reddit_response(response)
        return status, details
    except requests.RequestException as exc:
        return f"Unreachable: {type(exc).__name__}: {exc}", f"direct_runner_exception={exc!r}"


# ---------------------------------------------------------------- speedtest
# Adapted from script.py's speed_check() / build_enriched_remark().
# Runs as a SEPARATE post-stage, only after the Gemini + Reddit checks
# have finished, and only on configs that passed BOTH. Each config gets
# its own Xray session. Passing configs are then SORTED fastest-first
# and numbered in that order, so 001 is the fastest and the last number
# is the slowest.
def _speedtest_probe(proxies: dict | None) -> dict:
    """ONE 100 KB download. PASS = full payload within SPEEDTEST_DEADLINE.

    Returns a dict with kbps (includes connect/TTFB), received, seconds,
    ttfb, throughput (excludes TTFB), ok (the pass gate) and state.
    Any RequestException means no data / fail. No retry, no mirror.
    """
    start = time.monotonic()
    received = 0
    first_byte = 0.0
    try:
        with requests.get(SPEEDTEST_URL, headers=HEADERS, proxies=proxies,
                          timeout=(SPEEDTEST_DEADLINE, SPEEDTEST_READ_TIMEOUT),
                          stream=True) as r:
            if r.status_code == 200:
                for chunk in r.iter_content(SPEEDTEST_CHUNK):
                    if not chunk:
                        continue
                    if first_byte == 0.0:
                        first_byte = time.monotonic()
                    received += len(chunk)
                    if (received >= SPEEDTEST_BYTES
                            or (time.monotonic() - start) >= SPEEDTEST_DEADLINE):
                        break
    except requests.RequestException:
        pass
    elapsed = max(time.monotonic() - start, 1e-6)
    received = min(received, SPEEDTEST_BYTES)
    transfer = max(elapsed - (first_byte - start if first_byte else 0.0), 1e-6)
    complete = received >= SPEEDTEST_BYTES
    ok = complete and elapsed <= SPEEDTEST_DEADLINE
    state = "full" if complete else ("partial or late" if received else "no data")
    return {
        "ok": ok,
        "kbps": (received / 1000.0) / elapsed,
        "received": received,
        "seconds": elapsed,
        "ttfb": (first_byte - start) if first_byte else elapsed,
        "throughput": (received / 1000.0) / transfer,
        "country": None,
        "state": state,
    }


def speedtest_passes(speed: dict | None) -> bool:
    """The pipeline PASS gate: full 100 KB AND within 3.0 s. KB/s is not gated."""
    if not speed:
        return False
    return speed.get("received", 0) >= SPEEDTEST_BYTES and speed.get("seconds", 0) <= SPEEDTEST_DEADLINE


def _speedtest_country(proxies: dict | None) -> str | None:
    """One trace call through the same tunnel; parse the `loc=` country code.

    Returns a 2-letter uppercase code, or None (caller falls back to "UN").
    """
    try:
        r = requests.get(SPEEDTEST_TRACE_URL, proxies=proxies,
                         timeout=SPEEDTEST_TRACE_TIMEOUT, allow_redirects=True)
        if r.status_code != 200:
            return None
        for line in (r.text or "").splitlines():
            if line.startswith("loc="):
                cc = line.split("=", 1)[1].strip().upper()
                if re.fullmatch(r"[A-Z]{2}", cc):
                    return cc
                return None
    except requests.RequestException:
        return None
    return None


def _country_flag(country: str) -> str:
    """Return the country flag as a literal Unicode emoji."""
    country = country.strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", country):
        return ""
    return "".join(chr(ord(char) + 127397) for char in country)


def build_speedtest_remark(country: str | None, idx: int, kbps: float) -> str:
    """Speedtest remark, speedtest file only:
    {flag}-{CC}-@Surfboardv2ray-{NNN}-{speed}KB.

    e.g. 🇮🇷-IR-@Surfboardv2ray-001-482KB,
    🇩🇪-DE-@Surfboardv2ray-042-97KB. Unknown country -> "UN" with no flag.
    No DEAD variant is used here: only configs passing the gate are saved.
    """
    cc = (country or "UN").upper()
    if not re.fullmatch(r"[A-Z]{2}", cc):
        cc = "UN"
    flag = _country_flag(cc) if cc != "UN" else ""
    head = f"{flag}-{cc}" if flag else cc
    return f"{head}-@Surfboardv2ray-{idx:03d}-{kbps:.0f}KB"


def _replace_remark(uri: str, remark: str) -> str:
    """Replace the existing name while retaining the original config details."""
    return uri.split("#", 1)[0] + "#" + remark


def _write_speedtest_log(path: Path, entries: list[tuple[str, dict]]) -> None:
    """Per-config speed log, sorted fastest-first (script.py speed_test.txt style)."""
    ordered = sorted(entries, key=lambda t: t[1].get("kbps", 0.0), reverse=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i, (uri, s) in enumerate(ordered, 1):
            f.write(f"[{i}] {s.get('kbps', 0.0):9.1f} KB/s  "
                    f"{s.get('received', 0):6d}/{SPEEDTEST_BYTES} B  "
                    f"{s.get('seconds', 0.0):4.2f}s  ttfb {s.get('ttfb', 0.0):4.2f}s  "
                    f"throughput {s.get('throughput', 0.0):8.1f} KB/s  {s.get('state', 'no data')}\n")
            f.write(f"URI: {uri}\n")
            f.write("-" * 80 + "\n")


def _speedtest_config(uri: str) -> tuple[str, dict | None]:
    """Speedtest one config in its own Xray session (post-stage).

    Returns (uri, speed-dict). The dict is None when the config cannot
    be parsed / started; otherwise it is the probe result (ok may be
    False for a slow / incomplete download). The trace call for the
    country runs only when the probe passed.
    """
    parsed = parse_config(uri)
    if not parsed:
        return uri, None
    outbound = build_outbound(parsed)
    if not outbound:
        return uri, None
    port = free_port()
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "port": port,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"udp": False},
        }],
        "outbounds": [outbound],
    }
    with tempfile.TemporaryDirectory(prefix="xray-speedtest-") as tmp:
        cfg_path = Path(tmp) / "c.json"
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
        proc = subprocess.Popen(
            [XRAY_BINARY, "run", "-c", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            if not wait_port(port, 5.0):
                return uri, None
            proxy_url = f"socks5h://127.0.0.1:{port}"
            proxies = {"http": proxy_url, "https": proxy_url}
            speed = _speedtest_probe(proxies)
            if speedtest_passes(speed):
                speed["country"] = _speedtest_country(proxies)
            return uri, speed
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)


def run_speedtest(stamp: str, gemini_reddit_configs: list[str],
                  output_path: Path) -> list[str]:
    """Speedtest the Gemini+Reddit-passing configs, fastest-first.

    Only configs that passed BOTH Gemini and Reddit are tested here.
    Passing configs are sorted by KB/s descending, numbered 001..N in
    that order (001 = fastest), given a
    {flag}-{CC}-{NNN}-{speed}KB remark, and written to output_path
    in that sorted order. Returns the ranked URIs (with remarks).
    When the switch is OFF or there are no configs, nothing is probed
    and no output file is written (so nothing empty is archived).
    """
    if not ENABLE_SPEEDTEST:
        log("Speedtest disabled (ENABLE_SPEEDTEST=False); no speed probe will run.")
        return []
    if not gemini_reddit_configs:
        log("Speedtest: no Gemini+Reddit-passing configs to test.")
        return []
    log(f"Speedtest: testing {len(gemini_reddit_configs)} Gemini+Reddit-passing "
        f"configs (workers={SPEEDTEST_WORKERS})...")
    entries: list[tuple[str, dict]] = []
    passed_count = 0
    failed_count = 0
    start = time.time()
    with ThreadPoolExecutor(max_workers=SPEEDTEST_WORKERS) as ex:
        futures = {ex.submit(_speedtest_config, uri): uri
                   for uri in gemini_reddit_configs}
        done = 0
        for fut in as_completed(futures):
            done += 1
            uri = futures[fut]
            try:
                _uri, speed = fut.result()
            except Exception as exc:
                failed_count += 1
                log(f"  Speedtest ERR {uri[:70]}: {exc}")
                speed = None
            if speed is not None:
                entries.append((uri, speed))
                if speedtest_passes(speed):
                    passed_count += 1
                else:
                    failed_count += 1
            else:
                failed_count += 1
            render_stage_progress(done, len(gemini_reddit_configs),
                                  "Speedtest", passed_count, failed_count, start)
    if IS_TTY:
        sys.stdout.write("\n")
        sys.stdout.flush()
    # Rank: fastest first. Ties break on received bytes, then URI, so the
    # numbering is deterministic.
    passing = [(uri, s) for uri, s in entries if speedtest_passes(s)]
    passing.sort(key=lambda t: (-t[1].get("kbps", 0.0),
                                -t[1].get("received", 0), t[0]))
    ranked: list[str] = []
    for idx, (uri, speed) in enumerate(passing, 1):
        remark = build_speedtest_remark(speed.get("country"), idx,
                                        speed.get("kbps", 0.0))
        try:
            ranked.append(_replace_remark(uri, remark))
        except Exception as exc:
            log(f"  Speedtest remark update failed for {uri[:70]}: {exc}")
    if ranked:
        save_uri_list(output_path, ranked)
    else:
        log("Speedtest: no configs passed — no archive file saved.")
    if entries:
        speed_log = LOG_DIR / f"{stamp}_speedtest.txt"
        _write_speedtest_log(speed_log, entries)
        log(f"Saved speedtest log: {speed_log}")
    oks = [sp["kbps"] for _, sp in entries if sp.get("received", 0) > 0]
    full = sum(1 for _, sp in entries if sp.get("received", 0) >= SPEEDTEST_BYTES)
    within = len(passing)
    no_data = sum(1 for _, sp in entries if sp.get("received", 0) == 0)
    base = (f"Speedtest (100KB/3s single probe): tested {len(entries)}  "
            f"passed {len(passing)}  full {full}  within-3s {within}  no-data {no_data}")
    if oks:
        log(base + f"  |  avg {statistics.mean(oks):.1f}  "
                   f"median {statistics.median(oks):.1f}  max {max(oks):.1f} KB/s")
    else:
        log(base)
    log(f"Saved: {output_path}  ({len(ranked)} configs, fastest first)")
    return ranked


def test_one(p: dict) -> tuple[bool, bool, bool, str, str, str, str]:
    """Run one config through Xray (same logic as script.py).

    Return (works, gemini_ok, reddit_ok, gemini_status, reddit_status,
    reddit_details, reddit_category).

    `works` is the result of the original 3 reachability checks.
    Site compatibility checks run independently after those checks pass.
    The speedtest is NOT run here: it is a separate post-stage that
    runs only on configs that passed both Gemini and Reddit.
    """
    outbound = build_outbound(p)
    if not outbound:
        return (False, False, False,
                "Failed to build outbound configuration (invalid or missing address/port).", "", "", "")

    port = free_port()
    cfg = {
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "port": port,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"udp": False},
        }],
        "outbounds": [outbound],
    }

    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "c.json"
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

        proc = subprocess.Popen(
            [XRAY_BINARY, "run", "-c", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        xray_output = []

        try:
            if not wait_port(port, 5.0):
                proc.terminate()
                try:
                    stdout, _ = proc.communicate(timeout=2)
                    if stdout:
                        xray_output.append(stdout)
                except Exception:
                    pass
                logs_str = "".join(xray_output)
                return (False, False, False,
                        f"Xray failed to bind/open port {port} within timeout.\nXray Debug Logs:\n{logs_str}", "", "", "")

            proxy_url = f"socks5h://127.0.0.1:{port}"
            proxies = {"http": proxy_url, "https": proxy_url}

            for url in TEST_ENDPOINTS:
                try:
                    r = requests.get(url, proxies=proxies, timeout=TEST_TIMEOUT, allow_redirects=True)
                    if r.status_code >= 500:
                        proc.terminate()
                        proc.wait(timeout=2)
                        return (False, False, False,
                                f"Test endpoint {url} returned failure status code: {r.status_code}", "", "", "")
                except requests.RequestException as req_err:
                    proc.terminate()
                    proc.wait(timeout=2)
                    try:
                        out, _ = proc.communicate(timeout=1)
                        if out:
                            xray_output.append(out)
                    except Exception:
                        pass
                    logs_str = "".join(xray_output)
                    return (False, False, False,
                            f"Request exception connecting to test endpoint {url}: {req_err}.\nXray Debug Logs:\n{logs_str}", "", "", "")

            # ---- Base checks passed. Check Gemini and Reddit independently. ----
            gemini_ok = False
            reddit_ok = False

            try:
                g = requests.get(
                    GEMINI_TEST_URL,
                    proxies=proxies,
                    timeout=GEMINI_TIMEOUT,
                    allow_redirects=True,
                )
                if g.status_code >= 400:
                    gemini_status = f"HTTP {g.status_code}"
                elif is_gemini_blocked(g.text or ""):
                    gemini_status = "Geo-blocked"
                else:
                    gemini_ok = True
                    gemini_status = "Allowed"
            except requests.RequestException as gemini_err:
                gemini_status = f"Unreachable: {gemini_err}"

            reddit_details = ""
            reddit_category = "other"
            try:
                reddit_ok, reddit_status, reddit_details, reddit_category = reddit_request(proxies)
            except requests.RequestException as reddit_err:
                reddit_status = f"Unreachable: {type(reddit_err).__name__}: {reddit_err}"
                reddit_details = f"request_exception={reddit_err!r}"
                reddit_category = "unreachable"

            return (True, gemini_ok, reddit_ok, gemini_status,
                    reddit_status, reddit_details, reddit_category)
        finally:
            proc.terminate()
            try:
                stdout, _ = proc.communicate(timeout=3)
                if stdout:
                    xray_output.append(stdout)
            except subprocess.TimeoutExpired:
                proc.kill()


def xray_available() -> bool:
    try:
        r = subprocess.run([XRAY_BINARY, "version"], capture_output=True, timeout=5)
        return r.returncode == 0
    except (FileNotFoundError, subprocess.SubprocessError):
        return False


def socks_support_available() -> bool:
    """Requests needs PySocks to use socks5/socks5h proxy URLs."""
    try:
        import socks  # noqa: F401  (provided by the PySocks package)
        return True
    except ImportError:
        return False


# ---------------------------------------------------------------- progress
def render_progress(done: int, total: int, passed: int, failed: int,
                    skipped: int, gemini_pass: int, reddit_pass: int,
                    reddit_attempted: int, gemini_reddit_pass: int,
                    start: float) -> None:
    pct = done / total if total else 1.0
    bar_w = 30
    filled = int(bar_w * pct)
    bar = "█" * filled + "░" * (bar_w - filled)
    elapsed = time.time() - start
    eta = (elapsed / done) * (total - done) if done else 0.0

    if not IS_TTY:
        if done % 50 == 0 or done == total:
            print(f"  {done}/{total}  PASS {passed}  GEMINI {gemini_pass}  "
                  f"REDDIT {reddit_pass}/{reddit_attempted}  BOTH {gemini_reddit_pass}  "
                  f"FAIL {failed}  SKIP {skipped}")
        return

    line = (
        f"\r  [{bar}] {done}/{total} ({pct * 100:5.1f}%)  "
        f"PASS {passed}  GEMINI {gemini_pass}  "
        f"REDDIT {reddit_pass}/{reddit_attempted}  BOTH {gemini_reddit_pass}  "
        f"FAIL {failed}  SKIP {skipped}  "
        f"ETA {eta:4.0f}s"
    )
    sys.stdout.write(line + "\x1b[K")
    sys.stdout.flush()


def render_stage_progress(done: int, total: int, label: str,
                          saved: int, unresolved: int,
                          start: float) -> None:
    """Show post-stage progress and how many configs remain in this set."""
    remaining = total - done
    elapsed = time.time() - start
    eta = (elapsed / done) * remaining if done else 0.0

    line = (
        f"\r  {label}: [{done}/{total}]  "
        f"LEFT {remaining}  SAVED {saved}  UNRESOLVED {unresolved}  "
        f"ETA {eta:4.0f}s"
    )

    # Unlike the main test progress, print every item in non-TTY
    # environments too (such as GitHub Actions), so the counter remains visible.
    if IS_TTY:
        sys.stdout.write(line + "\x1b[K")
        sys.stdout.flush()
    else:
        print(line.lstrip("\r"), flush=True)


# ---------------------------------------------------------------- persistence
def save_detailed_failures_log(failures: list[tuple[str, dict, str]]) -> Path | None:
    if not failures:
        return None
    log_file = LOG_DIR / f"{ts_now()}_detailed_failures.txt"
    with log_file.open("w", encoding="utf-8", newline="\n") as f:
        for i, (uri, p, reason) in enumerate(failures, 1):
            f.write(f"[{i}] URI: {uri}\n")
            f.write(f"Parsed Config: {json.dumps(p, indent=2)}\n")
            f.write(f"Detailed Failure Reason / Xray Debug Output:\n{reason}\n")
            f.write(f"{'-' * 80}\n")
    return log_file


# ---------------------------------------------------------------- cycle
def run_once() -> int:
    """Run one full cycle: gather -> Iran -> ir2ray -> Xray tests -> outputs."""
    ensure_dirs()
    stamp = ts_now()
    run_dir = ARCHIVE_DIR / stamp  # created lazily, only by non-empty results

    # ---- 1. gather ----
    log(f"Starting scout cycle ({len(SOURCES)} sources)...")
    proxies = fetch_all_proxies()
    if not proxies:
        log("ERROR: no proxies fetched from any source — nothing to do.")
        return 1

    # ---- 2. separate Iran (local DB; API fallback OFF by default) ----
    iran = filter_iran(proxies)
    ir_lines = [f"{ip}:{port} - {ptype}" for ip, port, ptype in iran]
    save_uri_list(LATEST_DIR / "ir.txt", ir_lines)
    log(f"Saved: latest/ir.txt  ({len(ir_lines)} Iran proxies)")

    # ---- 3. v2ray socks-only list ----
    ray_lines = [f"socks://{ip}:{port}#IR-{ip}"
                 for ip, port, ptype in iran if ptype == "socks5"]
    save_uri_list(LATEST_DIR / "ir2ray.txt", ray_lines)
    log(f"Saved: latest/ir2ray.txt  ({len(ray_lines)} SOCKS5 links)")
    archive_if_non_empty(run_dir, "ir2ray.txt", ray_lines)

    # ---- 4. parse + dedupe the socks configs ----
    unique: list[tuple[str, dict]] = []
    seen = set()
    for uri in ray_lines:
        p = parse_config(uri)
        if not p:
            continue
        fp = fingerprint(p)
        if fp in seen:
            continue
        seen.add(fp)
        unique.append((uri, p))

    log(f"Total SOCKS5 configs: {len(ray_lines)}  Unique: {len(unique)}")

    testable: list[tuple[str, dict]] = []
    skipped = 0
    for uri, p in unique:
        if build_outbound(p) is None:
            skipped += 1
        else:
            testable.append((uri, p))
    if skipped:
        log(f"  {skipped} configs skipped (could not build an Xray outbound)")

    working: list[str] = []
    gemini_working: list[str] = []
    gemini_reddit_working: list[str] = []
    ranked: list[str] = []

    if not socks_support_available():
        log("ERROR: SOCKS proxy support is missing from this Python environment.")
        log('       Install it with: python -m pip install "requests[socks]"')
        log("       In GitHub Actions, install this dependency before running the script.")
    elif not xray_available():
        log("WARNING: xray binary not available; skipping live test.")
        log("       The latest/ test files are cleared; ir.txt and ir2ray.txt are still saved.")
    else:
        # ---- 5. Xray test loop (same as script.py) ----
        working_txt = run_dir / "working.txt"
        gemini_txt = run_dir / "gpass.txt"
        gemini_reddit_txt = run_dir / "grpass.txt"

        def record_working(uri: str) -> None:
            working.append(uri)
            _append_line(working_txt, uri)

        def record_gemini(uri: str) -> None:
            gemini_working.append(uri)
            _append_line(gemini_txt, uri)

        def record_gemini_reddit(uri: str) -> None:
            gemini_reddit_working.append(uri)
            _append_line(gemini_reddit_txt, uri)

        passed = 0
        failed = 0
        gemini_pass = 0
        reddit_pass = 0
        reddit_attempted = 0
        reddit_security_blocks = 0
        reddit_rate_limited = 0
        reddit_unclassified_403 = 0
        reddit_login_required = 0
        reddit_http_errors = 0
        reddit_unreachable = 0
        reddit_other_fail = 0
        gemini_reddit_pass = 0
        detailed_failures: list[tuple[str, dict, str]] = []
        # Keep per-config site-check outcomes so a zero Reddit pass count is diagnosable.
        site_check_results: list[tuple[str, str, str, str]] = []
        start = time.time()
        direct_reddit_status, direct_reddit_details = reddit_direct_control()
        log(f"Direct runner Reddit control (NOT through Xray): {direct_reddit_status}")
        log(f"Reddit check pacing: max concurrent={REDDIT_MAX_CONCURRENT}, "
            f"minimum interval={REDDIT_MIN_INTERVAL_SECONDS:.2f}s, "
            f"timeout connect/read={REDDIT_TIMEOUT[0]}/{REDDIT_TIMEOUT[1]}s")

        log(f"Testing {len(testable)} configs with Xray (workers={TEST_WORKERS})...")
        with ThreadPoolExecutor(max_workers=TEST_WORKERS) as ex:
            futures = {ex.submit(test_one, p): (uri, p) for uri, p in testable}
            done = 0
            for fut in as_completed(futures):
                done += 1
                uri, p = futures[fut]
                try:
                    (works, gemini_ok, reddit_ok, gemini_status, reddit_status,
                     reddit_details, reddit_category) = fut.result()
                    if works:
                        record_working(uri)
                        passed += 1
                        # Reddit is checked independently for every config that passes
                        # the three base connectivity endpoints.
                        reddit_attempted += 1
                        site_check_results.append((uri, gemini_status, reddit_status, reddit_details))
                        if gemini_ok:
                            record_gemini(uri)
                            gemini_pass += 1
                        if reddit_ok:
                            reddit_pass += 1
                        elif reddit_category == "security_block":
                            reddit_security_blocks += 1
                        elif reddit_category == "rate_limited":
                            reddit_rate_limited += 1
                        elif reddit_category == "unclassified_403":
                            reddit_unclassified_403 += 1
                        elif reddit_category == "login_required":
                            reddit_login_required += 1
                        elif reddit_category == "http_error":
                            reddit_http_errors += 1
                        elif reddit_category == "unreachable":
                            reddit_unreachable += 1
                        else:
                            reddit_other_fail += 1
                        if gemini_ok and reddit_ok:
                            record_gemini_reddit(uri)
                            gemini_reddit_pass += 1
                    else:
                        failed += 1
                        detailed_failures.append((uri, p, gemini_status))
                except Exception as e:
                    failed += 1
                    detailed_failures.append((uri, p, f"Unhandled exception during test execution: {e}"))
                    if IS_TTY:
                        sys.stdout.write("\n")
                    log(f"  ERR testing {uri[:70]}: {e}")
                render_progress(done, len(testable), passed, failed, skipped,
                                gemini_pass, reddit_pass, reddit_attempted,
                                gemini_reddit_pass, start)

        if IS_TTY:
            sys.stdout.write("\n")
            sys.stdout.flush()

        elapsed = time.time() - start
        log(f"Testing finished in {elapsed:.0f}s — "
            f"PASS {passed}  FAIL {failed}  SKIP {skipped}  (total {len(unique)})")
        log(f"Gemini-compatible: {gemini_pass}  "
            f"Gemini-blocked/unreachable: {passed - gemini_pass}")
        log(f"Reddit checks attempted: {reddit_attempted}")
        log(f"Reddit-accessible: {reddit_pass}  "
            f"Confirmed network-security blocks: {reddit_security_blocks}  "
            f"Rate limited (HTTP 429): {reddit_rate_limited}  "
            f"Unclassified HTTP 403: {reddit_unclassified_403}  "
            f"Login required: {reddit_login_required}  "
            f"Other HTTP errors: {reddit_http_errors}  "
            f"Unreachable: {reddit_unreachable}  Other: {reddit_other_fail}")
        log(f"Gemini + Reddit compatible: {gemini_reddit_pass}")

        # Save per-config outcomes and response metadata/body excerpts. A generic
        # 403 is kept separate from a confirmed Reddit network-security page.
        if site_check_results:
            site_check_log = LOG_DIR / f"{stamp}_gemini_reddit_checks.txt"
            with site_check_log.open("w", encoding="utf-8", newline="\n") as f:
                f.write("DIRECT RUNNER CONTROL (not through Xray)\n")
                f.write(f"Reddit: {direct_reddit_status}\n")
                f.write(f"Details: {direct_reddit_details}\n")
                f.write("=" * 80 + "\n")
                for i, (uri, gemini_status, reddit_status, reddit_details) in enumerate(site_check_results, 1):
                    f.write(f"[{i}] URI: {uri}\n")
                    f.write(f"Gemini: {gemini_status}\n")
                    f.write(f"Reddit: {reddit_status}\n")
                    f.write(f"Reddit details: {reddit_details}\n")
                    f.write("-" * 80 + "\n")
            log(f"Saved per-config Gemini/Reddit diagnostics: {site_check_log}")
        log(f"Archived: {working_txt}  ({len(working)} configs)" if working_txt.exists()
            else "Archived: working.txt — empty, not saved.")
        log(f"Archived: {gemini_txt}  ({len(gemini_working)} configs)" if gemini_txt.exists()
            else "Archived: gpass.txt — empty, not saved.")
        log(f"Archived: {gemini_reddit_txt}  ({len(gemini_reddit_working)} configs)" if gemini_reddit_txt.exists()
            else "Archived: grpass.txt — empty, not saved.")

        detailed_log_path = save_detailed_failures_log(detailed_failures)
        if detailed_log_path:
            log(f"Saved detailed failure diagnostics log: {detailed_log_path}")

        # Speedtest is a separate post-stage: it runs only after the Gemini
        # + Reddit checks have finished, and only on configs that passed BOTH.
        # Passing configs are sorted fastest-first and numbered in that order.
        ranked = run_speedtest(stamp, gemini_reddit_working, run_dir / "speedtest.txt")

    # ---- 6. refresh latest/ snapshots (always rewritten, even empty) ----
    save_uri_list(LATEST_DIR / "working.txt", working)
    save_uri_list(LATEST_DIR / "gpass.txt", gemini_working)
    save_uri_list(LATEST_DIR / "grpass.txt", gemini_reddit_working)
    save_uri_list(LATEST_DIR / "speedtest.txt", ranked)
    log(f"Latest: working.txt ({len(working)}), gpass.txt ({len(gemini_working)}), "
        f"grpass.txt ({len(gemini_reddit_working)}), speedtest.txt ({len(ranked)})")

    log("Scout cycle finished.\n")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Iran SOCKS proxy scout (one cycle)")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one cycle and exit (the script always runs a single cycle).",
    )
    args = parser.parse_args()

    try:
        sys.exit(run_once())
    except KeyboardInterrupt:
        log("Stopped by user.")
        sys.exit(130)
    except SystemExit:
        raise
    except Exception as e:
        log(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
