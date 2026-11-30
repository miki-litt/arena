"""Deterministic crawl of a running lab, no model involved.

Drives `agent-browser` (one session per role, concurrently) from `/` through
every same-origin page it can reach, capped by page count and a shared wall-clock
deadline, and records every link and form target, every network request, and
every path-like string in the served HTML and JS (comments included). The
discoverability check (`discoverability.py`) judges planned endpoints against it.
"""

import asyncio
import json
import logging
import re
import secrets
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from pydantic import BaseModel, TypeAdapter, ValidationError

from .. import config as cfg

logger = logging.getLogger("arena.verify")

_SEGMENT = r"(?:[\w\-.~%:@]|\$\{[^}]*\}|\{[^}]*\})+"
_PATH_TOKEN = re.compile(
    rf"https?://[^\s\"'`<>()\\]+|(?<![\w.:/<])/{_SEGMENT}(?:/{_SEGMENT})*/?"
)
_SKIP_OPEN = re.compile(r"log-?out|sign-?out|^/api/", re.IGNORECASE)
_PAGE_SUFFIXES = ("", ".html", ".htm", ".php")
# Settle briefly so an SPA renders its fetched links; cheaper than `wait --load networkidle`.
_LINKS_JS = (
    "new Promise(r => setTimeout(r, 400)).then(() => JSON.stringify({url: location.href,"
    ' links: [...document.querySelectorAll("a[href]")].map(a => a.href),'
    ' forms: [...document.querySelectorAll("form")].map(f => f.action)}))'
)
# A dev lab may sit behind a self-signed TLS proxy; the crawl and probes only read it.
UNVERIFIED_TLS = ssl.create_default_context()
UNVERIFIED_TLS.check_hostname = False
UNVERIFIED_TLS.verify_mode = ssl.CERT_NONE


class BrowserCommandError(Exception):
    """An `agent-browser` invocation failed or returned an unsuccessful envelope."""


@dataclass
class CrawlRecord:
    found: dict[str, set[str]] = field(default_factory=dict)
    """Observed path → the kinds of record it came from."""
    sources: dict[str, str] = field(default_factory=dict)
    """Fetched HTML/JS URL → its served body."""
    pages: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    truncated: bool = False

    def add(self, kind: str, url: str) -> None:
        path = urlsplit(url).path
        if path.startswith("/"):
            self.found.setdefault(path, set()).add(kind)

    def merge(self, other: "CrawlRecord") -> None:
        for path, kinds in other.found.items():
            self.found.setdefault(path, set()).update(kinds)
        self.sources.update(other.sources)
        self.pages.extend(p for p in other.pages if p not in self.pages)
        self.roles.extend(other.roles)
        self.truncated = self.truncated or other.truncated


class _PageLinks(BaseModel):
    url: str
    links: list[str]
    forms: list[str]


class _NetworkRequest(BaseModel):
    url: str
    resourceType: str = ""


_NETWORK_REQUESTS = TypeAdapter(list[_NetworkRequest])


async def crawl_lab(
    base: str,
    cookie_jars: dict[str, str | None],
    *,
    session_prefix: str,
    max_pages: int | None = None,
    timeout_s: float | None = None,
) -> CrawlRecord:
    """Crawl as anon plus every role in `cookie_jars`, one browser session each,
    concurrently, under a shared deadline."""
    deadline = time.monotonic() + (timeout_s or cfg.CRAWL_TIMEOUT_SECONDS)
    page_cap = max_pages or cfg.CRAWL_MAX_PAGES
    roles: dict[str, str | None] = {"anon": None, **cookie_jars}
    records = await asyncio.gather(
        *(
            asyncio.to_thread(
                _crawl_as,
                base,
                role,
                jar,
                session=f"{session_prefix}-{role}-{secrets.token_hex(3)}",
                max_pages=page_cap,
                deadline=deadline,
            )
            for role, jar in roles.items()
        )
    )
    merged = CrawlRecord()
    for record in records:
        merged.merge(record)
    return merged


def extract_paths(text: str) -> set[str]:
    """Every path-like string in served HTML/JS, comments included."""
    paths: set[str] = set()
    for token in _PATH_TOKEN.findall(text):
        path = urlsplit(token).path if token.startswith("http") else token
        if path.startswith("/") and len(path) > 1:
            paths.add(path)
    return paths


def jar_cookies(jar: str | None) -> list[tuple[str, str]]:
    """`(name, value)` pairs from a curl (Netscape) cookie jar; the lab is one
    host, so domain/path scoping is irrelevant."""
    if not jar:
        return []
    pairs: list[tuple[str, str]] = []
    for line in Path(jar).read_text(encoding="utf-8").splitlines():
        line = line.removeprefix("#HttpOnly_")
        fields = line.split("\t")
        if not line.startswith("#") and len(fields) == 7:
            pairs.append((fields[5], fields[6]))
    return pairs


def _crawl_as(
    base: str,
    role: str,
    jar: str | None,
    *,
    session: str,
    max_pages: int,
    deadline: float,
) -> CrawlRecord:
    record = CrawlRecord(roles=[role])
    origin = urlsplit(base).netloc
    cookies = jar_cookies(jar)
    cookie = "; ".join(f"{name}={value}" for name, value in cookies)
    queue = [urljoin(base, "/")]
    seen = {_page_key(queue[0])}
    try:
        _set_cookies(session, deadline, queue[0], cookies)
        while queue:
            if len(record.pages) >= max_pages or time.monotonic() >= deadline:
                record.truncated = True
                break
            url = queue.pop(0)
            read = _read_page(session, deadline, url, cookies)
            if read is None:
                logger.error("crawl as %s: could not read %s", role, url)
                continue
            page, requests = read
            record.pages.append(_page_key(url))
            for request in requests:
                if urlsplit(request.url).netloc == origin:
                    record.add("request", request.url)
                    if request.resourceType == "Script":
                        _record_source(record, request.url, cookie, deadline)
            if urlsplit(page.url).netloc == origin:
                _record_source(record, page.url, cookie, deadline)
            for kind, targets in (("link", page.links), ("form", page.forms)):
                for target in targets:
                    record.add(kind, target)
            for link in page.links:
                key = _page_key(link)
                if urlsplit(link).netloc == origin and key not in seen and _openable(link):
                    seen.add(key)
                    queue.append(link)
    except (BrowserCommandError, subprocess.TimeoutExpired) as exc:
        logger.error("crawl as %s aborted: %s", role, exc)
        record.truncated = True
    finally:
        try:
            subprocess.run(
                ["agent-browser", "--session", session, "close"],
                capture_output=True,
                timeout=15,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            logger.error("crawl as %s: closing browser session %s failed: %s", role, session, exc)
    return record


def _read_page(
    session: str, deadline: float, url: str, cookies: list[tuple[str, str]]
) -> tuple[_PageLinks, list[_NetworkRequest]] | None:
    """Open `url` and read its links, forms, and the session's network requests so
    far. A busy browser daemon occasionally drops a command (or restarts and loses
    its cookies), so one retry re-sets the cookies after a short pause."""
    for attempt in range(2):
        try:
            if attempt:
                time.sleep(1)
                _set_cookies(session, deadline, url, cookies)
            _browser(session, deadline, "open", url)
            page = _PageLinks.model_validate_json(
                str(_browser(session, deadline, "eval", _LINKS_JS).get("result"))
            )
            requests = _NETWORK_REQUESTS.validate_python(
                _browser(session, deadline, "network", "requests").get("requests")
            )
            return page, requests
        except (BrowserCommandError, subprocess.TimeoutExpired, ValidationError) as exc:
            logger.error("crawl: reading %s failed: %s", url, exc)
    return None


def _set_cookies(
    session: str, deadline: float, url: str, cookies: list[tuple[str, str]]
) -> None:
    # `cookies set --curl` drops curl's `#HttpOnly_` lines, so set each one.
    for name, value in cookies:
        _browser(session, deadline, "cookies", "set", name, value, "--url", url)


def _browser(session: str, deadline: float, *args: str) -> dict[str, object]:
    timeout = max(1.0, min(20.0, deadline - time.monotonic()))
    proc = subprocess.run(
        ["agent-browser", "--json", "--ignore-https-errors", "--session", session, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    try:
        envelope = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise BrowserCommandError(
            f"agent-browser {args[0]}: exit {proc.returncode}: {proc.stderr.strip()[:200]}"
        ) from exc
    if not envelope.get("success"):
        raise BrowserCommandError(f"agent-browser {args[0]}: {envelope.get('error')}")
    data = envelope.get("data")
    return data if isinstance(data, dict) else {}


def _record_source(record: CrawlRecord, url: str, cookie: str, deadline: float) -> None:
    if url in record.sources or time.monotonic() >= deadline:
        return
    body = _fetch_body(url, cookie)
    if body is None:
        return
    record.sources[url] = body
    for path in extract_paths(body):
        record.add("source", path)


def _fetch_body(url: str, cookie: str) -> str | None:
    request = urllib.request.Request(url, headers={"Cookie": cookie} if cookie else {})
    try:
        with urllib.request.urlopen(request, timeout=10, context=UNVERIFIED_TLS) as response:
            return response.read(2_000_000).decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError) as exc:
        logger.error("crawl: could not fetch source %s: %s", url, exc)
        return None


def _page_key(url: str) -> str:
    parts = urlsplit(url)
    route = f"#{parts.fragment}" if parts.fragment.startswith("/") else ""
    return (parts.path or "/") + route


def _openable(url: str) -> bool:
    path = urlsplit(url).path or "/"
    suffix = Path(path).suffix.lower()
    return not _SKIP_OPEN.search(path) and suffix in _PAGE_SUFFIXES
