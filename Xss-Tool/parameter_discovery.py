"""
parameter_discovery.py - Parameter and Injection Point Discovery Engine

Handles passive HTML parsing, JS analysis, active wordlist-based fuzzing,
and smart API/JSON endpoint detection.
"""

import re
import asyncio
import urllib.parse
import json
import logging
from dataclasses import dataclass, field
from typing import List, Optional, Set, Dict, Tuple
from enum import Enum

import httpx
from bs4 import BeautifulSoup

logger = logging.getLogger("xss_tool.discovery")


class ParamType(str, Enum):
    GET = "get"
    POST = "post"
    HEADER = "header"
    JSON = "json"
    COOKIE = "cookie"
    PATH = "path"


@dataclass
class InjectionPoint:
    url: str
    param: str
    param_type: ParamType
    original_value: str = ""
    method: str = "GET"
    form_action: Optional[str] = None
    content_type: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    body_template: Optional[str] = None   # For POST/JSON: full body with INJECT placeholder

    def __hash__(self):
        return hash((self.url, self.param, self.param_type))

    def __eq__(self, other):
        return (self.url, self.param, self.param_type) == (other.url, other.param, other.param_type)


# ---------------------------------------------------------------------------
# Built-in parameter wordlist (no external files required)
# ---------------------------------------------------------------------------

PARAM_WORDLIST: List[str] = [
    # Common application params
    "q", "s", "search", "query", "keyword", "keywords", "term", "terms",
    "name", "username", "user", "email", "login", "pass", "password",
    "id", "uid", "user_id", "userid", "pid", "postid", "post_id",
    "page", "p", "pg", "paged", "offset", "limit", "per_page",
    "url", "link", "href", "src", "redirect", "return", "returnTo",
    "return_url", "next", "prev", "back", "forward",
    "msg", "message", "error", "notice", "info", "status",
    "title", "subject", "body", "content", "text", "description",
    "comment", "comments", "review", "feedback",
    "token", "csrf", "nonce", "key", "secret",
    "ref", "referrer", "origin", "source",
    "lang", "language", "locale", "country",
    "format", "type", "mode", "view", "display",
    "sort", "order", "dir", "direction",
    "filter", "category", "tag", "tags", "label",
    "file", "filename", "path", "folder", "dir",
    "action", "method", "op", "operation",
    "data", "payload", "input", "value", "val",
    "output", "result",
    "callback", "cb", "jsonp",
    "hash", "checksum", "signature",
    "width", "height", "size",
    "from", "to", "start", "end", "date", "time",
    "code", "coupon", "promo",
    # API-style params
    "api_key", "apikey", "access_token", "auth_token",
    "v", "version", "ver",
    "fields", "include", "exclude", "expand",
    "where", "having", "group", "by",
    # WordPress / CMS specific
    "cat", "tag", "author", "m", "cpage", "day", "hour", "minute", "second",
    "w", "year", "monthnum",
    # Debug / dev
    "debug", "test", "dev", "preview",
    "trace", "profile",
]


def _normalize_url(url: str) -> str:
    """Ensure URL has a scheme."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def _extract_js_params(js_code: str) -> Set[str]:
    """Heuristically extract parameter names from JavaScript code."""
    params: Set[str] = set()
    # URLSearchParams, query string patterns
    for match in re.finditer(r'["\']([a-zA-Z_][a-zA-Z0-9_\-]{1,40})["\']', js_code):
        candidate = match.group(1)
        if len(candidate) <= 30 and not candidate.startswith("http"):
            params.add(candidate)
    # fetch/axios patterns: {params: {key: val}}
    for match in re.finditer(r'params\s*:\s*\{([^}]+)\}', js_code):
        for kv in re.finditer(r'["\']?([a-zA-Z_]\w{0,29})["\']?\s*:', match.group(1)):
            params.add(kv.group(1))
    return params


class ParameterDiscovery:
    """
    Discovers injection points across a target URL via passive and active methods.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        level: int = 1,
        headers: Optional[Dict[str, str]] = None,
        delay: float = 0.0,
        fuzz_params: bool = False,
    ):
        self.client = client
        self.level = level
        self.headers = headers or {}
        self.delay = delay
        self.fuzz_params = fuzz_params

    async def discover(self, url: str) -> List[InjectionPoint]:
        """Run all applicable discovery methods and return injection points."""
        url = _normalize_url(url)
        points: Set[InjectionPoint] = set()

        # 1. Parse URL for existing GET params
        points.update(self._parse_url_params(url))

        # 2. Passive HTML parsing
        try:
            resp = await self._fetch(url)
            if resp:
                points.update(self._parse_html(url, resp.text))
                if self.level >= 2:
                    points.update(await self._parse_external_js(url, resp.text))
        except Exception as e:
            logger.warning(f"Failed to fetch {url}: {e}")

        # 3. Active parameter fuzzing (level >= 2 or explicit flag)
        if self.level >= 2 or self.fuzz_params:
            points.update(await self._active_fuzz(url))

        # 4. API / JSON endpoint detection (level 3)
        if self.level >= 3:
            points.update(await self._detect_api_endpoints(url))

        return list(points)

    # -----------------------------------------------------------------------
    # URL param extraction
    # -----------------------------------------------------------------------

    def _parse_url_params(self, url: str) -> List[InjectionPoint]:
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        points = []
        for param, values in qs.items():
            points.append(InjectionPoint(
                url=url,
                param=param,
                param_type=ParamType.GET,
                original_value=values[0] if values else "",
                method="GET",
            ))
        return points

    # -----------------------------------------------------------------------
    # Passive HTML discovery
    # -----------------------------------------------------------------------

    def _parse_html(self, base_url: str, html: str) -> List[InjectionPoint]:
        points = []
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return points

        # Forms
        for form in soup.find_all("form"):
            action = form.get("action", "")
            method = form.get("method", "GET").upper()
            if action:
                form_url = urllib.parse.urljoin(base_url, action)
            else:
                form_url = base_url

            form_fields: Dict[str, str] = {}
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if not name:
                    continue
                value = inp.get("value", "")
                form_fields[name] = value

                param_type = ParamType.POST if method == "POST" else ParamType.GET
                points.append(InjectionPoint(
                    url=form_url,
                    param=name,
                    param_type=param_type,
                    original_value=value,
                    method=method,
                    form_action=form_url,
                ))

        # Anchor hrefs
        for tag in soup.find_all("a", href=True):
            href = tag["href"]
            full = urllib.parse.urljoin(base_url, href)
            points.extend(self._parse_url_params(full))

        # Inline JavaScript: extract params from script tags
        for script in soup.find_all("script"):
            if script.string:
                for param in _extract_js_params(script.string):
                    # Add as potential GET param if not already known
                    points.append(InjectionPoint(
                        url=base_url,
                        param=param,
                        param_type=ParamType.GET,
                        original_value="",
                        method="GET",
                    ))

        return points

    # -----------------------------------------------------------------------
    # External JS parsing
    # -----------------------------------------------------------------------

    async def _parse_external_js(self, base_url: str, html: str) -> List[InjectionPoint]:
        points = []
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return points

        js_urls = []
        for tag in soup.find_all("script", src=True):
            src = tag["src"]
            full = urllib.parse.urljoin(base_url, src)
            # Only fetch same-origin JS
            parsed_base = urllib.parse.urlparse(base_url)
            parsed_js = urllib.parse.urlparse(full)
            if parsed_base.netloc == parsed_js.netloc:
                js_urls.append(full)

        for js_url in js_urls[:5]:  # Limit to 5 JS files
            try:
                resp = await self._fetch(js_url)
                if resp and resp.text:
                    for param in _extract_js_params(resp.text):
                        points.append(InjectionPoint(
                            url=base_url,
                            param=param,
                            param_type=ParamType.GET,
                            original_value="",
                            method="GET",
                        ))
            except Exception:
                pass

        return points

    # -----------------------------------------------------------------------
    # Active parameter fuzzing
    # -----------------------------------------------------------------------

    async def _active_fuzz(self, url: str) -> List[InjectionPoint]:
        """
        Probe each word in the wordlist as a GET parameter.
        Detect valid params via response length change or reflection.
        """
        points = []
        probe = "xss_probe_" + "".join(re.findall(r'[a-z]', url)[-6:]) if url else "xss_probe_test"

        # Baseline request
        baseline = await self._fetch(url)
        if not baseline:
            return points
        baseline_len = len(baseline.text)

        parsed = urllib.parse.urlparse(url)
        base_params = urllib.parse.parse_qs(parsed.query)

        # Test in batches to reduce requests
        batch_size = 10
        for i in range(0, len(PARAM_WORDLIST), batch_size):
            batch = PARAM_WORDLIST[i:i + batch_size]
            # Build URL with all batch params at once as a quick check
            test_params = dict(base_params)
            for param in batch:
                test_params[param] = probe
            new_qs = urllib.parse.urlencode(test_params, doseq=True)
            test_url = urllib.parse.urlunparse(parsed._replace(query=new_qs))

            try:
                resp = await self._fetch(test_url)
                if not resp:
                    continue
                # If probe is reflected, narrow down which param caused it
                if probe in resp.text:
                    for param in batch:
                        sp = dict(base_params)
                        sp[param] = probe
                        nqs = urllib.parse.urlencode(sp, doseq=True)
                        tu = urllib.parse.urlunparse(parsed._replace(query=nqs))
                        r2 = await self._fetch(tu)
                        if r2 and probe in r2.text:
                            points.append(InjectionPoint(
                                url=url,
                                param=param,
                                param_type=ParamType.GET,
                                original_value="",
                                method="GET",
                            ))
                            logger.info(f"[DISCOVERY] Active: found param '{param}' in {url}")
                elif abs(len(resp.text) - baseline_len) > 50:
                    # Length changed — individual probing
                    for param in batch:
                        sp = dict(base_params)
                        sp[param] = probe
                        nqs = urllib.parse.urlencode(sp, doseq=True)
                        tu = urllib.parse.urlunparse(parsed._replace(query=nqs))
                        r2 = await self._fetch(tu)
                        if r2 and abs(len(r2.text) - baseline_len) > 30:
                            points.append(InjectionPoint(
                                url=url,
                                param=param,
                                param_type=ParamType.GET,
                                original_value="",
                                method="GET",
                            ))
            except Exception:
                pass

            if self.delay > 0:
                await asyncio.sleep(self.delay)

        return points

    # -----------------------------------------------------------------------
    # API / JSON endpoint detection
    # -----------------------------------------------------------------------

    async def _detect_api_endpoints(self, url: str) -> List[InjectionPoint]:
        """Detect API endpoints and attempt JSON body injection."""
        points = []
        parsed = urllib.parse.urlparse(url)

        api_paths = ["/api/", "/graphql", "/v1/", "/v2/", "/rest/", "/json/"]
        for api_path in api_paths:
            if api_path in parsed.path:
                # Try POST with JSON body
                test_body = json.dumps({"q": "test", "query": "test", "input": "test"})
                try:
                    resp = await self.client.post(
                        url,
                        content=test_body,
                        headers={**self.headers, "Content-Type": "application/json"},
                        follow_redirects=True,
                        timeout=10,
                    )
                    if resp.status_code < 500:
                        # Endpoint seems alive — add JSON injection points
                        for param in ["q", "query", "input", "search", "data"]:
                            points.append(InjectionPoint(
                                url=url,
                                param=param,
                                param_type=ParamType.JSON,
                                original_value="",
                                method="POST",
                                content_type="application/json",
                                body_template=json.dumps({param: "INJECT"}),
                            ))
                except Exception:
                    pass

        return points

    # -----------------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------------

    async def _fetch(self, url: str, **kwargs) -> Optional[httpx.Response]:
        try:
            if self.delay > 0:
                await asyncio.sleep(self.delay + (0.1 * (hash(url) % 5)))
            resp = await self.client.get(
                url,
                headers=self.headers,
                follow_redirects=True,
                timeout=15,
                **kwargs,
            )
            return resp
        except Exception as e:
            logger.debug(f"Fetch error {url}: {e}")
            return None


# ---------------------------------------------------------------------------
# Burp Suite raw request parser
# ---------------------------------------------------------------------------

def parse_burp_request(raw: str, base_url: Optional[str] = None) -> Tuple[str, str, Dict, str]:
    """
    Parse a raw Burp Suite HTTP request.
    Returns: (url, method, headers_dict, body)
    """
    lines = raw.strip().splitlines()
    if not lines:
        raise ValueError("Empty request")

    # First line: METHOD /path HTTP/1.x
    parts = lines[0].split(" ")
    method = parts[0].upper()
    path = parts[1] if len(parts) > 1 else "/"

    headers: Dict[str, str] = {}
    host = ""
    body_start = None

    for i, line in enumerate(lines[1:], start=1):
        if line == "":
            body_start = i + 1
            break
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
            if k.strip().lower() == "host":
                host = v.strip()

    body = "\n".join(lines[body_start:]) if body_start else ""

    # Build URL
    if base_url:
        url = urllib.parse.urljoin(base_url, path)
    elif host:
        scheme = "https" if ":443" in host or not host.endswith(":80") else "http"
        url = f"{scheme}://{host}{path}"
    else:
        url = path

    return url, method, headers, body
