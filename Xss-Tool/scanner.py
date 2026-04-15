"""
scanner.py - Core XSS Scanning Engine

Orchestrates parameter discovery, payload injection, reflection analysis,
and browser-based execution verification. Implements async concurrency,
rate limiting, retry logic, and CSP-aware payload selection.
"""

import asyncio
import logging
import json
import re
import random
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Set, Tuple
from enum import Enum

import httpx

from parameter_discovery import InjectionPoint, ParamType, ParameterDiscovery
from payload_engine import PayloadEngine, Payload, InjectionContext, PayloadCategory
from analyzer import Analyzer, Finding, FindingSeverity, ReflectionAnalysis
from browser_engine import BrowserEngine, ExecutionResult

logger = logging.getLogger("xss_tool.scanner")

# ---------------------------------------------------------------------------
# User-Agent rotation pool
# ---------------------------------------------------------------------------
_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
]


@dataclass
class ScanConfig:
    level: int = 1
    threads: int = 5
    delay: float = 0.5
    timeout: int = 15
    use_browser: bool = True
    find_params: bool = False
    param_fuzz: bool = False
    output_file: Optional[str] = None
    screenshot_dir: Optional[str] = "screenshots"
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: str = ""
    proxy: Optional[str] = None
    user_agent: Optional[str] = None
    max_retries: int = 2
    jitter: float = 0.3      # Random ±jitter added to delay
    apply_mutations: bool = False  # Apply mutation engine


@dataclass
class ScanResult:
    url: str
    total_params: int = 0
    total_payloads_sent: int = 0
    findings: List[Finding] = field(default_factory=list)
    scan_time: float = 0.0
    error: Optional[str] = None

    def confirmed(self) -> List[Finding]:
        return [f for f in self.findings if f.severity == FindingSeverity.CONFIRMED_XSS]

    def possible(self) -> List[Finding]:
        return [f for f in self.findings if f.severity == FindingSeverity.POSSIBLE_XSS]

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "scan_time_seconds": round(self.scan_time, 2),
            "total_params_tested": self.total_params,
            "total_payloads_sent": self.total_payloads_sent,
            "confirmed_xss": len(self.confirmed()),
            "possible_xss": len(self.possible()),
            "findings": [f.to_dict() for f in self.findings],
        }


class Scanner:
    """
    Main scanning engine. Coordinates discovery, injection, and verification.
    """

    def __init__(self, config: ScanConfig):
        self.config = config
        self.analyzer = Analyzer()
        self.semaphore = asyncio.Semaphore(config.threads)
        self._seen_params: Set[Tuple[str, str]] = set()   # (url, param) dedup
        self._findings: List[Finding] = []
        self._findings_lock = asyncio.Lock()
        self._request_count = 0

    # -----------------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------------

    async def scan(self, url: str) -> ScanResult:
        """Full scan of a single URL."""
        start = time.monotonic()
        result = ScanResult(url=url)

        try:
            async with self._build_client() as client:
                # Set up browser if needed
                browser = None
                if self.config.use_browser and self.config.level >= 2:
                    browser = BrowserEngine(
                        headless=True,
                        timeout=8000,
                        screenshot_dir=self.config.screenshot_dir,
                        extra_headers=self._build_headers(),
                    )
                    await browser.start()

                try:
                    # 1. Parameter discovery
                    discovery = ParameterDiscovery(
                        client=client,
                        level=self.config.level,
                        headers=self._build_headers(),
                        delay=self.config.delay,
                        fuzz_params=self.config.param_fuzz,
                    )
                    injection_points = await discovery.discover(url)
                    logger.info(f"Discovered {len(injection_points)} injection points")
                    result.total_params = len(injection_points)

                    # 2. CSP detection
                    csp = await self._get_csp(client, url)
                    if csp:
                        logger.info(f"CSP detected: {csp[:100]}...")

                    # 3. Build payload engine
                    payload_engine = PayloadEngine(level=self.config.level)
                    logger.info(f"Payload library: {payload_engine.count()} templates loaded")

                    # 4. Inject payloads concurrently
                    tasks = []
                    for point in injection_points:
                        key = (point.url, point.param)
                        if key in self._seen_params:
                            continue
                        self._seen_params.add(key)

                        task = asyncio.create_task(
                            self._scan_point(
                                client=client,
                                point=point,
                                payload_engine=payload_engine,
                                browser=browser,
                                csp=csp,
                            )
                        )
                        tasks.append(task)

                    point_results = await asyncio.gather(*tasks, return_exceptions=True)
                    for pr in point_results:
                        if isinstance(pr, list):
                            self._findings.extend(pr)
                            result.total_payloads_sent += len(pr) * 1  # approx

                    result.findings = self._deduplicate(self._findings)

                finally:
                    if browser:
                        await browser.stop()

        except Exception as e:
            result.error = str(e)
            logger.error(f"Scan error: {e}")

        result.scan_time = time.monotonic() - start
        return result

    # -----------------------------------------------------------------------
    # Per-injection-point scanning
    # -----------------------------------------------------------------------

    async def _scan_point(
        self,
        client: httpx.AsyncClient,
        point: InjectionPoint,
        payload_engine: PayloadEngine,
        browser: Optional[BrowserEngine],
        csp: Optional[str],
    ) -> List[Finding]:
        """Scan a single injection point with all applicable payloads."""
        findings = []

        # Determine context-appropriate payloads
        context = await self._probe_context(client, point)
        payloads = payload_engine.get_context_payloads(context)

        # Add mutations for level 3
        if self.config.level >= 3 and self.config.apply_mutations:
            extra = []
            for p in payloads[:20]:  # Mutate first 20
                extra.extend(payload_engine.mutate(p))
            payloads.extend(extra)

        # Filter by CSP constraints
        if csp:
            payloads = self._filter_by_csp(payloads, csp)

        # Negative test — establish baseline reflection behavior
        benign = "xss_benign_test_12345"
        benign_resp = await self._inject(client, point, benign)
        benign_reflected = benign_resp and benign in benign_resp.text

        # Track which tokens we're waiting for
        pending: Dict[str, Tuple[Payload, InjectionPoint]] = {}

        for payload in payloads:
            async with self.semaphore:
                await self._sleep_with_jitter()
                resp = await self._inject_with_retry(client, point, payload.rendered)
                if not resp:
                    continue

                # Analyze reflection
                analysis, payload_intact = self.analyzer.analyze_payload_reflection(
                    resp.text, payload.token, payload.rendered
                )

                # Skip if benign values are also reflected (FP avoidance)
                if benign_reflected and analysis.reflection_type.value == "exact":
                    # Any value reflects — low confidence
                    if analysis.sanitization.value != "none":
                        continue

                severity = self.analyzer.score_finding(analysis, execution_confirmed=False)

                if severity == FindingSeverity.NOT_VULNERABLE:
                    continue

                # We have a possible reflection — verify with browser
                execution_result: Optional[ExecutionResult] = None
                if browser and self.config.level >= 2 and payload_intact:
                    inj_url = self._build_injection_url(point, payload.rendered)
                    execution_result = await browser.verify_execution(
                        url=inj_url,
                        token=payload.token,
                        method=point.method,
                        post_data=self._build_post_body(point, payload.rendered) if point.method == "POST" else None,
                    )

                execution_confirmed = execution_result.executed if execution_result else False
                final_severity = self.analyzer.score_finding(analysis, execution_confirmed)

                if final_severity == FindingSeverity.NOT_VULNERABLE:
                    continue

                finding = Finding(
                    url=point.url,
                    param=point.param,
                    payload=payload.rendered,
                    token=payload.token,
                    reflection_analysis=analysis,
                    severity=final_severity,
                    confirmed_execution=execution_confirmed,
                    dom_sink=execution_result.dom_sink if execution_result else None,
                    evidence=(
                        execution_result.trigger_type if execution_result and execution_result.executed
                        else f"Reflected in {analysis.context.value}"
                    ),
                    response_excerpt=analysis.raw_reflected[:500],
                )
                if execution_result and execution_result.screenshot_path:
                    finding.screenshot = execution_result.screenshot_path

                findings.append(finding)

                sev_label = "✅ CONFIRMED" if execution_confirmed else "⚠️  POSSIBLE"
                logger.info(
                    f"{sev_label} XSS | {point.url} | param={point.param} | "
                    f"payload={payload.rendered[:60]}..."
                )

                # If confirmed, we can skip further payloads for this param (optional)
                if execution_confirmed and self.config.level < 3:
                    break

        return findings

    # -----------------------------------------------------------------------
    # Context probing
    # -----------------------------------------------------------------------

    async def _probe_context(
        self, client: httpx.AsyncClient, point: InjectionPoint
    ) -> InjectionContext:
        """
        Send a unique probe value and analyze where it appears in the response
        to determine injection context.
        """
        probe = "xssctxprobe9876"
        resp = await self._inject(client, point, probe)
        if not resp:
            return InjectionContext.UNKNOWN

        body = resp.text
        if probe not in body:
            return InjectionContext.UNKNOWN

        return self.analyzer._detect_context(body, probe)

    # -----------------------------------------------------------------------
    # HTTP injection helpers
    # -----------------------------------------------------------------------

    async def _inject(
        self,
        client: httpx.AsyncClient,
        point: InjectionPoint,
        value: str,
    ) -> Optional[httpx.Response]:
        """Send a single injection request."""
        try:
            headers = self._build_headers()

            if point.param_type == ParamType.GET:
                url = self._build_injection_url(point, value)
                return await client.get(url, headers=headers, follow_redirects=True, timeout=self.config.timeout)

            elif point.param_type == ParamType.POST:
                url = point.form_action or point.url
                data = self._build_post_data(point, value)
                ct = point.content_type or "application/x-www-form-urlencoded"
                headers["Content-Type"] = ct
                return await client.post(url, content=data, headers=headers, follow_redirects=True, timeout=self.config.timeout)

            elif point.param_type == ParamType.JSON:
                url = point.url
                body = self._build_json_body(point, value)
                headers["Content-Type"] = "application/json"
                return await client.post(url, content=body, headers=headers, follow_redirects=True, timeout=self.config.timeout)

            elif point.param_type == ParamType.HEADER:
                headers[point.param] = value
                return await client.get(point.url, headers=headers, follow_redirects=True, timeout=self.config.timeout)

        except Exception as e:
            logger.debug(f"Inject error [{point.param}]: {e}")
            return None

    async def _inject_with_retry(
        self,
        client: httpx.AsyncClient,
        point: InjectionPoint,
        value: str,
    ) -> Optional[httpx.Response]:
        """Inject with exponential backoff retry."""
        for attempt in range(self.config.max_retries + 1):
            resp = await self._inject(client, point, value)
            if resp is not None:
                return resp
            if attempt < self.config.max_retries:
                backoff = 2 ** attempt + random.uniform(0, 1)
                await asyncio.sleep(backoff)
        return None

    def _build_injection_url(self, point: InjectionPoint, value: str) -> str:
        parsed = urllib.parse.urlparse(point.url)
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        params[point.param] = [value]
        new_qs = urllib.parse.urlencode(params, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(query=new_qs))

    def _build_post_data(self, point: InjectionPoint, value: str) -> str:
        if point.body_template:
            return point.body_template.replace("INJECT", urllib.parse.quote(value))
        return urllib.parse.urlencode({point.param: value})

    def _build_post_body(self, point: InjectionPoint, value: str) -> str:
        return self._build_post_data(point, value)

    def _build_json_body(self, point: InjectionPoint, value: str) -> str:
        if point.body_template:
            return point.body_template.replace('"INJECT"', json.dumps(value))
        return json.dumps({point.param: value})

    # -----------------------------------------------------------------------
    # CSP detection and filtering
    # -----------------------------------------------------------------------

    async def _get_csp(self, client: httpx.AsyncClient, url: str) -> Optional[str]:
        try:
            resp = await client.head(url, headers=self._build_headers(), follow_redirects=True, timeout=10)
            csp = resp.headers.get("content-security-policy") or resp.headers.get("x-content-security-policy")
            return csp
        except Exception:
            return None

    def _filter_by_csp(self, payloads: List[Payload], csp: str) -> List[Payload]:
        """
        Filter or reorder payloads based on CSP directives.
        If 'unsafe-inline' is NOT in CSP, deprioritize inline script payloads.
        """
        csp_lower = csp.lower()

        if "unsafe-inline" not in csp_lower and "unsafe-eval" not in csp_lower:
            # Strict CSP — focus on DOM-based, attribute events, and nonce bypass
            return [
                p for p in payloads
                if p.category in (
                    PayloadCategory.ATTRIBUTE,
                    PayloadCategory.DOM,
                    PayloadCategory.POLYGLOT,
                )
            ]
        return payloads

    # -----------------------------------------------------------------------
    # HTTP client factory
    # -----------------------------------------------------------------------

    def _build_client(self) -> httpx.AsyncClient:
        limits = httpx.Limits(max_connections=self.config.threads * 2, max_keepalive_connections=self.config.threads)
        transport = None
        if self.config.proxy:
            transport = httpx.AsyncHTTPTransport(proxy=self.config.proxy)

        return httpx.AsyncClient(
            verify=False,
            limits=limits,
            transport=transport,
            timeout=self.config.timeout,
        )

    def _build_headers(self) -> Dict[str, str]:
        ua = self.config.user_agent or random.choice(_USER_AGENTS)
        headers = {
            "User-Agent": ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }
        if self.config.cookies:
            headers["Cookie"] = self.config.cookies
        headers.update(self.config.headers)
        return headers

    # -----------------------------------------------------------------------
    # Rate limiting
    # -----------------------------------------------------------------------

    async def _sleep_with_jitter(self):
        delay = self.config.delay + random.uniform(-self.config.jitter, self.config.jitter)
        delay = max(0, delay)
        if delay > 0:
            await asyncio.sleep(delay)

    # -----------------------------------------------------------------------
    # Deduplication
    # -----------------------------------------------------------------------

    def _deduplicate(self, findings: List[Finding]) -> List[Finding]:
        """Deduplicate findings by (url, param, payload category)."""
        seen: Set[Tuple[str, str, str]] = set()
        unique = []
        for f in findings:
            key = (f.url, f.param, f.severity.value)
            # Keep confirmed over possible for same param
            if key not in seen:
                seen.add(key)
                unique.append(f)
            else:
                # Replace with higher severity
                for i, existing in enumerate(unique):
                    if (existing.url, existing.param, existing.severity.value) == key:
                        if f.severity == FindingSeverity.CONFIRMED_XSS:
                            unique[i] = f
                        break
        return unique
