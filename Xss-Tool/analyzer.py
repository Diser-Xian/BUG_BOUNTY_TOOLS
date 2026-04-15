"""
analyzer.py - Reflection Analysis, Sanitization Detection, and Context Classification

Determines where and how user input is reflected in responses, detects
sanitization, classifies injection context, and scores findings.
"""

import re
import html
import urllib.parse
import logging
from dataclasses import dataclass, field
from typing import Optional, List, Tuple
from enum import Enum

from payload_engine import InjectionContext

logger = logging.getLogger("xss_tool.analyzer")


class ReflectionType(str, Enum):
    NONE = "none"
    EXACT = "exact"
    ENCODED_HTML = "encoded_html"
    ENCODED_URL = "encoded_url"
    PARTIAL = "partial"


class SanitizationStatus(str, Enum):
    NONE = "none"             # Not sanitized — potentially exploitable
    ENCODED = "encoded"       # Safely HTML-encoded
    STRIPPED = "stripped"     # Key chars removed
    FILTERED = "filtered"     # Partial removal
    BLOCKED = "blocked"       # Not reflected at all


class FindingSeverity(str, Enum):
    NOT_VULNERABLE = "not_vulnerable"
    POSSIBLE_XSS = "possible_xss"
    CONFIRMED_XSS = "confirmed_xss"


@dataclass
class ReflectionAnalysis:
    token: str
    reflected: bool
    reflection_type: ReflectionType
    sanitization: SanitizationStatus
    context: InjectionContext
    raw_reflected: str = ""    # Actual reflected substring found in response
    safe: bool = True          # True = sanitized, not exploitable

    # Scoring: accumulates evidence weight
    score: int = 0


@dataclass
class Finding:
    url: str
    param: str
    payload: str
    token: str
    reflection_analysis: ReflectionAnalysis
    severity: FindingSeverity
    evidence: str = ""
    screenshot: Optional[str] = None   # Path to screenshot if captured
    confirmed_execution: bool = False
    dom_sink: Optional[str] = None
    response_excerpt: str = ""

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "param": self.param,
            "payload": self.payload,
            "token": self.token,
            "severity": self.severity.value,
            "confirmed_execution": self.confirmed_execution,
            "reflection_type": self.reflection_analysis.reflection_type.value,
            "sanitization": self.reflection_analysis.sanitization.value,
            "context": self.reflection_analysis.context.value,
            "evidence": self.evidence,
            "dom_sink": self.dom_sink,
            "response_excerpt": self.response_excerpt[:500],
        }


# ---------------------------------------------------------------------------
# Non-executable context patterns — reflections here are NOT XSS
# ---------------------------------------------------------------------------

_SAFE_CONTEXT_PATTERNS = [
    re.compile(r"<!--.*?-->", re.DOTALL),                  # HTML comments
    re.compile(r"<textarea[^>]*>.*?</textarea>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<pre[^>]*>.*?</pre>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<title[^>]*>.*?</title>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<noscript[^>]*>.*?</noscript>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<style[^>]*>.*?</style>", re.DOTALL | re.IGNORECASE),
]

# Characters that, if escaped in the reflection, indicate safe sanitization
_ANGLE_BRACKET_ENTITY = re.compile(r"&lt;|&gt;|&#x3[cCeE];|&#60;|&#62;", re.IGNORECASE)
_QUOTE_ENTITY = re.compile(r"&quot;|&#x22;|&#34;|&apos;|&#x27;|&#39;", re.IGNORECASE)


class Analyzer:
    """
    Analyzes HTTP responses to detect reflection, context, and sanitization.
    """

    def analyze_reflection(
        self,
        response_body: str,
        token: str,
        payload: str,
    ) -> ReflectionAnalysis:
        """
        Main entry point. Given a response body, determine if and how
        the token/payload was reflected.
        """
        # 1. Exact token reflection
        if token in response_body:
            ctx = self._detect_context(response_body, token)
            san = self._detect_sanitization(response_body, token, payload)
            safe = san in (SanitizationStatus.ENCODED, SanitizationStatus.STRIPPED)

            # If in non-executable context, mark safe
            if self._in_safe_context(response_body, token):
                safe = True
                san = SanitizationStatus.ENCODED  # Treated as safe

            # Extract surrounding context for evidence
            idx = response_body.find(token)
            excerpt = response_body[max(0, idx - 80): idx + len(token) + 80]

            score = 5 if not safe else 1
            return ReflectionAnalysis(
                token=token,
                reflected=True,
                reflection_type=ReflectionType.EXACT,
                sanitization=san,
                context=ctx,
                raw_reflected=excerpt,
                safe=safe,
                score=score,
            )

        # 2. HTML-encoded token reflection (e.g., < became &lt;)
        encoded_token = html.escape(token)
        if encoded_token != token and encoded_token in response_body:
            return ReflectionAnalysis(
                token=token,
                reflected=True,
                reflection_type=ReflectionType.ENCODED_HTML,
                sanitization=SanitizationStatus.ENCODED,
                context=InjectionContext.UNKNOWN,
                raw_reflected=encoded_token,
                safe=True,
                score=1,
            )

        # 3. URL-encoded token
        url_encoded_token = urllib.parse.quote(token)
        if url_encoded_token != token and url_encoded_token in response_body:
            return ReflectionAnalysis(
                token=token,
                reflected=True,
                reflection_type=ReflectionType.ENCODED_URL,
                sanitization=SanitizationStatus.ENCODED,
                context=InjectionContext.UNKNOWN,
                raw_reflected=url_encoded_token,
                safe=True,
                score=1,
            )

        # 4. Partial token (first 6 chars)
        partial = token[:6]
        if len(partial) >= 4 and partial in response_body:
            return ReflectionAnalysis(
                token=token,
                reflected=True,
                reflection_type=ReflectionType.PARTIAL,
                sanitization=SanitizationStatus.FILTERED,
                context=InjectionContext.UNKNOWN,
                safe=True,
                score=2,
            )

        return ReflectionAnalysis(
            token=token,
            reflected=False,
            reflection_type=ReflectionType.NONE,
            sanitization=SanitizationStatus.BLOCKED,
            context=InjectionContext.UNKNOWN,
            safe=True,
            score=0,
        )

    def analyze_payload_reflection(
        self,
        response_body: str,
        token: str,
        payload: str,
    ) -> Tuple[ReflectionAnalysis, bool]:
        """
        Analyze both the token AND key payload characters (< > " ').
        Returns (analysis, payload_intact) where payload_intact means
        the dangerous chars were NOT escaped.
        """
        analysis = self.analyze_reflection(response_body, token, payload)

        payload_intact = False
        if analysis.reflected and analysis.reflection_type == ReflectionType.EXACT:
            # Check if the payload itself (with its angle brackets etc.) is intact
            if "<" in payload and "<" in response_body:
                # Find the reflection area and check for raw angle brackets
                idx = response_body.find(token)
                if idx != -1:
                    window = response_body[max(0, idx - 200): idx + len(payload) + 200]
                    has_raw_lt = "<" in window and "&lt;" not in window
                    has_raw_script = re.search(r"<script", window, re.IGNORECASE) is not None
                    has_raw_event = re.search(r"on(error|load|click|focus|mouseover)\s*=", window, re.IGNORECASE) is not None
                    payload_intact = has_raw_lt or has_raw_script or has_raw_event

        return analysis, payload_intact

    def _detect_context(self, html_body: str, token: str) -> InjectionContext:
        """Determine where in the HTML structure the token appears."""
        idx = html_body.find(token)
        if idx == -1:
            return InjectionContext.UNKNOWN

        # Look backwards from the token
        before = html_body[max(0, idx - 500): idx]

        # Inside a script tag?
        script_open = before.rfind("<script")
        script_close = before.rfind("</script")
        if script_open > script_close:
            # Are we in a string?
            post_script = html_body[script_open:idx]
            squote_count = post_script.count("'")
            dquote_count = post_script.count('"')
            if squote_count % 2 == 1 or dquote_count % 2 == 1:
                return InjectionContext.JS_STRING
            return InjectionContext.JS_CODE

        # Inside an HTML attribute?
        last_open_tag = before.rfind("<")
        last_close_tag = before.rfind(">")
        if last_open_tag > last_close_tag:
            # We're inside a tag definition — check if inside attribute value
            tag_so_far = before[last_open_tag:]
            if "=" in tag_so_far:
                return InjectionContext.HTML_ATTRIBUTE

        # href or src value?
        if re.search(r'href\s*=\s*["\']?[^"\'>\s]*$', before, re.IGNORECASE):
            return InjectionContext.URL_PARAM
        if re.search(r'src\s*=\s*["\']?[^"\'>\s]*$', before, re.IGNORECASE):
            return InjectionContext.URL_PARAM

        # Default: HTML body
        return InjectionContext.HTML_BODY

    def _detect_sanitization(
        self, html_body: str, token: str, payload: str
    ) -> SanitizationStatus:
        """Determine what sanitization was applied to the reflection."""
        idx = html_body.find(token)
        if idx == -1:
            return SanitizationStatus.BLOCKED

        # Find the reflected payload around the token
        window = html_body[max(0, idx - 300): idx + 300]

        # Check if < > are encoded
        if "<" in payload:
            if "&lt;" in window or "&#60;" in window or "&#x3c;" in window.lower():
                return SanitizationStatus.ENCODED

        # Check if quotes are encoded
        if '"' in payload or "'" in payload:
            if "&quot;" in window or "&#x22;" in window or "&#34;" in window:
                return SanitizationStatus.ENCODED
            if "&apos;" in window or "&#x27;" in window or "&#39;" in window:
                return SanitizationStatus.ENCODED

        # Check for stripping (e.g., <script> became empty or "script")
        if "script" in payload.lower() and "script" not in window.lower():
            return SanitizationStatus.STRIPPED

        # Check for partial filtering
        if "alert" in payload and "alert" not in window:
            return SanitizationStatus.FILTERED

        return SanitizationStatus.NONE

    def _in_safe_context(self, html_body: str, token: str) -> bool:
        """Return True if the token appears inside a non-executable HTML context."""
        idx = html_body.find(token)
        if idx == -1:
            return False

        for pattern in _SAFE_CONTEXT_PATTERNS:
            for match in pattern.finditer(html_body):
                if match.start() <= idx <= match.end():
                    return True
        return False

    def score_finding(self, analysis: ReflectionAnalysis, execution_confirmed: bool) -> FindingSeverity:
        """
        Apply a scoring model to classify the finding.
        
        Scoring:
        - Not reflected => Not Vulnerable
        - Reflected but safely sanitized => Not Vulnerable
        - Reflected, potentially unsafe => Possible XSS
        - Confirmed execution => Confirmed XSS
        """
        if execution_confirmed:
            return FindingSeverity.CONFIRMED_XSS

        if not analysis.reflected:
            return FindingSeverity.NOT_VULNERABLE

        if analysis.safe:
            return FindingSeverity.NOT_VULNERABLE

        if analysis.sanitization == SanitizationStatus.NONE:
            if analysis.context in (
                InjectionContext.HTML_BODY,
                InjectionContext.HTML_ATTRIBUTE,
                InjectionContext.JS_STRING,
                InjectionContext.JS_CODE,
                InjectionContext.URL_PARAM,
            ):
                return FindingSeverity.POSSIBLE_XSS

        return FindingSeverity.NOT_VULNERABLE

    def perform_negative_test(
        self, response_body: str, benign_value: str
    ) -> bool:
        """
        Send a benign value and check if it's reflected.
        Used to weed out cases where ANY value is reflected (false positive trap).
        Returns True if benign value is also reflected (high FP risk).
        """
        return benign_value in response_body
