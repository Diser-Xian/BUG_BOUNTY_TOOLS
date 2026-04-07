#!/usr/bin/env python3
import argparse
import asyncio
import hashlib
import json
import logging
import math
import random
import re
import sys
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx
from deepdiff import DeepDiff

# ---------------------------
# Logging
# ---------------------------
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
logger = logging.getLogger("bac_scanner")

# ---------------------------
# Data classes
# ---------------------------
@dataclass
class Finding:
    url: str
    status_code: int
    diff: Any
    sensitive_indicators: List[str]
    baseline_status: int

# ---------------------------
# Helpers
# ---------------------------
def is_json_response(resp: httpx.Response) -> bool:
    ctype = resp.headers.get("Content-Type", "")
    return "application/json" in ctype.lower()

def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()

def entropy(s: str) -> float:
    """Shannon entropy estimate for a string."""
    if not s:
        return 0.0
    probs = [float(s.count(c)) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)

# ---------------------------
# Sensitive data detection
# ---------------------------
SIMPLE_PATTERNS = [r"\bemail\b", r"\busername\b", r"\btoken\b", r"\bpassword\b", r"\bsecret\b"]
TOKEN_LIKE = re.compile(r"[A-Za-z0-9_\-]{20,}")  # long alnum strings often tokens

def detect_sensitive_data(text: str) -> List[str]:
    findings: List[str] = []
    for p in SIMPLE_PATTERNS:
        if re.search(p, text, re.IGNORECASE):
            findings.append(p.strip("\\b"))
    for m in TOKEN_LIKE.findall(text):
        # flag token-like strings with high entropy
        if entropy(m) > 3.5:
            findings.append("token_like")
            break
    return findings

# ---------------------------
# Response comparison
# ---------------------------
def compare_responses(base: httpx.Response, new: httpx.Response) -> Optional[Any]:
    try:
        if is_json_response(base) and is_json_response(new):
            base_json = base.json()
            new_json = new.json()
            diff = DeepDiff(base_json, new_json, ignore_order=True)
            if diff:
                return diff.to_dict() if hasattr(diff, "to_dict") else diff
            return None
    except Exception:
        # fall through to text comparison
        logger.debug("JSON diff failed, falling back to text diff", exc_info=True)

    # Normalize whitespace for text comparison
    base_text = (base.text or "").strip()
    new_text = (new.text or "").strip()
    if base_text == new_text:
        return None
    if len(base_text) != len(new_text):
        return {"text_length": {"base": len(base_text), "new": len(new_text)}}
    if sha256_text(base_text) != sha256_text(new_text):
        return {"hash_diff": True}
    return None

# ---------------------------
# Safe URL mutation
# ---------------------------
def build_test_url(template: str, id_value: int) -> str:
    """
    Replace a single {id} placeholder if present; otherwise replace the last numeric path segment.
    """
    if "{id}" in template:
        return template.replace("{id}", str(id_value))
    parsed = urlparse(template)
    path = parsed.path
    # replace only the last numeric segment in the path
    segments = path.rstrip("/").split("/")
    for i in range(len(segments) - 1, -1, -1):
        if re.fullmatch(r"\d+", segments[i]):
            segments[i] = str(id_value)
            break
    new_path = "/".join(segments)
    rebuilt = parsed._replace(path=new_path).geturl()
    # if template lacked scheme, urlparse may have put host in path; fallback to simple substitution
    if not parsed.scheme:
        # try simple substitution of digits in path only
        return re.sub(r"(?<=/)\d+(?=/|$)", str(id_value), template, count=1)
    return rebuilt

# ---------------------------
# HTTP fetch with retries/backoff
# ---------------------------
async def fetch_with_retries(client: httpx.AsyncClient, method: str, url: str,
                             headers: Optional[Dict[str, str]] = None,
                             json_body: Optional[Dict[str, Any]] = None,
                             timeout: float = 10.0,
                             max_retries: int = 3) -> Optional[httpx.Response]:
    backoff = 0.5
    for attempt in range(1, max_retries + 1):
        try:
            if method.upper() == "GET":
                resp = await client.get(url, headers=headers, timeout=timeout)
            else:
                resp = await client.post(url, headers=headers, json=json_body, timeout=timeout)
            return resp
        except (httpx.TransportError, httpx.ReadTimeout) as e:
            logger.debug("Request attempt %d failed for %s: %s", attempt, url, e)
            if attempt == max_retries:
                logger.error("Max retries reached for %s", url)
                return None
            await asyncio.sleep(backoff + random.random() * 0.2)
            backoff *= 2
        except Exception as e:
            logger.exception("Unexpected error fetching %s: %s", url, e)
            return None
    return None

# ---------------------------
# Scan single endpoint
# ---------------------------
async def scan_endpoint(semaphore: asyncio.Semaphore,
                        client: httpx.AsyncClient,
                        method: str,
                        url_template: str,
                        start: int,
                        end: int,
                        headers: Optional[Dict[str, str]] = None,
                        body_template: Optional[Dict[str, Any]] = None,
                        jitter: float = 0.05) -> List[Finding]:
    findings: List[Finding] = []
    async with semaphore:
        # baseline: use template with start value
        baseline_url = build_test_url(url_template, start)
        baseline_body = None
        if body_template:
            baseline_body = json.loads(json.dumps(body_template))  # deep copy
            # replace numeric placeholders in body if present
            for k, v in baseline_body.items():
                if isinstance(v, int):
                    baseline_body[k] = start
        base_resp = await fetch_with_retries(client, method, baseline_url, headers=headers, json_body=baseline_body)
        if not base_resp:
            logger.error("Failed baseline request for %s", url_template)
            return findings
        base_status = base_resp.status_code

        tasks = []
        id_values = list(range(start, end + 1))
        for i in id_values:
            test_url = build_test_url(url_template, i)
            if body_template:
                test_body = json.loads(json.dumps(body_template))
                for k, v in test_body.items():
                    if isinstance(v, int):
                        test_body[k] = i
                tasks.append((i, test_url, test_body))
            else:
                tasks.append((i, test_url, None))

        # run requests in batches to avoid huge concurrency spikes
        coros = []
        for i, test_url, test_body in tasks:
            coros.append(fetch_with_retries(client, method, test_url, headers=headers, json_body=test_body))
            # small jitter to avoid burst
            await asyncio.sleep(jitter)

        responses = await asyncio.gather(*coros)
        for idx, resp in zip(id_values, responses):
            if resp is None:
                continue
            diff = compare_responses(base_resp, resp)
            if diff:
                sensitive = detect_sensitive_data(resp.text or "")
                finding = Finding(
                    url=build_test_url(url_template, idx),
                    status_code=resp.status_code,
                    diff=diff,
                    sensitive_indicators=sensitive,
                    baseline_status=base_status,
                )
                findings.append(finding)
                logger.info("[!] Possible IDOR/BAC: %s (status %d)", finding.url, resp.status_code)
    return findings

# ---------------------------
# Burp request parsing
# ---------------------------
def parse_burp_request(file_path: str) -> Tuple[str, str, Dict[str, str], Optional[Dict[str, Any]]]:
    """
    Parse a raw HTTP request exported from Burp or similar.
    Returns (method, full_url, headers, json_body_or_None)
    """
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        raw = f.read()
    # split headers and body
    parts = raw.split("\r\n\r\n", 1) if "\r\n\r\n" in raw else raw.split("\n\n", 1)
    header_block = parts[0]
    body_block = parts[1] if len(parts) > 1 else ""
    lines = header_block.splitlines()
    request_line = lines[0].strip()
    try:
        method, path, _ = request_line.split()
    except ValueError:
        raise ValueError("Invalid request line in Burp file")
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ": " in line:
            k, v = line.split(": ", 1)
            headers[k.strip()] = v.strip()
    # build URL
    host = headers.get("Host", "")
    scheme = "https" if headers.get("X-Forwarded-Proto", "").lower() == "https" or headers.get("Referer", "").startswith("https") else "https"
    if path.startswith("http://") or path.startswith("https://"):
        full_url = path
    else:
        full_url = f"{scheme}://{host}{path}"
    # parse body if JSON
    body = None
    content_type = headers.get("Content-Type", "")
    if body_block and "application/json" in content_type.lower():
        try:
            body = json.loads(body_block.strip())
        except Exception:
            body = None
    return method.upper(), full_url, headers, body

# ---------------------------
# Main
# ---------------------------
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Safe BAC/IDOR scanner (authorized testing only)")
    p.add_argument("--file", help="File with endpoints (one per line). Use {id} placeholder or numeric path segments.")
    p.add_argument("--burp", help="Raw Burp request file to auto-extract URL/method/headers/body")
    p.add_argument("--url", help="Single URL template (e.g., https://example.com/user/{id} or https://example.com/user/1001)")
    p.add_argument("--start", type=int, default=1001)
    p.add_argument("--end", type=int, default=1020)
    p.add_argument("--method", default="GET")
    p.add_argument("--cookie", help="Session cookie")
    p.add_argument("--concurrency", type=int, default=10)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--output", help="JSON output file for findings", default="findings.json")
    p.add_argument("--confirm-authorized", action="store_true", help="I confirm I have authorization to test these targets")
    p.add_argument("--verbose", action="store_true")
    return p

def validate_url_template(t: str) -> bool:
    # basic check: must contain {id} or at least one numeric segment
    if "{id}" in t:
        return True
    parsed = urlparse(t)
    if parsed.scheme and parsed.netloc:
        if re.search(r"/\d+(/|$)", parsed.path):
            return True
    # allow plain paths too
    if re.search(r"/\d+(/|$)", t):
        return True
    return False

def main():
    args = build_arg_parser().parse_args()
    if args.verbose:
        logger.setLevel(logging.DEBUG)

    if not args.confirm_authorized:
        logger.error("This tool requires explicit authorization to run. Re-run with --confirm-authorized if you have permission.")
        sys.exit(1)

    endpoints: List[Tuple[str, str, Optional[Dict[str, Any]]]] = []
    headers: Dict[str, str] = {}
    body_template: Optional[Dict[str, Any]] = None
    method = args.method.upper()

    if args.burp:
        method, url, headers, body_template = parse_burp_request(args.burp)
        if args.cookie:
            headers["Cookie"] = args.cookie
        endpoints.append((method, url, body_template))
    elif args.file:
        with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                if not validate_url_template(line):
                    logger.warning("Skipping suspicious template (no numeric segment or {id}): %s", line)
                    continue
                endpoints.append((method, line, None))
        if args.cookie:
            headers["Cookie"] = args.cookie
    elif args.url:
        if not validate_url_template(args.url):
            logger.warning("Provided URL does not contain numeric segment or {id}. Proceeding but results may be unexpected.")
        if args.cookie:
            headers["Cookie"] = args.cookie
        endpoints.append((method, args.url, None))
    else:
        logger.error("Provide --url, --file, or --burp")
        sys.exit(1)

    semaphore = asyncio.Semaphore(args.concurrency)

    async def run():
        limits = httpx.Limits(max_connections=args.concurrency, max_keepalive_connections=10)
        async with httpx.AsyncClient(limits=limits) as client:
            all_findings: Dict[str, List[Dict[str, Any]]] = {}
            tasks = []
            for m, url_t, body in endpoints:
                tasks.append(scan_endpoint(semaphore, client, m, url_t, args.start, args.end, headers, body))
            results = await asyncio.gather(*tasks)
            # flatten and serialize
            for (m, url_t, _), findings in zip(endpoints, results):
                all_findings[url_t] = [asdict(f) for f in findings]
            # write output
            with open(args.output, "w", encoding="utf-8") as out_f:
                json.dump(all_findings, out_f, indent=2)
            logger.info("Scan complete. Findings written to %s", args.output)

    asyncio.run(run())

if __name__ == "__main__":
    main()
