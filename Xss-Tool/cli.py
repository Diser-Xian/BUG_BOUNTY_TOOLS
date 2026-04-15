"""
cli.py - Command-Line Interface for the XSS Scanner

Usage:
    xss-tool --url https://target.com
    xss-tool --file urls.txt
    xss-tool --burp request.txt
    xss-tool --url https://target.com --level 3 --threads 10 --output results.json
"""

import asyncio
import argparse
import json
import logging
import os
import sys
import time
import urllib.parse
from typing import List, Optional

import httpx

# Local imports
from scanner import Scanner, ScanConfig, ScanResult
from analyzer import FindingSeverity
from parameter_discovery import parse_burp_request
from crawler import Crawler, CrawlConfig


# ---------------------------------------------------------------------------
# Terminal color helpers (no external deps)
# ---------------------------------------------------------------------------

class Color:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

    @staticmethod
    def supports_color() -> bool:
        return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

    @classmethod
    def fmt(cls, text: str, *codes: str) -> str:
        if not cls.supports_color():
            return text
        return "".join(codes) + text + cls.RESET


def _banner():
    banner = r"""
  ██╗  ██╗███████╗███████╗    ████████╗ ██████╗  ██████╗ ██╗
  ╚██╗██╔╝██╔════╝██╔════╝    ╚══██╔══╝██╔═══██╗██╔═══██╗██║
   ╚███╔╝ ███████╗███████╗       ██║   ██║   ██║██║   ██║██║
   ██╔██╗ ╚════██║╚════██║       ██║   ██║   ██║██║   ██║██║
  ██╔╝ ██╗███████║███████║       ██║   ╚██████╔╝╚██████╔╝███████╗
  ╚═╝  ╚═╝╚══════╝╚══════╝       ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝

  XSS Scanner | Authorized Bug Bounty Testing Only
  Level: 1-3 | Playwright Verification | Context-Aware Payloads
"""
    print(Color.fmt(banner, Color.CYAN, Color.BOLD))


def _setup_logging(verbose: bool):
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s [%(levelname)s] %(name)s — %(message)s"
    logging.basicConfig(level=level, format=fmt, datefmt="%H:%M:%S")
    # Quiet noisy libraries
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("playwright").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


# ---------------------------------------------------------------------------
# Output / Reporting
# ---------------------------------------------------------------------------

def print_summary(result: ScanResult):
    """Print a clean CLI summary of scan results."""
    print()
    print(Color.fmt("=" * 70, Color.BOLD))
    print(Color.fmt(f"  SCAN COMPLETE — {result.url}", Color.BOLD))
    print(Color.fmt("=" * 70, Color.BOLD))
    print(f"  Time:            {result.scan_time:.1f}s")
    print(f"  Parameters:      {result.total_params}")
    print(f"  Payloads sent:   {result.total_payloads_sent}")
    print(f"  Confirmed XSS:   {Color.fmt(str(len(result.confirmed())), Color.RED, Color.BOLD)}")
    print(f"  Possible XSS:    {Color.fmt(str(len(result.possible())), Color.YELLOW, Color.BOLD)}")
    print()

    if result.findings:
        print(Color.fmt("  FINDINGS", Color.BOLD))
        print(Color.fmt("  " + "-" * 66, Color.DIM))
        for f in result.findings:
            if f.severity == FindingSeverity.CONFIRMED_XSS:
                icon = Color.fmt("  [CONFIRMED]", Color.RED, Color.BOLD)
            elif f.severity == FindingSeverity.POSSIBLE_XSS:
                icon = Color.fmt("  [POSSIBLE] ", Color.YELLOW, Color.BOLD)
            else:
                continue

            print(f"{icon} {f.url}")
            print(f"             Param:   {Color.fmt(f.param, Color.CYAN)}")
            print(f"             Payload: {Color.fmt(f.payload[:80], Color.MAGENTA)}{'...' if len(f.payload) > 80 else ''}")
            print(f"             Context: {f.reflection_analysis.context.value}")
            print(f"             Evidence:{f.evidence}")
            if f.dom_sink:
                print(f"             DOM Sink:{Color.fmt(f.dom_sink, Color.RED)}")
            if f.screenshot:
                print(f"             Screenshot: {f.screenshot}")
            print()
    else:
        print(Color.fmt("  No vulnerabilities found.", Color.GREEN))

    print(Color.fmt("=" * 70, Color.BOLD))
    print()


def save_report(results: List[ScanResult], output_file: str):
    """Save JSON report to file."""
    report = {
        "tool": "xss-tool",
        "scan_count": len(results),
        "results": [r.to_dict() for r in results],
    }
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)
    print(Color.fmt(f"  Report saved to: {output_file}", Color.GREEN))


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="xss-tool",
        description="Context-aware XSS scanner with Playwright execution verification.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  xss-tool --url https://target.com/search?q=test
  xss-tool --file targets.txt --level 2 --threads 5
  xss-tool --burp request.txt --level 3 --output report.json
  xss-tool --url https://target.com --crawl --level 2 --delay 1

IMPORTANT: Only use against systems you are authorized to test.
        """,
    )

    # Input
    inp = p.add_argument_group("Input")
    inp.add_argument("--url", "-u", help="Target URL to scan")
    inp.add_argument("--file", "-f", help="File containing URLs (one per line)")
    inp.add_argument("--burp", "-b", help="Raw Burp Suite HTTP request file")

    # Scan options
    scan = p.add_argument_group("Scan Options")
    scan.add_argument("--level", "-l", type=int, choices=[1, 2, 3], default=1,
                      help="Scan depth level (1=fast, 2=balanced, 3=deep). Default: 1")
    scan.add_argument("--full", action="store_true",
                      help="Alias for --level 3 with all features enabled")
    scan.add_argument("--find-params", action="store_true",
                      help="Enable passive parameter discovery")
    scan.add_argument("--param-fuzz", action="store_true",
                      help="Active parameter wordlist fuzzing")
    scan.add_argument("--crawl", action="store_true",
                      help="Crawl target to discover additional endpoints")
    scan.add_argument("--crawl-depth", type=int, default=2,
                      help="Max crawl depth (default: 2)")
    scan.add_argument("--mutations", action="store_true",
                      help="Apply payload mutation engine (level 3 recommended)")
    scan.add_argument("--no-browser", action="store_true",
                      help="Disable Playwright browser verification (reflection only)")

    # Request options
    req = p.add_argument_group("Request Options")
    req.add_argument("--delay", "-d", type=float, default=0.5,
                     help="Delay between requests in seconds (default: 0.5)")
    req.add_argument("--threads", "-t", type=int, default=5,
                     help="Concurrent threads (default: 5)")
    req.add_argument("--timeout", type=int, default=15,
                     help="Request timeout in seconds (default: 15)")
    req.add_argument("--header", "-H", action="append", default=[],
                     help="Custom header (format: 'Name: Value'). Repeatable.")
    req.add_argument("--cookie", "-c", help="Cookie string (format: 'key=val; key2=val2')")
    req.add_argument("--proxy", help="HTTP proxy URL (e.g., http://127.0.0.1:8080)")
    req.add_argument("--user-agent", help="Custom User-Agent string")

    # Output
    out = p.add_argument_group("Output")
    out.add_argument("--output", "-o", help="Save JSON report to file")
    out.add_argument("--screenshots", help="Directory to save execution screenshots (default: screenshots/)")
    out.add_argument("--verbose", "-v", action="store_true", help="Verbose debug logging")
    out.add_argument("--quiet", "-q", action="store_true", help="Minimal output")

    return p


# ---------------------------------------------------------------------------
# Main async entrypoint
# ---------------------------------------------------------------------------

async def async_main(args: argparse.Namespace):
    if not args.quiet:
        _banner()

    _setup_logging(args.verbose)
    logger = logging.getLogger("xss_tool.cli")

    # --full flag = level 3 + all features
    if args.full:
        args.level = 3
        args.find_params = True
        args.param_fuzz = True
        args.mutations = True

    # Parse custom headers
    custom_headers = {}
    for h in args.header:
        if ":" in h:
            k, _, v = h.partition(":")
            custom_headers[k.strip()] = v.strip()

    # Build scan config
    config = ScanConfig(
        level=args.level,
        threads=args.threads,
        delay=args.delay,
        timeout=args.timeout,
        use_browser=not args.no_browser,
        find_params=args.find_params,
        param_fuzz=args.param_fuzz,
        output_file=args.output,
        screenshot_dir=args.screenshots or "screenshots",
        headers=custom_headers,
        cookies=args.cookie or "",
        proxy=args.proxy,
        user_agent=args.user_agent,
        apply_mutations=args.mutations,
    )

    # Collect target URLs
    urls: List[str] = []

    if args.url:
        urls.append(args.url)

    if args.file:
        try:
            with open(args.file) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        urls.append(line)
        except FileNotFoundError:
            print(Color.fmt(f"Error: File not found: {args.file}", Color.RED))
            sys.exit(1)

    if args.burp:
        try:
            with open(args.burp) as f:
                raw = f.read()
            url, method, headers, body = parse_burp_request(raw)
            custom_headers.update(headers)
            urls.append(url)
            logger.info(f"Parsed Burp request: {method} {url}")
        except Exception as e:
            print(Color.fmt(f"Error parsing Burp request: {e}", Color.RED))
            sys.exit(1)

    if not urls:
        print(Color.fmt("Error: No target URLs provided. Use --url, --file, or --burp.", Color.RED))
        sys.exit(1)

    # Optional crawler to expand URL set
    if args.crawl and urls:
        print(Color.fmt(f"  Crawling {urls[0]} (depth={args.crawl_depth})...", Color.CYAN))
        async with httpx.AsyncClient(verify=False, timeout=args.timeout) as client:
            crawl_config = CrawlConfig(
                max_depth=args.crawl_depth,
                max_urls=200,
                delay=args.delay,
                headers=custom_headers,
            )
            crawler = Crawler(crawl_config, client)
            crawled = await crawler.crawl(urls[0])
            # Add newly discovered URLs (deduplicated)
            existing = set(urls)
            for u in crawled:
                if u not in existing:
                    urls.append(u)
        print(Color.fmt(f"  Crawl complete. Total URLs to scan: {len(urls)}", Color.CYAN))

    # Print scan configuration
    if not args.quiet:
        print(Color.fmt(f"  Target URLs:    {len(urls)}", Color.WHITE))
        print(Color.fmt(f"  Scan Level:     {config.level}", Color.WHITE))
        print(Color.fmt(f"  Threads:        {config.threads}", Color.WHITE))
        print(Color.fmt(f"  Browser:        {'Yes' if config.use_browser else 'No'}", Color.WHITE))
        print(Color.fmt(f"  Delay:          {config.delay}s", Color.WHITE))
        print()

    # Run scans
    scanner = Scanner(config)
    all_results: List[ScanResult] = []

    for url in urls:
        if not args.quiet:
            print(Color.fmt(f"  Scanning: {url}", Color.CYAN))
        try:
            result = await scanner.scan(url)
            all_results.append(result)
            if not args.quiet:
                print_summary(result)
        except KeyboardInterrupt:
            print(Color.fmt("\n  Scan interrupted by user.", Color.YELLOW))
            break
        except Exception as e:
            logger.error(f"Scan failed for {url}: {e}")
            if args.verbose:
                import traceback
                traceback.print_exc()

    # Save report
    if args.output and all_results:
        save_report(all_results, args.output)

    # Exit code: 1 if confirmed XSS found
    total_confirmed = sum(len(r.confirmed()) for r in all_results)
    sys.exit(1 if total_confirmed > 0 else 0)


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print(Color.fmt("\n  Interrupted.", Color.YELLOW))
        sys.exit(130)


if __name__ == "__main__":
    main()
