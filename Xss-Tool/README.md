# XSS Tool — Production-Quality XSS Scanner

A modular, async, context-aware XSS scanner built for authorized bug bounty testing.
Confirms real JavaScript execution via Playwright rather than simple reflection detection.

---

## ⚠️ Legal Notice

**This tool must only be used against systems you are explicitly authorized to test.**
Unauthorized security testing is illegal. Always obtain written permission before scanning.

---

## Features

| Feature | L1 | L2 | L3 |
|---|---|---|---|
| Passive HTML parameter discovery | ✅ | ✅ | ✅ |
| URL parameter parsing | ✅ | ✅ | ✅ |
| Reflection detection | ✅ | ✅ | ✅ |
| Context detection (HTML/Attr/JS/URL) | ✅ | ✅ | ✅ |
| Sanitization analysis | ✅ | ✅ | ✅ |
| Basic payloads (~50) | ✅ | ✅ | ✅ |
| External JS file parsing | — | ✅ | ✅ |
| Active parameter fuzzing | — | ✅ | ✅ |
| Medium payload set (~200+) | — | ✅ | ✅ |
| Playwright execution verification | — | ✅ | ✅ |
| DOM sink tracking | — | ✅ | ✅ |
| Full payload library (800+) | — | — | ✅ |
| Payload mutation engine | — | — | ✅ |
| WAF bypass payloads | — | — | ✅ |
| Polyglot payloads | — | — | ✅ |
| DOM XSS detection | — | — | ✅ |
| CSP-aware payload selection | — | — | ✅ |
| Web crawler | optional | optional | optional |

---

## Installation

```bash
# Clone or download the tool
cd xss_tool

# Install Python dependencies
pip install -r requirements.txt

# Install Playwright browser
playwright install chromium

# (Optional) Install as CLI tool
pip install -e .
```

---

## Usage

### Basic scan (Level 1 — fast, reflection only)
```bash
python cli.py --url "https://target.com/search?q=test"
```

### Balanced scan with browser verification (Level 2)
```bash
python cli.py --url "https://target.com" --level 2 --threads 5 --delay 1
```

### Deep scan with all features (Level 3)
```bash
python cli.py --url "https://target.com" --level 3 --threads 3 --output results.json
```

### Full scan (alias for level 3 + all discovery features)
```bash
python cli.py --url "https://target.com" --full --output report.json
```

### Scan multiple URLs from file
```bash
python cli.py --file targets.txt --level 2 --threads 10
```

### Parse a Burp Suite raw request
```bash
python cli.py --burp captured_request.txt --level 3
```

### Crawl target and scan all discovered URLs
```bash
python cli.py --url "https://target.com" --crawl --crawl-depth 2 --level 2
```

### With authentication / custom headers
```bash
python cli.py --url "https://target.com/profile" \
  --cookie "session=abc123; auth=xyz" \
  --header "X-Auth-Token: secret" \
  --level 2
```

### Through a proxy (e.g., Burp Suite)
```bash
python cli.py --url "https://target.com" --proxy http://127.0.0.1:8080 --level 2
```

---

## CLI Reference

```
  --url / -u          Single target URL
  --file / -f         File with URLs (one per line)
  --burp / -b         Burp Suite raw request file

  --level / -l        Scan depth: 1 (fast), 2 (balanced), 3 (deep)
  --full              Level 3 + all features
  --find-params       Passive parameter discovery
  --param-fuzz        Active parameter wordlist fuzzing
  --crawl             Web crawler to discover URLs
  --crawl-depth       Crawl depth (default: 2)
  --mutations         Enable payload mutation engine
  --no-browser        Disable Playwright (reflection-only mode)

  --delay / -d        Seconds between requests (default: 0.5)
  --threads / -t      Concurrent workers (default: 5)
  --timeout           Request timeout in seconds (default: 15)
  --header / -H       Custom header (repeatable: -H "Name: Value")
  --cookie / -c       Cookie string
  --proxy             HTTP proxy URL
  --user-agent        Custom User-Agent

  --output / -o       JSON report output path
  --screenshots       Screenshot directory (default: screenshots/)
  --verbose / -v      Debug logging
  --quiet / -q        Minimal output
```

---

## Output

### CLI Summary
```
======================================================================
  SCAN COMPLETE — https://target.com/search?q=test
======================================================================
  Time:            12.3s
  Parameters:      4
  Payloads sent:   320
  Confirmed XSS:   1
  Possible XSS:    2

  FINDINGS
  ----------------------------------------------------------------------
  [CONFIRMED]  https://target.com/search?q=test
               Param:   q
               Payload: <svg onload=alert("xss_a3f2b1c4")>
               Context: html_body
               Evidence: dialog
               DOM Sink: None
```

### JSON Report (`--output results.json`)
```json
{
  "tool": "xss-tool",
  "scan_count": 1,
  "results": [{
    "url": "https://target.com/search?q=test",
    "scan_time_seconds": 12.3,
    "total_params_tested": 4,
    "total_payloads_sent": 320,
    "confirmed_xss": 1,
    "possible_xss": 2,
    "findings": [{
      "url": "https://target.com/search?q=test",
      "param": "q",
      "payload": "<svg onload=alert(\"xss_a3f2b1c4\")>",
      "token": "xss_a3f2b1c4",
      "severity": "confirmed_xss",
      "confirmed_execution": true,
      "reflection_type": "exact",
      "sanitization": "none",
      "context": "html_body",
      "evidence": "dialog",
      "dom_sink": null,
      "response_excerpt": "..."
    }]
  }]
}
```

---

## Architecture

```
xss_tool/
├── cli.py                  # CLI entry point and argument parsing
├── scanner.py              # Core scan orchestration engine
├── parameter_discovery.py  # HTML/JS/form/active parameter discovery
├── payload_engine.py       # Payload library, mutation, token management
├── analyzer.py             # Reflection analysis, context detection, scoring
├── browser_engine.py       # Playwright execution verification
├── crawler.py              # Web crawler for endpoint discovery
├── requirements.txt
└── setup.py
```

### Data Flow
```
URL Input
  └─► ParameterDiscovery (passive + active)
        └─► InjectionPoints[]
              └─► Scanner._scan_point()
                    ├─► Context probe (determine HTML/JS/Attr context)
                    ├─► PayloadEngine.get_context_payloads()
                    ├─► HTTP injection via httpx
                    ├─► Analyzer.analyze_payload_reflection()
                    │     ├─► ReflectionType detection
                    │     ├─► SanitizationStatus detection
                    │     └─► InjectionContext classification
                    ├─► BrowserEngine.verify_execution() [L2/L3]
                    │     ├─► alert() hook
                    │     ├─► DOM sink intercept
                    │     └─► User interaction simulation
                    └─► Finding (severity scored)
```

---

## Scoring System

| Evidence | Score | Classification |
|---|---|---|
| No reflection | 0 | Not Vulnerable |
| Reflected + sanitized | 1 | Not Vulnerable |
| Partial reflection | 2 | Not Vulnerable |
| Reflection + unsafe context | 5 | Possible XSS |
| Confirmed JS execution | 10 | **Confirmed XSS** |

---

## False Positive Reduction

1. **Negative testing**: a benign probe value is sent first; if ANY value reflects, confidence is lowered
2. **Sanitization detection**: HTML/URL encoding of `< > " '` marks reflection as safe
3. **Safe context detection**: reflections inside `<textarea>`, `<pre>`, `<!-- -->`, `<title>` are ignored
4. **Multi-step verification**: Possible XSS requires Playwright to confirm actual execution
5. **Token uniqueness**: each payload has a unique random token, preventing cross-contamination

---

## Extending the Tool

### Adding custom payloads
Add entries to `_L1_PAYLOADS`, `_L2_EXTRA_PAYLOADS`, or `_L3_EXTRA_PAYLOADS` in `payload_engine.py`:

```python
{"t": '<your-payload-template alert("{token}")>', "cat": PayloadCategory.HTML, "desc": "Your description"},
```

### Adding custom parameter sources
Subclass `ParameterDiscovery` and override `discover()`.

### Custom execution detectors
Extend `BrowserEngine.verify_execution()` with additional JS hooks.
