"""
browser_engine.py - Playwright-based JavaScript Execution Verification Engine

Confirms real XSS execution by:
- Hooking alert() / confirm() / prompt()
- Detecting DOM modifications
- Simulating user interactions (click, hover, focus)
- Capturing DOM snapshots before/after
- Detecting delayed execution via wait strategies
"""

import asyncio
import logging
import json
import re
from dataclasses import dataclass, field
from typing import Optional, List, Dict

logger = logging.getLogger("xss_tool.browser")

try:
    from playwright.async_api import (
        async_playwright,
        Page,
        Browser,
        BrowserContext,
        Error as PlaywrightError,
        TimeoutError as PlaywrightTimeoutError,
    )
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False
    logger.warning("Playwright not installed. Browser verification disabled. Run: pip install playwright && playwright install chromium")


@dataclass
class ExecutionResult:
    executed: bool = False
    token_found: str = ""
    trigger_type: str = ""        # alert, onerror, onload, onclick, etc.
    dom_sink: Optional[str] = None
    dom_modified: bool = False
    screenshot_path: Optional[str] = None
    error: Optional[str] = None
    dom_before: str = ""
    dom_after: str = ""


class BrowserEngine:
    """
    Manages a headless Chromium browser session for XSS execution verification.
    """

    def __init__(
        self,
        headless: bool = True,
        timeout: int = 8000,         # ms
        interaction_delay: int = 500, # ms between interactions
        screenshot_dir: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ):
        self.headless = headless
        self.timeout = timeout
        self.interaction_delay = interaction_delay
        self.screenshot_dir = screenshot_dir
        self.extra_headers = extra_headers or {}
        self._playwright = None
        self._browser: Optional["Browser"] = None

    async def start(self):
        """Launch the browser."""
        if not PLAYWRIGHT_AVAILABLE:
            return
        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(
            headless=self.headless,
            args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-web-security",   # For cross-origin testing
                "--ignore-certificate-errors",
            ],
        )
        logger.debug("Browser launched")

    async def stop(self):
        """Close the browser."""
        if self._browser:
            await self._browser.close()
        if self._playwright:
            await self._playwright.stop()
        logger.debug("Browser stopped")

    async def verify_execution(
        self,
        url: str,
        token: str,
        method: str = "GET",
        post_data: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        simulate_interactions: bool = True,
    ) -> ExecutionResult:
        """
        Load the URL in the browser and detect if the token triggers execution.
        """
        if not PLAYWRIGHT_AVAILABLE or not self._browser:
            return ExecutionResult(error="Playwright not available")

        result = ExecutionResult()
        ctx: Optional[BrowserContext] = None

        try:
            ctx = await self._browser.new_context(
                ignore_https_errors=True,
                extra_http_headers={**self.extra_headers, **(extra_headers or {})},
                java_script_enabled=True,
            )
            page: Page = await ctx.new_page()

            # ---------------------------------------------------------------
            # Hook alert / confirm / prompt BEFORE navigation
            # ---------------------------------------------------------------
            executed_flag = {"triggered": False, "value": ""}

            async def handle_dialog(dialog):
                msg = dialog.message
                executed_flag["triggered"] = True
                executed_flag["value"] = msg
                result.executed = True
                result.trigger_type = "dialog"
                result.token_found = msg
                await dialog.dismiss()

            page.on("dialog", handle_dialog)

            # Override alert/confirm/prompt via JS injection
            # This catches cases where dialog events are swallowed
            await page.add_init_script(f"""
                window.__xss_tokens_fired = [];
                const _orig_alert = window.alert;
                window.alert = function(msg) {{
                    window.__xss_tokens_fired.push({{type:'alert', msg: String(msg)}});
                    _orig_alert && _orig_alert.call(window, msg);
                }};
                const _orig_confirm = window.confirm;
                window.confirm = function(msg) {{
                    window.__xss_tokens_fired.push({{type:'confirm', msg: String(msg)}});
                    return false;
                }};
                const _orig_prompt = window.prompt;
                window.prompt = function(msg) {{
                    window.__xss_tokens_fired.push({{type:'prompt', msg: String(msg)}});
                    return '';
                }};
                // Intercept dangerous DOM sinks
                const _sinks = ['innerHTML','outerHTML'];
                _sinks.forEach(sink => {{
                    try {{
                        const desc = Object.getOwnPropertyDescriptor(Element.prototype, sink);
                        if (desc && desc.set) {{
                            Object.defineProperty(Element.prototype, sink, {{
                                set: function(val) {{
                                    if (typeof val === 'string' && val.includes('{token}')) {{
                                        window.__xss_tokens_fired.push({{type:'dom_sink', sink: sink, val: val.substring(0,200)}});
                                    }}
                                    desc.set.call(this, val);
                                }},
                                get: desc.get
                            }});
                        }}
                    }} catch(e) {{}}
                }});
                // Track eval
                const _orig_eval = window.eval;
                window.eval = function(code) {{
                    if (typeof code === 'string' && code.includes('{token}')) {{
                        window.__xss_tokens_fired.push({{type:'eval', code: code.substring(0,200)}});
                    }}
                    return _orig_eval.call(window, code);
                }};
                // Track document.write
                const _orig_write = document.write.bind(document);
                document.write = function(data) {{
                    if (typeof data === 'string' && data.includes('{token}')) {{
                        window.__xss_tokens_fired.push({{type:'document_write', data: data.substring(0,200)}});
                    }}
                    return _orig_write(data);
                }};
            """)

            # ---------------------------------------------------------------
            # Capture DOM before navigation
            # ---------------------------------------------------------------
            result.dom_before = ""

            # ---------------------------------------------------------------
            # Navigate
            # ---------------------------------------------------------------
            try:
                if method.upper() == "POST" and post_data:
                    # For POST, use fetch/XHR interception or direct navigation
                    await page.goto("about:blank", wait_until="commit")
                    await page.evaluate(f"""
                        fetch('{url}', {{
                            method: 'POST',
                            headers: {{'Content-Type': 'application/x-www-form-urlencoded'}},
                            body: '{post_data}'
                        }}).then(r => r.text()).then(html => {{
                            document.open(); document.write(html); document.close();
                        }});
                    """)
                    await page.wait_for_load_state("networkidle", timeout=self.timeout)
                else:
                    await page.goto(url, wait_until="networkidle", timeout=self.timeout)
            except PlaywrightTimeoutError:
                logger.debug(f"Page load timeout for {url} — checking results anyway")
            except Exception as e:
                logger.debug(f"Navigation error: {e}")

            # ---------------------------------------------------------------
            # Wait for potential delayed execution
            # ---------------------------------------------------------------
            await asyncio.sleep(1.5)

            # ---------------------------------------------------------------
            # Simulate user interactions (click, hover, focus)
            # ---------------------------------------------------------------
            if simulate_interactions:
                await self._simulate_interactions(page, token)

            # ---------------------------------------------------------------
            # Collect JS-side execution evidence
            # ---------------------------------------------------------------
            try:
                fired = await page.evaluate("() => window.__xss_tokens_fired || []")
                for event in fired:
                    msg = event.get("msg", event.get("val", event.get("code", "")))
                    if token in msg or not result.executed:
                        result.executed = True
                        result.trigger_type = event.get("type", "js")
                        result.token_found = msg
                        sink = event.get("sink")
                        if sink:
                            result.dom_sink = sink
                            result.dom_modified = True
            except Exception as e:
                logger.debug(f"JS eval error: {e}")

            # ---------------------------------------------------------------
            # Capture DOM after for comparison
            # ---------------------------------------------------------------
            try:
                result.dom_after = await page.content()
            except Exception:
                pass

            # Check DOM for any residual token in unexpected places
            if token in result.dom_after and not result.executed:
                # Token in DOM but no execution — check if it's in a script
                if re.search(rf"<script[^>]*>[^<]*{re.escape(token)}", result.dom_after, re.IGNORECASE):
                    result.dom_modified = True

            # ---------------------------------------------------------------
            # Screenshot if execution confirmed or DOM modified
            # ---------------------------------------------------------------
            if (result.executed or result.dom_modified) and self.screenshot_dir:
                import os
                os.makedirs(self.screenshot_dir, exist_ok=True)
                shot_path = os.path.join(self.screenshot_dir, f"{token}.png")
                try:
                    await page.screenshot(path=shot_path, full_page=False)
                    result.screenshot_path = shot_path
                except Exception:
                    pass

        except Exception as e:
            result.error = str(e)
            logger.error(f"Browser verification error: {e}")
        finally:
            if ctx:
                try:
                    await ctx.close()
                except Exception:
                    pass

        return result

    async def _simulate_interactions(self, page: "Page", token: str):
        """
        Simulate user interactions to trigger event-based XSS.
        Covers: click, hover, focus, scroll.
        """
        try:
            # Move mouse to center of page (triggers onmouseover)
            vp = page.viewport_size or {"width": 1280, "height": 720}
            await page.mouse.move(vp["width"] // 2, vp["height"] // 2)
            await asyncio.sleep(0.2)

            # Click center
            await page.mouse.click(vp["width"] // 2, vp["height"] // 2)
            await asyncio.sleep(0.2)

            # Tab through focusable elements (triggers onfocus)
            for _ in range(5):
                await page.keyboard.press("Tab")
                await asyncio.sleep(0.1)

            # Scroll down
            await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            await asyncio.sleep(0.3)

            # Scroll back
            await page.evaluate("window.scrollTo(0, 0)")

            # Try clicking any visible buttons or links
            try:
                buttons = await page.locator("button, a, input[type=submit]").all()
                for btn in buttons[:3]:
                    try:
                        await btn.click(timeout=500)
                        await asyncio.sleep(0.2)
                    except Exception:
                        pass
            except Exception:
                pass

        except Exception as e:
            logger.debug(f"Interaction simulation error: {e}")

    async def check_dom_xss(
        self,
        url: str,
        token: str,
        fragment: Optional[str] = None,
    ) -> ExecutionResult:
        """
        Check for DOM-based XSS via URL fragment injection.
        """
        test_url = url
        if fragment:
            test_url = f"{url}#{fragment}"

        return await self.verify_execution(test_url, token)

    async def snapshot_comparison(
        self, page: "Page", token: str
    ) -> bool:
        """
        Compare DOM before and after injection to detect modifications
        caused by script execution.
        """
        try:
            before = await page.content()
            # Trigger interactions
            await self._simulate_interactions(page, token)
            after = await page.content()
            return before != after
        except Exception:
            return False
