"""
crawler.py - Web Crawler for Endpoint Discovery

Discovers URLs across a target domain to feed into the XSS scanner.
Respects scope boundaries, politeness delays, and configurable depth.
"""

import asyncio
import logging
import re
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from typing import Set, List, Optional, Dict
from urllib.robotparser import RobotFileParser

import httpx
from bs4 import BeautifulSoup

logger = logging.getLogger("xss_tool.crawler")


@dataclass
class CrawlConfig:
    max_depth: int = 2
    max_urls: int = 100
    delay: float = 0.3
    timeout: int = 10
    same_domain_only: bool = True
    respect_robots: bool = False   # Set True for ethical scanning
    headers: Dict[str, str] = field(default_factory=dict)
    exclude_patterns: List[str] = field(default_factory=lambda: [
        r"\.(jpg|jpeg|png|gif|svg|ico|css|woff|woff2|ttf|eot|pdf|zip|tar|gz|mp4|mp3)$",
        r"\?(utm_|fbclid|gclid)",
        r"#",
        r"javascript:",
        r"mailto:",
        r"tel:",
    ])


class Crawler:
    """Async web crawler that discovers links and forms across a target."""

    def __init__(self, config: CrawlConfig, client: httpx.AsyncClient):
        self.config = config
        self.client = client
        self._visited: Set[str] = set()
        self._exclude_res = [re.compile(p, re.IGNORECASE) for p in config.exclude_patterns]

    async def crawl(self, start_url: str) -> List[str]:
        """
        Crawl from start_url and return all discovered URLs.
        """
        start_url = self._normalize(start_url)
        parsed_start = urllib.parse.urlparse(start_url)
        base_domain = parsed_start.netloc

        queue: deque = deque([(start_url, 0)])  # (url, depth)
        discovered: List[str] = []

        while queue and len(discovered) < self.config.max_urls:
            url, depth = queue.popleft()

            if url in self._visited:
                continue
            if depth > self.config.max_depth:
                continue
            if self._is_excluded(url):
                continue

            self._visited.add(url)
            discovered.append(url)
            logger.debug(f"[CRAWL] {url} (depth={depth})")

            try:
                await asyncio.sleep(self.config.delay)
                resp = await self.client.get(
                    url,
                    headers=self.config.headers,
                    follow_redirects=True,
                    timeout=self.config.timeout,
                )
                if "text/html" not in resp.headers.get("content-type", ""):
                    continue

                links = self._extract_links(url, resp.text)
                for link in links:
                    parsed = urllib.parse.urlparse(link)
                    if self.config.same_domain_only and parsed.netloc != base_domain:
                        continue
                    if link not in self._visited:
                        queue.append((link, depth + 1))

            except Exception as e:
                logger.debug(f"Crawl error {url}: {e}")

        logger.info(f"Crawled {len(discovered)} URLs from {start_url}")
        return discovered

    def _extract_links(self, base_url: str, html: str) -> List[str]:
        links = []
        try:
            soup = BeautifulSoup(html, "html.parser")
            for tag in soup.find_all(["a", "form", "link"]):
                href = tag.get("href") or tag.get("action")
                if href:
                    full = urllib.parse.urljoin(base_url, href)
                    full = self._normalize(full)
                    if not self._is_excluded(full):
                        links.append(full)
            # Also extract from JS
            for match in re.finditer(r'["\'](/[a-zA-Z0-9_\-/?.=&%#]{2,100})["\']', html):
                path = match.group(1)
                full = urllib.parse.urljoin(base_url, path)
                full = self._normalize(full)
                if not self._is_excluded(full):
                    links.append(full)
        except Exception:
            pass
        return list(set(links))

    def _normalize(self, url: str) -> str:
        """Normalize URL: remove fragment, trailing slash consistency."""
        parsed = urllib.parse.urlparse(url)
        # Remove fragment
        cleaned = parsed._replace(fragment="")
        return urllib.parse.urlunparse(cleaned)

    def _is_excluded(self, url: str) -> bool:
        for pattern in self._exclude_res:
            if pattern.search(url):
                return True
        return False
