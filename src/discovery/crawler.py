import asyncio
import logging
import re
from typing import Set, List
from urllib.parse import urlparse, urljoin
from src.http.client import Client as NativeClient

logger = logging.getLogger(__name__)

class FastCrawler:
    """
    Async Crawler (The Spider).
    Discovers URLs within the same domain to expand the attack surface.
    Hardened with loop prevention and edge case handling.
    """
    
    def __init__(self, client):
        self.client = client
        self.visited: Set[str] = set()
        self.discovered_urls: Set[str] = set()
        self.max_depth = 2
        # Bloom filter simulation or just efficient set
        self.seen_hashes: Set[int] = set() 
        
        # Ignored extensions
        self.ignored_exts = {
            '.jpg', '.jpeg', '.png', '.gif', '.css', '.js', '.ico', 
            '.svg', '.woff', '.pdf', '.zip', '.tar', '.gz'
        }

    async def crawl(self, seed_url: str, depth: int = 2) -> Set[str]:
        """
        Start crawling from the seed URL.
        Never raises exceptions to the caller.
        """
        try:
            self.max_depth = depth
            self.base_domain = urlparse(seed_url).netloc
            self._mark_seen(seed_url)
            self.discovered_urls.add(seed_url)
            
            to_visit = {(seed_url, 0)}
            
            while to_visit:
                # Pop a batch
                current_batch = set()
                while to_visit and len(current_batch) < 5:
                    current_batch.add(to_visit.pop())
                    
                tasks = []
                for url, current_depth in current_batch:
                    if current_depth > self.max_depth:
                        continue
                    
                    self.visited.add(url)
                    tasks.append(self._process_url(url, current_depth))
                    
                if tasks:
                    results = await asyncio.gather(*tasks, return_exceptions=True)
                    for res in results:
                        if isinstance(res, set):
                            to_visit.update(res)

            logger.info(f"[Crawler] detailed scan finished. Discovered {len(self.discovered_urls)} unique URLs.")
            return self.discovered_urls
            
        except Exception as e:
            logger.error(f"[Crawler] Critical failure during crawl: {e}")
            return self.discovered_urls

    def _mark_seen(self, url: str):
        # Normalize and hash
        self.seen_hashes.add(hash(url))

    def _is_seen(self, url: str) -> bool:
        return hash(url) in self.seen_hashes

    async def _process_url(self, url: str, depth: int) -> Set[tuple]:
        """
        Fetch and parse a single URL. Returns a set of (url, new_depth).
        """
        logger.debug(f"[Crawler] Visiting {url} (Depth {depth})")
        found = set()
        
        try:
            # Check edge cases
            if any(url.lower().endswith(ext) for ext in self.ignored_exts):
                return found

            resp = await self.client.get(url)
            if not resp or resp.status_code != 200:
                return found
                
            # Basic Regex for hrefs
            links = re.findall(r'href=["\'](.*?)["\']', resp.text)
            logger.info(f"[Crawler] Found {len(links)} links on {url}")
            
            for link in links:
                # Clean and Normalize
                link = link.strip()
                if not link or link.startswith('#') or link.startswith('javascript:') or link.startswith('mailto:') or link.startswith('tel:'):
                    continue
                    
                full_url = urljoin(url, link)
                
                # Strip fragments
                clean_url = full_url.split('#')[0]
                
                # Loop Prevention
                if self._is_seen(clean_url):
                    continue
                
                parsed = urlparse(clean_url)
                
                # Strict Same-Domain Policy
                if parsed.netloc == self.base_domain:
                    self._mark_seen(clean_url)
                    self.discovered_urls.add(clean_url)
                    found.add((clean_url, depth + 1))
                        
        except Exception as e:
            logger.debug(f"[Crawler] Failed to fetch {url}: {e}")
            
        return found
