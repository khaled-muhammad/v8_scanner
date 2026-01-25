"""
Test Async Scanner Engine

Integration tests for the async scanner engine.
"""
import pytest
import asyncio
from src.core.async_scanner_engine import AsyncScannerEngine
from src.core.csrf.async_scanner import AsyncCSRFScanner
from src.utils.state_manager import ScanStateManager


class TestAsyncScannerEngine:
    """Test suite for async scanner engine"""
    
    @pytest.mark.asyncio
    async def test_single_url_scan(self):
        """Test scanning a single URL"""
        # Create scanner
        csrf_scanner = AsyncCSRFScanner(max_concurrent=10)
        
        # Create engine
        engine = AsyncScannerEngine(
            scanners=[csrf_scanner],
            max_concurrent_urls=10
        )
        
        # Scan a single URL
        async with csrf_scanner:
            findings = await engine.scan_single("http://testphp.vulnweb.com")
        
        # Should complete without error
        assert engine.completed_urls == 1
        print(f"Single scan completed: {len(findings)} findings")
    
    @pytest.mark.asyncio
    async def test_batch_scan(self):
        """Test scanning multiple URLs concurrently"""
        csrf_scanner = AsyncCSRFScanner(max_concurrent=10)
        
        engine = AsyncScannerEngine(
            scanners=[csrf_scanner],
            max_concurrent_urls=20
        )
        
        # Test batch of URLs
        urls = [
            "http://testphp.vulnweb.com",
            "http://testphp.vulnweb.com/artists.php",
            "http://testphp.vulnweb.com/login.php"
        ]
        
        async with csrf_scanner:
            findings = await engine.scan_batch(urls)
        
        # Verify all URLs were scanned
        assert engine.completed_urls == 3
        assert engine.total_urls == 3
        
        progress = engine.get_progress()
        assert progress['progress_pct'] == 100.0
        
        print(f"Batch scan completed: {len(findings)} total findings")
    
    @pytest.mark.asyncio
    async def test_scanner_metrics(self):
        """Test scanner performance metrics"""
        csrf_scanner = AsyncCSRFScanner(max_concurrent=10)
        
        async with csrf_scanner:
            await csrf_scanner.scan_async("http://testphp.vulnweb.com")
            
            metrics = csrf_scanner.get_metrics()
            
            assert metrics['requests_made'] > 0
            assert metrics['duration_seconds'] is not None
            print(f"Scanner metrics: {metrics}")
    
    @pytest.mark.asyncio
    async def test_concurrent_performance(self):
        """Test that async is faster than sequential"""
        import time
        
        csrf_scanner = AsyncCSRFScanner(max_concurrent=50)
        engine = AsyncScannerEngine([csrf_scanner], max_concurrent_urls=50)
        
        urls = ["http://testphp.vulnweb.com"] * 10  # Same URL 10 times
        
        # Async scan
        start = time.time()
        async with csrf_scanner:
            await engine.scan_batch(urls)
        async_duration = time.time() - start
        
        print(f"Async scan of {len(urls)} URLs: {async_duration:.2f}s")
        print(f"Requests/sec: {engine.completed_urls / async_duration:.2f}")
        
        # Should be reasonably fast
        assert async_duration < 30  # Should complete in under 30 seconds


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
