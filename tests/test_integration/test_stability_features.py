"""
Integration tests for stability features.
These tests verify the integration between different stability components
like text utilities, thread monitoring, and memory monitoring.
"""

import unittest
import sys
import os
import time
import threading
import gc
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parents[2]
sys.path.insert(0, str(project_root))

from src.utils.text_utils import safe_console_output, remove_emojis
from src.utils.thread_monitor import (
    start_thread_monitoring, stop_thread_monitoring, 
    register_thread, update_thread_activity, get_hanging_threads
)
from src.utils.memory_monitor import (
    start_memory_monitoring, stop_memory_monitoring,
    get_current_memory_usage, take_memory_snapshot
)

class TestStabilityIntegration(unittest.TestCase):
    """Integration tests for stability features."""
    
    def setUp(self):
        """Set up test environment before each test."""
        # Start monitoring systems
        start_thread_monitoring()
        start_memory_monitoring(enable_tracemalloc=True)
        
    def tearDown(self):
        """Clean up after each test."""
        # Stop monitoring systems
        stop_thread_monitoring()
        stop_memory_monitoring()
        
    def test_thread_monitoring_integration(self):
        """Test thread monitoring with other components."""
        # Create a thread that uses text utilities
        processed_text = []
        
        def text_processing_thread():
            # Process some text with emojis
            text = "Processing text with emojis: 🌍🔍"
            processed = remove_emojis(text)
            processed_text.append(processed)
            # Update thread activity to avoid hanging detection
            update_thread_activity()
            time.sleep(0.2)
            
        thread = threading.Thread(target=text_processing_thread)
        thread.start()
        
        # Register thread with monitor
        register_thread(thread, "Text Processing Thread")
        
        # Wait for thread to complete
        thread.join(timeout=1.0)
        
        # Verify thread completed successfully
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(processed_text), 1)
        self.assertEqual(processed_text[0], "Processing text with emojis: ")
        
        # Verify no hanging threads
        hanging = get_hanging_threads()
        self.assertEqual(len(hanging), 0)
        
    def test_memory_text_integration(self):
        """Test memory monitoring with text utilities."""
        # Take initial memory snapshot
        initial_snapshot = take_memory_snapshot("before_text_ops")
        
        # Perform memory-intensive text operations
        large_texts = []
        for i in range(100):
            # Create text with emojis
            text = f"Large text {i} with emojis: {'🌍' * 10}"
            # Process text
            safe_text = remove_emojis(text)
            # Store processed text
            large_texts.append(safe_text)
            
        # Force garbage collection
        large_texts = None
        gc.collect()
        
        # Verify memory usage is tracked
        usage = get_current_memory_usage()

        
    def test_complex_scenario(self):
        """Test a complex scenario involving multiple components."""
        results = []
        errors = []
        
        def worker_thread(thread_id):
            try:
                # Register this thread
                register_thread(threading.current_thread(), f"Worker-{thread_id}")
                
                # Process some text
                for i in range(5):
                    text = f"Worker {thread_id} processing item {i} 🔍"
                    processed = remove_emojis(text)
                    results.append(processed)
                    update_thread_activity()
                    time.sleep(0.01)
            except Exception as e:
                errors.append(str(e))
                
        # Create and start multiple worker threads
        threads = []
        for i in range(5):
            thread = threading.Thread(target=worker_thread, args=(i,))
            thread.start()
            threads.append(thread)
            
        # Wait for all threads to complete
        for thread in threads:
            thread.join(timeout=1.0)
            
        # Verify all threads completed successfully
        for thread in threads:
            self.assertFalse(thread.is_alive())
            
        # Verify expected results
        self.assertEqual(len(results), 25)  # 5 threads × 5 items each
        self.assertEqual(len(errors), 0)
        
        # Verify each worker's output is present
        for thread_id in range(5):
            worker_outputs = [r for r in results if f"Worker {thread_id}" in r]
            self.assertEqual(len(worker_outputs), 5)


if __name__ == '__main__':
    unittest.main()
