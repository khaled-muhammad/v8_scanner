"""
Performance and stress tests for V8 Scanner.
These tests assess the performance and stability under high load.
"""

import gc
import queue
import random
import threading
import time
import unittest

from src.utils.text_utils import remove_emojis
from src.utils.thread_monitor import start_thread_monitoring, stop_thread_monitoring, register_thread
from src.utils.memory_monitor import start_memory_monitoring, stop_memory_monitoring, get_current_memory_usage


class TestStressScenarios(unittest.TestCase):
    """Performance and stress tests for stability features."""

    def setUp(self):
        """Set up test environment before each test."""
        # Start monitoring systems
        start_thread_monitoring()
        start_memory_monitoring(enable_tracemalloc=True)

        # Record initial memory usage
        self.initial_memory = get_current_memory_usage()

    def tearDown(self):
        """Clean up after each test."""
        # Force garbage collection
        gc.collect()

        # Record final memory usage
        final_memory = get_current_memory_usage()
        memory_diff = final_memory - self.initial_memory
        print(f"\nMemory diff: {memory_diff / (1024 * 1024):.2f} MB")

        # Stop monitoring systems
        stop_thread_monitoring()
        stop_memory_monitoring()

    def test_concurrent_threads(self):
        """Test system stability with many concurrent threads."""
        # Number of worker threads
        num_threads = 20

        # Shared work queue
        work_queue = queue.Queue()

        # Fill queue with work items
        for i in range(1000):
            work_queue.put(f"Work item {i} ðŸ”")

        # Shared results list with lock
        results = []
        results_lock = threading.Lock()

        # Shared error counter
        error_count = 0
        error_lock = threading.Lock()

        def worker():
            nonlocal error_count
            # Process items from queue
            while True:
                try:
                    # Get item with timeout
                    try:
                        item = work_queue.get(timeout=1.0)
                    except queue.Empty:
                        break

                    # Process item
                    processed = remove_emojis(item)

                    # Store result
                    with results_lock:
                        results.append(processed)

                    # Mark item as done
                    work_queue.task_done()

                    # Small delay to simulate work
                    time.sleep(random.uniform(0.001, 0.005))
                except Exception as e:
                    with error_lock:
                        error_count += 1
                        print(f"Worker error: {e}")

        # Start worker threads
        threads = []
        start_time = time.time()
        for i in range(num_threads):
            thread = threading.Thread(target=worker)
            thread.daemon = True  # Set as daemon
            thread.start()
            threads.append(thread)
            register_thread(thread, f"Worker-{i}")

        # Wait for all work to be processed
        work_queue.join()

        # Calculate execution time
        execution_time = time.time() - start_time
        print(
            f"\nProcessed 1000 items with {num_threads} threads in {execution_time:.2f} seconds"
        )

        # Check results
        self.assertEqual(len(results), 1000)
        self.assertEqual(error_count, 0)

    def test_memory_pressure(self):
        """Test stability under memory pressure."""
        # Create memory pressure by allocating and deallocating memory
        allocations = []

        # Monitor memory usage during test
        memory_readings = []

        # Record initial memory usage
        memory_readings.append(get_current_memory_usage())

        # Allocate memory gradually (10 rounds)
        for i in range(10):
            # Allocate approximately 10 MB in each round
            data = [bytearray(1024 * 1024) for _ in range(10)]
            allocations.append(data)

            # Record memory after allocation
            memory_readings.append(get_current_memory_usage())

            # Perform some text processing
            texts = []
            for j in range(100):
                text = f"Processing item {i}-{j} with emoji: {'ðŸ”' * (j % 10)}"
                processed = remove_emojis(text)
                texts.append(processed)

            # Sleep briefly
            time.sleep(0.1)

        # Clear half of the allocations and measure memory
        for i in range(5):
            allocations[i] = None
        gc.collect()
        memory_readings.append(get_current_memory_usage())

        # Clear remaining allocations
        allocations.clear()
        gc.collect()
        memory_readings.append(get_current_memory_usage())

        # Calculate memory growth
        initial_memory = memory_readings[0]
        max_memory = max(memory_readings)
        final_memory = memory_readings[-1]

        # Check that final memory is close to initial (with some tolerance)
        memory_diff = final_memory - initial_memory
        print(f"\nMax memory: {max_memory / (1024 * 1024):.2f} MB")
        print(f"Final memory diff: {memory_diff / (1024 * 1024):.2f} MB")

        # Allow some memory growth (â‰ˆ12 MB) as Python's allocator Ù‚Ø¯ ÙŠØ­ØªÙØ¸ Ø¨Ø¬Ø²Ø¡ Ù…Ù† Ø§Ù„ØµÙØ§Ø¦Ù
        self.assertLess(
            memory_diff,
            12 * 1024 * 1024,
            "Memory leak detected: final memory significantly higher than initial",
        )


if __name__ == "__main__":
    unittest.main()

