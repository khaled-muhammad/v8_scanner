"""
Unit tests for thread monitoring utilities (src/utils/thread_monitor.py).
These tests verify the thread monitoring, detection of hanging threads,
and proper cleanup functionality.
"""

import threading
import time
import unittest

from src.utils.thread_monitor import (
    ThreadMonitor,
    get_hanging_threads,
    register_thread,
    start_thread_monitoring,
    stop_thread_monitoring,
    unregister_thread,
    update_thread_activity,
)


class TestThreadMonitor(unittest.TestCase):
    """Test cases for thread_monitor module."""

    def setUp(self):
        """Set up test environment before each test."""
        # Create a test monitor with short timeouts for testing
        self.monitor = ThreadMonitor(timeout_seconds=1)

    def tearDown(self):
        """Clean up after each test."""
        self.monitor.stop_monitoring()

    def test_thread_registration(self):
        """Test thread registration and tracking."""

        # Start a test thread
        def test_thread_func():
            time.sleep(0.1)  # Short sleep to keep thread alive during test

        thread = threading.Thread(target=test_thread_func)
        thread.start()

        # Register thread with monitor
        self.monitor.register_thread(thread, "Test Thread")

        # Verify thread is tracked
        threads_info = self.monitor.get_all_threads_info()
        self.assertGreaterEqual(len(threads_info), 1)

        # Wait for thread to complete
        thread.join()

    def test_hanging_thread_detection(self):
        """Test detection of hanging threads."""

        # Start a thread that will hang
        def hanging_thread_func():
            time.sleep(2)  # Sleep longer than the timeout

        thread = threading.Thread(target=hanging_thread_func)
        thread.daemon = True  # Make daemon so test can exit
        thread.start()

        # Register thread with monitor
        self.monitor.register_thread(thread, "Hanging Thread")

        # Sleep briefly to let the thread start
        time.sleep(0.1)

        # Initially, thread should not be detected as hanging
        hanging_threads = self.monitor.get_hanging_threads()
        self.assertEqual(len(hanging_threads), 0)

        # After timeout period, thread should be detected as hanging
        time.sleep(1.2)  # Slightly longer than timeout
        hanging_threads = self.monitor.get_hanging_threads()
        self.assertGreaterEqual(len(hanging_threads), 1)

    def test_thread_activity_update(self):
        """Test thread activity tracking."""
        # Start a test thread with longer sleep
        event = threading.Event()

        def active_thread_func():
            while not event.is_set():
                time.sleep(0.2)

        thread = threading.Thread(target=active_thread_func, daemon=True)
        thread.start()

        # Register thread with monitor
        self.monitor.register_thread(thread, "Active Thread")

        # Sleep longer than timeout, but update activity
        time.sleep(0.5)
        self.monitor.update_thread_activity(thread)
        time.sleep(0.5)

        # Thread should not be detected as hanging due to activity update
        hanging_threads = self.monitor.get_hanging_threads()
        self.assertEqual(len(hanging_threads), 0)

        # After timeout without updates, thread should be detected as hanging
        time.sleep(1.2)
        hanging_threads = self.monitor.get_hanging_threads()
        self.assertGreaterEqual(len(hanging_threads), 1)

        # Clean up
        event.set()

    def test_thread_unregistration(self):
        """Test thread unregistration."""

        # Start a test thread
        def test_thread_func():
            time.sleep(0.2)

        thread = threading.Thread(target=test_thread_func)
        thread.start()

        # Register thread with monitor
        self.monitor.register_thread(thread, "Test Thread")

        # Verify thread is tracked
        threads_info = self.monitor.get_all_threads_info()
        self.assertGreaterEqual(len(threads_info), 1)

        # Unregister thread
        self.monitor.unregister_thread(thread)

        # Verify thread is no longer tracked
        threads_info = self.monitor.get_all_threads_info()
        thread_ids = [
            info.get("thread").ident
            for info in threads_info
            if info.get("thread") and info.get("thread").ident == thread.ident
        ]
        self.assertEqual(len(thread_ids), 0)

        # Wait for thread to complete
        thread.join()


if __name__ == "__main__":
    unittest.main()
