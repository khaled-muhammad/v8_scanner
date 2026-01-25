"""
Unit tests for memory monitoring utilities (src/utils/memory_monitor.py).
These tests verify the memory usage tracking, leak detection,
and snapshot comparison functionality.
"""

import time
import unittest
from unittest.mock import MagicMock, patch

from src.utils.memory_monitor import (
    MemoryMonitor,
    compare_memory_snapshots,
    get_current_memory_usage,
    take_memory_snapshot,
)


class TestMemoryMonitor(unittest.TestCase):
    """Test cases for memory_monitor module."""

    def setUp(self):
        """Set up test environment before each test."""
        # Create a test monitor with short check intervals
        self.monitor = MemoryMonitor(
            warning_threshold_mb=100,
            critical_threshold_mb=200,
            check_interval_seconds=1,
        )

        # Track callbacks for testing
        self.warning_calls = 0
        self.critical_calls = 0

    def tearDown(self):
        """Clean up after each test."""
        self.monitor.stop_monitoring()

    def test_get_memory_usage(self):
        """Test memory usage reporting."""
        # Verify we get a positive memory usage value
        usage = self.monitor.get_current_memory_usage()
        self.assertGreater(usage, 0)

        # Verify global function works
        usage = get_current_memory_usage()
        self.assertGreater(usage, 0)

    @patch("tracemalloc.take_snapshot")
    def test_memory_snapshot(self, mock_take_snapshot):
        """Test memory snapshot functionality."""
        # Mock snapshot
        mock_snapshot = MagicMock()
        mock_take_snapshot.return_value = mock_snapshot

        # Take a snapshot
        snapshot_id = self.monitor.take_snapshot("test_snapshot")

        # Verify snapshot was stored
        self.assertEqual(len(self.monitor._snapshots), 1)
        self.assertEqual(self.monitor._snapshots[0]["name"], "test_snapshot")
        self.assertEqual(self.monitor._snapshots[0]["id"], 0)

        # Take another snapshot
        snapshot_id = self.monitor.take_snapshot("second_snapshot")
        self.assertEqual(snapshot_id, 1)

    @patch("tracemalloc.take_snapshot")
    def test_snapshot_comparison(self, mock_take_snapshot):
        """Test snapshot comparison functionality."""
        # Create mock snapshots and stats
        mock_snapshot1 = MagicMock()
        mock_snapshot2 = MagicMock()

        # Create mock comparison results
        mock_stat = MagicMock()
        mock_stat.size = 1024 * 1024  # 1 MB
        mock_stat.size_diff = 512 * 1024  # 0.5 MB
        mock_stat.traceback = MagicMock()
        mock_stat.traceback.format.return_value = "Mock traceback"

        mock_snapshot2.compare_to.return_value = [mock_stat]

        # Configure mock to return different snapshots
        mock_take_snapshot.side_effect = [mock_snapshot1, mock_snapshot2]

        # Take two snapshots
        snapshot1_id = self.monitor.take_snapshot("before")
        snapshot2_id = self.monitor.take_snapshot("after")

        # Compare snapshots
        diff = self.monitor.compare_snapshots(snapshot1_id, snapshot2_id)

        # Verify comparison was performed
        self.assertEqual(len(diff), 1)
        self.assertEqual(diff[0]["current_size"], 1024 * 1024)
        self.assertEqual(diff[0]["diff_size"], 512 * 1024)
        self.assertEqual(diff[0]["trace"], "Mock traceback")

    def test_memory_callbacks(self):
        """Test memory warning and critical callbacks."""

        # Define test callbacks
        def warning_callback(usage):
            self.warning_calls += 1

        def critical_callback(usage):
            self.critical_calls += 1

        # Register callbacks
        self.monitor.register_warning_callback(warning_callback)
        self.monitor.register_critical_callback(critical_callback)

        # Mock memory usage thresholds
        with patch.object(self.monitor, "get_current_memory_usage") as mock_usage:
            # Test warning threshold
            mock_usage.return_value = self.monitor.warning_threshold + 1
            self.monitor._handle_warning_memory(mock_usage.return_value)
            self.assertEqual(self.warning_calls, 1)
            self.assertEqual(self.critical_calls, 0)

            # Test critical threshold
            mock_usage.return_value = self.monitor.critical_threshold + 1
            self.monitor._handle_critical_memory(mock_usage.return_value)
            self.assertEqual(self.warning_calls, 1)
            self.assertEqual(self.critical_calls, 1)

    def test_memory_history(self):
        """Test memory history tracking."""
        # Mock memory usage
        with patch.object(self.monitor, "get_current_memory_usage") as mock_usage:
            mock_usage.return_value = 1024 * 1024  # 1 MB

            # Add some history entries
            for _ in range(5):
                self.monitor._monitor_loop()  # Directly call the loop once
                time.sleep(0.1)  # Small delay

        # Get history and verify entries were recorded
        history = self.monitor.get_memory_history()
        self.assertGreaterEqual(len(history), 1)

        # Verify history format
        for entry in history:
            timestamp, usage = entry
            self.assertIsInstance(timestamp, float)
            self.assertEqual(usage, 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
