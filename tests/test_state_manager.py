"""
Unit Tests for Scan State Manager

Tests state persistence, resume capability, and progress tracking.
"""
import pytest
import tempfile
import os
from datetime import datetime
from pathlib import Path

from src.models.scan_state import ScanState, ScanStatus
from src.utils.state_manager import ScanStateManager


class TestScanStateManager:
    """Test suite for ScanStateManager"""
    
    @pytest.fixture
    def temp_db(self):
        """Create a temporary database for testing"""
        fd, path = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        yield path
        # Cleanup
        if os.path.exists(path):
            os.unlink(path)
    
    @pytest.fixture
    def manager(self, temp_db):
        """Create a state manager instance"""
        return ScanStateManager(temp_db)
    
    def test_init_creates_tables(self, manager, temp_db):
        """Test that initialization creates database tables"""
        assert os.path.exists(temp_db)
        # Database should be created and initialized
        assert manager.db_path == temp_db
    
    def test_create_scan(self, manager):
        """Test creating a new scan entry"""
        scan_id = "test_scan_001"
        target = "http://example.com"
        
        manager.create_scan(scan_id, target, profile="quick")
        
        # Verify scan was created
        can_resume = manager.resume_scan(scan_id)
        # Should not be resumable (no items yet)
        assert can_resume == False
    
    def test_save_and_load_scan_item(self, manager):
        """Test saving and loading scan items"""
        scan_id = "test_scan_002"
        manager.create_scan(scan_id, "http://example.com")
        
        # Create scan state
        state =ScanState(
            scan_id=scan_id,
            target="http://example.com",
            url="http://example.com/page",
            parameter="id",
            layer_completed=0,
            status=ScanStatus.PENDING
        )
        
        # Save
        manager.save_scan_item(state)
        
        # Load
        items = manager.get_pending_items(scan_id)
        
        assert len(items) == 1
        assert items[0].url == "http://example.com/page"
        assert items[0].parameter == "id"
        assert items[0].status == ScanStatus.PENDING
    
    def test_update_scan_item(self, manager):
        """Test updating an existing scan item"""
        scan_id = "test_scan_003"
        manager.create_scan(scan_id, "http://example.com")
        
        # Create initial state
        state = ScanState(
            scan_id=scan_id,
            target="http://example.com",
            url="http://example.com/page",
            parameter="id",
            layer_completed=0,
            status=ScanStatus.PENDING
        )
        
        manager.save_scan_item(state)
        
        # Update state
        state.layer_completed = 2
        state.status = ScanStatus.IN_PROGRESS
        manager.save_scan_item(state)
        
        # Load and verify
        items = manager.get_pending_items(scan_id)
        assert len(items) == 1
        assert items[0].layer_completed == 2
        assert items[0].status == ScanStatus.IN_PROGRESS
    
    def test_resume_capability(self, manager):
        """Test resume capability"""
        scan_id = "test_scan_004"
        manager.create_scan(scan_id, "http://example.com")
        
        # Add some items
        for i in range(5):
            state = ScanState(
                scan_id=scan_id,
                target="http://example.com",
                url=f"http://example.com/page{i}",
                parameter="id",
                layer_completed=0,
                status=ScanStatus.PENDING if i < 3 else ScanStatus.COMPLETED
            )
            manager.save_scan_item(state)
        
        # Should be able to resume (3 pending items)
        can_resume = manager.resume_scan(scan_id)
        assert can_resume == True
        
        pending = manager.get_pending_items(scan_id)
        assert len(pending) == 3
    
    def test_scan_progress(self, manager):
        """Test scan progress tracking"""
        scan_id = "test_scan_005"
        manager.create_scan(scan_id, "http://example.com")
        
        # Add items with different statuses
        statuses = [
            ScanStatus.COMPLETED,
            ScanStatus.COMPLETED,
            ScanStatus.PENDING,
            ScanStatus.FAILED,
            ScanStatus.IN_PROGRESS
        ]
        
        for i, status in enumerate(statuses):
            state = ScanState(
                scan_id=scan_id,
                target="http://example.com",
                url=f"http://example.com/page{i}",
                status=status
            )
            manager.save_scan_item(state)
        
        # Check progress
        progress = manager.get_scan_progress(scan_id)
        
        assert progress['total'] == 5
        assert progress['completed'] == 2
        assert progress['failed'] == 1
        assert progress['pending'] == 2  # PENDING + IN_PROGRESS
        assert progress['progress_pct'] == 40.0  # 2/5 = 40%
    
    def test_mark_scan_complete(self, manager):
        """Test marking a scan as complete"""
        scan_id = "test_scan_006"
        manager.create_scan(scan_id, "http://example.com")
        
        # Mark complete
        manager.mark_scan_complete(scan_id)
        
        # Verify (would need to add a get_scan method to check status)
        # For now, just ensure no exception is raised
    
    def test_result_serialization(self, manager):
        """Test that results are properly serialized/deserialized"""
        scan_id = "test_scan_007"
        manager.create_scan(scan_id, "http://example.com")
        
        result_data = {
            'vulnerability_type': 'sqli',
            'confidence': 85,
            'payload': "' OR 1=1--"
        }
        
        state = ScanState(
            scan_id=scan_id,
            target="http://example.com",
            url="http://example.com/vuln",
            parameter="id",
            status=ScanStatus.COMPLETED,
            result=result_data
        )
        
        manager.save_scan_item(state)
        
        # Load and verify result
        import sqlite3
        conn = sqlite3.connect(manager.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scan_items WHERE scan_id = ?", (scan_id,))
        row = cursor.fetchone()
        conn.close()
        
        import json
        loaded_result = json.loads(row['result'])
        assert loaded_result['vulnerability_type'] == 'sqli'
        assert loaded_result['confidence'] == 85


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
