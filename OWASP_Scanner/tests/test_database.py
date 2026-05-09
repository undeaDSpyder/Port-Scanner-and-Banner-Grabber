"""
tests/test_database.py - Unit Tests for Database Module
======================================================

Tests for scan history database functionality.
"""

import unittest
import sqlite3
import tempfile
import os
from pathlib import Path
import sys

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from database import ScanDatabase


class TestScanDatabase(unittest.TestCase):
    """Test cases for ScanDatabase class."""
    
    def setUp(self):
        """Set up test fixtures."""
        # Create temporary database for testing
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, 'test_scans.db')
        self.db = ScanDatabase(self.db_path)
    
    def tearDown(self):
        """Clean up test fixtures."""
        self.db.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        os.rmdir(self.temp_dir)
    
    def test_database_initialization(self):
        """Test database initialization."""
        self.assertTrue(os.path.exists(self.db_path))
        self.assertIsNotNone(self.db.connection)
        self.assertIsNotNone(self.db.cursor)
    
    def test_tables_creation(self):
        """Test that all required tables are created."""
        self.db.cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
        tables = [row[0] for row in self.db.cursor.fetchall()]
        
        required_tables = [
            'scans',
            'vulnerabilities',
            'scan_metadata',
            'compliance_tracking'
        ]
        
        for table in required_tables:
            self.assertIn(table, tables)
    
    def test_save_scan_basic(self):
        """Test saving a basic scan."""
        vulnerabilities = [
            {
                'title': 'SQL Injection',
                'description': 'Test SQL injection',
                'severity': 'HIGH',
                'url': 'http://example.com',
                'affected_parameter': 'id'
            }
        ]
        
        scan_id = self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities
        )
        
        self.assertIsNotNone(scan_id)
        self.assertGreater(scan_id, 0)
    
    def test_save_multiple_vulnerabilities(self):
        """Test saving scan with multiple vulnerabilities."""
        vulnerabilities = [
            {
                'title': 'SQL Injection',
                'description': 'Test 1',
                'severity': 'CRITICAL',
                'url': 'http://example.com/page1'
            },
            {
                'title': 'XSS',
                'description': 'Test 2',
                'severity': 'HIGH',
                'url': 'http://example.com/page2'
            },
            {
                'title': 'CSRF',
                'description': 'Test 3',
                'severity': 'MEDIUM',
                'url': 'http://example.com/page3'
            }
        ]
        
        scan_id = self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities
        )
        
        # Verify scan was saved
        scan = self.db.get_scan_by_id(scan_id)
        self.assertEqual(len(scan['vulnerabilities']), 3)
    
    def test_get_scan_by_id(self):
        """Test retrieving scan by ID."""
        vulnerabilities = [
            {
                'title': 'Test Vulnerability',
                'description': 'Test',
                'severity': 'MEDIUM',
                'url': 'http://example.com'
            }
        ]
        
        scan_id = self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities
        )
        
        retrieved_scan = self.db.get_scan_by_id(scan_id)
        
        self.assertIsNotNone(retrieved_scan)
        self.assertEqual(retrieved_scan['target_url'], 'http://example.com')
        self.assertEqual(retrieved_scan['total_vulnerabilities'], 1)
    
    def test_severity_counting(self):
        """Test severity level counting in database."""
        vulnerabilities = [
            {'title': 'Critical Issue', 'severity': 'CRITICAL', 'description': ''},
            {'title': 'High Issue', 'severity': 'HIGH', 'description': ''},
            {'title': 'High Issue 2', 'severity': 'HIGH', 'description': ''},
            {'title': 'Medium Issue', 'severity': 'MEDIUM', 'description': ''}
        ]
        
        scan_id = self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities
        )
        
        scan = self.db.get_scan_by_id(scan_id)
        
        self.assertEqual(scan['critical_count'], 1)
        self.assertEqual(scan['high_count'], 2)
        self.assertEqual(scan['medium_count'], 1)
        self.assertEqual(scan['low_count'], 0)
    
    def test_get_all_scans(self):
        """Test retrieving all scans."""
        for i in range(3):
            vulnerabilities = [
                {
                    'title': f'Vuln {i}',
                    'severity': 'MEDIUM',
                    'description': ''
                }
            ]
            self.db.save_scan(
                target_url=f'http://example{i}.com',
                vulnerabilities=vulnerabilities
            )
        
        scans = self.db.get_all_scans(limit=10)
        self.assertEqual(len(scans), 3)
    
    def test_get_vulnerability_statistics(self):
        """Test retrieving vulnerability statistics."""
        vulnerabilities = [
            {'title': 'Vuln 1', 'severity': 'CRITICAL', 'description': ''},
            {'title': 'Vuln 2', 'severity': 'HIGH', 'description': ''}
        ]
        
        self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities
        )
        
        stats = self.db.get_vulnerability_statistics()
        
        self.assertEqual(stats['total_scans'], 1)
        self.assertEqual(stats['total_vulnerabilities'], 2)
        self.assertIn('severity_distribution', stats)
    
    def test_risk_score_calculation(self):
        """Test risk score calculation."""
        severity_count = {
            'CRITICAL': 1,
            'HIGH': 2,
            'MEDIUM': 1,
            'LOW': 0
        }
        
        score = self.db._calculate_risk_score(severity_count)
        
        self.assertGreater(score, 0)
        self.assertLessEqual(score, 100)
    
    def test_add_compliance_record(self):
        """Test adding compliance tracking record."""
        vulnerabilities = [
            {'title': 'Test', 'severity': 'HIGH', 'description': ''}
        ]
        
        scan_id = self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities
        )
        
        self.db.add_compliance_record(
            scan_id=scan_id,
            owasp_top_10='A03',
            cwe_id='CWE-89'
        )
        
        # Verify compliance record was added
        self.db.cursor.execute(
            'SELECT * FROM compliance_tracking WHERE scan_id = ?',
            (scan_id,)
        )
        record = self.db.cursor.fetchone()
        self.assertIsNotNone(record)


class TestScanDatabaseEdgeCases(unittest.TestCase):
    """Test edge cases for database operations."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, 'test_scans.db')
        self.db = ScanDatabase(self.db_path)
    
    def tearDown(self):
        """Clean up test fixtures."""
        self.db.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        os.rmdir(self.temp_dir)
    
    def test_save_empty_vulnerabilities(self):
        """Test saving scan with no vulnerabilities."""
        scan_id = self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=[]
        )
        
        self.assertIsNotNone(scan_id)
        scan = self.db.get_scan_by_id(scan_id)
        self.assertEqual(scan['total_vulnerabilities'], 0)
    
    def test_get_nonexistent_scan(self):
        """Test retrieving non-existent scan."""
        result = self.db.get_scan_by_id(9999)
        self.assertIsNone(result)
    
    def test_get_scans_by_severity(self):
        """Test retrieving scans by severity."""
        vulnerabilities = [
            {'title': 'Critical', 'severity': 'CRITICAL', 'description': ''},
            {'title': 'High', 'severity': 'HIGH', 'description': ''}
        ]
        
        self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities
        )
        
        critical_scans = self.db.get_scans_by_severity('CRITICAL')
        self.assertGreater(len(critical_scans), 0)


if __name__ == '__main__':
    unittest.main()
