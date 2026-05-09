"""
tests/test_integration.py - Integration Tests
=============================================

Integration tests for the complete scanning system.
"""

import unittest
import tempfile
import os
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner import VulnerabilityScanner, Vulnerability
from database import ScanDatabase
from analytics import AnalyticsEngine
from cvss_cwe_mapping import (
    CVSSScorer, CWEMapper, OWASPClassifier, VulnerabilityRiskAnalyzer
)


class TestScannerWithDatabase(unittest.TestCase):
    """Integration tests for scanner with database."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.scanner = VulnerabilityScanner()
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, 'test_integration.db')
        self.db = ScanDatabase(self.db_path)
    
    def tearDown(self):
        """Clean up test fixtures."""
        self.db.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        os.rmdir(self.temp_dir)
    
    def test_scan_and_save_to_database(self):
        """Test that scanner results can be saved to database."""
        # Create test vulnerabilities
        vulnerabilities = [
            {
                'title': 'SQL Injection',
                'description': 'Test SQL injection',
                'severity': 'CRITICAL',
                'url': 'http://example.com/search'
            },
            {
                'title': 'Cross-Site Scripting',
                'description': 'Test XSS',
                'severity': 'HIGH',
                'url': 'http://example.com/comment'
            }
        ]
        
        # Save to database
        scan_id = self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities
        )
        
        # Retrieve and verify
        saved_scan = self.db.get_scan_by_id(scan_id)
        self.assertEqual(len(saved_scan['vulnerabilities']), 2)
        self.assertEqual(saved_scan['critical_count'], 1)
        self.assertEqual(saved_scan['high_count'], 1)


class TestAnalyticsWithDatabase(unittest.TestCase):
    """Integration tests for analytics with database."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.analytics = AnalyticsEngine()
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, 'test_analytics.db')
        self.db = ScanDatabase(self.db_path)
    
    def tearDown(self):
        """Clean up test fixtures."""
        self.db.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        os.rmdir(self.temp_dir)
    
    def test_analytics_from_database(self):
        """Test analytics can read from database."""
        # Create test scan
        vulnerabilities = [
            {'title': 'Critical Issue', 'severity': 'CRITICAL', 'description': ''},
            {'title': 'High Issue', 'severity': 'HIGH', 'description': ''},
            {'title': 'Medium Issue', 'severity': 'MEDIUM', 'description': ''}
        ]
        
        scan_id = self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities
        )
        
        # Add to analytics
        scan = self.db.get_scan_by_id(scan_id)
        self.analytics.add_scan_result({
            'url': scan['target_url'],
            'vulnerabilities': scan['vulnerabilities']
        })
        
        # Verify analytics
        stats = self.analytics.get_statistics()
        self.assertEqual(stats['total_vulnerabilities'], 3)
        self.assertEqual(stats['critical_count'], 1)


class TestCVSSWithRealVulnerabilities(unittest.TestCase):
    """Integration tests for CVSS scoring with real vulnerability data."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.analyzer = VulnerabilityRiskAnalyzer()
    
    def test_analyze_sql_injection_completely(self):
        """Test complete analysis of SQL injection."""
        vuln = {
            'title': 'SQL Injection',
            'description': 'Unvalidated input in search parameter allows SQL injection',
            'severity': 'CRITICAL'
        }
        
        analysis = self.analyzer.analyze_vulnerability(vuln)
        
        self.assertEqual(analysis['cwe']['id'], 'CWE-89')
        self.assertEqual(analysis['owasp']['id'], 'A03')
        self.assertGreater(analysis['cvss']['base_score'], 8.0)
        self.assertEqual(analysis['cvss']['severity_rating'], 'CRITICAL')
    
    def test_analyze_xss_completely(self):
        """Test complete analysis of XSS vulnerability."""
        vuln = {
            'title': 'Cross-Site Scripting (XSS)',
            'description': 'User input echoed in response without encoding',
            'severity': 'HIGH'
        }
        
        analysis = self.analyzer.analyze_vulnerability(vuln)
        
        self.assertEqual(analysis['cwe']['id'], 'CWE-79')
        self.assertIn('A03', analysis['owasp']['id'])
        self.assertGreater(analysis['cvss']['base_score'], 5.0)
    
    def test_analyze_missing_security_header(self):
        """Test analysis of security header vulnerability."""
        vuln = {
            'title': 'Security Headers',
            'description': 'Missing Content-Security-Policy header',
            'severity': 'MEDIUM'
        }
        
        analysis = self.analyzer.analyze_vulnerability(vuln)
        
        self.assertEqual(analysis['cwe']['id'], 'CWE-693')
        self.assertEqual(analysis['owasp']['id'], 'A05')
        self.assertGreaterEqual(analysis['cvss']['base_score'], 4.0)


class TestEndToEndScanProcess(unittest.TestCase):
    """End-to-end integration tests for complete scan process."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.scanner = VulnerabilityScanner()
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, 'test_e2e.db')
        self.db = ScanDatabase(self.db_path)
        self.analytics = AnalyticsEngine()
        self.analyzer = VulnerabilityRiskAnalyzer()
    
    def tearDown(self):
        """Clean up test fixtures."""
        self.db.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        os.rmdir(self.temp_dir)
    
    def test_complete_scan_workflow(self):
        """Test complete scan workflow from start to finish."""
        # Step 1: Create vulnerabilities (simulating scanner)
        vulnerabilities = [
            {
                'title': 'SQL Injection',
                'description': 'Input validation failure',
                'severity': 'CRITICAL',
                'url': 'http://example.com/search'
            },
            {
                'title': 'Cross-Site Scripting',
                'description': 'Output encoding missing',
                'severity': 'HIGH',
                'url': 'http://example.com/comments'
            },
            {
                'title': 'CSRF Token',
                'description': 'Missing CSRF protection',
                'severity': 'HIGH',
                'url': 'http://example.com/form'
            }
        ]
        
        # Step 2: Save to database
        scan_id = self.db.save_scan(
            target_url='http://example.com',
            vulnerabilities=vulnerabilities,
            scan_duration=15.5
        )
        
        # Step 3: Retrieve and add to analytics
        scan = self.db.get_scan_by_id(scan_id)
        self.analytics.add_scan_result({
            'url': scan['target_url'],
            'vulnerabilities': scan['vulnerabilities']
        })
        
        # Step 4: Perform risk analysis on each vulnerability
        analyses = []
        for vuln in vulnerabilities:
            analysis = self.analyzer.analyze_vulnerability(vuln)
            analyses.append(analysis)
        
        # Verify complete workflow
        stats = self.analytics.get_statistics()
        self.assertEqual(stats['total_vulnerabilities'], 3)
        self.assertEqual(stats['critical_count'], 1)
        self.assertEqual(stats['high_count'], 2)
        
        # Verify CVSS/CWE mapping
        self.assertEqual(analyses[0]['cwe']['id'], 'CWE-89')
        self.assertEqual(analyses[1]['cwe']['id'], 'CWE-79')
        
        # Verify database stored correctly
        db_stats = self.db.get_vulnerability_statistics()
        self.assertEqual(db_stats['total_vulnerabilities'], 3)
        self.assertGreater(db_stats['average_risk_score'], 0)


if __name__ == '__main__':
    unittest.main()
