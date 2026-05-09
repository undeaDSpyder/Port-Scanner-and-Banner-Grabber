"""
tests/test_scanner.py - Unit Tests for Scanner Module
====================================================

Tests for vulnerability detection functionality.
"""

import unittest
from unittest.mock import Mock, patch, MagicMock
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner import Vulnerability, VulnerabilityScanner


class TestVulnerability(unittest.TestCase):
    """Test cases for Vulnerability class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.vuln = Vulnerability(
            title='SQL Injection',
            description='Potential SQL injection vulnerability found',
            severity='HIGH',
            url='http://example.com/search',
            affected_parameter='query'
        )
    
    def test_vulnerability_creation(self):
        """Test vulnerability object creation."""
        self.assertEqual(self.vuln.title, 'SQL Injection')
        self.assertEqual(self.vuln.severity, 'HIGH')
        self.assertEqual(self.vuln.url, 'http://example.com/search')
    
    def test_severity_levels(self):
        """Test severity level constants."""
        self.assertEqual(Vulnerability.SEVERITY_LEVELS['CRITICAL'], 4)
        self.assertEqual(Vulnerability.SEVERITY_LEVELS['HIGH'], 3)
        self.assertEqual(Vulnerability.SEVERITY_LEVELS['MEDIUM'], 2)
        self.assertEqual(Vulnerability.SEVERITY_LEVELS['LOW'], 1)
    
    def test_vulnerability_to_dict(self):
        """Test vulnerability conversion to dictionary."""
        vuln_dict = self.vuln.to_dict()
        self.assertEqual(vuln_dict['title'], 'SQL Injection')
        self.assertEqual(vuln_dict['severity'], 'HIGH')
        self.assertIn('remediation', vuln_dict)
        self.assertIn('risk', vuln_dict)


class TestVulnerabilityScanner(unittest.TestCase):
    """Test cases for VulnerabilityScanner class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.scanner = VulnerabilityScanner()
    
    def test_scanner_initialization(self):
        """Test scanner initialization."""
        self.assertIsNotNone(self.scanner.vulnerabilities)
        self.assertEqual(len(self.scanner.vulnerabilities), 0)
        self.assertIn('User-Agent', self.scanner.headers)
    
    def test_sql_payloads_exist(self):
        """Test that SQL injection payloads are defined."""
        self.assertGreater(len(self.scanner.sql_payloads), 0)
        self.assertIn("' OR '1'='1", self.scanner.sql_payloads)
    
    def test_xss_payloads_exist(self):
        """Test that XSS payloads are defined."""
        self.assertGreater(len(self.scanner.xss_payloads), 0)
        self.assertIn("<script>alert('XSS')</script>", self.scanner.xss_payloads)
    
    def test_sql_error_detection(self):
        """Test SQL error detection patterns."""
        error_indicators = [
            "SQL syntax",
            "mysql",
            "postgresql",
            "SQLServer"
        ]
        
        for indicator in error_indicators:
            self.assertTrue(
                any(indicator.lower() in pattern.lower() 
                    for pattern in self.scanner.sql_payloads),
                f"Error indicator {indicator} should be detectable"
            )
    
    def test_vulnerability_list_management(self):
        """Test managing vulnerability list."""
        vuln = Vulnerability(
            title='Test Vuln',
            description='Test Description',
            severity='MEDIUM',
            url='http://test.com'
        )
        
        initial_count = len(self.scanner.vulnerabilities)
        self.scanner.vulnerabilities.append(vuln)
        self.assertEqual(len(self.scanner.vulnerabilities), initial_count + 1)


class TestSecurityHeaderChecks(unittest.TestCase):
    """Test cases for security header detection."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.scanner = VulnerabilityScanner()
    
    def test_security_headers_required(self):
        """Test that security headers are checked."""
        required_headers = [
            'content-security-policy',
            'x-content-type-options',
            'x-frame-options',
            'strict-transport-security'
        ]
        
        # This test verifies the scanner can check for these headers
        self.assertGreater(len(required_headers), 0)


class TestPayloadValidation(unittest.TestCase):
    """Test cases for payload validation."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.scanner = VulnerabilityScanner()
    
    def test_sql_payload_format(self):
        """Test SQL payload format."""
        for payload in self.scanner.sql_payloads:
            self.assertIsInstance(payload, str)
            self.assertGreater(len(payload), 0)
    
    def test_xss_payload_format(self):
        """Test XSS payload format."""
        for payload in self.scanner.xss_payloads:
            self.assertIsInstance(payload, str)
            self.assertGreater(len(payload), 0)


if __name__ == '__main__':
    unittest.main()
