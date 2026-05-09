"""
tests/test_cvss_cwe.py - Unit Tests for CVSS/CWE Mapping Module
==============================================================

Tests for CVSS scoring and CWE mapping functionality.
"""

import unittest
from pathlib import Path
import sys

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from cvss_cwe_mapping import (
    CVSSScorer, CWEMapper, OWASPClassifier, VulnerabilityRiskAnalyzer
)


class TestCVSSScorer(unittest.TestCase):
    """Test cases for CVSS scoring."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.scorer = CVSSScorer()
    
    def test_cvss_initialization(self):
        """Test CVSS scorer initialization."""
        self.assertEqual(self.scorer.version, "3.1")
        self.assertIn('AV', self.scorer.base_metrics)
        self.assertIn('AU', self.scorer.base_metrics)
    
    def test_cvss_score_calculation(self):
        """Test CVSS score calculation."""
        # High severity example
        score = self.scorer.calculate_base_score(
            av='N',  # Network
            ac='L',  # Low
            pr='N',  # None
            ui='N',  # None
            s='C',   # Changed
            c='H',   # High
            i='H',   # High
            a='H'    # High
        )
        
        self.assertGreater(score, 8.0)
        self.assertLessEqual(score, 10.0)
    
    def test_cvss_score_range(self):
        """Test that CVSS scores are in valid range."""
        score = self.scorer.calculate_base_score(
            av='L', ac='H', pr='H', ui='R', s='U', c='L', i='L', a='N'
        )
        
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 10)
    
    def test_severity_rating_none(self):
        """Test severity rating for score 0."""
        rating = self.scorer.get_severity_rating(0)
        self.assertEqual(rating, "NONE")
    
    def test_severity_rating_low(self):
        """Test severity rating for LOW."""
        rating = self.scorer.get_severity_rating(3.5)
        self.assertEqual(rating, "LOW")
    
    def test_severity_rating_medium(self):
        """Test severity rating for MEDIUM."""
        rating = self.scorer.get_severity_rating(5.5)
        self.assertEqual(rating, "MEDIUM")
    
    def test_severity_rating_high(self):
        """Test severity rating for HIGH."""
        rating = self.scorer.get_severity_rating(7.5)
        self.assertEqual(rating, "HIGH")
    
    def test_severity_rating_critical(self):
        """Test severity rating for CRITICAL."""
        rating = self.scorer.get_severity_rating(9.5)
        self.assertEqual(rating, "CRITICAL")


class TestCWEMapper(unittest.TestCase):
    """Test cases for CWE mapping."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.mapper = CWEMapper()
    
    def test_cwe_mapper_initialization(self):
        """Test CWE mapper initialization."""
        self.assertGreater(len(self.mapper.owasp_to_cwe), 0)
        self.assertIn('SQL Injection', self.mapper.owasp_to_cwe)
    
    def test_sql_injection_mapping(self):
        """Test SQL injection CWE mapping."""
        mapping = self.mapper.get_cwe_mapping('SQL Injection')
        
        self.assertEqual(mapping['cwe_id'], 'CWE-89')
        self.assertIn('SQL', mapping['cwe_name'])
        self.assertGreater(mapping['cvss_base'], 0)
    
    def test_xss_mapping(self):
        """Test XSS CWE mapping."""
        mapping = self.mapper.get_cwe_mapping('Cross-Site Scripting')
        
        self.assertEqual(mapping['cwe_id'], 'CWE-79')
        self.assertGreater(len(mapping['description']), 0)
    
    def test_csrf_mapping(self):
        """Test CSRF CWE mapping."""
        mapping = self.mapper.get_cwe_mapping('CSRF')
        
        self.assertEqual(mapping['cwe_id'], 'CWE-352')
        self.assertIn('CSRF', mapping['cwe_name'])
    
    def test_partial_match_mapping(self):
        """Test partial vulnerability name matching."""
        mapping = self.mapper.get_cwe_mapping('sql injection attack')
        
        self.assertIsNotNone(mapping)
        self.assertEqual(mapping['cwe_id'], 'CWE-89')
    
    def test_unknown_vulnerability_mapping(self):
        """Test mapping for unknown vulnerability."""
        mapping = self.mapper.get_cwe_mapping('Unknown Vulnerability X123')
        
        self.assertIsNotNone(mapping)
        self.assertEqual(mapping['cwe_id'], 'CWE-200')
    
    def test_search_cwe(self):
        """Test CWE search by ID."""
        cwe = self.mapper.search_cwe('CWE-89')
        
        self.assertIsNotNone(cwe)
        self.assertEqual(cwe['cwe_id'], 'CWE-89')
    
    def test_search_nonexistent_cwe(self):
        """Test search for non-existent CWE."""
        cwe = self.mapper.search_cwe('CWE-99999')
        self.assertIsNone(cwe)
    
    def test_get_all_mappings(self):
        """Test getting all CWE mappings."""
        all_mappings = self.mapper.get_all_cwe_mappings()
        
        self.assertGreater(len(all_mappings), 0)
        self.assertIn('SQL Injection', all_mappings)


class TestOWASPClassifier(unittest.TestCase):
    """Test cases for OWASP classification."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.classifier = OWASPClassifier()
    
    def test_owasp_initialization(self):
        """Test OWASP classifier initialization."""
        self.assertEqual(len(self.classifier.OWASP_TOP_10), 10)
        self.assertIn('A01', self.classifier.OWASP_TOP_10)
        self.assertIn('A10', self.classifier.OWASP_TOP_10)
    
    def test_classify_sql_injection(self):
        """Test classification of SQL injection."""
        classification = self.classifier.classify(
            'SQL Injection',
            'User input is not properly sanitized before SQL query'
        )
        
        self.assertEqual(classification['owasp_id'], 'A03')
    
    def test_classify_xss(self):
        """Test classification of XSS."""
        classification = self.classifier.classify(
            'Cross-Site Scripting',
            'Unescaped user input in HTML output'
        )
        
        self.assertEqual(classification['owasp_id'], 'A03')
    
    def test_classify_authentication_issue(self):
        """Test classification of authentication issue."""
        classification = self.classifier.classify(
            'Weak Authentication',
            'Session management vulnerability'
        )
        
        self.assertEqual(classification['owasp_id'], 'A07')
    
    def test_classify_returns_default(self):
        """Test classification returns default for unknown."""
        classification = self.classifier.classify(
            'Unknown Vulnerability X',
            'No keywords matching'
        )
        
        self.assertIsNotNone(classification)
        self.assertIn('owasp_id', classification)
    
    def test_get_owasp_details(self):
        """Test getting OWASP category details."""
        details = self.classifier.get_owasp_details('A01')
        
        self.assertIsNotNone(details)
        self.assertEqual(details['name'], 'Broken Access Control')
        self.assertIn('keywords', details)
    
    def test_get_all_owasp_categories(self):
        """Test getting all OWASP categories."""
        categories = self.classifier.get_all_owasp_categories()
        
        self.assertEqual(len(categories), 10)


class TestVulnerabilityRiskAnalyzer(unittest.TestCase):
    """Test cases for vulnerability risk analyzer."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.analyzer = VulnerabilityRiskAnalyzer()
    
    def test_analyzer_initialization(self):
        """Test analyzer initialization."""
        self.assertIsNotNone(self.analyzer.cvss_scorer)
        self.assertIsNotNone(self.analyzer.cwe_mapper)
        self.assertIsNotNone(self.analyzer.owasp_classifier)
    
    def test_analyze_vulnerability(self):
        """Test vulnerability analysis."""
        vuln = {
            'title': 'SQL Injection',
            'description': 'Input not sanitized in search parameter',
            'severity': 'CRITICAL',
            'url': 'http://example.com/search'
        }
        
        analysis = self.analyzer.analyze_vulnerability(vuln)
        
        self.assertEqual(analysis['title'], 'SQL Injection')
        self.assertEqual(analysis['severity'], 'CRITICAL')
        self.assertIn('cwe', analysis)
        self.assertIn('owasp', analysis)
        self.assertIn('cvss', analysis)
        self.assertIn('risk_level', analysis)
    
    def test_cvss_estimation(self):
        """Test CVSS estimation from severity."""
        score = self.analyzer._estimate_cvss_from_severity('CRITICAL', {})
        
        self.assertGreater(score, 8.5)
        self.assertLessEqual(score, 10)
    
    def test_risk_level_critical(self):
        """Test risk level assessment for CRITICAL severity."""
        risk = self.analyzer._calculate_risk_level('CRITICAL', 9.5)
        
        self.assertIn('CRITICAL', risk)
        self.assertIn('Immediate', risk)
    
    def test_risk_level_high(self):
        """Test risk level assessment for HIGH severity."""
        risk = self.analyzer._calculate_risk_level('HIGH', 7.5)
        
        self.assertIn('HIGH', risk)
        self.assertIn('days', risk)
    
    def test_risk_level_medium(self):
        """Test risk level assessment for MEDIUM severity."""
        risk = self.analyzer._calculate_risk_level('MEDIUM', 5.0)
        
        self.assertIn('MEDIUM', risk)
        self.assertIn('weeks', risk)
    
    def test_full_vulnerability_analysis(self):
        """Test complete vulnerability analysis."""
        vuln = {
            'title': 'Cross-Site Scripting',
            'description': 'User input in form fields not escaped',
            'severity': 'HIGH'
        }
        
        analysis = self.analyzer.analyze_vulnerability(vuln)
        
        # Verify all components are present
        self.assertIn('cwe', analysis)
        self.assertIsNotNone(analysis['cwe']['id'])
        self.assertIn('owasp', analysis)
        self.assertIsNotNone(analysis['owasp']['id'])
        self.assertIn('cvss', analysis)
        self.assertGreater(analysis['cvss']['base_score'], 0)


if __name__ == '__main__':
    unittest.main()
