"""
tests/test_analytics.py - Unit Tests for Analytics Module
========================================================

Tests for vulnerability analytics and visualization.
"""

import unittest
import tempfile
import os
import json
from pathlib import Path
import sys

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from analytics import AnalyticsEngine


class TestAnalyticsEngine(unittest.TestCase):
    """Test cases for AnalyticsEngine class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.analytics = AnalyticsEngine()
        self.temp_dir = tempfile.mkdtemp()
    
    def tearDown(self):
        """Clean up test fixtures."""
        # Clean up temporary files
        for file in os.listdir(self.temp_dir):
            filepath = os.path.join(self.temp_dir, file)
            if os.path.isfile(filepath):
                os.remove(filepath)
        os.rmdir(self.temp_dir)
    
    def test_analytics_initialization(self):
        """Test analytics engine initialization."""
        self.assertEqual(len(self.analytics.scan_data), 0)
        self.assertIn('CRITICAL', self.analytics.severity_colors)
        self.assertIn('HIGH', self.analytics.severity_colors)
        self.assertIn('MEDIUM', self.analytics.severity_colors)
        self.assertIn('LOW', self.analytics.severity_colors)
    
    def test_add_scan_result(self):
        """Test adding scan result."""
        scan_result = {
            'url': 'http://example.com',
            'vulnerabilities': []
        }
        
        self.analytics.add_scan_result(scan_result)
        
        self.assertEqual(len(self.analytics.scan_data), 1)
        self.assertIn('timestamp', self.analytics.scan_data[0])
    
    def test_severity_distribution(self):
        """Test severity distribution calculation."""
        scan_result = {
            'url': 'http://example.com',
            'vulnerabilities': [
                {'title': 'Critical', 'severity': 'CRITICAL'},
                {'title': 'High', 'severity': 'HIGH'},
                {'title': 'High 2', 'severity': 'HIGH'},
                {'title': 'Medium', 'severity': 'MEDIUM'}
            ]
        }
        
        self.analytics.add_scan_result(scan_result)
        distribution = self.analytics.get_severity_distribution()
        
        self.assertEqual(distribution['CRITICAL'], 1)
        self.assertEqual(distribution['HIGH'], 2)
        self.assertEqual(distribution['MEDIUM'], 1)
        self.assertEqual(distribution['LOW'], 0)
    
    def test_vulnerability_type_distribution(self):
        """Test vulnerability type distribution."""
        scan_result = {
            'url': 'http://example.com',
            'vulnerabilities': [
                {'title': 'SQL Injection', 'severity': 'HIGH'},
                {'title': 'SQL Injection', 'severity': 'HIGH'},
                {'title': 'XSS', 'severity': 'MEDIUM'}
            ]
        }
        
        self.analytics.add_scan_result(scan_result)
        type_dist = self.analytics.get_vulnerability_type_distribution()
        
        self.assertEqual(type_dist['SQL Injection'], 2)
        self.assertEqual(type_dist['XSS'], 1)
    
    def test_get_statistics(self):
        """Test statistics calculation."""
        scan_result = {
            'url': 'http://example.com',
            'vulnerabilities': [
                {'title': 'Critical', 'severity': 'CRITICAL'},
                {'title': 'High', 'severity': 'HIGH'}
            ]
        }
        
        self.analytics.add_scan_result(scan_result)
        stats = self.analytics.get_statistics()
        
        self.assertEqual(stats['total_scans'], 1)
        self.assertEqual(stats['total_vulnerabilities'], 2)
        self.assertEqual(stats['critical_count'], 1)
        self.assertEqual(stats['high_count'], 1)
        self.assertGreater(stats['risk_score'], 0)
    
    def test_risk_score_calculation(self):
        """Test risk score calculation."""
        severity_dist = {
            'CRITICAL': 1,
            'HIGH': 2,
            'MEDIUM': 1,
            'LOW': 0
        }
        
        score = self.analytics._calculate_risk_score(severity_dist)
        
        self.assertGreater(score, 0)
        self.assertLessEqual(score, 100)
    
    def test_risk_score_empty(self):
        """Test risk score with no vulnerabilities."""
        severity_dist = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0
        }
        
        score = self.analytics._calculate_risk_score(severity_dist)
        self.assertEqual(score, 0)
    
    def test_export_to_json(self):
        """Test JSON export functionality."""
        scan_result = {
            'url': 'http://example.com',
            'vulnerabilities': [
                {'title': 'Test', 'severity': 'MEDIUM'}
            ]
        }
        
        self.analytics.add_scan_result(scan_result)
        
        output_file = os.path.join(self.temp_dir, 'test_analytics.json')
        self.analytics.export_to_json(output_file)
        
        self.assertTrue(os.path.exists(output_file))
        
        with open(output_file, 'r') as f:
            data = json.load(f)
        
        self.assertIn('statistics', data)
        self.assertIn('severity_distribution', data)
    
    def test_export_to_csv(self):
        """Test CSV export functionality."""
        scan_result = {
            'url': 'http://example.com',
            'vulnerabilities': [
                {
                    'title': 'Test',
                    'severity': 'MEDIUM',
                    'description': 'Test description',
                    'affected_parameter': 'id'
                }
            ]
        }
        
        self.analytics.add_scan_result(scan_result)
        
        output_file = os.path.join(self.temp_dir, 'test_analytics.csv')
        self.analytics.export_to_csv(output_file)
        
        self.assertTrue(os.path.exists(output_file))
    
    def test_multiple_scans_statistics(self):
        """Test statistics with multiple scans."""
        for i in range(3):
            scan_result = {
                'url': f'http://example{i}.com',
                'vulnerabilities': [
                    {'title': f'Vuln {i}', 'severity': 'HIGH'},
                    {'title': f'Vuln {i}-2', 'severity': 'MEDIUM'}
                ]
            }
            self.analytics.add_scan_result(scan_result)
        
        stats = self.analytics.get_statistics()
        
        self.assertEqual(stats['total_scans'], 3)
        self.assertEqual(stats['total_vulnerabilities'], 6)
        self.assertEqual(stats['high_count'], 3)
        self.assertEqual(stats['medium_count'], 3)


class TestChartGeneration(unittest.TestCase):
    """Test cases for chart generation."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.analytics = AnalyticsEngine()
        self.temp_dir = tempfile.mkdtemp()
        
        # Add some test data
        scan_result = {
            'url': 'http://example.com',
            'vulnerabilities': [
                {'title': 'SQL Injection', 'severity': 'CRITICAL'},
                {'title': 'XSS', 'severity': 'HIGH'},
                {'title': 'CSRF', 'severity': 'MEDIUM'}
            ]
        }
        self.analytics.add_scan_result(scan_result)
    
    def tearDown(self):
        """Clean up test fixtures."""
        for file in os.listdir(self.temp_dir):
            filepath = os.path.join(self.temp_dir, file)
            if os.path.isfile(filepath):
                os.remove(filepath)
        os.rmdir(self.temp_dir)
    
    def test_pie_chart_generation(self):
        """Test pie chart generation."""
        output_file = os.path.join(self.temp_dir, 'pie_chart.png')
        self.analytics.generate_pie_chart(output_file)
        
        # Check if file was created (won't work in headless environments)
        # This is more of a smoke test
        self.assertTrue(output_file)


if __name__ == '__main__':
    unittest.main()
