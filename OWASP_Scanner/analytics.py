"""
analytics.py - Data Analytics and Visualization Module
======================================================

This module provides comprehensive analytics and visualization capabilities
for vulnerability scan results.

Features:
- Vulnerability statistics and trends
- Severity distribution analysis
- Comparative analysis across multiple scans
- Chart generation (pie, bar, line charts)
- Export analytics to JSON/CSV

Author: Research Team
Version: 1.0.0
"""

import json
import csv
from datetime import datetime
from typing import List, Dict, Tuple
from collections import Counter
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from pathlib import Path


class AnalyticsEngine:
    """Engine for analyzing vulnerability scan data."""
    
    def __init__(self):
        """Initialize the analytics engine."""
        self.scan_data = []
        self.severity_colors = {
            'CRITICAL': '#FF0000',
            'HIGH': '#FF6600',
            'MEDIUM': '#FFCC00',
            'LOW': '#00CC00'
        }
    
    def add_scan_result(self, scan_result: Dict) -> None:
        """
        Add scan result to analytics.
        
        Args:
            scan_result: Dictionary containing scan data with timestamp
        """
        if 'timestamp' not in scan_result:
            scan_result['timestamp'] = datetime.now().isoformat()
        self.scan_data.append(scan_result)
    
    def get_severity_distribution(self) -> Dict[str, int]:
        """
        Get vulnerability count by severity level.
        
        Returns:
            Dictionary with severity levels and counts
        """
        distribution = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0
        }
        
        for scan in self.scan_data:
            if 'vulnerabilities' in scan:
                for vuln in scan['vulnerabilities']:
                    severity = vuln.get('severity', 'LOW')
                    if severity in distribution:
                        distribution[severity] += 1
        
        return distribution
    
    def get_vulnerability_type_distribution(self) -> Dict[str, int]:
        """
        Get vulnerability count by type.
        
        Returns:
            Dictionary with vulnerability types and counts
        """
        type_count = Counter()
        
        for scan in self.scan_data:
            if 'vulnerabilities' in scan:
                for vuln in scan['vulnerabilities']:
                    vuln_type = vuln.get('title', 'Unknown')
                    type_count[vuln_type] += 1
        
        return dict(type_count)
    
    def get_statistics(self) -> Dict:
        """
        Get comprehensive vulnerability statistics.
        
        Returns:
            Dictionary containing various statistics
        """
        all_vulnerabilities = []
        
        for scan in self.scan_data:
            if 'vulnerabilities' in scan:
                all_vulnerabilities.extend(scan['vulnerabilities'])
        
        severity_dist = self.get_severity_distribution()
        
        stats = {
            'total_scans': len(self.scan_data),
            'total_vulnerabilities': len(all_vulnerabilities),
            'critical_count': severity_dist['CRITICAL'],
            'high_count': severity_dist['HIGH'],
            'medium_count': severity_dist['MEDIUM'],
            'low_count': severity_dist['LOW'],
            'average_vulns_per_scan': (
                len(all_vulnerabilities) / len(self.scan_data) 
                if self.scan_data else 0
            ),
            'risk_score': self._calculate_risk_score(severity_dist),
            'unique_vulnerability_types': len(self.get_vulnerability_type_distribution())
        }
        
        return stats
    
    def _calculate_risk_score(self, severity_dist: Dict[str, int]) -> float:
        """
        Calculate overall risk score (0-100).
        
        Args:
            severity_dist: Severity distribution dictionary
            
        Returns:
            Risk score between 0 and 100
        """
        weights = {
            'CRITICAL': 40,
            'HIGH': 30,
            'MEDIUM': 20,
            'LOW': 10
        }
        
        score = 0
        total_vulns = sum(severity_dist.values())
        
        if total_vulns == 0:
            return 0
        
        for severity, count in severity_dist.items():
            score += (count / total_vulns) * weights[severity]
        
        return min(score, 100)  # Cap at 100
    
    def generate_pie_chart(self, output_path: str = 'severity_distribution.png') -> None:
        """
        Generate severity distribution pie chart.
        
        Args:
            output_path: Path to save the chart
        """
        distribution = self.get_severity_distribution()
        
        # Filter out zero values
        labels = [k for k, v in distribution.items() if v > 0]
        sizes = [distribution[k] for k in labels]
        colors = [self.severity_colors[k] for k in labels]
        
        plt.figure(figsize=(10, 8))
        plt.pie(sizes, labels=labels, autopct='%1.1f%%', colors=colors,
                startangle=90, textprops={'fontsize': 12, 'weight': 'bold'})
        plt.title('Vulnerability Severity Distribution', fontsize=14, weight='bold')
        plt.tight_layout()
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        plt.close()
        
        print(f"✓ Pie chart saved to {output_path}")
    
    def generate_bar_chart(self, output_path: str = 'vulnerability_types.png') -> None:
        """
        Generate vulnerability types bar chart.
        
        Args:
            output_path: Path to save the chart
        """
        type_dist = self.get_vulnerability_type_distribution()
        
        if not type_dist:
            print("No vulnerability data available for chart")
            return
        
        # Limit to top 10 types
        sorted_types = sorted(type_dist.items(), key=lambda x: x[1], reverse=True)[:10]
        types = [t[0][:40] for t in sorted_types]  # Truncate labels
        counts = [t[1] for t in sorted_types]
        
        plt.figure(figsize=(12, 6))
        bars = plt.bar(range(len(types)), counts, color='#4CAF50', edgecolor='black')
        plt.xlabel('Vulnerability Type', fontsize=12, weight='bold')
        plt.ylabel('Count', fontsize=12, weight='bold')
        plt.title('Top 10 Vulnerability Types Found', fontsize=14, weight='bold')
        plt.xticks(range(len(types)), types, rotation=45, ha='right')
        
        # Add value labels on bars
        for bar in bars:
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height,
                    f'{int(height)}', ha='center', va='bottom')
        
        plt.tight_layout()
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        plt.close()
        
        print(f"✓ Bar chart saved to {output_path}")
    
    def generate_trend_chart(self, output_path: str = 'scan_trends.png') -> None:
        """
        Generate scan trend chart over time.
        
        Args:
            output_path: Path to save the chart
        """
        if not self.scan_data:
            print("No scan data available for trend analysis")
            return
        
        # Sort by timestamp
        sorted_scans = sorted(self.scan_data, 
                            key=lambda x: x.get('timestamp', ''))
        
        timestamps = []
        critical_counts = []
        high_counts = []
        
        for scan in sorted_scans:
            if 'timestamp' in scan:
                timestamps.append(datetime.fromisoformat(scan['timestamp']))
            
            critical = sum(1 for v in scan.get('vulnerabilities', []) 
                         if v.get('severity') == 'CRITICAL')
            high = sum(1 for v in scan.get('vulnerabilities', []) 
                      if v.get('severity') == 'HIGH')
            
            critical_counts.append(critical)
            high_counts.append(high)
        
        if not timestamps:
            print("No timestamp data available")
            return
        
        plt.figure(figsize=(12, 6))
        plt.plot(timestamps, critical_counts, marker='o', label='Critical', 
                color='#FF0000', linewidth=2, markersize=8)
        plt.plot(timestamps, high_counts, marker='s', label='High', 
                color='#FF6600', linewidth=2, markersize=8)
        
        plt.xlabel('Scan Date', fontsize=12, weight='bold')
        plt.ylabel('Vulnerability Count', fontsize=12, weight='bold')
        plt.title('Vulnerability Trends Over Time', fontsize=14, weight='bold')
        plt.legend(fontsize=11)
        plt.grid(True, alpha=0.3)
        plt.xticks(rotation=45)
        plt.tight_layout()
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        plt.close()
        
        print(f"✓ Trend chart saved to {output_path}")
    
    def export_to_json(self, output_path: str = 'analytics_report.json') -> None:
        """
        Export analytics data to JSON.
        
        Args:
            output_path: Path to save the JSON file
        """
        report = {
            'generated_at': datetime.now().isoformat(),
            'statistics': self.get_statistics(),
            'severity_distribution': self.get_severity_distribution(),
            'vulnerability_types': self.get_vulnerability_type_distribution(),
            'scan_count': len(self.scan_data)
        }
        
        with open(output_path, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"✓ Analytics exported to {output_path}")
    
    def export_to_csv(self, output_path: str = 'analytics_report.csv') -> None:
        """
        Export vulnerability data to CSV.
        
        Args:
            output_path: Path to save the CSV file
        """
        all_vulns = []
        
        for scan_idx, scan in enumerate(self.scan_data):
            for vuln in scan.get('vulnerabilities', []):
                all_vulns.append({
                    'scan_id': scan_idx,
                    'timestamp': scan.get('timestamp', 'N/A'),
                    'url': scan.get('url', 'N/A'),
                    'title': vuln.get('title', ''),
                    'severity': vuln.get('severity', ''),
                    'affected_parameter': vuln.get('affected_parameter', 'N/A'),
                    'description': vuln.get('description', '')
                })
        
        if not all_vulns:
            print("No vulnerability data to export")
            return
        
        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=all_vulns[0].keys())
            writer.writeheader()
            writer.writerows(all_vulns)
        
        print(f"✓ Vulnerability data exported to {output_path}")
    
    def print_summary_report(self) -> None:
        """Print a comprehensive summary report to console."""
        stats = self.get_statistics()
        
        print("\n" + "="*60)
        print("VULNERABILITY ANALYTICS SUMMARY REPORT")
        print("="*60)
        print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("-"*60)
        print(f"Total Scans Conducted:        {stats['total_scans']}")
        print(f"Total Vulnerabilities Found: {stats['total_vulnerabilities']}")
        print(f"Average per Scan:            {stats['average_vulns_per_scan']:.2f}")
        print("-"*60)
        print("SEVERITY BREAKDOWN:")
        print(f"  🔴 Critical:  {stats['critical_count']}")
        print(f"  🟠 High:      {stats['high_count']}")
        print(f"  🟡 Medium:    {stats['medium_count']}")
        print(f"  🟢 Low:       {stats['low_count']}")
        print("-"*60)
        print(f"Overall Risk Score: {stats['risk_score']:.1f}/100")
        print(f"Unique Vulnerability Types: {stats['unique_vulnerability_types']}")
        print("="*60 + "\n")
