"""
report.py - Report Generation and Export Module
===============================================

This module handles:
- Result formatting and organization
- TXT report generation
- HTML report generation
- Severity categorization
- Export functionality

Author: Rishabh Dev
Version: 1.0.0
"""

from typing import List, Dict
from datetime import datetime
import html


class ReportGenerator:
    """
    Generate formatted vulnerability reports.
    
    Features:
    - TXT format export
    - HTML format export
    - Severity filtering
    - Summary statistics
    """
    
    def __init__(self, scan_url: str, vulnerabilities: List):
        """
        Initialize report generator.
        
        Args:
            scan_url (str): URL that was scanned
            vulnerabilities (List): List of Vulnerability objects
        """
        self.scan_url = scan_url
        self.vulnerabilities = vulnerabilities
        self.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    def get_summary_statistics(self) -> Dict:
        """
        Generate summary statistics.
        
        Returns:
            Dict: Summary with counts by severity
        """
        summary = {
            'total': len(self.vulnerabilities),
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0
        }
        
        for vuln in self.vulnerabilities:
            if hasattr(vuln, 'severity'):
                summary[vuln.severity] = summary.get(vuln.severity, 0) + 1
        
        return summary
    
    def sort_by_severity(self) -> List:
        """
        Sort vulnerabilities by severity.
        
        Returns:
            List: Sorted vulnerabilities
        """
        severity_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
        
        return sorted(
            self.vulnerabilities,
            key=lambda x: severity_order.get(x.severity if hasattr(x, 'severity') else 'LOW', 0),
            reverse=True
        )
    
    def generate_txt_report(self) -> str:
        """
        Generate TXT format report.
        
        Returns:
            str: Formatted TXT report
        """
        report = []
        report.append("=" * 80)
        report.append("OWASP WEB VULNERABILITY SCAN REPORT")
        report.append("=" * 80)
        report.append("")
        
        # Header
        report.append(f"Scan URL: {self.scan_url}")
        report.append(f"Scan Date: {self.timestamp}")
        report.append("")
        
        # Summary
        summary = self.get_summary_statistics()
        report.append("SUMMARY")
        report.append("-" * 80)
        report.append(f"Total Vulnerabilities: {summary['total']}")
        report.append(f"  Critical: {summary['CRITICAL']}")
        report.append(f"  High: {summary['HIGH']}")
        report.append(f"  Medium: {summary['MEDIUM']}")
        report.append(f"  Low: {summary['LOW']}")
        report.append("")
        
        # Disclaimer
        report.append("DISCLAIMER")
        report.append("-" * 80)
        report.append("This report contains findings from automated security testing.")
        report.append("Manual verification is recommended for all findings.")
        report.append("Scan only websites you own or have explicit permission to test.")
        report.append("")
        
        # Detailed Findings
        report.append("DETAILED FINDINGS")
        report.append("-" * 80)
        
        sorted_vulns = self.sort_by_severity()
        
        for idx, vuln in enumerate(sorted_vulns, 1):
            report.append(f"\n[{idx}] {vuln.title}")
            report.append(f"Severity: {vuln.severity}")
            report.append(f"URL: {vuln.url}")
            
            if hasattr(vuln, 'affected_parameter') and vuln.affected_parameter:
                report.append(f"Affected Parameter: {vuln.affected_parameter}")
            
            report.append(f"\nDescription:")
            report.append(f"  {vuln.description}")
            
            if hasattr(vuln, 'risk') and vuln.risk:
                report.append(f"\nRisk:")
                report.append(f"  {vuln.risk}")
            
            if hasattr(vuln, 'remediation') and vuln.remediation:
                report.append(f"\nRemediation:")
                report.append(f"  {vuln.remediation}")
            
            report.append("")
        
        # Footer
        report.append("=" * 80)
        report.append("END OF REPORT")
        report.append("=" * 80)
        
        return "\n".join(report)
    
    def generate_html_report(self) -> str:
        """
        Generate HTML format report.
        
        Returns:
            str: Formatted HTML report
        """
        summary = self.get_summary_statistics()
        sorted_vulns = self.sort_by_severity()
        
        # Determine risk level colors
        severity_colors = {
            'CRITICAL': '#d32f2f',
            'HIGH': '#f57c00',
            'MEDIUM': '#fbc02d',
            'LOW': '#689f38'
        }
        
        html_content = []
        
        html_content.append("""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OWASP Vulnerability Scan Report</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
        }
        
        .container {
            max-width: 1000px;
            margin: 0 auto;
            background: white;
            border-radius: 10px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.1);
            overflow: hidden;
        }
        
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }
        
        .header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
        }
        
        .header p {
            font-size: 1.1em;
            opacity: 0.9;
        }
        
        .content {
            padding: 30px;
        }
        
        .scan-info {
            background: #f5f5f5;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
            border-left: 4px solid #667eea;
        }
        
        .scan-info p {
            margin: 5px 0;
            font-size: 0.95em;
        }
        
        .summary {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 15px;
            margin: 20px 0;
        }
        
        .summary-card {
            padding: 20px;
            border-radius: 5px;
            color: white;
            text-align: center;
            font-weight: bold;
        }
        
        .summary-card.critical {
            background: #d32f2f;
        }
        
        .summary-card.high {
            background: #f57c00;
        }
        
        .summary-card.medium {
            background: #fbc02d;
            color: #333;
        }
        
        .summary-card.low {
            background: #689f38;
        }
        
        .summary-card .number {
            font-size: 2em;
            display: block;
            margin: 10px 0;
        }
        
        .findings {
            margin-top: 30px;
        }
        
        .finding {
            background: #f9f9f9;
            border: 1px solid #ddd;
            border-radius: 5px;
            margin-bottom: 20px;
            overflow: hidden;
        }
        
        .finding-header {
            padding: 15px;
            border-left: 5px solid #ddd;
            background: #f5f5f5;
        }
        
        .severity-critical {
            border-left-color: #d32f2f;
            background: #ffebee;
        }
        
        .severity-high {
            border-left-color: #f57c00;
            background: #fff3e0;
        }
        
        .severity-medium {
            border-left-color: #fbc02d;
            background: #fffde7;
        }
        
        .severity-low {
            border-left-color: #689f38;
            background: #f1f8e9;
        }
        
        .finding-title {
            font-size: 1.3em;
            font-weight: bold;
            margin-bottom: 5px;
        }
        
        .finding-badge {
            display: inline-block;
            padding: 5px 10px;
            border-radius: 3px;
            font-size: 0.85em;
            font-weight: bold;
            color: white;
            margin-right: 10px;
        }
        
        .finding-body {
            padding: 15px;
        }
        
        .finding-field {
            margin: 10px 0;
        }
        
        .finding-field strong {
            display: block;
            margin-bottom: 3px;
            color: #333;
        }
        
        .finding-field p {
            margin: 0;
            padding: 5px;
            background: white;
            border-radius: 3px;
            border-left: 3px solid #ddd;
            padding-left: 10px;
        }
        
        .disclaimer {
            background: #fff3cd;
            border: 1px solid #ffc107;
            border-radius: 5px;
            padding: 15px;
            margin: 20px 0;
            color: #856404;
        }
        
        .footer {
            text-align: center;
            padding: 20px;
            background: #f5f5f5;
            color: #666;
            font-size: 0.9em;
            border-top: 1px solid #ddd;
        }
        
        @media print {
            body {
                background: white;
                padding: 0;
            }
            
            .container {
                box-shadow: none;
                border-radius: 0;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>OWASP Vulnerability Scan Report</h1>
            <p>Automated Security Assessment</p>
        </div>
        
        <div class="content">
        """)
        
        # Scan Info
        html_content.append(f"""
            <div class="scan-info">
                <p><strong>Scan URL:</strong> {html.escape(self.scan_url)}</p>
                <p><strong>Scan Date:</strong> {self.timestamp}</p>
                <p><strong>Total Issues Found:</strong> {summary['total']}</p>
            </div>
        """)
        
        # Summary Cards
        html_content.append("""
            <div class="summary">
        """)
        
        html_content.append(f"""
                <div class="summary-card critical">
                    <div>Critical</div>
                    <span class="number">{summary['CRITICAL']}</span>
                </div>
                <div class="summary-card high">
                    <div>High</div>
                    <span class="number">{summary['HIGH']}</span>
                </div>
                <div class="summary-card medium">
                    <div>Medium</div>
                    <span class="number">{summary['MEDIUM']}</span>
                </div>
                <div class="summary-card low">
                    <div>Low</div>
                    <span class="number">{summary['LOW']}</span>
                </div>
            </div>
        """)
        
        # Disclaimer
        html_content.append("""
            <div class="disclaimer">
                <strong>⚠️ DISCLAIMER:</strong> This report contains findings from automated security testing.
                Manual verification is recommended for all findings. Scan only websites you own or have
                explicit permission to test. Unauthorized access to computer systems is illegal.
            </div>
        """)
        
        # Findings
        html_content.append("""
            <div class="findings">
                <h2>Detailed Findings</h2>
        """)
        
        for idx, vuln in enumerate(sorted_vulns, 1):
            severity_class = f"severity-{vuln.severity.lower()}"
            severity_color = severity_colors.get(vuln.severity, '#999')
            
            html_content.append(f"""
                <div class="finding">
                    <div class="finding-header {severity_class}">
                        <div class="finding-title">
                            [{idx}] {html.escape(vuln.title)}
                            <span class="finding-badge" style="background-color: {severity_color};">
                                {vuln.severity}
                            </span>
                        </div>
                    </div>
                    <div class="finding-body">
            """)
            
            html_content.append(f"""
                        <div class="finding-field">
                            <strong>Affected URL:</strong>
                            <p>{html.escape(vuln.url)}</p>
                        </div>
            """)
            
            if hasattr(vuln, 'affected_parameter') and vuln.affected_parameter:
                html_content.append(f"""
                        <div class="finding-field">
                            <strong>Affected Parameter:</strong>
                            <p>{html.escape(vuln.affected_parameter)}</p>
                        </div>
                """)
            
            html_content.append(f"""
                        <div class="finding-field">
                            <strong>Description:</strong>
                            <p>{html.escape(vuln.description)}</p>
                        </div>
            """)
            
            if hasattr(vuln, 'risk') and vuln.risk:
                html_content.append(f"""
                        <div class="finding-field">
                            <strong>Risk:</strong>
                            <p>{html.escape(vuln.risk)}</p>
                        </div>
                """)
            
            if hasattr(vuln, 'remediation') and vuln.remediation:
                html_content.append(f"""
                        <div class="finding-field">
                            <strong>Remediation:</strong>
                            <p>{html.escape(vuln.remediation)}</p>
                        </div>
                """)
            
            html_content.append("""
                    </div>
                </div>
            """)
        
        html_content.append("""
            </div>
        </div>
        
        <div class="footer">
            <p>Generated by OWASP Web Vulnerability Scanner | Use responsibly and ethically</p>
        </div>
    </div>
</body>
</html>
        """)
        
        return "\n".join(html_content)
    
    def export_txt(self, filepath: str) -> bool:
        """
        Export report as TXT file.
        
        Args:
            filepath (str): Path to save TXT report
            
        Returns:
            bool: Success status
        """
        try:
            report = self.generate_txt_report()
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(report)
            return True
        except Exception as e:
            print(f"Error exporting TXT report: {e}")
            return False
    
    def export_html(self, filepath: str) -> bool:
        """
        Export report as HTML file.
        
        Args:
            filepath (str): Path to save HTML report
            
        Returns:
            bool: Success status
        """
        try:
            report = self.generate_html_report()
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(report)
            return True
        except Exception as e:
            print(f"Error exporting HTML report: {e}")
            return False
    
    def get_vulnerabilities_by_severity(self, severity: str) -> List:
        """
        Get vulnerabilities filtered by severity.
        
        Args:
            severity (str): Severity level to filter by
            
        Returns:
            List: Filtered vulnerabilities
        """
        return [v for v in self.vulnerabilities if hasattr(v, 'severity') and v.severity == severity]
