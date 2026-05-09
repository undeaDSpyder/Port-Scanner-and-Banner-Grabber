"""
example_usage.py - Example Usage of New Research Modules
========================================================

This script demonstrates how to use the new research-oriented modules:
- Analytics Module (analytics.py)
- Database Module (database.py)
- CVSS/CWE Mapping (cvss_cwe_mapping.py)

Author: Research Team
Date: February 2026
"""

from analytics import AnalyticsEngine
from database import ScanDatabase
from cvss_cwe_mapping import VulnerabilityRiskAnalyzer
import json


def example_1_basic_analytics():
    """Example 1: Basic vulnerability analytics."""
    print("\n" + "="*70)
    print("EXAMPLE 1: BASIC VULNERABILITY ANALYTICS")
    print("="*70)
    
    # Create analytics engine
    analytics = AnalyticsEngine()
    
    # Add scan results
    scan_result = {
        'url': 'http://vulnerable-app.com',
        'vulnerabilities': [
            {
                'title': 'SQL Injection',
                'severity': 'CRITICAL',
                'description': 'User input in search parameter'
            },
            {
                'title': 'Cross-Site Scripting',
                'severity': 'HIGH',
                'description': 'Unescaped output in comments'
            },
            {
                'title': 'Missing Security Headers',
                'severity': 'MEDIUM',
                'description': 'CSP header missing'
            },
            {
                'title': 'Weak Password Policy',
                'severity': 'LOW',
                'description': 'Minimum password length not enforced'
            }
        ]
    }
    
    analytics.add_scan_result(scan_result)
    
    # Print summary
    analytics.print_summary_report()
    
    # Export data
    analytics.export_to_json('analytics_report.json')
    analytics.export_to_csv('vulnerabilities.csv')


def example_2_database_storage():
    """Example 2: Store and retrieve scan history from database."""
    print("\n" + "="*70)
    print("EXAMPLE 2: DATABASE SCAN HISTORY MANAGEMENT")
    print("="*70)
    
    # Create database
    db = ScanDatabase('scan_history.db')
    
    # Sample vulnerability data
    vulnerabilities = [
        {
            'title': 'SQL Injection',
            'description': 'User input not sanitized in search',
            'severity': 'CRITICAL',
            'url': 'http://example.com/search',
            'affected_parameter': 'query',
            'remediation': 'Use prepared statements'
        },
        {
            'title': 'Cross-Site Scripting',
            'description': 'Unescaped user input displayed',
            'severity': 'HIGH',
            'url': 'http://example.com/comments',
            'affected_parameter': 'comment',
            'remediation': 'HTML encode output'
        }
    ]
    
    # Save scan
    scan_id = db.save_scan(
        target_url='http://example.com',
        vulnerabilities=vulnerabilities,
        scan_duration=42.5,
        status='completed'
    )
    
    print(f"\n✓ Scan saved with ID: {scan_id}")
    
    # Retrieve scan
    print(f"\nRetrieving scan {scan_id}...")
    scan = db.get_scan_by_id(scan_id)
    
    print(f"  Target URL: {scan['target_url']}")
    print(f"  Total Vulnerabilities: {scan['total_vulnerabilities']}")
    print(f"  Critical: {scan['critical_count']}")
    print(f"  High: {scan['high_count']}")
    print(f"  Risk Score: {scan['risk_score']:.1f}/100")
    
    # Get statistics
    print("\nDatabase Statistics:")
    stats = db.get_vulnerability_statistics()
    print(json.dumps(stats, indent=2))
    
    # Add compliance tracking
    db.add_compliance_record(
        scan_id=scan_id,
        owasp_top_10='A03',
        cwe_id='CWE-89'
    )
    
    print("\n✓ Compliance record added")
    
    db.close()


def example_3_cvss_cwe_mapping():
    """Example 3: CVSS scoring and CWE mapping."""
    print("\n" + "="*70)
    print("EXAMPLE 3: CVSS SCORING AND CWE MAPPING")
    print("="*70)
    
    analyzer = VulnerabilityRiskAnalyzer()
    
    # Analyze different vulnerabilities
    vulnerabilities = [
        {
            'title': 'SQL Injection',
            'description': 'Unvalidated user input in database queries',
            'severity': 'CRITICAL'
        },
        {
            'title': 'Cross-Site Scripting',
            'description': 'Unescaped user input in HTML output',
            'severity': 'HIGH'
        },
        {
            'title': 'Missing Security Headers',
            'description': 'Content-Security-Policy not configured',
            'severity': 'MEDIUM'
        },
        {
            'title': 'Weak Authentication',
            'description': 'No rate limiting on login attempts',
            'severity': 'HIGH'
        }
    ]
    
    print("\nAnalyzing Vulnerabilities:\n")
    
    for i, vuln in enumerate(vulnerabilities, 1):
        analysis = analyzer.analyze_vulnerability(vuln)
        
        print(f"\n{i}. {analysis['title']}")
        print(f"   Severity: {analysis['severity']}")
        print(f"   CWE: {analysis['cwe']['id']} - {analysis['cwe']['name']}")
        print(f"   OWASP: {analysis['owasp']['id']} - {analysis['owasp']['name']}")
        print(f"   CVSS Score: {analysis['cvss']['base_score']}/10 ({analysis['cvss']['severity_rating']})")
        print(f"   Risk Level: {analysis['risk_level']}")


def example_4_integrated_workflow():
    """Example 4: Integrated workflow - scan to analytics."""
    print("\n" + "="*70)
    print("EXAMPLE 4: INTEGRATED WORKFLOW")
    print("="*70)
    
    # Step 1: Simulate scan results
    print("\n[Step 1] Simulating security scan...")
    vulnerabilities = [
        {
            'title': 'SQL Injection',
            'description': 'User input not validated',
            'severity': 'CRITICAL',
            'url': 'http://app.com/search',
            'affected_parameter': 'q'
        },
        {
            'title': 'XSS Vulnerability',
            'description': 'Output not encoded',
            'severity': 'HIGH',
            'url': 'http://app.com/profile',
            'affected_parameter': 'bio'
        },
        {
            'title': 'CSRF Token Missing',
            'description': 'Form has no CSRF protection',
            'severity': 'HIGH',
            'url': 'http://app.com/settings',
            'affected_parameter': None
        }
    ]
    
    # Step 2: Store in database
    print("[Step 2] Storing results in database...")
    db = ScanDatabase('integrated_scan.db')
    scan_id = db.save_scan(
        target_url='http://app.com',
        vulnerabilities=vulnerabilities,
        scan_duration=35.2
    )
    print(f"  ✓ Scan stored with ID: {scan_id}")
    
    # Step 3: Analyze with CVSS/CWE
    print("[Step 3] Performing risk analysis...")
    analyzer = VulnerabilityRiskAnalyzer()
    analyses = []
    
    for vuln in vulnerabilities:
        analysis = analyzer.analyze_vulnerability(vuln)
        analyses.append(analysis)
        db.add_compliance_record(
            scan_id=scan_id,
            owasp_top_10=analysis['owasp']['id'],
            cwe_id=analysis['cwe']['id']
        )
    print(f"  ✓ Analyzed {len(analyses)} vulnerabilities")
    
    # Step 4: Generate analytics
    print("[Step 4] Generating analytics...")
    analytics = AnalyticsEngine()
    
    retrieved_scan = db.get_scan_by_id(scan_id)
    analytics.add_scan_result({
        'url': retrieved_scan['target_url'],
        'vulnerabilities': retrieved_scan['vulnerabilities']
    })
    
    # Step 5: Print reports
    print("[Step 5] Generating reports...\n")
    analytics.print_summary_report()
    
    print("Risk Analysis Summary:\n")
    for analysis in analyses:
        print(f"- {analysis['title']}: {analysis['risk_level']}")
    
    # Export reports
    analytics.export_to_json('integrated_analytics.json')
    db.export_to_json('integrated_scans.json')
    
    print("\n✓ Reports exported:")
    print("  - integrated_analytics.json")
    print("  - integrated_scans.json")
    
    db.close()


def example_5_trend_analysis():
    """Example 5: Track vulnerability trends over time."""
    print("\n" + "="*70)
    print("EXAMPLE 5: VULNERABILITY TREND ANALYSIS")
    print("="*70)
    
    db = ScanDatabase('trend_analysis.db')
    
    # Simulate multiple scans over time
    print("\nSimulating multiple scans over time...\n")
    
    scan_configs = [
        {
            'url': 'http://app.com',
            'vulns': [
                {'title': 'SQL Injection', 'severity': 'CRITICAL'},
                {'title': 'XSS', 'severity': 'HIGH'},
                {'title': 'CSRF', 'severity': 'MEDIUM'}
            ]
        },
        {
            'url': 'http://app.com',
            'vulns': [
                {'title': 'SQL Injection', 'severity': 'CRITICAL'},
                {'title': 'XSS', 'severity': 'MEDIUM'}  # Fixed one!
            ]
        },
        {
            'url': 'http://app.com',
            'vulns': [
                {'title': 'SQL Injection', 'severity': 'HIGH'},  # Partially fixed
                {'title': 'Missing Headers', 'severity': 'MEDIUM'}
            ]
        }
    ]
    
    for i, config in enumerate(scan_configs, 1):
        scan_id = db.save_scan(
            target_url=config['url'],
            vulnerabilities=config['vulns']
        )
        print(f"Scan {i}: {len(config['vulns'])} vulnerabilities found")
    
    # Get trend data
    print("\nTrend Analysis (Last 30 days):")
    trend_data = db.get_trend_data(days=30)
    
    for entry in trend_data:
        print(f"  {entry['date']}: {entry['total']} vulns ({entry['critical']} critical)")
    
    # Get overall stats
    stats = db.get_vulnerability_statistics()
    print(f"\nTotal Scans: {stats['total_scans']}")
    print(f"Total Vulnerabilities: {stats['total_vulnerabilities']}")
    print(f"Average Risk Score: {stats['average_risk_score']:.1f}/100")
    
    db.close()


def main():
    """Run all examples."""
    print("\n" + "="*70)
    print("OWASP SCANNER RESEARCH MODULES - USAGE EXAMPLES")
    print("="*70)
    
    try:
        # Run examples
        example_1_basic_analytics()
        example_2_database_storage()
        example_3_cvss_cwe_mapping()
        example_4_integrated_workflow()
        example_5_trend_analysis()
        
        print("\n" + "="*70)
        print("ALL EXAMPLES COMPLETED SUCCESSFULLY")
        print("="*70)
        print("\n✓ Check the generated files:")
        print("  - analytics_report.json")
        print("  - vulnerabilities.csv")
        print("  - scan_history.db")
        print("  - integrated_scan.db")
        print("  - trend_analysis.db\n")
        
    except Exception as e:
        print(f"\n✗ Error running examples: {e}")
        import traceback
        traceback.print_exc()


if __name__ == '__main__':
    main()
