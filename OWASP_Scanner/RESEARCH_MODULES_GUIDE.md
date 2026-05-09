"""
Research Modules Guide - OWASP Web Vulnerability Scanner
=========================================================

This document provides comprehensive guidance on using the new research-oriented
modules for the OWASP Web Vulnerability Scanner project.

## New Modules Overview

### 1. Analytics Module (analytics.py)
Data analysis and visualization for vulnerability research.

**Features:**
- Severity distribution analysis
- Vulnerability type classification
- Statistical calculations
- Pie charts, bar charts, trend charts
- JSON/CSV export for data analysis

**Class: AnalyticsEngine**

```python
from analytics import AnalyticsEngine

# Create analytics engine
analytics = AnalyticsEngine()

# Add scan results
scan_result = {
    'url': 'http://example.com',
    'vulnerabilities': [
        {'title': 'SQL Injection', 'severity': 'CRITICAL'},
        {'title': 'XSS', 'severity': 'HIGH'},
        {'title': 'CSRF', 'severity': 'MEDIUM'}
    ]
}
analytics.add_scan_result(scan_result)

# Get statistics
stats = analytics.get_statistics()
# Returns: {
#   'total_scans': 1,
#   'total_vulnerabilities': 3,
#   'critical_count': 1,
#   'high_count': 1,
#   'medium_count': 1,
#   'low_count': 0,
#   'average_vulns_per_scan': 3.0,
#   'risk_score': 26.7,  # 0-100
#   'unique_vulnerability_types': 3
# }

# Get distribution
distribution = analytics.get_severity_distribution()
# Returns: {'CRITICAL': 1, 'HIGH': 1, 'MEDIUM': 1, 'LOW': 0}

# Generate visualizations
analytics.generate_pie_chart('severity.png')
analytics.generate_bar_chart('types.png')
analytics.generate_trend_chart('trends.png')

# Export data
analytics.export_to_json('analytics.json')
analytics.export_to_csv('vulnerabilities.csv')

# Print summary
analytics.print_summary_report()
```

**Key Methods:**
- `add_scan_result(scan_result)` - Add scan data
- `get_severity_distribution()` - Get severity counts
- `get_vulnerability_type_distribution()` - Get type counts
- `get_statistics()` - Get comprehensive stats
- `generate_pie_chart()` - Create severity pie chart
- `generate_bar_chart()` - Create type bar chart
- `generate_trend_chart()` - Create trend line chart
- `export_to_json()` - Export to JSON
- `export_to_csv()` - Export to CSV
- `print_summary_report()` - Print console report

---

### 2. Database Module (database.py)
Persistent storage of scan history and vulnerability data.

**Features:**
- SQLite database for scan history
- Full CRUD operations
- Compliance tracking
- Statistical queries
- Trend analysis
- Data persistence

**Class: ScanDatabase**

```python
from database import ScanDatabase

# Create/open database
db = ScanDatabase('scan_history.db')

# Save scan results
vulnerabilities = [
    {
        'title': 'SQL Injection',
        'description': 'User input not validated',
        'severity': 'CRITICAL',
        'url': 'http://example.com/search',
        'affected_parameter': 'query',
        'remediation': 'Use prepared statements'
    }
]

scan_id = db.save_scan(
    target_url='http://example.com',
    vulnerabilities=vulnerabilities,
    scan_duration=42.5,
    status='completed'
)

# Retrieve scan
scan = db.get_scan_by_id(scan_id)
# Returns: {
#   'scan_id': 1,
#   'target_url': 'http://example.com',
#   'total_vulnerabilities': 1,
#   'critical_count': 1,
#   'risk_score': 40.0,
#   'vulnerabilities': [...]
# }

# Get all scans
scans = db.get_all_scans(limit=100, offset=0)

# Get scans by severity
critical_scans = db.get_scans_by_severity('CRITICAL')

# Get statistics
stats = db.get_vulnerability_statistics()
# Returns: {
#   'total_scans': 5,
#   'total_vulnerabilities': 12,
#   'severity_distribution': {...},
#   'top_vulnerabilities': [...],
#   'average_risk_score': 45.2
# }

# Get trends
trends = db.get_trend_data(days=30)
# Returns: [
#   {'date': '2026-02-01', 'total': 5, 'critical': 2},
#   {'date': '2026-02-02', 'total': 3, 'critical': 1}
# ]

# Compliance tracking
db.add_compliance_record(
    scan_id=scan_id,
    owasp_top_10='A03',
    cwe_id='CWE-89'
)

# Mark compliance as remediated
db.mark_compliance_remediated(track_id=1)

# Export data
db.export_to_json('database_export.json')

# Close connection
db.close()
```

**Key Methods:**
- `save_scan()` - Save scan results
- `get_scan_by_id()` - Retrieve specific scan
- `get_all_scans()` - Get all scans with pagination
- `get_scans_by_severity()` - Filter by severity
- `get_vulnerability_statistics()` - Get aggregate stats
- `get_trend_data()` - Get temporal trends
- `add_compliance_record()` - Track compliance
- `mark_compliance_remediated()` - Update compliance status
- `export_to_json()` - Export all data
- `close()` - Close database

---

### 3. CVSS/CWE Mapping Module (cvss_cwe_mapping.py)
Standardized vulnerability severity scoring and classification.

**Features:**
- CVSS 3.1 scoring algorithm
- CWE (Common Weakness Enumeration) mapping
- OWASP Top 10 classification
- Risk assessment and severity analysis
- Industry-standard vulnerability coding

**Classes:**

#### CVSSScorer
```python
from cvss_cwe_mapping import CVSSScorer

scorer = CVSSScorer()

# Calculate CVSS score
score = scorer.calculate_base_score(
    av='N',  # Attack Vector: Network
    ac='L',  # Attack Complexity: Low
    pr='N',  # Privileges Required: None
    ui='N',  # User Interaction: None
    s='C',   # Scope: Changed
    c='H',   # Confidentiality: High
    i='H',   # Integrity: High
    a='H'    # Availability: High
)
# Returns: 9.8

# Get severity rating
rating = scorer.get_severity_rating(score)
# Returns: 'CRITICAL' (based on CVSS ranges)
```

#### CWEMapper
```python
from cvss_cwe_mapping import CWEMapper

mapper = CWEMapper()

# Get CWE for vulnerability
cwe = mapper.get_cwe_mapping('SQL Injection')
# Returns: {
#   'cwe_id': 'CWE-89',
#   'cwe_name': 'Improper Neutralization of Special Elements used in an SQL Command',
#   'cvss_base': 9.8,
#   'description': '...'
# }

# Search by CWE ID
cwe = mapper.search_cwe('CWE-79')  # XSS

# Get all mappings
all_mappings = mapper.get_all_cwe_mappings()
```

#### OWASPClassifier
```python
from cvss_cwe_mapping import OWASPClassifier

classifier = OWASPClassifier()

# Classify vulnerability
classification = classifier.classify(
    'SQL Injection',
    'User input not validated in search'
)
# Returns: {
#   'owasp_id': 'A03',
#   'owasp_name': 'Injection',
#   'cwe_ids': ['CWE-89', 'CWE-78', 'CWE-917']
# }

# Get OWASP details
details = classifier.get_owasp_details('A01')
# Returns category details

# Get all categories
all_categories = classifier.get_all_owasp_categories()
```

#### VulnerabilityRiskAnalyzer
```python
from cvss_cwe_mapping import VulnerabilityRiskAnalyzer

analyzer = VulnerabilityRiskAnalyzer()

# Comprehensive vulnerability analysis
analysis = analyzer.analyze_vulnerability({
    'title': 'SQL Injection',
    'description': 'User input not sanitized',
    'severity': 'CRITICAL'
})
# Returns: {
#   'title': 'SQL Injection',
#   'severity': 'CRITICAL',
#   'cwe': {'id': 'CWE-89', 'name': '...', 'description': '...'},
#   'owasp': {'id': 'A03', 'name': '...', 'cwe_references': [...]},
#   'cvss': {'version': '3.1', 'base_score': 9.8, 'severity_rating': 'CRITICAL'},
#   'risk_level': 'CRITICAL - Immediate remediation required'
# }

# Print formatted report
analyzer.print_analysis_report(vulnerability_dict)
```

---

### 4. Testing Framework
Automated testing and validation.

**Test Modules:**
- `tests/test_scanner.py` - Scanner unit tests
- `tests/test_database.py` - Database unit tests
- `tests/test_analytics.py` - Analytics unit tests
- `tests/test_cvss_cwe.py` - CVSS/CWE unit tests
- `tests/test_integration.py` - Integration tests

**Running Tests:**
```bash
# Run all tests
python run_tests.py

# Run with verbose output
python run_tests.py --verbose

# Run with coverage report
python run_tests.py --coverage

# Run specific test file
python run_tests.py tests/test_scanner.py
```

---

## Integration Workflow Example

```python
from scanner import VulnerabilityScanner
from database import ScanDatabase
from analytics import AnalyticsEngine
from cvss_cwe_mapping import VulnerabilityRiskAnalyzer

# Step 1: Perform security scan
scanner = VulnerabilityScanner()
vulnerabilities = scanner.scan_website('http://example.com')

# Step 2: Store in database
db = ScanDatabase('project_scans.db')
scan_id = db.save_scan(
    target_url='http://example.com',
    vulnerabilities=vulnerabilities
)

# Step 3: Analyze risks
analyzer = VulnerabilityRiskAnalyzer()
for vuln in vulnerabilities:
    analysis = analyzer.analyze_vulnerability(vuln)
    
    # Store compliance info
    db.add_compliance_record(
        scan_id=scan_id,
        owasp_top_10=analysis['owasp']['id'],
        cwe_id=analysis['cwe']['id']
    )

# Step 4: Generate analytics
analytics = AnalyticsEngine()
retrieved_scan = db.get_scan_by_id(scan_id)
analytics.add_scan_result({
    'url': retrieved_scan['target_url'],
    'vulnerabilities': retrieved_scan['vulnerabilities']
})

# Step 5: Export reports
analytics.export_to_json('report.json')
analytics.export_to_csv('vulnerabilities.csv')
analytics.generate_pie_chart('severity.png')
analytics.generate_bar_chart('types.png')

db.close()
```

---

## Research Applications

These modules support various research initiatives:

### 1. Vulnerability Trend Analysis
Track vulnerability patterns over time and across multiple targets.

### 2. Severity Classification Research
Study CVSS scoring patterns and severity distribution.

### 3. CWE Pattern Analysis
Analyze common weakness patterns across applications.

### 4. Remediation Tracking
Monitor vulnerability remediation progress over time.

### 5. Comparative Analysis
Compare vulnerability profiles across different applications or versions.

### 6. Compliance Monitoring
Track OWASP Top 10 compliance and CWE coverage.

### 7. Dataset Generation
Generate research datasets for ML/AI analysis.

---

## Data Export Formats

### JSON Export
```json
{
  "generated_at": "2026-02-06T12:00:00",
  "statistics": {
    "total_scans": 5,
    "total_vulnerabilities": 12,
    "critical_count": 2,
    "risk_score": 45.2
  },
  "scans": [...]
}
```

### CSV Export
```csv
scan_id,timestamp,url,title,severity,affected_parameter
1,2026-02-06T10:00:00,http://example.com,SQL Injection,CRITICAL,query
1,2026-02-06T10:00:00,http://example.com,XSS,HIGH,comment
```

---

## Dependencies

Add these to requirements.txt:
```
matplotlib==3.8.1
pytest==7.4.3
pytest-cov==4.1.0
```

---

## Performance Considerations

1. **Database Indexing**: Databases are automatically indexed on frequent queries
2. **Chart Generation**: Charts are generated in memory and saved to disk
3. **Batch Operations**: Use pagination for large queries
4. **Memory Usage**: Analytics keeps data in memory; use export for large datasets

---

## Next Steps for Research

1. **Implement ML Classification**: Use data for vulnerability prediction
2. **Geographical Analysis**: Map vulnerabilities by organization/region
3. **Temporal Analysis**: Study vulnerability emergence patterns
4. **Correlation Studies**: Find relationships between CWE and CVSS
5. **Remediation Time Analysis**: Study time-to-fix patterns
6. **False Positive Analysis**: Validate scanner accuracy

"""
