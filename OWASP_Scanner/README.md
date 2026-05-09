# OWASP Web Vulnerability Scanner

A comprehensive Python-based security testing tool for identifying common web vulnerabilities aligned with OWASP Top 10. This tool features an easy-to-use GUI interface, making security testing accessible to developers without deep hacking knowledge.

## 🎯 Overview

This scanner automates the detection of common web vulnerabilities through intelligent crawling, scraping, and HTTP analysis. It provides a developer-friendly interface for security assessment with detailed remediation guidance.

### Key Features

✅ **Automated Web Crawling** - Discovers pages and links across target website
✅ **OWASP Top 10 Coverage** - Tests for major web vulnerabilities
✅ **SQL Injection Detection** - Payload-based testing
✅ **XSS Vulnerability Scanning** - Reflected XSS detection
✅ **CSRF Token Validation** - Missing CSRF protection detection
✅ **Security Header Analysis** - Checks for critical security headers
✅ **Sensitive File Discovery** - Identifies exposed files and directories
✅ **Input Validation Testing** - Detects weak input handling
✅ **Modern GUI Dashboard** - Tkinter-based easy-to-use interface
✅ **Report Export** - Generate HTML and TXT reports
✅ **Severity Classification** - Issues categorized as CRITICAL/HIGH/MEDIUM/LOW

---

## 📋 Project Structure

```
OWASP_Scanner/
├── main.py              # Application entry point
├── gui.py               # Tkinter GUI interface and dashboard
├── crawler.py           # Web crawling and scraping module
├── scanner.py           # Vulnerability detection engine
├── report.py            # Report generation and export
├── requirements.txt     # Python dependencies
├── README.md            # This file
└── __init__.py          # Package initialization and documentation
```

### Module Descriptions

**main.py**
- Application entry point
- Launches the GUI application
- Simple and clean startup

**gui.py**
- Tkinter-based graphical user interface
- Real-time scan progress display
- Results dashboard with filtering
- Vulnerability details viewer
- Report export functionality

**crawler.py**
- Web crawling engine using BeautifulSoup
- Automatic page discovery
- Form extraction and analysis
- Link normalization
- Robots.txt compliance
- Rate limiting support

**scanner.py**
- Vulnerability detection engine
- OWASP Top 10 checks:
  - SQL Injection (payload testing)
  - Cross-Site Scripting (XSS)
  - CSRF token validation
  - Security header verification
  - Sensitive file exposure
  - HTTP method enumeration
  - SSL/TLS configuration
  - Input validation weaknesses

**report.py**
- Result formatting and organization
- TXT report generation
- HTML report generation with styling
- Severity-based sorting
- Summary statistics
- Export functionality

---

## 🔒 Security & Disclaimer

**⚠️ IMPORTANT LEGAL NOTICE**

This tool is designed for **AUTHORIZED SECURITY TESTING ONLY**.

### Legal Requirements

✓ You may **ONLY** scan websites and applications that you:
  - Own and operate, OR
  - Have explicit written permission to test from the website owner/administrator

✓ **Unauthorized access** to computer systems is **ILLEGAL** in most jurisdictions
  - Violation of the Computer Fraud and Abuse Act (CFAA) or similar laws
  - Criminal charges and penalties apply

✓ Always obtain **written authorization** before scanning

### Ethical Guidelines

✓ Use this tool responsibly and ethically
✓ Report discovered vulnerabilities responsibly
✓ Never exploit vulnerabilities for unauthorized access
✓ Comply with all applicable laws and regulations
✓ Respect privacy and data protection regulations

### Disclaimer of Liability

The author assumes **NO LIABILITY** for:
- Unauthorized or malicious use of this tool
- Damages resulting from the use of this tool
- Misuse in violation of laws or regulations
- Any unintended consequences of running security scans

---

## 🚀 Installation

### Prerequisites

- **Python 3.7+** (Python 3.9+ recommended)
- **Windows, Linux, or macOS**
- Internet connection for running scans

### Step 1: Install Python

Download from https://www.python.org/downloads/

Verify installation:
```bash
python --version
pip --version
```

### Step 2: Clone or Download Project

```bash
# Option 1: Extract the provided project files
# Navigate to: c:\NF\STUDY\MCA\SUBJECTS\SEM 2\Project\OWASP_Scanner

# Option 2: Create from scratch
mkdir OWASP_Scanner
cd OWASP_Scanner
# Copy all provided files into this directory
```

### Step 3: Install Dependencies

```bash
cd OWASP_Scanner

# On Windows:
pip install -r requirements.txt

# On Linux/macOS:
pip3 install -r requirements.txt
```

#### Dependencies Installed:

- **requests** - HTTP communication and analysis
- **beautifulsoup4** - HTML parsing and DOM analysis
- **lxml** - HTML/XML processing
- **urllib3** - Advanced HTTP capabilities
- **Pillow** - Image handling (if needed)

---

## 📖 Usage Guide

### Quick Start

#### Option 1: Launch GUI Application

```bash
# Navigate to project directory
cd OWASP_Scanner

# Run the scanner
python main.py
```

The application will:
1. Display a disclaimer (read and accept)
2. Open the main scanner window
3. Ready for URL input and scanning

#### Option 2: Command Line (Advanced)

```python
from crawler import WebCrawler
from scanner import VulnerabilityScanner
from report import ReportGenerator

# Initialize
crawler = WebCrawler()
scanner = VulnerabilityScanner()

# Crawl
urls, forms, response = crawler.crawl('https://example.com')

# Scan
vulns = scanner.scan('https://example.com', forms, response)

# Generate report
reporter = ReportGenerator('https://example.com', vulns)
reporter.export_html('report.html')
reporter.export_txt('report.txt')
```

### GUI Usage Instructions

#### 1. **Starting a Scan**

- Enter target URL in the "Target URL" field
- Examples: `example.com`, `https://example.com`, `http://192.168.1.1`
- Click **"▶ START SCAN"** button
- Confirm you have permission to scan the target

#### 2. **Understanding Results**

The results panel shows:
- **ID** - Vulnerability index number
- **Vulnerability** - Type of issue found
- **Severity** - CRITICAL, HIGH, MEDIUM, or LOW
- **Affected URL** - Where the vulnerability exists
- **Parameter** - Specific input field (if applicable)

#### 3. **Filtering Results**

Use the severity filter on the left to view:
- ALL - Show all vulnerabilities
- CRITICAL - Only critical severity issues
- HIGH - High severity issues only
- MEDIUM - Medium severity issues only
- LOW - Low severity issues only

#### 4. **Viewing Details**

Click on any result to view:
- Full vulnerability description
- Associated risk
- Developer-friendly remediation steps

#### 5. **Exporting Reports**

Two export formats available:

**TXT Report:**
- Plain text format
- Easy to share and review
- Contains all vulnerability details
- Printable format

**HTML Report:**
- Professional styled report
- Color-coded severity levels
- Summary statistics dashboard
- Best for presentations and documentation

Access via:
- Menu → File → Export Results as TXT/HTML
- Or use buttons in the left panel

#### 6. **Statistics**

The statistics panel shows:
- Total vulnerabilities found
- Count by severity level
- Quick overview of scan results

---

## 🔍 Vulnerability Tests Performed

### 1. **SQL Injection** (OWASP A03)
- **Tests:** Payload injection into form fields
- **Detection:** SQL error patterns in response
- **Severity:** HIGH
- **Remediation:** Use parameterized queries and prepared statements

### 2. **Cross-Site Scripting (XSS)** (OWASP A03)
- **Tests:** JavaScript payload injection
- **Detection:** Payload reflection in response
- **Severity:** HIGH
- **Remediation:** Encode output based on context (HTML, JavaScript, URL)

### 3. **Cross-Site Request Forgery (CSRF)** (OWASP A01)
- **Tests:** Form token validation
- **Detection:** Missing CSRF tokens in POST forms
- **Severity:** MEDIUM
- **Remediation:** Implement CSRF tokens on all state-changing forms

### 4. **Missing Security Headers** (OWASP A01)
- **Tests:** Verification of security headers
- **Headers Checked:**
  - Strict-Transport-Security (HSTS)
  - X-Content-Type-Options
  - X-Frame-Options
  - Content-Security-Policy (CSP)
  - X-XSS-Protection
- **Severity:** MEDIUM
- **Remediation:** Configure web server to include all security headers

### 5. **Sensitive File Exposure** (OWASP A01)
- **Tests:** Checks for accessible sensitive files/directories
- **Files Checked:**
  - Configuration files (.env, config.php, web.config)
  - Version control (.git, .svn)
  - Backup files
  - Database exports
  - Admin panels
  - PHP info pages
- **Severity:** HIGH/MEDIUM
- **Remediation:** Restrict access using web server configuration

### 6. **Insecure Transport (HTTP)** (OWASP A02)
- **Tests:** Checks for HTTP vs HTTPS usage
- **Detection:** Plain HTTP connections
- **Severity:** HIGH
- **Remediation:** Implement HTTPS with valid SSL/TLS certificates

### 7. **Weak Input Validation** (OWASP A07)
- **Tests:** Long input acceptance and field validation
- **Detection:** Lack of input length limits
- **Severity:** MEDIUM
- **Remediation:** Validate input on server-side (length, type, format)

### 8. **Dangerous HTTP Methods**
- **Tests:** PUT, DELETE, TRACE, CONNECT methods
- **Severity:** MEDIUM
- **Remediation:** Disable unnecessary HTTP methods

---

## 📊 Severity Levels Explained

### CRITICAL 🔴
- Immediate exploitation risk
- Can lead to complete system compromise
- Must be fixed immediately
- Examples: Remote Code Execution, SQL Injection leading to data breach

### HIGH 🟠
- Significant security impact
- Could result in data loss or unauthorized access
- Should be fixed urgently
- Examples: Authentication bypass, Sensitive data exposure

### MEDIUM 🟡
- Moderate risk with potential impact
- Should be addressed in current development cycle
- Examples: Missing security headers, CSRF vulnerabilities

### LOW 🟢
- Minor security impact
- Should be addressed when possible
- Examples: Weak configuration, Minor information disclosure

---

## 🔧 Advanced Configuration

### Customizing Crawl Settings

Edit `crawler.py`:

```python
# Initialize crawler with custom settings
crawler = WebCrawler(
    timeout=15,          # Request timeout in seconds
    max_pages=100,       # Maximum pages to crawl
    rate_limit=1.0       # Delay between requests (seconds)
)
```

### Modifying Payload Lists

Edit `scanner.py` to customize test payloads:

```python
# SQL Injection payloads
self.sql_payloads = [
    "' OR '1'='1",
    "' OR '1'='1' --",
    # Add custom payloads
]

# XSS Payloads
self.xss_payloads = [
    "<script>alert('XSS')</script>",
    # Add custom payloads
]
```

### Adding Sensitive Paths

Modify the `sensitive_paths` list in `scanner.py`:

```python
self.sensitive_paths = [
    '/admin',
    '/backup',
    # Add custom paths
]
```

---

## 📚 Research Methodology

### Problem Statement

Web applications are vulnerable to OWASP Top 10 security risks, which can lead to:
- Data breaches and loss of sensitive information
- Unauthorized access and privilege escalation
- Financial losses and regulatory penalties
- Reputational damage

Many developers lack accessible automated tools to assess their applications for these vulnerabilities without requiring deep security expertise.

### Approach

This scanner implements an automated approach to identify common OWASP Top 10 vulnerabilities through:

1. **Web Crawling & Discovery** - Automated page discovery through link extraction
2. **HTTP Analysis** - Response header and status code examination
3. **Payload-Based Testing** - Injection of test payloads to detect vulnerabilities
4. **Security Header Verification** - Validation of security-related HTTP headers
5. **Input Validation Testing** - Assessment of input handling mechanisms
6. **Sensitive File Detection** - Discovery of exposed configuration and backup files

### Tools & Techniques Used

| Tool | Purpose | Technique |
|------|---------|-----------|
| **Requests** | HTTP Communication | RESTful API calls |
| **BeautifulSoup** | HTML Parsing | DOM traversal and analysis |
| **Regular Expressions** | Pattern Matching | Vulnerability indicator detection |
| **urllib** | URL Processing | Link normalization and validation |
| **Tkinter** | GUI Development | Event-driven UI design |

### Testing & Validation

The scanner is validated through:
- Testing against known vulnerable applications
- Verification of both presence and absence of security controls
- Comparison with manual security assessment findings
- Testing on legitimate target applications with permission

### Scanner Limitations

**Static Analysis Only:**
- Cannot detect complex vulnerabilities requiring multi-step exploitation
- Limited to inspecting responses without execution

**No Dynamic Execution:**
- JavaScript-rendered content not analyzed (no headless browser)
- Cannot test features dependent on client-side execution

**Authentication & Sessions:**
- No built-in authentication mechanism
- Cannot test protected/authenticated areas
- Single-session testing only

**Advanced Techniques:**
- Time-based blind SQL injection not fully implemented
- Boolean-based blind SQL injection detection limited
- Rate limiting and CAPTCHA detection not implemented
- Session management and cookie analysis not included

**Performance Constraints:**
- Sequential requests may be slow for large sites
- Crawler throttling prevents overload but increases scan time

---

## 🌱 Sustainable Development Goals (SDGs) Impact

### SDG 4 - Quality Education 📚
**"Ensure inclusive and equitable quality education and promote lifelong learning opportunities for all"**

**Contribution:**
- Democratizes cybersecurity knowledge by providing accessible automation
- Enables developers to learn about security vulnerabilities without deep hacking expertise
- Promotes security awareness in software development practices
- Reduces barriers to security testing education

### SDG 9 - Industry, Innovation & Infrastructure 🏭
**"Build resilient infrastructure, promote sustainable industrialization and foster innovation"**

**Contribution:**
- Provides automated security testing infrastructure for digital applications
- Supports development of secure digital infrastructure
- Enables scalable security assessment for organizations
- Promotes innovation in cybersecurity tooling

### SDG 16 - Peace, Justice & Strong Institutions ⚖️
**"Promote peaceful and inclusive societies for sustainable development, provide access to justice for all and build effective, accountable and inclusive institutions"**

**Contribution:**
- Supports cybersecurity and digital trust
- Helps organizations protect user data and privacy
- Enables compliance with security regulations and standards
- Builds institutional capacity for security governance
- Protects vulnerable populations from cyber attacks

### Overall Impact on Safer Software Systems

This scanner contributes to safer and more reliable software systems by:

1. **Early Vulnerability Detection** - Identifies issues in development phase before production
2. **Reduced Attack Surface** - Systematic testing reveals and enables remediation of vulnerabilities
3. **Security Culture Building** - Makes security testing accessible and normalizes security practices
4. **Developer Empowerment** - Provides remediation guidance with each finding
5. **Compliance Support** - Helps meet industry standards (PCI-DSS, OWASP, etc.)
6. **Risk Reduction** - Measurable improvement in application security posture

---

## 🎓 Learning Resources

### OWASP Top 10 2021
- https://owasp.org/Top10/

### Security Testing Best Practices
- https://owasp.org/www-project-web-security-testing-guide/

### Python Security Libraries
- https://requests.readthedocs.io/
- https://www.crummy.com/software/BeautifulSoup/

### Web Security Fundamentals
- https://developer.mozilla.org/en-US/docs/Web/Security

---

## ❓ Troubleshooting

### Issue: "ModuleNotFoundError: No module named 'requests'"

**Solution:**
```bash
pip install -r requirements.txt
# or
pip install requests beautifulsoup4 lxml urllib3
```

### Issue: GUI window doesn't open

**Solution:**
- Ensure Tkinter is installed (comes with Python by default)
- On Linux, may need to install: `sudo apt-get install python3-tk`
- Verify Python installation with: `python -m tkinter`

### Issue: SSL Certificate error

**Solution:**
- The scanner disables SSL verification for testing purposes
- For production use, consider enabling SSL verification
- Install certificates: `pip install certifi`

### Issue: Scan timeout or hangs

**Solution:**
- Increase timeout value in crawler.py
- Reduce max_pages value
- Check internet connection
- Verify target URL is accessible

### Issue: No vulnerabilities found on known vulnerable site

**Possible causes:**
- Target uses WAF/protection
- Form structure differs from expectations
- JavaScript-based forms not detected
- Rate limiting or blocking

---

## 📝 Command Line Examples

### Basic Python Usage

```python
#!/usr/bin/env python3
from crawler import WebCrawler
from scanner import VulnerabilityScanner
from report import ReportGenerator

# Create instances
crawler = WebCrawler(max_pages=50)
scanner = VulnerabilityScanner()

# Scan target
target_url = "https://example.com"
urls, forms, response = crawler.crawl(target_url)

# Get vulnerabilities
vulnerabilities = scanner.scan(target_url, forms, response)

# Generate and export reports
reporter = ReportGenerator(target_url, vulnerabilities)
reporter.export_html("scan_report.html")
reporter.export_txt("scan_report.txt")

print(f"Found {len(vulnerabilities)} vulnerabilities")
```

---

## 🤝 Contributing & Improvements

Potential enhancements:
- Headless browser integration (Selenium/Playwright)
- Authentication support
- API scanning capabilities
- Machine learning-based detection
- Database vulnerability testing
- Real-time collaboration features
- Multi-threaded scanning

---

## 📞 Support & Contact

For issues, questions, or suggestions:
1. Check the troubleshooting section above
2. Review the disclaimer and usage guidelines
3. Ensure you have proper authorization for scanning
4. Verify all dependencies are installed

---

## 📄 License

Error 404 License - See project for details

---

## ⚠️ Final Disclaimer

**This tool is provided AS-IS for educational and authorized security testing purposes only.**

- **Legal Responsibility:** The user assumes all legal responsibility for their use of this tool
- **Ethical Use:** Use only on systems with explicit authorization
- **No Warranty:** The author provides no warranty or guarantee
- **Liability:** The author is not liable for misuse or damages

---

**Remember: With great security power comes great responsibility. Use ethically and legally.** 🛡️

---

Last Updated: February 2026
Version: 1.0.0
Author: Rishabh Dev
