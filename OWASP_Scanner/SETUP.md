# Setup Instructions - OWASP Web Vulnerability Scanner

## Complete Installation & Configuration Guide

---

## Part 1: System Requirements

### Minimum Requirements
- **Operating System:** Windows 10+, macOS 10.14+, or Linux (Ubuntu 18.04+)
- **Python:** 3.7 or later (3.9+ recommended)
- **RAM:** 2 GB minimum (4 GB recommended)
- **Disk Space:** 500 MB for installation
- **Internet:** Required for running scans

### Supported Platforms
- ✅ Windows (10, 11)
- ✅ macOS (Intel and Apple Silicon)
- ✅ Linux (Ubuntu, CentOS, Debian)
- ✅ WSL (Windows Subsystem for Linux)

---

## Part 2: Python Installation

### Windows

1. **Download Python**
   - Visit https://www.python.org/downloads/
   - Download Python 3.11+ installer

2. **Run Installer**
   - Double-click the installer
   - **IMPORTANT:** Check "Add Python to PATH"
   - Click "Install Now"

3. **Verify Installation**
   ```bash
   python --version
   pip --version
   ```

### macOS

1. **Using Homebrew (Recommended)**
   ```bash
   brew install python3
   python3 --version
   ```

2. **Or Download Direct**
   - Visit https://www.python.org/downloads/
   - Download macOS installer
   - Run installer

### Linux (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install python3 python3-pip python3-tk
python3 --version
pip3 --version
```

### Linux (CentOS/RHEL)

```bash
sudo yum install python3 python3-pip tk
python3 --version
pip3 --version
```

---

## Part 3: Project Setup

### Step 1: Locate Project Directory

The project is located at:
```
c:\NF\STUDY\MCA\SUBJECTS\SEM 2\Project\OWASP_Scanner
```

Or create new location:
```bash
mkdir OWASP_Scanner
cd OWASP_Scanner
```

### Step 2: Copy Project Files

Ensure all files are present:
```
✓ main.py
✓ gui.py
✓ crawler.py
✓ scanner.py
✓ report.py
✓ __init__.py
✓ requirements.txt
✓ README.md
✓ RESEARCH_METHODOLOGY.md
✓ QUICK_START.md
✓ SETUP.md (this file)
```

### Step 3: Install Dependencies

**On Windows/macOS:**
```bash
pip install -r requirements.txt
```

**On Linux:**
```bash
pip3 install -r requirements.txt
```

#### What Gets Installed
```
requests          >= 2.31.0    # HTTP communication
beautifulsoup4    >= 4.12.2    # HTML parsing
lxml              >= 4.9.3     # XML/HTML processing
urllib3           >= 2.1.0     # Advanced HTTP
Pillow            >= 10.1.0    # Image handling
```

#### Installation Time
- Typical: 2-5 minutes
- Varies by internet speed and system

### Step 4: Verify Installation

```bash
python -c "import requests; import bs4; print('✓ Dependencies installed')"
```

Expected output:
```
✓ Dependencies installed
```

---

## Part 4: GUI Verification

### Test Tkinter Installation

**Windows/macOS:**
```bash
python -m tkinter
```

**Linux:**
```bash
python3 -m tkinter
```

A small test window should appear. Close it.

If you see an error on Linux:
```bash
sudo apt-get install python3-tk
```

---

## Part 5: Launching the Application

### From Command Line

**Windows:**
```bash
cd "c:\NF\STUDY\MCA\SUBJECTS\SEM 2\Project\OWASP_Scanner"
python main.py
```

**macOS/Linux:**
```bash
cd OWASP_Scanner
python3 main.py
```

### From File Explorer

**Windows:**
1. Navigate to OWASP_Scanner folder
2. Double-click `main.py`
3. Or right-click → Open with Python

**macOS/Linux:**
1. Open terminal
2. Navigate to folder
3. Run `python3 main.py`

### Expected Startup Sequence

1. ✓ Terminal shows "Starting application..."
2. ✓ Disclaimer window appears
3. ✓ Accept disclaimer
4. ✓ Main scanner window opens
5. ✓ Ready to scan

---

## Part 6: First Scan Test

### Perform a Test Scan

1. **Enter Target URL**
   ```
   https://example.com
   ```

2. **Click "▶ START SCAN"**

3. **Confirm Permission**
   - Verify you own/have permission to scan
   - Click "Yes"

4. **Wait for Results**
   - Progress bar shows scanning progress
   - Typical time: 30-60 seconds for small sites

5. **Review Findings**
   - Results appear in tree view
   - Click each to see details
   - Filter by severity

6. **Export Report**
   - Click "Export HTML" or "Export TXT"
   - Choose save location
   - Report is generated

---

## Part 7: Troubleshooting

### Problem: ModuleNotFoundError

**Error Message:**
```
ModuleNotFoundError: No module named 'requests'
```

**Solution:**
```bash
pip install --upgrade pip
pip install -r requirements.txt

# Or manually:
pip install requests beautifulsoup4 lxml urllib3
```

### Problem: Tkinter Not Found

**Error Message:**
```
_tkinter.TclError: can't find package Tk
```

**Solution on Linux:**
```bash
# Debian/Ubuntu
sudo apt-get install python3-tk

# CentOS/RHEL
sudo yum install tk

# Fedora
sudo dnf install python3-tkinter
```

### Problem: Port Already in Use

**Error:** Scanner tries to run server on used port

**Solution:**
- Close other applications using port
- Or modify port in code (advanced)

### Problem: SSL Certificate Error

**Error:**
```
SSLError: [SSL: CERTIFICATE_VERIFY_FAILED]
```

**Solution:**
```bash
pip install --upgrade certifi
```

Or on macOS:
```bash
/Applications/Python\ 3.x/Install\ Certificates.command
```

### Problem: Timeout on Scan

**Issue:** Scan takes too long or hangs

**Solutions:**
1. Check internet connection
2. Try smaller target URL
3. Increase timeout in code:
   ```python
   crawler = WebCrawler(timeout=20)  # 20 seconds
   ```
4. Reduce max_pages:
   ```python
   crawler = WebCrawler(max_pages=20)  # 20 pages max
   ```

### Problem: GUI Window Not Appearing

**Windows:**
```bash
python main.py
# If no window: check taskbar or desktop
# Try: python -m main
```

**macOS/Linux:**
```bash
python3 main.py
# Try with explicit display:
DISPLAY=:0 python3 main.py
```

---

## Part 8: Advanced Configuration

### Custom Crawler Settings

Edit `crawler.py` line ~35:

```python
# Increase timeout for slow networks
timeout = 15  # was 10

# Crawl more pages
max_pages = 100  # was 50

# Faster crawling (less delay)
rate_limit = 0.2  # was 0.5
```

### Custom Scan Payloads

Edit `scanner.py` line ~95:

```python
# Add custom SQL payloads
self.sql_payloads = [
    "' OR '1'='1",
    "' OR 1=1--",
    "'; WAITFOR DELAY '00:00:05'--",  # Custom
]

# Add custom XSS payloads
self.xss_payloads = [
    "<script>alert('XSS')</script>",
    "'-alert('XSS')-'",  # Custom
]
```

### Custom Sensitive Paths

Edit `scanner.py` line ~155:

```python
self.sensitive_paths = [
    '/admin',
    '/wp-admin',
    '/api/keys',  # Custom
    '/.ssh',      # Custom
]
```

---

## Part 9: Running Scans Programmatically

### Python Script Example

Create `my_scan.py`:

```python
from crawler import WebCrawler
from scanner import VulnerabilityScanner
from report import ReportGenerator

# Target URL
target = "https://example.com"

# Crawl
crawler = WebCrawler(max_pages=30)
urls, forms, response = crawler.crawl(target)
print(f"Found {len(urls)} pages")

# Scan
scanner = VulnerabilityScanner()
vulns = scanner.scan(target, forms, response)
print(f"Found {len(vulns)} vulnerabilities")

# Report
reporter = ReportGenerator(target, vulns)
reporter.export_html("report.html")
reporter.export_txt("report.txt")

print("✓ Scan complete! Reports saved.")
```

**Run it:**
```bash
python my_scan.py
```

---

## Part 10: Environment Setup for Specific Use Cases

### For Educational Use

```bash
# Create virtual environment (recommended)
python -m venv scanner_env

# Activate it:
# Windows:
scanner_env\Scripts\activate
# macOS/Linux:
source scanner_env/bin/activate

# Install dependencies
pip install -r requirements.txt

# Launch GUI
python main.py
```

### For Docker (Advanced)

Create `Dockerfile`:

```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
CMD ["python", "main.py"]
```

Build and run:
```bash
docker build -t owasp-scanner .
docker run -it -e DISPLAY=$DISPLAY -v /tmp/.X11-unix:/tmp/.X11-unix owasp-scanner
```

### For CI/CD Integration

Create `.github/workflows/scan.yml`:

```yaml
name: OWASP Scan
on: [push]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - uses: actions/setup-python@v2
        with:
          python-version: 3.11
      - run: pip install -r requirements.txt
      - run: python my_scan.py
```

---

## Part 11: Performance Optimization

### For Large Sites

```python
# Reduce load
crawler = WebCrawler(
    timeout=15,       # Increase timeout
    max_pages=25,     # Reduce pages
    rate_limit=1.0    # Increase delay
)
```

### For Multiple Scans

```python
# Consider implementing:
# 1. Result caching
# 2. Scan scheduling
# 3. Batch processing
# 4. Multi-threading (advanced)
```

---

## Part 12: Security Best Practices

### Before Running Scans

1. ✓ **Get Permission**
   - Written authorization from website owner
   - Document scope and timing

2. ✓ **Test Environment**
   - Use staging/test environments first
   - Avoid production during business hours

3. ✓ **Notify Administrators**
   - Inform infrastructure teams
   - Explain potential impact

4. ✓ **Responsible Disclosure**
   - Report findings securely
   - Follow security advisory process

### After Finding Vulnerabilities

1. ✓ **Verify Findings**
   - Manual confirmation recommended
   - False positives are possible

2. ✓ **Prioritize Fixes**
   - Critical issues first
   - High issues next
   - Medium/Low in scheduled sprints

3. ✓ **Test Fixes**
   - Re-scan after remediation
   - Verify in staging first

4. ✓ **Document Process**
   - Keep scan reports
   - Track remediation timeline
   - Support compliance audits

---

## Part 13: Maintenance & Updates

### Keep Scanner Updated

```bash
# Update pip and dependencies
pip install --upgrade pip
pip install --upgrade -r requirements.txt
```

### Check Python Updates

```bash
python --version
# Download latest from python.org if needed
```

### Backup Reports

```bash
# Create backup directory
mkdir reports_backup
cp *.html reports_backup/
cp *.txt reports_backup/
```

---

## Part 14: Uninstallation

### Remove Dependencies

```bash
pip uninstall -r requirements.txt -y
```

### Clean Up

```bash
# Windows
rmdir /s OWASP_Scanner

# Linux/macOS
rm -rf OWASP_Scanner
```

---

## Part 15: Getting Help

### Resources

- **Official Documentation:** See README.md
- **Academic Details:** See RESEARCH_METHODOLOGY.md
- **Quick Start:** See QUICK_START.md
- **OWASP Resources:** https://owasp.org
- **Python Help:** https://docs.python.org

### Common Commands Reference

```bash
# Check Python
python --version

# List installed packages
pip list

# Install specific version
pip install requests==2.31.0

# Upgrade package
pip install --upgrade beautifulsoup4

# Uninstall package
pip uninstall beautifulsoup4

# Show package info
pip show requests
```

---

## Checklist: Ready to Scan?

- [ ] Python 3.7+ installed
- [ ] Dependencies installed from requirements.txt
- [ ] Tkinter working (tested with `python -m tkinter`)
- [ ] Project files in correct location
- [ ] main.py executable
- [ ] GUI launches without errors
- [ ] Target URL identified
- [ ] Permission confirmed
- [ ] Ready to scan!

---

## 🎉 Installation Complete!

Your OWASP Web Vulnerability Scanner is ready to use.

**Next Steps:**
1. Read QUICK_START.md for first scan
2. Review README.md for full documentation
3. Check RESEARCH_METHODOLOGY.md for academic background
4. Perform test scan on authorized target
5. Review results and export reports

**Security Reminder:** Always ensure you have explicit permission to scan any target. Unauthorized scanning is illegal.

---

**Questions?** Check the README.md troubleshooting section or review the research methodology documentation.

Last Updated: February 2026 | Version 1.0.0
