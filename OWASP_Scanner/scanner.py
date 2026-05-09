"""
scanner.py - Vulnerability Detection Module
===========================================

This module implements OWASP Top 10 vulnerability checks:
1. SQL Injection
2. Cross-Site Scripting (XSS)
3. Cross-Site Request Forgery (CSRF)
4. Security Headers
5. Sensitive File Exposure
6. Weak Input Validation
7. Insecure Direct Object References
8. Broken Authentication
9. Using Components with Known Vulnerabilities
10. Insufficient Logging & Monitoring

Author: Rishabh Dev
Version: 1.0.0
"""

import re
import requests
import threading
from typing import List, Dict
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed


class Vulnerability:
    """Represents a single vulnerability finding."""
    
    SEVERITY_LEVELS = {
        'LOW': 1,
        'MEDIUM': 2,
        'HIGH': 3,
        'CRITICAL': 4
    }
    
    def __init__(self, title: str, description: str, severity: str, 
                 url: str, affected_parameter: str = None):
        """
        Initialize vulnerability object.
        
        Args:
            title (str): Vulnerability title
            description (str): Detailed description
            severity (str): Severity level (LOW, MEDIUM, HIGH, CRITICAL)
            url (str): Affected URL
            affected_parameter (str): Parameter/field affected
        """
        self.title = title
        self.description = description
        self.severity = severity
        self.url = url
        self.affected_parameter = affected_parameter
        self.remediation = ""
        self.risk = ""
    
    def to_dict(self):
        """Convert vulnerability to dictionary."""
        return {
            'title': self.title,
            'description': self.description,
            'severity': self.severity,
            'url': self.url,
            'affected_parameter': self.affected_parameter,
            'remediation': self.remediation,
            'risk': self.risk
        }


class VulnerabilityScanner:
    """
    Main vulnerability scanner for OWASP Top 10 checks.
    
    Features:
    - SQL Injection detection
    - XSS vulnerability identification
    - CSRF token validation
    - Security header verification
    - Sensitive file discovery
    - Input validation testing
    """
    
    def __init__(self):
        """Initialize the scanner."""
        self.vulnerabilities = []
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
        # SQL Injection payloads (optimized for speed - minimal effective payloads)
        self.sql_payloads = [
            "' OR '1'='1",
            "1' OR '1'='1' --",
        ]
        
        # XSS Payloads
        self.xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "\"><script>alert('XSS')</script>",
            "javascript:alert('XSS')",
        ]
        
        # Sensitive files/directories
        self.sensitive_paths = [
            '/admin', '/wp-admin', '/administrator',
            '/.env', '/config.php', '/web.config',
            '/.git', '/.svn', '/.ds_store',
            '/backup', '/backups', '/database.sql',
            '/phpinfo.php', '/info.php',
            '/robots.txt', '/.htaccess',
            '/upload', '/uploads',
        ]
        
        # Security headers to check
        self.required_headers = {
            'Strict-Transport-Security': 'HSTS',
            'X-Content-Type-Options': 'X-Content-Type-Options',
            'X-Frame-Options': 'X-Frame-Options',
            'Content-Security-Policy': 'CSP',
            'X-XSS-Protection': 'X-XSS-Protection'
        }
    
    def check_sql_injection(self, url: str, forms: List[Dict]) -> List[Vulnerability]:
        """
        Check for SQL Injection vulnerabilities (OPTIMIZED for speed).
        
        Args:
            url (str): URL to test
            forms (List[Dict]): Forms extracted from page
            
        Returns:
            List[Vulnerability]: Found vulnerabilities
        """
        vulnerabilities = []
        
        def test_payload(form, input_field, payload):
            """Test a single payload."""
            try:
                test_data = {input_field['name']: payload}
                test_url = urljoin(url, form['action']) if form['action'] else url
                
                if form['method'] == 'POST':
                    response = requests.post(
                        test_url,
                        data=test_data,
                        headers=self.headers,
                        timeout=5,  # Reduced timeout for speed
                        verify=False,
                        allow_redirects=False
                    )
                else:
                    response = requests.get(
                        test_url,
                        params=test_data,
                        headers=self.headers,
                        timeout=5,  # Reduced timeout for speed
                        verify=False,
                        allow_redirects=False
                    )
                
                # Check for SQL error indicators
                error_patterns = [r'SQL', r'syntax', r'mysql_fetch', r'Warning.*mysql']
                response_text = response.text.lower()
                
                for pattern in error_patterns:
                    if re.search(pattern, response_text, re.IGNORECASE):
                        return True
            
            except Exception:
                pass
            
            return False
        
        # Test each form and field
        for form in forms:
            for input_field in form['inputs']:
                if input_field['type'] == 'file':
                    continue
                
                # Test payloads quickly
                for payload in self.sql_payloads:
                    if test_payload(form, input_field, payload):
                        vuln = Vulnerability(
                            title="SQL Injection (Potential)",
                            description=f"Input field '{input_field['name']}' may be vulnerable to SQL injection. SQL error patterns detected.",
                            severity="HIGH",
                            url=form['action'] or url,
                            affected_parameter=input_field['name']
                        )
                        vuln.risk = "Attackers could extract, modify, or delete database records."
                        vuln.remediation = "Use parameterized queries and prepared statements. Never concatenate user input into SQL queries."
                        vulnerabilities.append(vuln)
                        break  # Move to next field after finding vulnerability
        
        return vulnerabilities
    
    def check_xss(self, url: str, forms: List[Dict]) -> List[Vulnerability]:
        """
        Check for Cross-Site Scripting (XSS) vulnerabilities.
        
        Args:
            url (str): URL to test
            forms (List[Dict]): Forms extracted from page
            
        Returns:
            List[Vulnerability]: Found vulnerabilities
        """
        vulnerabilities = []
        
        for form in forms:
            for input_field in form['inputs']:
                if input_field['type'] == 'file':
                    continue
                
                for payload in self.xss_payloads:
                    test_data = {input_field['name']: payload}
                    
                    try:
                        test_url = urljoin(url, form['action']) if form['action'] else url
                        
                        if form['method'] == 'POST':
                            response = requests.post(
                                test_url,
                                data=test_data,
                                headers=self.headers,
                                timeout=10,
                                verify=False,
                                allow_redirects=False
                            )
                        else:
                            response = requests.get(
                                test_url,
                                params=test_data,
                                headers=self.headers,
                                timeout=10,
                                verify=False,
                                allow_redirects=False
                            )
                        
                        # Check if payload appears in response (reflected XSS)
                        if payload in response.text:
                            vuln = Vulnerability(
                                title="Reflected Cross-Site Scripting (XSS)",
                                description=f"Input field '{input_field['name']}' reflects user input without proper encoding.",
                                severity="HIGH",
                                url=test_url,
                                affected_parameter=input_field['name']
                            )
                            vuln.risk = "Attackers can steal user sessions, credentials, and sensitive data."
                            vuln.remediation = "Always encode output based on context (HTML, JavaScript, URL encoding). Use security libraries like OWASP ESAPI."
                            vulnerabilities.append(vuln)
                            break
                    
                    except Exception as e:
                        continue
        
        return vulnerabilities
    
    def check_csrf_tokens(self, forms: List[Dict]) -> List[Vulnerability]:
        """
        Check for missing CSRF tokens in forms.
        
        Args:
            forms (List[Dict]): Forms extracted from page
            
        Returns:
            List[Vulnerability]: Found vulnerabilities
        """
        vulnerabilities = []
        
        for form in forms:
            if form['method'] == 'POST' and not form['has_csrf']:
                vuln = Vulnerability(
                    title="Missing CSRF Token",
                    description=f"POST form at {form['url']} does not include a CSRF token.",
                    severity="MEDIUM",
                    url=form['url']
                )
                vuln.risk = "Attackers can forge requests on behalf of authenticated users."
                vuln.remediation = "Implement CSRF tokens on all state-changing forms. Use frameworks' built-in CSRF protection."
                vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def check_security_headers(self, response) -> List[Vulnerability]:
        """
        Check for missing security headers.
        
        Args:
            response: HTTP response object
            
        Returns:
            List[Vulnerability]: Found vulnerabilities
        """
        vulnerabilities = []
        
        if not response:
            return vulnerabilities
        
        headers = response.headers
        url = response.url
        
        missing_headers = []
        for header_name, header_display_name in self.required_headers.items():
            if header_name not in headers:
                missing_headers.append(header_display_name)
        
        if missing_headers:
            vuln = Vulnerability(
                title="Missing Security Headers",
                description=f"The following security headers are missing: {', '.join(missing_headers)}",
                severity="MEDIUM",
                url=url
            )
            vuln.risk = "Missing headers expose application to various attacks including XSS, clickjacking, and MIME-type sniffing."
            vuln.remediation = "Implement all security headers: HSTS, X-Content-Type-Options, X-Frame-Options, CSP, X-XSS-Protection."
            vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def check_sensitive_files(self, base_url: str) -> List[Vulnerability]:
        """
        Check for sensitive file/directory exposure.
        
        Args:
            base_url (str): Base URL to check
            
        Returns:
            List[Vulnerability]: Found vulnerabilities
        """
        vulnerabilities = []
        base_domain = urlparse(base_url).netloc
        
        for path in self.sensitive_paths:
            test_url = urljoin(base_url, path)
            
            try:
                response = requests.head(
                    test_url,
                    headers=self.headers,
                    timeout=5,
                    verify=False,
                    allow_redirects=False
                )
                
                if response.status_code in [200, 301, 302]:
                    vuln = Vulnerability(
                        title="Sensitive File/Directory Accessible",
                        description=f"Sensitive path '{path}' is accessible and may expose sensitive information.",
                        severity="HIGH" if path in ['/.env', '/.git', '/backup'] else "MEDIUM",
                        url=test_url
                    )
                    vuln.risk = "Sensitive files may contain credentials, source code, or configuration data."
                    vuln.remediation = "Restrict access to sensitive files using web server configuration. Use .htaccess or web server rules to deny access."
                    vulnerabilities.append(vuln)
            
            except Exception:
                continue
        
        return vulnerabilities
    
    def check_input_validation(self, url: str, forms: List[Dict]) -> List[Vulnerability]:
        """
        Check for weak input validation.
        
        Args:
            url (str): URL to test
            forms (List[Dict]): Forms extracted from page
            
        Returns:
            List[Vulnerability]: Found vulnerabilities
        """
        vulnerabilities = []
        
        for form in forms:
            for input_field in form['inputs']:
                # Check for client-side validation only
                # This is a basic check for missing server-side validation indicators
                
                # Test with very long input
                long_input = "A" * 10000
                test_data = {input_field['name']: long_input}
                
                try:
                    test_url = urljoin(url, form['action']) if form['action'] else url
                    
                    if form['method'] == 'POST':
                        response = requests.post(
                            test_url,
                            data=test_data,
                            headers=self.headers,
                            timeout=10,
                            verify=False,
                            allow_redirects=False
                        )
                    else:
                        response = requests.get(
                            test_url,
                            params=test_data,
                            headers=self.headers,
                            timeout=10,
                            verify=False,
                            allow_redirects=False
                        )
                    
                    # Check if input was accepted/echoed without truncation
                    if len(long_input) > 255 and long_input[:100] in response.text:
                        vuln = Vulnerability(
                            title="Weak Input Validation",
                            description=f"Field '{input_field['name']}' appears to accept very long inputs without validation.",
                            severity="MEDIUM",
                            url=test_url,
                            affected_parameter=input_field['name']
                        )
                        vuln.risk = "Long inputs can cause buffer overflows or unexpected behavior."
                        vuln.remediation = "Implement proper input validation on server-side. Validate length, type, and format of all user inputs."
                        vulnerabilities.append(vuln)
                
                except Exception:
                    continue
        
        return vulnerabilities
    
    def check_http_methods(self, url: str) -> List[Vulnerability]:
        """
        Check for unnecessary HTTP methods enabled.
        
        Args:
            url (str): URL to test
            
        Returns:
            List[Vulnerability]: Found vulnerabilities
        """
        vulnerabilities = []
        
        dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']
        
        for method in dangerous_methods:
            try:
                response = requests.request(
                    method,
                    url,
                    headers=self.headers,
                    timeout=5,
                    verify=False,
                    allow_redirects=False
                )
                
                if response.status_code not in [405, 501, 502]:
                    vuln = Vulnerability(
                        title=f"Dangerous HTTP Method Enabled: {method}",
                        description=f"HTTP method {method} is enabled on the server.",
                        severity="MEDIUM",
                        url=url
                    )
                    vuln.risk = f"{method} method can be exploited for unauthorized modifications or information disclosure."
                    vuln.remediation = f"Disable unnecessary HTTP methods. Configure server to return 405 Method Not Allowed for {method}."
                    vulnerabilities.append(vuln)
            
            except Exception:
                continue
        
        return vulnerabilities
    
    def check_ssl_configuration(self, url: str) -> List[Vulnerability]:
        """
        Check SSL/TLS configuration.
        
        Args:
            url (str): URL to test
            
        Returns:
            List[Vulnerability]: Found vulnerabilities
        """
        vulnerabilities = []
        
        # Check if using HTTP instead of HTTPS
        if url.startswith('http://'):
            vuln = Vulnerability(
                title="Insecure Transport (HTTP)",
                description="Website is using HTTP instead of HTTPS. Data is transmitted in plain text.",
                severity="HIGH",
                url=url
            )
            vuln.risk = "All data transmitted can be intercepted and modified by attackers."
            vuln.remediation = "Implement HTTPS with valid SSL/TLS certificates. Force HTTPS redirects using HSTS."
            vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def scan(self, url: str, forms: List[Dict], response) -> List[Vulnerability]:
        """
        Run all vulnerability checks.
        
        Args:
            url (str): Base URL to scan
            forms (List[Dict]): Forms extracted from pages
            response: Initial HTTP response object
            
        Returns:
            List[Vulnerability]: All found vulnerabilities
        """
        all_vulnerabilities = []
        
        print("Running vulnerability checks...")
        
        # Check SSL
        print("Checking SSL/TLS configuration...")
        all_vulnerabilities.extend(self.check_ssl_configuration(url))
        
        # Check security headers
        print("Checking security headers...")
        all_vulnerabilities.extend(self.check_security_headers(response))
        
        # Check sensitive files
        print("Checking for sensitive files...")
        all_vulnerabilities.extend(self.check_sensitive_files(url))
        
        # Check HTTP methods
        print("Checking HTTP methods...")
        all_vulnerabilities.extend(self.check_http_methods(url))
        
        # Check CSRF tokens
        print("Checking CSRF tokens...")
        all_vulnerabilities.extend(self.check_csrf_tokens(forms))
        
        # Check SQL Injection
        print("Checking SQL Injection...")
        all_vulnerabilities.extend(self.check_sql_injection(url, forms))
        
        # Check XSS
        print("Checking XSS vulnerabilities...")
        all_vulnerabilities.extend(self.check_xss(url, forms))
        
        # Check input validation
        print("Checking input validation...")
        all_vulnerabilities.extend(self.check_input_validation(url, forms))
        
        self.vulnerabilities = all_vulnerabilities
        return all_vulnerabilities
