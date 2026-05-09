"""
cvss_cwe_mapping.py - CVSS and CWE Mapping Module
==================================================

This module provides CVSS (Common Vulnerability Scoring System) scoring
and CWE (Common Weakness Enumeration) mapping for vulnerabilities.

Features:
- CVSS 3.1 scoring algorithm
- CWE identification and mapping
- OWASP Top 10 to CWE mapping
- Vulnerability classification
- Risk assessment and severity analysis

Author: Research Team
Version: 1.0.0
"""

from typing import Dict, List, Tuple, Optional


class CVSSScorer:
    """CVSS 3.1 vulnerability scoring system."""
    
    def __init__(self):
        """Initialize CVSS scorer."""
        self.version = "3.1"
        self.base_metrics = {
            'AV': 'Attack Vector',
            'AU': 'Attack Complexity',
            'PR': 'Privileges Required',
            'UI': 'User Interaction',
            'S': 'Scope',
            'C': 'Confidentiality',
            'I': 'Integrity',
            'A': 'Availability'
        }
    
    def calculate_base_score(self, av: str, ac: str, pr: str, ui: str,
                            s: str, c: str, i: str, a: str) -> float:
        """
        Calculate CVSS Base Score.
        
        Args:
            av: Attack Vector (N=Network, A=Adjacent, L=Local, P=Physical)
            ac: Attack Complexity (L=Low, H=High)
            pr: Privileges Required (N=None, L=Low, H=High)
            ui: User Interaction (N=None, R=Required)
            s: Scope (U=Unchanged, C=Changed)
            c: Confidentiality (N=None, L=Low, H=High)
            i: Integrity (N=None, L=Low, H=High)
            a: Availability (N=None, L=Low, H=High)
            
        Returns:
            CVSS Base Score (0-10)
        """
        # Attack Vector scores
        av_scores = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.20}
        # Attack Complexity scores
        ac_scores = {'L': 0.77, 'H': 0.44}
        # Privileges Required (depends on Scope)
        pr_unchanged = {'N': 0.85, 'L': 0.62, 'H': 0.27}
        pr_changed = {'N': 0.85, 'L': 0.68, 'H': 0.50}
        # User Interaction scores
        ui_scores = {'N': 0.85, 'R': 0.62}
        # Impact scores
        impact_scores = {'N': 0.00, 'L': 0.22, 'H': 0.56}
        
        # Select appropriate PR scores based on Scope
        pr_scores = pr_changed if s == 'C' else pr_unchanged
        
        # Calculate Impact Score
        impact = 1 - ((1 - impact_scores[c]) * (1 - impact_scores[i]) * 
                      (1 - impact_scores[a]))
        
        # Calculate Exploitability Score
        exploitability = 8.22 * av_scores.get(av, 0.85) * ac_scores.get(ac, 0.77) * \
                        pr_scores.get(pr, 0.85) * ui_scores.get(ui, 0.85)
        
        # Calculate Base Score
        if impact <= 0:
            base_score = 0
        elif s == 'U':
            base_score = min(exploitability * impact, 10)
        else:  # s == 'C'
            base_score = min(1.08 * exploitability * impact, 10)
        
        return round(base_score, 1)
    
    def get_severity_rating(self, score: float) -> str:
        """
        Get severity rating from CVSS score.
        
        Args:
            score: CVSS score (0-10)
            
        Returns:
            Severity rating string
        """
        if score == 0:
            return "NONE"
        elif 0.1 <= score <= 3.9:
            return "LOW"
        elif 4.0 <= score <= 6.9:
            return "MEDIUM"
        elif 7.0 <= score <= 8.9:
            return "HIGH"
        elif 9.0 <= score <= 10.0:
            return "CRITICAL"
        return "UNKNOWN"


class CWEMapper:
    """Maps vulnerabilities to CWE (Common Weakness Enumeration) codes."""
    
    def __init__(self):
        """Initialize CWE mapper with OWASP to CWE mappings."""
        self.owasp_to_cwe = {
            'SQL Injection': {
                'cwe_id': 'CWE-89',
                'cwe_name': 'Improper Neutralization of Special Elements used in an SQL Command',
                'cvss_base': 9.8,
                'description': 'The application fails to properly sanitize user input before using it in SQL queries.'
            },
            'Cross-Site Scripting': {
                'cwe_id': 'CWE-79',
                'cwe_name': 'Improper Neutralization of Input During Web Page Generation',
                'cvss_base': 6.1,
                'description': 'User-supplied information is not properly filtered for malicious code before output.'
            },
            'CSRF': {
                'cwe_id': 'CWE-352',
                'cwe_name': 'Cross-Site Request Forgery (CSRF)',
                'cvss_base': 8.8,
                'description': 'The application does not sufficiently verify that a request originated from an authorized user.'
            },
            'Broken Authentication': {
                'cwe_id': 'CWE-287',
                'cwe_name': 'Improper Authentication',
                'cvss_base': 9.8,
                'description': 'The application does not properly authenticate users or manage sessions.'
            },
            'Sensitive Data Exposure': {
                'cwe_id': 'CWE-200',
                'cwe_name': 'Exposure of Sensitive Information to an Unauthorized Actor',
                'cvss_base': 7.5,
                'description': 'Sensitive information is exposed through improper access controls or encryption.'
            },
            'XML External Entities': {
                'cwe_id': 'CWE-611',
                'cwe_name': 'Improper Restriction of XML External Entity Reference',
                'cvss_base': 9.8,
                'description': 'The application processes XML input without proper validation of external entities.'
            },
            'Broken Access Control': {
                'cwe_id': 'CWE-284',
                'cwe_name': 'Improper Access Control',
                'cvss_base': 9.1,
                'description': 'The application does not properly enforce access restrictions on resources.'
            },
            'Insecure Deserialization': {
                'cwe_id': 'CWE-502',
                'cwe_name': 'Deserialization of Untrusted Data',
                'cvss_base': 9.8,
                'description': 'The application deserializes untrusted data without proper validation.'
            },
            'Using Components with Known Vulnerabilities': {
                'cwe_id': 'CWE-1035',
                'cwe_name': 'Use of Components with Security Vulnerabilities',
                'cvss_base': 8.6,
                'description': 'The application uses libraries, frameworks, or other components with known vulnerabilities.'
            },
            'Insufficient Logging': {
                'cwe_id': 'CWE-778',
                'cwe_name': 'Insufficient Logging',
                'cvss_base': 7.5,
                'description': 'The application does not log security-relevant events for monitoring and analysis.'
            },
            'Security Headers': {
                'cwe_id': 'CWE-693',
                'cwe_name': 'Protection Mechanism Failure',
                'cvss_base': 5.3,
                'description': 'Security headers are missing or improperly configured.'
            },
            'Weak Input Validation': {
                'cwe_id': 'CWE-20',
                'cwe_name': 'Improper Input Validation',
                'cvss_base': 7.3,
                'description': 'The application does not validate and filter user-supplied input properly.'
            }
        }
    
    def get_cwe_mapping(self, vulnerability_title: str) -> Optional[Dict]:
        """
        Get CWE mapping for a vulnerability.
        
        Args:
            vulnerability_title: Title of the vulnerability
            
        Returns:
            Dictionary with CWE details or None
        """
        # Try exact match first
        if vulnerability_title in self.owasp_to_cwe:
            return self.owasp_to_cwe[vulnerability_title]
        
        # Try partial match
        for vuln_type, details in self.owasp_to_cwe.items():
            if vuln_type.lower() in vulnerability_title.lower():
                return details
        
        # Default mapping for unknown vulnerabilities
        return {
            'cwe_id': 'CWE-200',
            'cwe_name': 'Information Exposure',
            'cvss_base': 5.3,
            'description': 'Potential security issue detected.'
        }
    
    def get_all_cwe_mappings(self) -> Dict:
        """
        Get all CWE mappings.
        
        Returns:
            Dictionary of all CWE mappings
        """
        return self.owasp_to_cwe
    
    def search_cwe(self, cwe_id: str) -> Optional[Dict]:
        """
        Search for CWE by ID.
        
        Args:
            cwe_id: CWE identifier (e.g., 'CWE-89')
            
        Returns:
            Dictionary with CWE details or None
        """
        for vuln_type, details in self.owasp_to_cwe.items():
            if details['cwe_id'] == cwe_id:
                return {**details, 'vulnerability_type': vuln_type}
        
        return None


class OWASPClassifier:
    """Classifies vulnerabilities by OWASP Top 10 category."""
    
    # OWASP Top 10 2021 Mapping
    OWASP_TOP_10 = {
        'A01': {
            'name': 'Broken Access Control',
            'keywords': ['access control', 'authorization', 'permission', 'privilege'],
            'cwe_ids': ['CWE-284', 'CWE-639']
        },
        'A02': {
            'name': 'Cryptographic Failures',
            'keywords': ['encryption', 'cryptography', 'ssl', 'tls', 'sensitive data'],
            'cwe_ids': ['CWE-327', 'CWE-331']
        },
        'A03': {
            'name': 'Injection',
            'keywords': ['injection', 'sql', 'command injection', 'os command'],
            'cwe_ids': ['CWE-89', 'CWE-78', 'CWE-917']
        },
        'A04': {
            'name': 'Insecure Design',
            'keywords': ['design', 'architecture', 'threat modeling', 'secure design'],
            'cwe_ids': ['CWE-434', 'CWE-754']
        },
        'A05': {
            'name': 'Security Misconfiguration',
            'keywords': ['configuration', 'misconfiguration', 'headers', 'default'],
            'cwe_ids': ['CWE-16', 'CWE-693']
        },
        'A06': {
            'name': 'Vulnerable and Outdated Components',
            'keywords': ['vulnerable', 'outdated', 'components', 'dependencies', 'library'],
            'cwe_ids': ['CWE-1035', 'CWE-937']
        },
        'A07': {
            'name': 'Authentication and Session Management Failures',
            'keywords': ['authentication', 'session', 'password', 'login'],
            'cwe_ids': ['CWE-287', 'CWE-613']
        },
        'A08': {
            'name': 'Software and Data Integrity Failures',
            'keywords': ['integrity', 'deserialization', 'serialization', 'unmarshalling'],
            'cwe_ids': ['CWE-502', 'CWE-829']
        },
        'A09': {
            'name': 'Logging and Monitoring Failures',
            'keywords': ['logging', 'monitoring', 'audit', 'logging monitoring'],
            'cwe_ids': ['CWE-778', 'CWE-390']
        },
        'A10': {
            'name': 'Server-Side Request Forgery',
            'keywords': ['ssrf', 'request forgery', 'server-side', 'server side'],
            'cwe_ids': ['CWE-918']
        }
    }
    
    def classify(self, vulnerability_title: str, description: str = '') -> Dict:
        """
        Classify vulnerability to OWASP Top 10 category.
        
        Args:
            vulnerability_title: Title of the vulnerability
            description: Description of the vulnerability
            
        Returns:
            Dictionary with classification details
        """
        combined_text = (vulnerability_title + ' ' + description).lower()
        
        best_match = None
        max_matches = 0
        
        for owasp_id, details in self.OWASP_TOP_10.items():
            matches = sum(1 for keyword in details['keywords'] 
                         if keyword in combined_text)
            
            if matches > max_matches:
                max_matches = matches
                best_match = {
                    'owasp_id': owasp_id,
                    'owasp_name': details['name'],
                    'cwe_ids': details['cwe_ids']
                }
        
        # Return best match or default
        return best_match or {
            'owasp_id': 'A05',
            'owasp_name': 'Security Misconfiguration',
            'cwe_ids': ['CWE-16']
        }
    
    def get_owasp_details(self, owasp_id: str) -> Optional[Dict]:
        """
        Get details for specific OWASP category.
        
        Args:
            owasp_id: OWASP Top 10 ID (e.g., 'A01')
            
        Returns:
            Dictionary with OWASP details or None
        """
        return self.OWASP_TOP_10.get(owasp_id)
    
    def get_all_owasp_categories(self) -> Dict:
        """
        Get all OWASP Top 10 categories.
        
        Returns:
            Dictionary of all categories
        """
        return self.OWASP_TOP_10


class VulnerabilityRiskAnalyzer:
    """Analyzes and scores vulnerability risk."""
    
    def __init__(self):
        """Initialize the risk analyzer."""
        self.cvss_scorer = CVSSScorer()
        self.cwe_mapper = CWEMapper()
        self.owasp_classifier = OWASPClassifier()
    
    def analyze_vulnerability(self, vulnerability: Dict) -> Dict:
        """
        Perform comprehensive vulnerability analysis.
        
        Args:
            vulnerability: Dictionary containing vulnerability data
            
        Returns:
            Dictionary with complete analysis including CVSS, CWE, OWASP mapping
        """
        title = vulnerability.get('title', '')
        description = vulnerability.get('description', '')
        severity = vulnerability.get('severity', 'MEDIUM')
        
        # Get CWE mapping
        cwe_data = self.cwe_mapper.get_cwe_mapping(title)
        
        # Classify to OWASP
        owasp_data = self.owasp_classifier.classify(title, description)
        
        # Estimate CVSS based on severity
        cvss_score = self._estimate_cvss_from_severity(severity, cwe_data)
        
        analysis = {
            'title': title,
            'description': description,
            'severity': severity,
            'cwe': {
                'id': cwe_data['cwe_id'],
                'name': cwe_data['cwe_name'],
                'description': cwe_data['description']
            },
            'owasp': {
                'id': owasp_data['owasp_id'],
                'name': owasp_data['owasp_name'],
                'cwe_references': owasp_data['cwe_ids']
            },
            'cvss': {
                'version': '3.1',
                'base_score': cvss_score,
                'severity_rating': self.cvss_scorer.get_severity_rating(cvss_score)
            },
            'risk_level': self._calculate_risk_level(severity, cvss_score)
        }
        
        return analysis
    
    def _estimate_cvss_from_severity(self, severity: str, cwe_data: Dict) -> float:
        """
        Estimate CVSS score from severity level and CWE data.
        
        Args:
            severity: Severity level
            cwe_data: CWE mapping data
            
        Returns:
            Estimated CVSS score
        """
        base_scores = {
            'CRITICAL': 9.0,
            'HIGH': 7.5,
            'MEDIUM': 5.3,
            'LOW': 3.1
        }
        
        score = base_scores.get(severity, 5.3)
        
        # Adjust based on CWE base score if available
        if 'cvss_base' in cwe_data:
            score = (score + cwe_data['cvss_base']) / 2
        
        return round(min(score, 10.0), 1)
    
    def _calculate_risk_level(self, severity: str, cvss_score: float) -> str:
        """
        Calculate overall risk level.
        
        Args:
            severity: Severity level
            cvss_score: CVSS score
            
        Returns:
            Risk level assessment
        """
        if cvss_score >= 9.0 or severity == 'CRITICAL':
            return "CRITICAL - Immediate remediation required"
        elif cvss_score >= 7.0 or severity == 'HIGH':
            return "HIGH - Should be remediated within days"
        elif cvss_score >= 4.0 or severity == 'MEDIUM':
            return "MEDIUM - Should be remediated within weeks"
        else:
            return "LOW - Should be monitored and addressed"
    
    def print_analysis_report(self, vulnerability: Dict) -> None:
        """
        Print formatted analysis report.
        
        Args:
            vulnerability: Dictionary containing vulnerability data
        """
        analysis = self.analyze_vulnerability(vulnerability)
        
        print("\n" + "="*70)
        print("VULNERABILITY ANALYSIS REPORT")
        print("="*70)
        print(f"\nTitle: {analysis['title']}")
        print(f"Severity: {analysis['severity']}")
        print(f"\n--- CWE MAPPING ---")
        print(f"ID: {analysis['cwe']['id']}")
        print(f"Name: {analysis['cwe']['name']}")
        print(f"\n--- OWASP TOP 10 ---")
        print(f"Category: {analysis['owasp']['id']} - {analysis['owasp']['name']}")
        print(f"\n--- CVSS 3.1 SCORING ---")
        print(f"Base Score: {analysis['cvss']['base_score']}/10")
        print(f"Severity Rating: {analysis['cvss']['severity_rating']}")
        print(f"\n--- RISK ASSESSMENT ---")
        print(f"Risk Level: {analysis['risk_level']}")
        print("="*70 + "\n")
