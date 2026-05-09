"""
database.py - Scan History Database Module
===========================================

This module provides database functionality for storing and retrieving
vulnerability scan results.

Features:
- SQLite database for scan history
- CRUD operations for scans and vulnerabilities
- Query and filtering capabilities
- Data persistence and retrieval
- Database integrity checks

Author: Research Team
Version: 1.0.0
"""

import sqlite3
import json
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from pathlib import Path


class ScanDatabase:
    """Database handler for scan history management."""
    
    def __init__(self, db_path: str = 'scan_history.db'):
        """
        Initialize the database connection.
        
        Args:
            db_path: Path to the SQLite database file
        """
        self.db_path = db_path
        self.connection = None
        self.cursor = None
        self._initialize_database()
    
    def _initialize_database(self) -> None:
        """Create database tables if they don't exist."""
        try:
            self.connection = sqlite3.connect(self.db_path)
            self.cursor = self.connection.cursor()
            
            # Create scans table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_url TEXT NOT NULL,
                    scan_timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    total_vulnerabilities INTEGER,
                    critical_count INTEGER DEFAULT 0,
                    high_count INTEGER DEFAULT 0,
                    medium_count INTEGER DEFAULT 0,
                    low_count INTEGER DEFAULT 0,
                    risk_score REAL DEFAULT 0,
                    scan_duration REAL,
                    status TEXT DEFAULT 'completed'
                )
            ''')
            
            # Create vulnerabilities table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    vuln_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT,
                    severity TEXT,
                    url TEXT,
                    affected_parameter TEXT,
                    remediation TEXT,
                    risk TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
                )
            ''')
            
            # Create scan metadata table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS scan_metadata (
                    metadata_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    key TEXT NOT NULL,
                    value TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
                )
            ''')
            
            # Create compliance tracking table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS compliance_tracking (
                    track_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    owasp_top_10 TEXT,
                    cwe_id TEXT,
                    compliance_status TEXT,
                    remediated_date DATETIME,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
                )
            ''')
            
            self.connection.commit()
            print("✓ Database initialized successfully")
        except sqlite3.Error as e:
            print(f"✗ Database error: {e}")
            raise
    
    def save_scan(self, target_url: str, vulnerabilities: List[Dict],
                 scan_duration: float = 0, status: str = 'completed') -> int:
        """
        Save a scan result to the database.
        
        Args:
            target_url: URL that was scanned
            vulnerabilities: List of vulnerability dictionaries
            scan_duration: Time taken for the scan
            status: Scan completion status
            
        Returns:
            The scan_id of the saved scan
        """
        try:
            # Count vulnerabilities by severity
            severity_count = {
                'CRITICAL': 0,
                'HIGH': 0,
                'MEDIUM': 0,
                'LOW': 0
            }
            
            for vuln in vulnerabilities:
                severity = vuln.get('severity', 'LOW')
                if severity in severity_count:
                    severity_count[severity] += 1
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(severity_count)
            
            # Insert scan record
            self.cursor.execute('''
                INSERT INTO scans 
                (target_url, total_vulnerabilities, critical_count, high_count, 
                 medium_count, low_count, risk_score, scan_duration, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                target_url,
                len(vulnerabilities),
                severity_count['CRITICAL'],
                severity_count['HIGH'],
                severity_count['MEDIUM'],
                severity_count['LOW'],
                risk_score,
                scan_duration,
                status
            ))
            
            scan_id = self.cursor.lastrowid
            
            # Insert vulnerability records
            for vuln in vulnerabilities:
                self.cursor.execute('''
                    INSERT INTO vulnerabilities
                    (scan_id, title, description, severity, url, 
                     affected_parameter, remediation, risk)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    scan_id,
                    vuln.get('title', ''),
                    vuln.get('description', ''),
                    vuln.get('severity', 'LOW'),
                    vuln.get('url', ''),
                    vuln.get('affected_parameter', ''),
                    vuln.get('remediation', ''),
                    vuln.get('risk', '')
                ))
            
            self.connection.commit()
            print(f"✓ Scan saved successfully (ID: {scan_id})")
            return scan_id
        
        except sqlite3.Error as e:
            print(f"✗ Error saving scan: {e}")
            self.connection.rollback()
            raise
    
    def get_scan_by_id(self, scan_id: int) -> Optional[Dict]:
        """
        Retrieve scan details by ID.
        
        Args:
            scan_id: ID of the scan
            
        Returns:
            Dictionary containing scan details or None
        """
        try:
            self.cursor.execute('SELECT * FROM scans WHERE scan_id = ?', (scan_id,))
            row = self.cursor.fetchone()
            
            if not row:
                return None
            
            columns = [description[0] for description in self.cursor.description]
            scan_dict = dict(zip(columns, row))
            
            # Get vulnerabilities for this scan
            self.cursor.execute(
                'SELECT * FROM vulnerabilities WHERE scan_id = ?', 
                (scan_id,)
            )
            vuln_rows = self.cursor.fetchall()
            vuln_columns = [description[0] for description in self.cursor.description]
            
            scan_dict['vulnerabilities'] = [
                dict(zip(vuln_columns, vuln_row)) for vuln_row in vuln_rows
            ]
            
            return scan_dict
        
        except sqlite3.Error as e:
            print(f"✗ Error retrieving scan: {e}")
            return None
    
    def get_all_scans(self, limit: int = 100, offset: int = 0) -> List[Dict]:
        """
        Get all scans with pagination.
        
        Args:
            limit: Maximum number of scans to return
            offset: Number of scans to skip
            
        Returns:
            List of scan dictionaries
        """
        try:
            self.cursor.execute(
                'SELECT * FROM scans ORDER BY scan_timestamp DESC LIMIT ? OFFSET ?',
                (limit, offset)
            )
            rows = self.cursor.fetchall()
            columns = [description[0] for description in self.cursor.description]
            
            return [dict(zip(columns, row)) for row in rows]
        
        except sqlite3.Error as e:
            print(f"✗ Error retrieving scans: {e}")
            return []
    
    def get_scans_by_severity(self, severity: str) -> List[Dict]:
        """
        Get scans with vulnerabilities of specific severity.
        
        Args:
            severity: Severity level (CRITICAL, HIGH, MEDIUM, LOW)
            
        Returns:
            List of scan dictionaries
        """
        try:
            self.cursor.execute('''
                SELECT DISTINCT s.* FROM scans s
                JOIN vulnerabilities v ON s.scan_id = v.scan_id
                WHERE v.severity = ?
                ORDER BY s.scan_timestamp DESC
            ''', (severity,))
            
            rows = self.cursor.fetchall()
            columns = [description[0] for description in self.cursor.description]
            
            return [dict(zip(columns, row)) for row in rows]
        
        except sqlite3.Error as e:
            print(f"✗ Error retrieving scans by severity: {e}")
            return []
    
    def get_vulnerability_statistics(self) -> Dict:
        """
        Get overall vulnerability statistics from database.
        
        Returns:
            Dictionary containing statistics
        """
        try:
            self.cursor.execute('SELECT COUNT(*) FROM scans')
            total_scans = self.cursor.fetchone()[0]
            
            self.cursor.execute('SELECT COUNT(*) FROM vulnerabilities')
            total_vulns = self.cursor.fetchone()[0]
            
            self.cursor.execute('''
                SELECT severity, COUNT(*) as count
                FROM vulnerabilities
                GROUP BY severity
            ''')
            severity_stats = {row[0]: row[1] for row in self.cursor.fetchall()}
            
            self.cursor.execute('''
                SELECT title, COUNT(*) as count
                FROM vulnerabilities
                GROUP BY title
                ORDER BY count DESC
            ''')
            top_vulns = self.cursor.fetchall()
            
            avg_risk = 0
            self.cursor.execute('SELECT AVG(risk_score) FROM scans')
            result = self.cursor.fetchone()
            if result and result[0]:
                avg_risk = result[0]
            
            return {
                'total_scans': total_scans,
                'total_vulnerabilities': total_vulns,
                'severity_distribution': severity_stats,
                'top_vulnerabilities': [{'title': v[0], 'count': v[1]} 
                                       for v in top_vulns[:10]],
                'average_risk_score': avg_risk
            }
        
        except sqlite3.Error as e:
            print(f"✗ Error getting statistics: {e}")
            return {}
    
    def get_trend_data(self, days: int = 30) -> List[Dict]:
        """
        Get vulnerability trend data for specified days.
        
        Args:
            days: Number of days to analyze
            
        Returns:
            List of daily vulnerability counts
        """
        try:
            self.cursor.execute('''
                SELECT 
                    DATE(scan_timestamp) as scan_date,
                    COUNT(*) as vuln_count,
                    SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END) as critical
                FROM scans
                WHERE scan_timestamp >= datetime('now', '-' || ? || ' days')
                GROUP BY DATE(scan_timestamp)
                ORDER BY scan_date ASC
            ''', (days,))
            
            rows = self.cursor.fetchall()
            return [
                {'date': row[0], 'total': row[1], 'critical': row[2]}
                for row in rows
            ]
        
        except sqlite3.Error as e:
            print(f"✗ Error getting trend data: {e}")
            return []
    
    def add_compliance_record(self, scan_id: int, owasp_top_10: str,
                             cwe_id: str) -> None:
        """
        Add compliance tracking record.
        
        Args:
            scan_id: ID of the scan
            owasp_top_10: OWASP Top 10 category
            cwe_id: CWE identifier
        """
        try:
            self.cursor.execute('''
                INSERT INTO compliance_tracking
                (scan_id, owasp_top_10, cwe_id, compliance_status)
                VALUES (?, ?, ?, ?)
            ''', (scan_id, owasp_top_10, cwe_id, 'Not Remediated'))
            
            self.connection.commit()
        
        except sqlite3.Error as e:
            print(f"✗ Error adding compliance record: {e}")
            self.connection.rollback()
    
    def mark_compliance_remediated(self, track_id: int) -> None:
        """
        Mark a compliance issue as remediated.
        
        Args:
            track_id: ID of the compliance tracking record
        """
        try:
            self.cursor.execute('''
                UPDATE compliance_tracking
                SET compliance_status = 'Remediated', remediated_date = CURRENT_TIMESTAMP
                WHERE track_id = ?
            ''', (track_id,))
            
            self.connection.commit()
            print(f"✓ Compliance record marked as remediated")
        
        except sqlite3.Error as e:
            print(f"✗ Error updating compliance record: {e}")
            self.connection.rollback()
    
    def export_to_json(self, output_path: str = 'database_export.json') -> None:
        """
        Export all scans to JSON.
        
        Args:
            output_path: Path to save JSON file
        """
        try:
            scans = self.get_all_scans(limit=1000)
            export_data = {
                'exported_at': datetime.now().isoformat(),
                'total_scans': len(scans),
                'scans': scans
            }
            
            with open(output_path, 'w') as f:
                json.dump(export_data, f, indent=2, default=str)
            
            print(f"✓ Database exported to {output_path}")
        
        except Exception as e:
            print(f"✗ Error exporting database: {e}")
    
    def _calculate_risk_score(self, severity_count: Dict[str, int]) -> float:
        """
        Calculate risk score based on severity distribution.
        
        Args:
            severity_count: Dictionary with severity counts
            
        Returns:
            Risk score between 0 and 100
        """
        total = sum(severity_count.values())
        
        if total == 0:
            return 0
        
        weights = {
            'CRITICAL': 40,
            'HIGH': 30,
            'MEDIUM': 20,
            'LOW': 10
        }
        
        score = sum(
            (severity_count[sev] / total) * weights[sev]
            for sev in severity_count
        )
        
        return min(score, 100)
    
    def close(self) -> None:
        """Close database connection."""
        if self.connection:
            self.connection.close()
            print("✓ Database connection closed")
    
    def __del__(self):
        """Ensure connection is closed on object deletion."""
        self.close()
