"""
port_scanner.py - Port Scanning and Banner Grabbing Module
===========================================================

This module handles:
- Port scanning (TCP connection)
- Banner grabbing from services
- Port range parsing
- Multi-threaded scanning for speed
- Service identification

Author: Rishabh Dev
Version: 1.0.0
"""

import socket
import threading
import re
from typing import List, Dict, Tuple
from queue import Queue
import struct


class PortScanner:
    """
    Network port scanner with banner grabbing capabilities.
    
    Features:
    - TCP port scanning
    - Banner grabbing
    - Service identification
    - Port range parsing
    - Multi-threaded scanning
    - Timeout handling
    """
    
    # Common port to service mapping
    SERVICE_PORTS = {
        20: 'FTP-DATA',
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        25: 'SMTP',
        53: 'DNS',
        80: 'HTTP',
        110: 'POP3',
        143: 'IMAP',
        443: 'HTTPS',
        445: 'SMB',
        3306: 'MySQL',
        3389: 'RDP',
        5432: 'PostgreSQL',
        5900: 'VNC',
        8080: 'HTTP-Alt',
        8443: 'HTTPS-Alt',
        27017: 'MongoDB',
        6379: 'Redis',
        9200: 'Elasticsearch',
        11211: 'Memcached',
        50070: 'Hadoop'
    }
    
    def __init__(self, timeout=3, threads=20):
        """
        Initialize port scanner.
        
        Args:
            timeout (int): Connection timeout in seconds
            threads (int): Number of scanning threads
        """
        self.timeout = timeout
        self.threads = threads
        self.open_ports = []
        self.results = []
        self.queue = Queue()
    
    def parse_port_range(self, port_input: str) -> List[int]:
        """
        Parse port input (single port, comma-separated, or range).
        
        Args:
            port_input (str): Port specification
            Examples:
                "80" → [80]
                "80,443,8080" → [80, 443, 8080]
                "1-1024" → [1, 2, ..., 1024]
                "1-100,443,8080-8090" → [1-100, 443, 8080-8090]
        
        Returns:
            List[int]: List of port numbers
        """
        ports = []
        
        try:
            # Split by comma
            parts = port_input.split(',')
            
            for part in parts:
                part = part.strip()
                
                if '-' in part:
                    # Handle range
                    try:
                        start, end = part.split('-')
                        start = int(start.strip())
                        end = int(end.strip())
                        
                        if start > end:
                            start, end = end, start
                        
                        # Limit range to valid port numbers
                        start = max(1, start)
                        end = min(65535, end)
                        
                        ports.extend(range(start, end + 1))
                    except ValueError:
                        print(f"Invalid port range: {part}")
                        continue
                else:
                    # Single port
                    try:
                        port = int(part)
                        if 1 <= port <= 65535:
                            ports.append(port)
                    except ValueError:
                        print(f"Invalid port: {part}")
                        continue
            
            # Remove duplicates and sort
            ports = sorted(list(set(ports)))
            return ports
        
        except Exception as e:
            print(f"Error parsing ports: {e}")
            return []
    
    def grab_banner(self, host: str, port: int) -> str:
        """
        Attempt to grab banner from open port.
        
        Args:
            host (str): Target host
            port (int): Target port
        
        Returns:
            str: Banner string or service name
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            
            # Try to receive banner
            banner = b""
            try:
                banner = sock.recv(1024)
            except socket.timeout:
                pass
            
            sock.close()
            
            if banner:
                try:
                    return banner.decode('utf-8', errors='ignore').strip()
                except:
                    return f"[Binary data - {len(banner)} bytes]"
            else:
                # Return service name if known
                return self.SERVICE_PORTS.get(port, 'Unknown Service')
        
        except socket.timeout:
            return "Timeout"
        except (ConnectionRefusedError, OSError):
            return "Connection Refused"
        except Exception as e:
            return f"Error: {str(e)[:30]}"
    
    def scan_port(self, host: str, port: int) -> Tuple[int, bool, str]:
        """
        Scan a single port and grab banner.
        
        Args:
            host (str): Target host
            port (int): Port to scan
        
        Returns:
            Tuple: (port, is_open, banner)
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            
            if result == 0:
                # Port is open, grab banner
                sock.close()
                banner = self.grab_banner(host, port)
                return (port, True, banner)
            else:
                sock.close()
                return (port, False, "")
        
        except Exception as e:
            return (port, False, "")
    
    def worker(self, host: str):
        """
        Worker thread for scanning ports.
        
        Args:
            host (str): Target host
        """
        while True:
            port = self.queue.get()
            if port is None:
                break
            
            port_num, is_open, banner = self.scan_port(host, port)
            
            if is_open:
                result = {
                    'port': port_num,
                    'status': 'OPEN',
                    'service': self.SERVICE_PORTS.get(port_num, 'Unknown'),
                    'banner': banner
                }
                self.results.append(result)
            
            self.queue.task_done()
    
    def scan(self, host: str, ports: List[int], progress_callback=None) -> List[Dict]:
        """
        Scan multiple ports with multi-threading.
        
        Args:
            host (str): Target host
            ports (List[int]): List of ports to scan
            progress_callback (function): Callback for progress updates
        
        Returns:
            List[Dict]: List of open ports with banners
        """
        self.results = []
        
        # Validate host
        try:
            socket.gethostbyname(host)
        except socket.gaierror:
            print(f"Cannot resolve hostname: {host}")
            return []
        
        print(f"Scanning {host} for {len(ports)} ports...")
        
        # Fill queue with ports
        for port in ports:
            self.queue.put(port)
        
        # Start worker threads
        thread_list = []
        num_threads = min(self.threads, len(ports))
        
        for i in range(num_threads):
            t = threading.Thread(target=self.worker, args=(host,))
            t.daemon = True
            t.start()
            thread_list.append(t)
        
        # Wait for scanning to complete
        scanned = 0
        for port in ports:
            scanned += 1
            if progress_callback:
                progress_callback(scanned, len(ports))
        
        # Wait for queue to be processed
        self.queue.join()
        
        # Stop workers
        for i in range(num_threads):
            self.queue.put(None)
        
        for t in thread_list:
            t.join()
        
        # Sort results by port number
        self.results.sort(key=lambda x: x['port'])
        return self.results
    
    def scan_quick(self, host: str, ports: List[int]) -> List[Dict]:
        """
        Quick scan without threading (for small port lists).
        
        Args:
            host (str): Target host
            ports (List[int]): Ports to scan
        
        Returns:
            List[Dict]: Results
        """
        results = []
        
        print(f"Quick scanning {host}...")
        
        for port in ports:
            port_num, is_open, banner = self.scan_port(host, port)
            
            if is_open:
                result = {
                    'port': port_num,
                    'status': 'OPEN',
                    'service': self.SERVICE_PORTS.get(port_num, 'Unknown'),
                    'banner': banner
                }
                results.append(result)
        
        return results
    
    def format_results(self) -> str:
        """
        Format scan results as readable text.
        
        Returns:
            str: Formatted results
        """
        if not self.results:
            return "No open ports found."
        
        output = []
        output.append(f"\n{'Port':<10}{'Service':<20}{'Banner':<40}")
        output.append("-" * 70)
        
        for result in self.results:
            port = result['port']
            service = result['service']
            banner = result['banner'][:37] + "..." if len(result['banner']) > 40 else result['banner']
            
            output.append(f"{port:<10}{service:<20}{banner:<40}")
        
        return "\n".join(output)


class ServiceIdentifier:
    """Identify services based on banner data."""
    
    SIGNATURES = {
        'SSH': [b'SSH', b'OpenSSH'],
        'HTTP': [b'HTTP/', b'Server:'],
        'FTP': [b'220', b'FTP'],
        'SMTP': [b'220', b'SMTP'],
        'MySQL': [b'mysql', b'version'],
        'PostgreSQL': [b'PostgreSQL'],
        'MongoDB': [b'mongodb'],
        'Redis': [b'redis', b'REDIS'],
        'Telnet': [b'telnet', b'Welcome'],
        'Apache': [b'Apache'],
        'Nginx': [b'nginx'],
        'IIS': [b'IIS', b'Microsoft'],
    }
    
    @classmethod
    def identify(cls, port: int, banner: str) -> str:
        """
        Identify service from port number and banner.
        
        Args:
            port (int): Port number
            banner (str): Service banner
        
        Returns:
            str: Service name
        """
        banner_bytes = banner.encode() if isinstance(banner, str) else banner
        
        # Check signatures
        for service, signatures in cls.SIGNATURES.items():
            for sig in signatures:
                if sig in banner_bytes:
                    return service
        
        # Return common service for port
        COMMON_SERVICES = {
            20: 'FTP-DATA',
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            8080: 'HTTP Alternate',
            8443: 'HTTPS Alternate',
        }
        
        return COMMON_SERVICES.get(port, 'Unknown Service')
