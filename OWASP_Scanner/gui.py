"""
gui.py - GUI Interface Module
=============================

This module provides:
- Tkinter-based graphical user interface
- Dashboard for scan results display
- Control panels for scan management
- Real-time progress updates
- Result filtering and sorting
- Export functionality

Author: Rishabh Dev
Version: 1.0.0
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
from typing import List, Dict
import sys

# Import scanner modules
from crawler import WebCrawler
from scanner import VulnerabilityScanner
from report import ReportGenerator


class OWASP_ScannerGUI:
    """
    Main GUI application for OWASP Web Vulnerability Scanner.
    
    Features:
    - URL input and validation
    - Real-time scan progress
    - Results dashboard
    - Severity filtering
    - Report export
    - Disclaimer display
    """
    
    def __init__(self, root):
        """
        Initialize the GUI application.
        
        Args:
            root: Tkinter root window
        """
        self.root = root
        self.root.title("OWASP Web Vulnerability Scanner")
        self.root.geometry("1200x700")
        self.root.configure(bg="#f0f0f0")
        
        # Application state
        self.scanning = False
        self.results = []
        self.current_results = []
        self.filtered_results = []
        
        # Style configuration
        self.setup_styles()
        
        # Create UI
        self.create_disclaimer_window()
    
    def setup_styles(self):
        """Configure ttk styles."""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure colors
        style.configure('Title.TLabel', font=('Segoe UI', 14, 'bold'), background='#f0f0f0')
        style.configure('Normal.TLabel', font=('Segoe UI', 10), background='#f0f0f0')
        style.configure('TButton', font=('Segoe UI', 10))
        
        # Treeview style
        style.configure('Treeview', font=('Segoe UI', 9), rowheight=25)
        style.configure('Treeview.Heading', font=('Segoe UI', 10, 'bold'))
    
    def create_disclaimer_window(self):
        """Create and display disclaimer window."""
        disclaimer_window = tk.Toplevel(self.root)
        disclaimer_window.title("Important Disclaimer")
        disclaimer_window.geometry("600x400")
        disclaimer_window.grab_set()
        
        # Title
        title = ttk.Label(disclaimer_window, text="⚠️ SECURITY SCANNING DISCLAIMER", 
                         style='Title.TLabel')
        title.pack(pady=10, padx=10)
        
        # Disclaimer text
        disclaimer_text = tk.Text(
            disclaimer_window,
            height=15,
            width=70,
            wrap=tk.WORD,
            font=('Segoe UI', 9),
            bg='#fff3cd',
            fg='#856404'
        )
        disclaimer_text.pack(padx=10, pady=10, fill=tk.BOTH, expand=True)
        
        disclaimer_content = """IMPORTANT LEGAL NOTICE

This OWASP Web Vulnerability Scanner is a security testing tool designed for 
DEFENSIVE SECURITY RESEARCH AND AUTHORIZED PENETRATION TESTING ONLY.

LEGAL REQUIREMENTS:
✓ You may ONLY scan websites and applications that you own or have explicit 
  written permission to test from the website owner/administrator
✓ Unauthorized access to computer systems is ILLEGAL in most jurisdictions
✓ Violation of the Computer Fraud and Abuse Act (CFAA) or similar laws in your 
  country can result in criminal charges
✓ Always obtain written authorization before scanning

ETHICAL GUIDELINES:
✓ Use this tool responsibly and ethically
✓ Report all discovered vulnerabilities responsibly
✓ Never exploit vulnerabilities for unauthorized access
✓ Comply with all applicable laws and regulations

DISCLAIMER OF LIABILITY:
The author assumes NO LIABILITY for:
- Unauthorized or malicious use of this tool
- Damages resulting from the use of this tool
- Misuse in violation of laws or regulations
- Any unintended consequences of running security scans

By clicking "I Accept", you agree to use this tool only for authorized 
security testing on systems you own or have explicit permission to test.
"""
        
        disclaimer_text.insert(tk.END, disclaimer_content)
        disclaimer_text.config(state=tk.DISABLED)
        
        # Buttons frame
        button_frame = ttk.Frame(disclaimer_window)
        button_frame.pack(pady=10, padx=10, fill=tk.X)
        
        def accept_and_continue():
            disclaimer_window.destroy()
            self.create_main_window()
        
        def decline_and_exit():
            self.root.destroy()
            sys.exit(0)
        
        accept_btn = ttk.Button(button_frame, text="I Accept & Continue", 
                               command=accept_and_continue)
        accept_btn.pack(side=tk.LEFT, padx=5)
        
        decline_btn = ttk.Button(button_frame, text="Decline & Exit", 
                                command=decline_and_exit)
        decline_btn.pack(side=tk.LEFT, padx=5)
    
    def create_main_window(self):
        """Create the main application window."""
        # Create menu bar
        self.create_menu_bar()
        
        # Create notebook for tabs
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Web Scanner Tab
        web_scan_frame = ttk.Frame(self.notebook)
        self.notebook.add(web_scan_frame, text="Web Vulnerability Scanner")
        self.create_web_scanner_tab(web_scan_frame)
        
        # Port Scanner Tab
        port_scan_frame = ttk.Frame(self.notebook)
        self.notebook.add(port_scan_frame, text="Port Scanner")
        self.create_port_scanner_tab(port_scan_frame)
    
    def create_menu_bar(self):
        """Create application menu bar."""
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)
        
        # File menu
        file_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="File", menu=file_menu)
        file_menu.add_command(label="Export Results as TXT", command=self.export_txt)
        file_menu.add_command(label="Export Results as HTML", command=self.export_html)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.root.quit)
        
        # Help menu
        help_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Help", menu=help_menu)
        help_menu.add_command(label="About", command=self.show_about)
        help_menu.add_command(label="Show Disclaimer", command=self.create_disclaimer_window)
    
    def create_web_scanner_tab(self, parent):
        """Create web vulnerability scanner tab."""
        # Main container
        main_container = ttk.Frame(parent)
        main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Left panel - Controls
        left_panel = ttk.Frame(main_container, width=300, relief=tk.SUNKEN)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, padx=(0, 10))
        left_panel.pack_propagate(False)
        
        self.create_control_panel(left_panel)
        
        # Right panel - Results
        right_panel = ttk.Frame(main_container, relief=tk.SUNKEN)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        self.create_results_panel(right_panel)
    
    def create_port_scanner_tab(self, parent):
        """Create port scanner tab."""
        main_frame = ttk.Frame(parent)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Left control panel
        control_frame = ttk.LabelFrame(main_frame, text="Port Scanner Controls", padding=10)
        control_frame.pack(side=tk.LEFT, fill=tk.BOTH, padx=(0, 10))
        
        # Host input
        ttk.Label(control_frame, text="Target Host:", style='Normal.TLabel').pack(anchor=tk.W, pady=(10, 5))
        self.port_host_entry = ttk.Entry(control_frame, width=35)
        self.port_host_entry.pack(pady=5, fill=tk.X)
        self.port_host_entry.insert(0, "127.0.0.1")
        
        # Port input
        ttk.Label(control_frame, text="Ports (e.g., 80, 443, 1-1024):", style='Normal.TLabel').pack(anchor=tk.W, pady=(10, 5))
        self.port_input_entry = ttk.Entry(control_frame, width=35)
        self.port_input_entry.pack(pady=5, fill=tk.X)
        self.port_input_entry.insert(0, "21,22,23,25,53,80,110,143,443,3306,5432")
        
        # Quick presets
        preset_frame = ttk.LabelFrame(control_frame, text="Quick Presets", padding=5)
        preset_frame.pack(fill=tk.X, pady=10)
        
        ttk.Button(preset_frame, text="Common (20 ports)", 
                  command=lambda: self.port_input_entry.delete(0, tk.END) or 
                                 self.port_input_entry.insert(0, "21,22,23,25,53,80,110,143,443,3306,5432,8080,8443,5900,3389,445,9200,27017,6379,11211")).pack(fill=tk.X, pady=2)
        
        ttk.Button(preset_frame, text="Web Only (80,443,8080,8443)", 
                  command=lambda: self.port_input_entry.delete(0, tk.END) or 
                                 self.port_input_entry.insert(0, "80,443,8080,8443")).pack(fill=tk.X, pady=2)
        
        ttk.Button(preset_frame, text="SSH/FTP (21,22,23)", 
                  command=lambda: self.port_input_entry.delete(0, tk.END) or 
                                 self.port_input_entry.insert(0, "21,22,23")).pack(fill=tk.X, pady=2)
        
        ttk.Button(preset_frame, text="Databases (3306,5432,27017,6379)", 
                  command=lambda: self.port_input_entry.delete(0, tk.END) or 
                                 self.port_input_entry.insert(0, "3306,5432,27017,6379,11211")).pack(fill=tk.X, pady=2)
        
        ttk.Button(preset_frame, text="Top 1000 (1-1000)", 
                  command=lambda: self.port_input_entry.delete(0, tk.END) or 
                                 self.port_input_entry.insert(0, "1-1000")).pack(fill=tk.X, pady=2)
        
        # Threads
        ttk.Label(control_frame, text="Threads:", style='Normal.TLabel').pack(anchor=tk.W, pady=(10, 5))
        self.port_threads_var = tk.IntVar(value=20)
        threads_spin = ttk.Spinbox(control_frame, from_=1, to=50, textvariable=self.port_threads_var, width=33)
        threads_spin.pack(pady=5, fill=tk.X)
        
        # Timeout
        ttk.Label(control_frame, text="Timeout (seconds):", style='Normal.TLabel').pack(anchor=tk.W, pady=(10, 5))
        self.port_timeout_var = tk.IntVar(value=3)
        timeout_spin = ttk.Spinbox(control_frame, from_=1, to=10, textvariable=self.port_timeout_var, width=33)
        timeout_spin.pack(pady=5, fill=tk.X)
        
        # Scan button
        self.port_scan_btn = ttk.Button(control_frame, text="▶ START PORT SCAN", command=self.start_port_scan)
        self.port_scan_btn.pack(pady=10, fill=tk.X)
        
        # Progress bar
        self.port_progress_var = tk.DoubleVar()
        self.port_progress = ttk.Progressbar(control_frame, variable=self.port_progress_var, 
                                             mode='indeterminate')
        self.port_progress.pack(pady=5, fill=tk.X)
        
        # Status label
        self.port_status_label = ttk.Label(control_frame, text="Ready to scan", 
                                          style='Normal.TLabel', foreground='green')
        self.port_status_label.pack(pady=5)
        
        # Results panel
        results_frame = ttk.LabelFrame(main_frame, text="Port Scan Results", padding=10)
        results_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        # Results text area
        self.port_results_text = tk.Text(results_frame, height=30, width=60, 
                                        font=('Courier', 9), wrap=tk.WORD)
        self.port_results_text.pack(fill=tk.BOTH, expand=True)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(results_frame, orient=tk.VERTICAL, command=self.port_results_text.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.port_results_text.config(yscrollcommand=scrollbar.set)
    
    def create_control_panel(self, parent):
        """Create control panel on the left."""
        # Title
        title = ttk.Label(parent, text="Scanner Controls", style='Title.TLabel')
        title.pack(pady=10, padx=10)
        
        # URL input
        ttk.Label(parent, text="Target URL:", style='Normal.TLabel').pack(anchor=tk.W, 
                                                                           padx=10, pady=(10, 5))
        self.url_entry = ttk.Entry(parent, width=35)
        self.url_entry.pack(padx=10, pady=5, fill=tk.X)
        self.url_entry.insert(0, "testphp.vulnweb.com")
        
        # Scan button
        self.scan_btn = ttk.Button(parent, text="▶ START SCAN", command=self.start_scan)
        self.scan_btn.pack(padx=10, pady=10, fill=tk.X)
        
        # Progress bar
        self.progress_var = tk.DoubleVar()
        self.progress = ttk.Progressbar(parent, variable=self.progress_var, 
                                        mode='indeterminate')
        self.progress.pack(padx=10, pady=5, fill=tk.X)
        
        # Status label
        self.status_label = ttk.Label(parent, text="Ready to scan", 
                                     style='Normal.TLabel', foreground='green')
        self.status_label.pack(padx=10, pady=5)
        
        # Separator
        ttk.Separator(parent, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=10, padx=10)
        
        # Filters
        ttk.Label(parent, text="Filter by Severity:", style='Title.TLabel').pack(anchor=tk.W, 
                                                                                  padx=10, pady=(10, 5))
        
        self.severity_var = tk.StringVar(value="ALL")
        for severity in ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            ttk.Radiobutton(parent, text=severity, variable=self.severity_var, 
                           value=severity, command=self.filter_results).pack(anchor=tk.W, 
                                                                             padx=20, pady=2)
        
        # Statistics
        ttk.Separator(parent, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=10, padx=10)
        ttk.Label(parent, text="Statistics:", style='Title.TLabel').pack(anchor=tk.W, 
                                                                         padx=10, pady=(10, 5))
        
        self.stats_text = tk.Text(parent, height=6, width=35, 
                                 font=('Courier', 9), bg='#f9f9f9')
        self.stats_text.pack(padx=10, pady=5, fill=tk.X)
        
        # Export buttons
        ttk.Separator(parent, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=10, padx=10)
        
        export_frame = ttk.Frame(parent)
        export_frame.pack(padx=10, pady=10, fill=tk.X)
        
        ttk.Button(export_frame, text="Export TXT", command=self.export_txt).pack(side=tk.LEFT, 
                                                                                   padx=2, fill=tk.X, 
                                                                                   expand=True)
        ttk.Button(export_frame, text="Export HTML", command=self.export_html).pack(side=tk.LEFT, 
                                                                                     padx=2, fill=tk.X, 
                                                                                     expand=True)
    
    def create_results_panel(self, parent):
        """Create results display panel on the right."""
        # Title
        title_frame = ttk.Frame(parent)
        title_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Label(title_frame, text="Scan Results", 
                 style='Title.TLabel').pack(side=tk.LEFT)
        
        self.result_count_label = ttk.Label(title_frame, text="(0 issues)", 
                                           style='Normal.TLabel', foreground='gray')
        self.result_count_label.pack(side=tk.RIGHT)
        
        # Create frame for treeview and scrollbars
        tree_frame = ttk.Frame(parent)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Create Treeview
        columns = ("Title", "Severity", "URL", "Parameter")
        self.tree = ttk.Treeview(tree_frame, columns=columns, height=20, show='tree headings')
        
        # Define column headings
        self.tree.heading('#0', text='ID')
        self.tree.heading('Title', text='Vulnerability')
        self.tree.heading('Severity', text='Severity')
        self.tree.heading('URL', text='Affected URL')
        self.tree.heading('Parameter', text='Parameter')
        
        # Define column widths
        self.tree.column('#0', width=30)
        self.tree.column('Title', width=250)
        self.tree.column('Severity', width=80)
        self.tree.column('URL', width=300)
        self.tree.column('Parameter', width=150)
        
        # Bind selection
        self.tree.bind('<<TreeviewSelect>>', self.on_result_select)
        
        # Scrollbars
        vsb = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        
        # Layout using grid within tree_frame (separate container)
        self.tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        
        # Details panel
        details_frame = ttk.LabelFrame(parent, text="Vulnerability Details", padding=10)
        details_frame.pack(fill=tk.BOTH, expand=False, padx=10, pady=10)
        
        self.details_text = tk.Text(details_frame, height=8, width=100, 
                                   font=('Segoe UI', 9), wrap=tk.WORD, bg='#f9f9f9')
        self.details_text.pack(fill=tk.BOTH, expand=True)
        
        # Configure scrollbar for details
        details_scrollbar = ttk.Scrollbar(details_frame, orient=tk.VERTICAL, 
                                         command=self.details_text.yview)
        details_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.details_text.config(yscrollcommand=details_scrollbar.set)
    
    def start_scan(self):
        """Start the vulnerability scan."""
        url = self.url_entry.get().strip()
        
        if not url:
            messagebox.showerror("Error", "Please enter a target URL")
            return
        
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
            self.url_entry.delete(0, tk.END)
            self.url_entry.insert(0, url)
        
        # Ask for confirmation
        if not messagebox.askyesno("Confirmation", 
            f"Do you have permission to scan:\n\n{url}\n\n"
            "You must only scan websites you own or have explicit permission to test.\n"
            "Unauthorized scanning is illegal."):
            return
        
        # Start scan in separate thread
        scan_thread = threading.Thread(target=self.perform_scan, args=(url,))
        scan_thread.daemon = True
        scan_thread.start()
    
    def perform_scan(self, url: str):
        """
        Perform the actual vulnerability scan.
        
        Args:
            url (str): URL to scan
        """
        try:
            self.scanning = True
            self.scan_btn.config(state=tk.DISABLED)
            self.progress.start()
            
            self.update_status("Initializing scan...")
            
            # Crawl the website
            self.update_status("Crawling website...")
            crawler = WebCrawler(max_pages=30)
            discovered_urls, forms, initial_response = crawler.crawl(url)
            
            self.update_status(f"Found {len(discovered_urls)} pages, scanning vulnerabilities...")
            
            # Run vulnerability scanner
            scanner = VulnerabilityScanner()
            vulnerabilities = scanner.scan(url, forms, initial_response)
            
            # Store results
            self.results = vulnerabilities
            self.filtered_results = vulnerabilities
            
            # Update display
            self.display_results()
            
            self.update_status(f"Scan completed! Found {len(vulnerabilities)} vulnerabilities")
        
        except Exception as e:
            self.update_status(f"Error: {str(e)}", error=True)
            messagebox.showerror("Scan Error", f"An error occurred during scanning:\n\n{str(e)}")
        
        finally:
            self.scanning = False
            self.progress.stop()
            self.scan_btn.config(state=tk.NORMAL)
    
    def display_results(self):
        """Display scan results in the tree view."""
        # Clear existing items
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        # Add results
        severity_colors = {
            'CRITICAL': '#d32f2f',
            'HIGH': '#f57c00',
            'MEDIUM': '#fbc02d',
            'LOW': '#689f38'
        }
        
        for idx, vuln in enumerate(self.filtered_results, 1):
            severity = vuln.severity if hasattr(vuln, 'severity') else 'UNKNOWN'
            title = vuln.title if hasattr(vuln, 'title') else 'Unknown'
            url = vuln.url if hasattr(vuln, 'url') else ''
            param = vuln.affected_parameter if hasattr(vuln, 'affected_parameter') else ''
            
            # Truncate long values
            url_display = url[:50] + '...' if len(url) > 50 else url
            title_display = title[:40] + '...' if len(title) > 40 else title
            
            self.tree.insert('', 'end', iid=str(idx), text=str(idx),
                           values=(title_display, severity, url_display, param or ''))
        
        # Update statistics
        self.update_statistics()
        
        # Update result count
        self.result_count_label.config(
            text=f"({len(self.filtered_results)} issues)"
        )
    
    def update_statistics(self):
        """Update statistics display."""
        stats = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0
        }
        
        for vuln in self.results:
            severity = vuln.severity if hasattr(vuln, 'severity') else 'LOW'
            if severity in stats:
                stats[severity] += 1
        
        stats_text = f"""Total Issues: {len(self.results)}

Severity Breakdown:
  CRITICAL: {stats['CRITICAL']}
  HIGH: {stats['HIGH']}
  MEDIUM: {stats['MEDIUM']}
  LOW: {stats['LOW']}"""
        
        self.stats_text.config(state=tk.NORMAL)
        self.stats_text.delete(1.0, tk.END)
        self.stats_text.insert(tk.END, stats_text)
        self.stats_text.config(state=tk.DISABLED)
    
    def filter_results(self):
        """Filter results by severity."""
        severity = self.severity_var.get()
        
        if severity == "ALL":
            self.filtered_results = self.results
        else:
            self.filtered_results = [v for v in self.results 
                                    if hasattr(v, 'severity') and v.severity == severity]
        
        self.display_results()
    
    def on_result_select(self, event):
        """Handle result selection in tree view."""
        selection = self.tree.selection()
        
        if not selection:
            return
        
        item_id = int(selection[0])
        
        if item_id - 1 < len(self.filtered_results):
            vuln = self.filtered_results[item_id - 1]
            self.display_vuln_details(vuln)
    
    def display_vuln_details(self, vuln):
        """Display detailed vulnerability information."""
        details = f"""
VULNERABILITY: {vuln.title if hasattr(vuln, 'title') else 'Unknown'}

SEVERITY: {vuln.severity if hasattr(vuln, 'severity') else 'Unknown'}

AFFECTED URL:
{vuln.url if hasattr(vuln, 'url') else 'Unknown'}

DESCRIPTION:
{vuln.description if hasattr(vuln, 'description') else 'No description'}

RISK:
{vuln.risk if hasattr(vuln, 'risk') else 'No risk information'}

REMEDIATION:
{vuln.remediation if hasattr(vuln, 'remediation') else 'No remediation information'}
"""
        
        self.details_text.config(state=tk.NORMAL)
        self.details_text.delete(1.0, tk.END)
        self.details_text.insert(tk.END, details)
        self.details_text.config(state=tk.DISABLED)
    
    def update_status(self, message: str, error: bool = False):
        """Update status label."""
        color = 'red' if error else 'green'
        self.status_label.config(text=message, foreground=color)
        self.root.update_idletasks()
    
    def export_txt(self):
        """Export results as TXT file."""
        if not self.results:
            messagebox.showwarning("No Results", "No scan results to export")
            return
        
        filepath = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        
        if filepath:
            try:
                reporter = ReportGenerator(self.url_entry.get(), self.results)
                if reporter.export_txt(filepath):
                    messagebox.showinfo("Success", f"Report exported to:\n{filepath}")
                else:
                    messagebox.showerror("Error", "Failed to export report")
            except Exception as e:
                messagebox.showerror("Error", f"Export failed:\n{str(e)}")
    
    def export_html(self):
        """Export results as HTML file."""
        if not self.results:
            messagebox.showwarning("No Results", "No scan results to export")
            return
        
        filepath = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML files", "*.html"), ("All files", "*.*")]
        )
        
        if filepath:
            try:
                reporter = ReportGenerator(self.url_entry.get(), self.results)
                if reporter.export_html(filepath):
                    messagebox.showinfo("Success", f"Report exported to:\n{filepath}")
                else:
                    messagebox.showerror("Error", "Failed to export report")
            except Exception as e:
                messagebox.showerror("Error", f"Export failed:\n{str(e)}")
    
    def show_about(self):
        """Show about dialog."""
        about_text = """OWASP Web Vulnerability Scanner v1.0.0

A Python-based security testing tool for identifying 
common web vulnerabilities aligned with OWASP Top 10.

Features:
• Web crawling and page discovery
• SQL Injection testing
• XSS vulnerability detection
• CSRF token validation
• Security header verification
• Sensitive file exposure checks
• HTML/TXT report export

Author: Rishabh Dev
License: Error 404

DISCLAIMER:
This tool is for authorized security testing only.
Unauthorized scanning is illegal. Always obtain 
explicit permission before testing any website.

Use responsibly and ethically."""
        
        messagebox.showinfo("About OWASP Scanner", about_text)
    
    def start_port_scan(self):
        """Start port scanning."""
        host = self.port_host_entry.get().strip()
        ports_input = self.port_input_entry.get().strip()
        
        if not host:
            messagebox.showerror("Error", "Please enter a target host")
            return
        
        if not ports_input:
            messagebox.showerror("Error", "Please enter ports to scan")
            return
        
        # Ask for confirmation
        if not messagebox.askyesno("Confirmation", 
            f"Do you have permission to scan:\n\n{host}\n\n"
            "Unauthorized scanning is illegal."):
            return
        
        # Start scan in separate thread
        scan_thread = threading.Thread(target=self.perform_port_scan, args=(host, ports_input))
        scan_thread.daemon = True
        scan_thread.start()
    
    def perform_port_scan(self, host: str, ports_input: str):
        """Perform actual port scanning."""
        try:
            from port_scanner import PortScanner
            
            self.port_scan_btn.config(state=tk.DISABLED)
            self.port_progress.start()
            self.update_port_status("Parsing ports...")
            
            # Parse ports
            scanner = PortScanner(
                timeout=self.port_timeout_var.get(),
                threads=self.port_threads_var.get()
            )
            ports = scanner.parse_port_range(ports_input)
            
            if not ports:
                self.update_port_status("Invalid port specification", error=True)
                self.port_scan_btn.config(state=tk.NORMAL)
                self.port_progress.stop()
                return
            
            self.update_port_status(f"Scanning {len(ports)} ports...")
            
            # Scan
            results = scanner.scan(host, ports)
            
            # Display results
            output = f"Port Scan Results for {host}\n"
            output += f"{'='*70}\n"
            output += f"Scanned: {len(ports)} ports\n"
            output += f"Open: {len(results)} ports\n\n"
            
            if results:
                output += f"{'Port':<10}{'Service':<20}{'Banner':<40}\n"
                output += "-" * 70 + "\n"
                
                for result in results:
                    port = result['port']
                    service = result['service']
                    banner = result['banner'][:37] + "..." if len(result['banner']) > 40 else result['banner']
                    output += f"{port:<10}{service:<20}{banner:<40}\n"
            else:
                output += "No open ports found.\n"
            
            self.port_results_text.config(state=tk.NORMAL)
            self.port_results_text.delete(1.0, tk.END)
            self.port_results_text.insert(tk.END, output)
            self.port_results_text.config(state=tk.DISABLED)
            
            self.update_port_status(f"Scan completed! {len(results)} open ports found")
        
        except Exception as e:
            self.update_port_status(f"Error: {str(e)}", error=True)
            messagebox.showerror("Scan Error", f"An error occurred:\n\n{str(e)}")
        
        finally:
            self.port_scan_btn.config(state=tk.NORMAL)
            self.port_progress.stop()
    
    def update_port_status(self, message: str, error: bool = False):
        """Update port scanner status label."""
        color = 'red' if error else 'green'
        self.port_status_label.config(text=message, foreground=color)
        self.root.update_idletasks()


def main():
    """Main application entry point."""
    root = tk.Tk()
    app = OWASP_ScannerGUI(root)
    root.mainloop()


if __name__ == '__main__':
    main()
