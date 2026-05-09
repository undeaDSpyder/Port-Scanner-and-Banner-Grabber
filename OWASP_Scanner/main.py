"""
main.py - Application Entry Point
==================================

This is the main entry point for the OWASP Web Vulnerability Scanner.
Run this file to launch the application.

Usage:
    python main.py

Author: Rishabh Dev
Version: 1.0.0
"""

import sys
import os

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gui import main


if __name__ == '__main__':
    """Launch the OWASP Scanner GUI application."""
    main()
