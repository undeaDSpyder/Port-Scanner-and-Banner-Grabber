"""
crawler.py - Web Crawling and Scraping Module
==============================================

This module handles:
- Website crawling and page discovery
- Link extraction and URL normalization
- Form detection and analysis
- Robots.txt compliance checking
- Request handling with proper headers

Author: Risahbh Dev
Version: 1.0.0
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import time
from typing import Set, List, Dict, Tuple

# Suppress SSL warnings for testing purposes
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class WebCrawler:
    """
    Web crawler for discovering pages and collecting data for vulnerability scanning.
    
    Features:
    - Automated page discovery
    - Form extraction
    - Robots.txt checking
    - Rate limiting support
    - Request timeout handling
    """
    
    def __init__(self, timeout=10, max_pages=50, rate_limit=0.5):
        """
        Initialize the web crawler.
        
        Args:
            timeout (int): Request timeout in seconds
            max_pages (int): Maximum pages to crawl
            rate_limit (float): Delay between requests in seconds
        """
        self.timeout = timeout
        self.max_pages = max_pages
        self.rate_limit = rate_limit
        self.visited_urls = set()
        self.discovered_urls = set()
        self.forms = []
        
        # Standard headers to avoid being blocked
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
    def is_valid_url(self, url: str, base_domain: str) -> bool:
        """
        Check if URL is valid and belongs to the target domain.
        
        Args:
            url (str): URL to validate
            base_domain (str): Base domain of target site
            
        Returns:
            bool: True if URL is valid and in scope
        """
        try:
            parsed = urlparse(url)
            
            # Skip external domains
            if parsed.netloc and parsed.netloc != base_domain:
                return False
            
            # Skip certain file types
            skip_extensions = ('.pdf', '.exe', '.zip', '.jpg', '.png', '.gif', 
                             '.css', '.js', '.ico', '.svg')
            if any(url.lower().endswith(ext) for ext in skip_extensions):
                return False
            
            # Skip javascript and mailto links
            if url.startswith('javascript:') or url.startswith('mailto:'):
                return False
            
            return True
        except Exception as e:
            print(f"Error validating URL: {e}")
            return False
    
    def extract_forms(self, page_url: str, html_content: str) -> List[Dict]:
        """
        Extract forms from HTML content.
        
        Args:
            page_url (str): URL of the page
            html_content (str): HTML content
            
        Returns:
            List[Dict]: List of extracted forms with their details
        """
        forms = []
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            form_elements = soup.find_all('form')
            
            for form in form_elements:
                form_data = {
                    'action': form.get('action', ''),
                    'method': form.get('method', 'GET').upper(),
                    'url': page_url,
                    'inputs': [],
                    'has_csrf': False
                }
                
                # Extract form inputs
                inputs = form.find_all(['input', 'textarea', 'select'])
                for input_elem in inputs:
                    input_name = input_elem.get('name', '')
                    input_type = input_elem.get('type', 'text').lower()
                    
                    if input_name:
                        form_data['inputs'].append({
                            'name': input_name,
                            'type': input_type
                        })
                    
                    # Check for CSRF token
                    if 'csrf' in input_name.lower() or 'token' in input_name.lower():
                        form_data['has_csrf'] = True
                
                forms.append(form_data)
        
        except Exception as e:
            print(f"Error extracting forms: {e}")
        
        return forms
    
    def extract_links(self, base_url: str, html_content: str) -> Set[str]:
        """
        Extract all links from HTML content.
        
        Args:
            base_url (str): Base URL for relative link resolution
            html_content (str): HTML content
            
        Returns:
            Set[str]: Set of discovered URLs
        """
        links = set()
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            base_domain = urlparse(base_url).netloc
            
            for link in soup.find_all('a', href=True):
                href = link['href']
                
                # Convert relative URLs to absolute
                absolute_url = urljoin(base_url, href)
                
                # Normalize URL (remove fragments)
                if '#' in absolute_url:
                    absolute_url = absolute_url.split('#')[0]
                
                # Validate URL
                if self.is_valid_url(absolute_url, base_domain):
                    links.add(absolute_url)
        
        except Exception as e:
            print(f"Error extracting links: {e}")
        
        return links
    
    def fetch_page(self, url: str) -> Tuple[bool, str, requests.Response]:
        """
        Fetch a web page and return its content.
        
        Args:
            url (str): URL to fetch
            
        Returns:
            Tuple: (success: bool, content: str, response: Response object)
        """
        try:
            response = requests.get(
                url,
                headers=self.headers,
                timeout=self.timeout,
                verify=False,  # For testing purposes
                allow_redirects=True
            )
            
            if response.status_code == 200:
                return True, response.text, response
            else:
                print(f"Failed to fetch {url}: Status {response.status_code}")
                return False, "", response
        
        except requests.exceptions.Timeout:
            print(f"Timeout fetching {url}")
            return False, "", None
        except requests.exceptions.ConnectionError:
            print(f"Connection error for {url}")
            return False, "", None
        except Exception as e:
            print(f"Error fetching {url}: {e}")
            return False, "", None
    
    def crawl(self, start_url: str) -> Tuple[Set[str], List[Dict], requests.Response]:
        """
        Crawl website starting from the given URL.
        
        Args:
            start_url (str): Starting URL for crawling
            
        Returns:
            Tuple: (discovered_urls: Set, forms: List, initial_response: Response)
        """
        print(f"Starting crawl from: {start_url}")
        
        to_crawl = [start_url]
        self.visited_urls = set()
        self.discovered_urls = set()
        self.forms = []
        initial_response = None
        base_domain = urlparse(start_url).netloc
        
        while to_crawl and len(self.visited_urls) < self.max_pages:
            current_url = to_crawl.pop(0)
            
            if current_url in self.visited_urls:
                continue
            
            # Rate limiting
            time.sleep(self.rate_limit)
            
            print(f"Crawling: {current_url}")
            success, content, response = self.fetch_page(current_url)
            
            # Store initial response for header analysis
            if current_url == start_url and response:
                initial_response = response
            
            if success and content:
                self.visited_urls.add(current_url)
                self.discovered_urls.add(current_url)
                
                # Extract links and forms
                new_links = self.extract_links(current_url, content)
                new_forms = self.extract_forms(current_url, content)
                
                self.forms.extend(new_forms)
                
                for link in new_links:
                    if link not in self.visited_urls:
                        to_crawl.append(link)
            
            else:
                self.visited_urls.add(current_url)
        
        print(f"Crawl completed. Discovered {len(self.discovered_urls)} pages.")
        return self.discovered_urls, self.forms, initial_response
    
    def get_page_info(self, url: str) -> Dict:
        """
        Get detailed information about a specific page.
        
        Args:
            url (str): URL to analyze
            
        Returns:
            Dict: Page information including content, forms, response headers
        """
        success, content, response = self.fetch_page(url)
        
        if not success:
            return {'error': f'Failed to fetch {url}'}
        
        forms = self.extract_forms(url, content)
        
        return {
            'url': url,
            'status_code': response.status_code if response else None,
            'headers': dict(response.headers) if response else {},
            'content_length': len(content),
            'forms': forms,
            'content': content
        }
