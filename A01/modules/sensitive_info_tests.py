#!/usr/bin/env python3
# sensitive_info_tests.py
# Tests pour CWE-200, CWE-201, CWE-219, CWE-359, CWE-540, CWE-548, CWE-552, CWE-922

import requests
import re
from urllib.parse import urljoin

class SensitiveInfoTester:
    def __init__(self, base_url, session_cookie=None):
        self.base_url = base_url
        self.session = requests.Session()
        if session_cookie:
            self.session.headers.update({'Cookie': session_cookie})
    
    def test_cwe_200_exposure_sensitive_info(self, endpoints):
        """CWE-200: Exposure of Sensitive Information to an Unauthorized Actor"""
        print("\n[🔍] CWE-200: Sensitive Information Exposure Tests")
        print("=" * 60)
        
        sensitive_patterns = {
            'emails': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'phone_numbers': r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',
            'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
            'credit_cards': r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b',
            'api_keys': r'(api[_-]?key|apikey)\s*[:=]\s*["\']?[A-Za-z0-9_-]{16,}["\']?',
            'passwords': r'(password|pwd|pass)\s*[:=]\s*["\']?[^\s"\']{6,}["\']?',
            'tokens': r'(token|jwt|bearer)\s*[:=]\s*["\']?[A-Za-z0-9._-]{20,}["\']?'
        }
        
        results = []
        for endpoint in endpoints:
            test_url = urljoin(self.base_url, endpoint)
            try:
                response = self.session.get(test_url, timeout=5)
                if response.status_code == 200:
                    content = response.text
                    findings = []
                    
                    for pattern_name, pattern in sensitive_patterns.items():
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        if matches:
                            findings.append({
                                'type': pattern_name,
                                'matches': len(matches),
                                'sample': matches[0] if matches else None
                            })
                    
                    if findings:
                        results.append({
                            'endpoint': endpoint,
                            'status': 'VULNERABLE',
                            'findings': findings
                        })
                        print(f"❌ {test_url} -> VULNERABLE - Sensitive data found")
                        for finding in findings:
                            print(f"   📄 {finding['type']}: {finding['matches']} occurrences")
                    else:
                        print(f"✅ {test_url} -> SECURED")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_201_exposure_through_sent_data(self, endpoints):
        """CWE-201: Exposure of Sensitive Information Through Sent Data"""
        print("\n[🔍] CWE-201: Information Exposure Through Sent Data Tests")
        print("=" * 60)
        
        # Test for information leakage in HTTP headers, cookies, and responses
        results = []
        for endpoint in endpoints:
            test_url = urljoin(self.base_url, endpoint)
            try:
                response = self.session.get(test_url, timeout=5)
                
                # Check headers for sensitive information
                sensitive_headers = []
                for header, value in response.headers.items():
                    if any(keyword in header.lower() for keyword in ['server', 'x-powered-by', 'x-aspnet-version']):
                        sensitive_headers.append(f"{header}: {value}")
                
                # Check for stack traces or error details
                content = response.text
                error_patterns = [
                    r'stack trace',
                    r'exception',
                    r'error in line',
                    r'fatal error',
                    r'warning:.*\.[a-z]+:\d+',
                    r'debug mode',
                    r'internal server error'
                ]
                
                error_findings = []
                for pattern in error_patterns:
                    matches = re.findall(pattern, content, re.IGNORECASE)
                    if matches:
                        error_findings.extend(matches)
                
                if sensitive_headers or error_findings:
                    results.append({
                        'endpoint': endpoint,
                        'status': 'VULNERABLE',
                        'sensitive_headers': sensitive_headers,
                        'error_findings': error_findings
                    })
                    print(f"❌ {test_url} -> VULNERABLE - Information leakage")
                    if sensitive_headers:
                        print(f"   🔓 Headers: {len(sensitive_headers)} sensitive headers")
                    if error_findings:
                        print(f"   🐛 Errors: {len(error_findings)} error details exposed")
                else:
                    print(f"✅ {test_url} -> SECURED")
                    
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_219_storage_under_web_root(self, endpoints):
        """CWE-219: Storage of File with Sensitive Data Under Web Root"""
        print("\n[🔍] CWE-219: Sensitive Data Under Web Root Tests")
        print("=" * 60)
        
        sensitive_files = [
            '/config/database.php',
            '/config/config.ini',
            '/.env',
            '/.htaccess',
            '/web.config',
            '/backup.sql',
            '/dump.sql',
            '/database.sql',
            '/config.json',
            '/secrets.txt',
            '/private.key',
            '/id_rsa',
            '/wp-config.php',
            '/configuration.php'
        ]
        
        results = []
        for sensitive_file in sensitive_files:
            test_url = urljoin(self.base_url, sensitive_file)
            try:
                response = self.session.get(test_url, timeout=5)
                if response.status_code == 200:
                    content = response.text[:500]
                    if any(indicator in content.lower() for indicator in ['password', 'database', 'secret', 'key', 'mysql', 'postgres']):
                        results.append({
                            'file': sensitive_file,
                            'status': 'VULNERABLE',
                            'evidence': 'Sensitive configuration file exposed'
                        })
                        print(f"❌ {test_url} -> VULNERABLE - Sensitive file accessible")
                    else:
                        print(f"✅ {test_url} -> SECURED")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_548_directory_listing(self, endpoints):
        """CWE-548: Exposure of Information Through Directory Listing"""
        print("\n[🔍] CWE-548: Directory Listing Exposure Tests")
        print("=" * 60)
        
        # Common directories that might have directory listing enabled
        test_dirs = [
            '/uploads/',
            '/images/',
            '/files/',
            '/backup/',
            '/logs/',
            '/temp/',
            '/cache/',
            '/admin/',
            '/config/',
            '/includes/',
            '/css/',
            '/js/'
        ]
        
        results = []
        for test_dir in test_dirs:
            test_url = urljoin(self.base_url, test_dir)
            try:
                response = self.session.get(test_url, timeout=5)
                if response.status_code == 200:
                    content = response.text
                    # Check for directory listing indicators
                    listing_indicators = [
                        'parent directory',
                        'directory listing',
                        'index of /',
                        '<pre>',
                        '[directory]',
                        'name                    size       modified'
                    ]
                    
                    if any(indicator in content.lower() for indicator in listing_indicators):
                        results.append({
                            'directory': test_dir,
                            'status': 'VULNERABLE',
                            'evidence': 'Directory listing enabled'
                        })
                        print(f"❌ {test_url} -> VULNERABLE - Directory listing enabled")
                    else:
                        print(f"✅ {test_url} -> SECURED")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_552_files_accessible_external(self, endpoints):
        """CWE-552: Files or Directories Accessible to External Parties"""
        print("\n[🔍] CWE-552: Files Accessible to External Parties Tests")
        print("=" * 60)
        
        # Test for common sensitive files and directories
        sensitive_paths = [
            '/etc/passwd',
            '/etc/shadow',
            '/etc/hosts',
            '/proc/version',
            '/proc/self/environ',
            '/windows/system32/drivers/etc/hosts',
            '/boot.ini',
            '/windows/win.ini',
            '/apache/logs/access.log',
            '/nginx/logs/access.log',
            '/var/log/auth.log',
            '/var/log/messages'
        ]
        
        results = []
        for path in sensitive_paths:
            test_url = urljoin(self.base_url, path)
            try:
                response = self.session.get(test_url, timeout=5)
                if response.status_code == 200:
                    content = response.text[:500]
                    if any(indicator in content.lower() for indicator in ['root:x:0:0', 'localhost', '# windows', 'log']):
                        results.append({
                            'path': path,
                            'status': 'VULNERABLE',
                            'evidence': 'Sensitive system file accessible'
                        })
                        print(f"❌ {test_url} -> VULNERABLE - System file accessible")
                    else:
                        print(f"✅ {test_url} -> SECURED")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
