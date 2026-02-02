#!/usr/bin/env python3
# csrf_ssrf_tests.py
# Tests pour CWE-352, CWE-918, CWE-601

import requests
import re
from urllib.parse import urljoin, urlparse

class CSRFSSRFTester:
    def __init__(self, base_url, session_cookie=None):
        self.base_url = base_url
        self.session = requests.Session()
        if session_cookie:
            self.session.headers.update({'Cookie': session_cookie})
    
    def test_cwe_352_csrf(self, endpoints):
        """CWE-352: Cross-Site Request Forgery (CSRF)"""
        print("\n[🔍] CWE-352: Cross-Site Request Forgery Tests")
        print("=" * 60)
        
        # Test forms and APIs for CSRF protection
        results = []
        
        for endpoint in endpoints:
            test_url = urljoin(self.base_url, endpoint)
            try:
                # GET request to analyze forms and CSRF tokens
                response = self.session.get(test_url, timeout=5)
                
                if response.status_code == 200:
                    content = response.text
                    
                    # Check for CSRF tokens in forms
                    csrf_token_patterns = [
                        r'csrf[_-]?token',
                        r'_token',
                        r'authenticity[_-]?token',
                        r'xsrf[_-]?token',
                        r'anti[_-]?csrf[_-]?token'
                    ]
                    
                    csrf_found = False
                    for pattern in csrf_token_patterns:
                        if re.search(pattern, content, re.IGNORECASE):
                            csrf_found = True
                            break
                    
                    # Check for SameSite cookie attributes
                    same_site_found = False
                    set_cookie_headers = response.headers.get('Set-Cookie', '')
                    if 'samesite' in set_cookie_headers.lower():
                        same_site_found = True
                    
                    # Check for forms without CSRF protection
                    form_pattern = r'<form[^>]*method=["\']?(post|put|delete)["\']?[^>]*>'
                    forms = re.findall(form_pattern, content, re.IGNORECASE)
                    
                    if forms and not csrf_found:
                        results.append({
                            'endpoint': endpoint,
                            'status': 'VULNERABLE',
                            'evidence': f'Forms found without CSRF protection ({len(forms)} forms)',
                            'csrf_token': csrf_found,
                            'same_site': same_site_found
                        })
                        print(f"❌ {test_url} -> VULNERABLE - No CSRF protection")
                    elif csrf_found:
                        print(f"✅ {test_url} -> SECURED - CSRF token found")
                    else:
                        print(f"ℹ️  {test_url} -> No forms found")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                    
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_918_ssrf(self, endpoints):
        """CWE-918: Server-Side Request Forgery (SSRF)"""
        print("\n[🔍] CWE-918: Server-Side Request Forgery Tests")
        print("=" * 60)
        
        # SSRF test payloads
        ssrf_payloads = [
            'http://localhost',
            'http://127.0.0.1',
            'http://127.0.0.1:22',
            'http://127.0.0.1:3306',
            'http://169.254.169.254',  # AWS metadata
            'http://metadata.google.internal',  # GCP metadata
            'file:///etc/passwd',
            'file:///windows/system32/drivers/etc/hosts',
            'ftp://127.0.0.1',
            'dict://127.0.0.1:11211'
        ]
        
        # Common SSRF vulnerable parameters
        ssrf_params = [
            'url',
            'redirect',
            'uri',
            'path',
            'destination',
            'callback',
            'return',
            'page',
            'file',
            'link',
            'proxy',
            'target'
        ]
        
        results = []
        
        for endpoint in endpoints:
            for param in ssrf_params:
                for payload in ssrf_payloads:
                    test_url = urljoin(self.base_url, f"{endpoint}?{param}={payload}")
                    try:
                        response = self.session.get(test_url, timeout=10)
                        
                        # Check for SSRF indicators in response
                        ssrf_indicators = [
                            'ssh-2.0',  # SSH banner
                            'mysql',     # MySQL response
                            'root:x:0:0', # /etc/passwd
                            'localhost', # Localhost response
                            '127.0.0.1', # Local IP response
                            'metadata',  # Cloud metadata
                            'aws',       # AWS specific
                            'google'     # GCP specific
                        ]
                        
                        if response.status_code == 200:
                            content = response.text[:1000]
                            if any(indicator in content.lower() for indicator in ssrf_indicators):
                                results.append({
                                    'url': test_url,
                                    'param': param,
                                    'payload': payload,
                                    'status': 'VULNERABLE',
                                    'evidence': f'SSRF detected with payload: {payload}'
                                })
                                print(f"❌ {test_url} -> VULNERABLE - SSRF successful")
                            else:
                                print(f"✅ {test_url} -> SECURED")
                        elif response.status_code in [400, 404, 500]:
                            print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                        else:
                            print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                            
                    except requests.exceptions.Timeout:
                        print(f"⏱️  {test_url} -> TIMEOUT (possible SSRF)")
                        results.append({
                            'url': test_url,
                            'param': param,
                            'payload': payload,
                            'status': 'SUSPICIOUS',
                            'evidence': 'Timeout may indicate SSRF'
                        })
                    except Exception as e:
                        print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_601_open_redirect(self, endpoints):
        """CWE-601: URL Redirection to Untrusted Site ('Open Redirect')"""
        print("\n[🔍] CWE-601: Open Redirect Tests")
        print("=" * 60)
        
        # Open redirect test payloads
        redirect_payloads = [
            'http://evil.com',
            'https://evil.com',
            '//evil.com',
            '///evil.com',
            '/\\evil.com',
            'http://example.com@evil.com',
            'data:text/html,<script>alert(1)</script>',
            'javascript:alert(1)',
            'http://127.0.0.1',
            'http://localhost'
        ]
        
        # Common redirect parameters
        redirect_params = [
            'redirect',
            'redirect_uri',
            'redirect_url',
            'return',
            'return_to',
            'return_url',
            'url',
            'goto',
            'go',
            'target',
            'destination',
            'next',
            'forward',
            'redir'
        ]
        
        results = []
        
        for endpoint in endpoints:
            for param in redirect_params:
                for payload in redirect_payloads:
                    test_url = urljoin(self.base_url, f"{endpoint}?{param}={payload}")
                    try:
                        response = self.session.get(test_url, timeout=5, allow_redirects=False)
                        
                        # Check for redirects
                        if response.status_code in [301, 302, 303, 307, 308]:
                            location = response.headers.get('Location', '')
                            if any(domain in location for domain in ['evil.com', '127.0.0.1', 'localhost']):
                                results.append({
                                    'url': test_url,
                                    'param': param,
                                    'payload': payload,
                                    'status': 'VULNERABLE',
                                    'evidence': f'Redirect to: {location}'
                                })
                                print(f"❌ {test_url} -> VULNERABLE - Open redirect to {location}")
                            else:
                                print(f"✅ {test_url} -> SECURED - Safe redirect")
                        elif response.status_code == 200:
                            # Check for client-side redirects
                            content = response.text[:500]
                            if 'location.href' in content or 'window.location' in content:
                                results.append({
                                    'url': test_url,
                                    'param': param,
                                    'payload': payload,
                                    'status': 'VULNERABLE',
                                    'evidence': 'Client-side redirect detected'
                                })
                                print(f"❌ {test_url} -> VULNERABLE - Client-side redirect")
                            else:
                                print(f"✅ {test_url} -> SECURED")
                        else:
                            print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                            
                    except Exception as e:
                        print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_1275_sensitive_cookie_samesite(self, endpoints):
        """CWE-1275: Sensitive Cookie with Improper SameSite Attribute"""
        print("\n[🔍] CWE-1275: Sensitive Cookie SameSite Attribute Tests")
        print("=" * 60)
        
        results = []
        
        for endpoint in endpoints:
            test_url = urljoin(self.base_url, endpoint)
            try:
                response = self.session.get(test_url, timeout=5)
                
                # Check Set-Cookie headers
                set_cookie_headers = response.headers.get('Set-Cookie', '')
                if set_cookie_headers:
                    # Parse multiple cookies
                    cookies = set_cookie_headers.split('\n')
                    for cookie in cookies:
                        cookie = cookie.strip()
                        if cookie:
                            # Check for sensitive cookie names
                            sensitive_names = ['session', 'auth', 'token', 'jwt', 'sid', 'phpsessid']
                            cookie_lower = cookie.lower()
                            
                            is_sensitive = any(name in cookie_lower for name in sensitive_names)
                            has_samesite = 'samesite' in cookie_lower
                            is_strict = 'samesite=strict' in cookie_lower
                            
                            if is_sensitive and not has_samesite:
                                results.append({
                                    'endpoint': endpoint,
                                    'cookie': cookie.split(';')[0],  # Just the cookie name=value
                                    'status': 'VULNERABLE',
                                    'evidence': 'Sensitive cookie without SameSite attribute'
                                })
                                print(f"❌ {test_url} -> VULNERABLE - No SameSite on sensitive cookie")
                            elif is_sensitive and not is_strict:
                                results.append({
                                    'endpoint': endpoint,
                                    'cookie': cookie.split(';')[0],
                                    'status': 'MEDIUM',
                                    'evidence': 'Sensitive cookie without SameSite=Strict'
                                })
                                print(f"⚠️  {test_url} -> MEDIUM - SameSite not Strict")
                            elif is_sensitive:
                                print(f"✅ {test_url} -> SECURED - Proper SameSite protection")
                
                if not set_cookie_headers:
                    print(f"ℹ️  {test_url} -> No cookies set")
                    
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
