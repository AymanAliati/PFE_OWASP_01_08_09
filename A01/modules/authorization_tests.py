#!/usr/bin/env python3
# authorization_tests.py
# Tests pour CWE-284, CWE-285, CWE-862, CWE-863, CWE-566, CWE-639

import requests
import json
from urllib.parse import urljoin

class AuthorizationTester:
    def __init__(self, base_url, session_cookie=None):
        self.base_url = base_url
        self.session = requests.Session()
        if session_cookie:
            self.session.headers.update({'Cookie': session_cookie})
    
    def test_cwe_284_improper_access_control(self, endpoints):
        """CWE-284: Improper Access Control"""
        print("\n[🔍] CWE-284: Improper Access Control Tests")
        print("=" * 60)
        
        # Test unauthorized access to admin/privileged endpoints
        admin_endpoints = [
            '/admin',
            '/admin/dashboard',
            '/admin/users',
            '/admin/settings',
            '/admin/logs',
            '/administrator',
            '/wp-admin',
            '/manager',
            '/console',
            '/controlpanel'
        ]
        
        results = []
        for endpoint in admin_endpoints:
            test_url = urljoin(self.base_url, endpoint)
            try:
                # Test without authentication
                response = self.session.get(test_url, timeout=5)
                
                if response.status_code == 200:
                    content = response.text[:500]
                    # Check if we actually got admin content
                    admin_indicators = ['admin', 'dashboard', 'manage', 'settings', 'control panel']
                    if any(indicator in content.lower() for indicator in admin_indicators):
                        results.append({
                            'endpoint': endpoint,
                            'status': 'VULNERABLE',
                            'evidence': 'Admin panel accessible without authentication'
                        })
                        print(f"❌ {test_url} -> VULNERABLE - Admin access without auth")
                    else:
                        print(f"✅ {test_url} -> SECURED - No admin content")
                elif response.status_code in [401, 403]:
                    print(f"✅ {test_url} -> SECURED - Access denied ({response.status_code})")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                    
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_862_missing_authorization(self, endpoints):
        """CWE-862: Missing Authorization"""
        print("\n[🔍] CWE-862: Missing Authorization Tests")
        print("=" * 60)
        
        # Test access to user-specific resources without proper authorization
        user_resources = [
            '/user/profile',
            '/account/settings',
            '/profile/edit',
            '/dashboard',
            '/my-account',
            '/user/data',
            '/api/user/info',
            '/api/account/details'
        ]
        
        results = []
        for resource in user_resources:
            test_url = urljoin(self.base_url, resource)
            try:
                # Test without any session
                unauth_session = requests.Session()
                response = unauth_session.get(test_url, timeout=5)
                
                if response.status_code == 200:
                    content = response.text[:500]
                    user_indicators = ['profile', 'account', 'dashboard', 'settings', 'welcome']
                    if any(indicator in content.lower() for indicator in user_indicators):
                        results.append({
                            'resource': resource,
                            'status': 'VULNERABLE',
                            'evidence': 'User resource accessible without authorization'
                        })
                        print(f"❌ {test_url} -> VULNERABLE - No authorization required")
                    else:
                        print(f"✅ {test_url} -> SECURED - Protected content")
                elif response.status_code in [401, 403, 302]:
                    print(f"✅ {test_url} -> SECURED - Authorization required")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                    
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_863_incorrect_authorization(self, endpoints):
        """CWE-863: Incorrect Authorization"""
        print("\n[🔍] CWE-863: Incorrect Authorization Tests")
        print("=" * 60)
        
        # Test privilege escalation - accessing admin resources with regular user session
        admin_resources = [
            '/admin/users',
            '/admin/delete',
            '/admin/config',
            '/api/admin/users',
            '/api/roles',
            '/system/settings'
        ]
        
        results = []
        for resource in admin_resources:
            test_url = urljoin(self.base_url, resource)
            try:
                # Test with regular user session (if provided)
                response = self.session.get(test_url, timeout=5)
                
                if response.status_code == 200:
                    content = response.text[:500]
                    admin_indicators = ['admin', 'manage', 'delete', 'config', 'settings']
                    if any(indicator in content.lower() for indicator in admin_indicators):
                        results.append({
                            'resource': resource,
                            'status': 'VULNERABLE',
                            'evidence': 'Regular user can access admin functions'
                        })
                        print(f"❌ {test_url} -> VULNERABLE - Privilege escalation possible")
                    else:
                        print(f"✅ {test_url} -> SECURED - Admin content protected")
                elif response.status_code in [401, 403]:
                    print(f"✅ {test_url} -> SECURED - Access properly denied")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                    
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_566_sql_primary_key_bypass(self, endpoints):
        """CWE-566: Authorization Bypass Through User-Controlled SQL Primary Key"""
        print("\n[🔍] CWE-566: SQL Primary Key Authorization Bypass Tests")
        print("=" * 60)
        
        # Test IDOR vulnerabilities with predictable IDs
        test_ids = [1, 2, 999, 1000, 1001, 9999]
        idor_patterns = [
            '/user?id=',
            '/account?id=',
            '/profile?id=',
            '/api/user/',
            '/api/account/',
            '/download?file_id=',
            '/order?id=',
            '/invoice?id='
        ]
        
        results = []
        for pattern in idor_patterns:
            for test_id in test_ids:
                if pattern.endswith('/'):
                    test_url = urljoin(self.base_url, f"{pattern}{test_id}")
                else:
                    test_url = urljoin(self.base_url, f"{pattern}{test_id}")
                
                try:
                    response = self.session.get(test_url, timeout=5)
                    
                    if response.status_code == 200:
                        content = response.text[:500]
                        # Check if we got actual user/order data
                        data_indicators = ['email', 'name', 'address', 'phone', 'order', 'invoice', 'profile']
                        if any(indicator in content.lower() for indicator in data_indicators):
                            results.append({
                                'url': test_url,
                                'id': test_id,
                                'status': 'VULNERABLE',
                                'evidence': f'IDOR - Access to resource ID {test_id}'
                            })
                            print(f"❌ {test_url} -> VULNERABLE - IDOR detected")
                        else:
                            print(f"✅ {test_url} -> SECURED")
                    elif response.status_code in [401, 403, 404]:
                        print(f"✅ {test_url} -> SECURED - Access denied")
                    else:
                        print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                        
                except Exception as e:
                    print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_639_user_controlled_key_bypass(self, endpoints):
        """CWE-639: Authorization Bypass Through User-Controlled Key"""
        print("\n[🔍] CWE-639: User-Controlled Key Authorization Bypass Tests")
        print("=" * 60)
        
        # Test with parameter manipulation for authorization bypass
        param_tests = [
            {'param': 'user_id', 'values': [1, 'admin', 'root', '0']},
            {'param': 'role', 'values': ['admin', 'administrator', 'root', 'superuser']},
            {'param': 'permission', 'values': ['admin', 'all', 'full', 'super']},
            {'param': 'access_level', 'values': ['admin', 'root', 'super', 'full']},
            {'param': 'group', 'values': ['admin', 'administrators', 'root', 'wheel']}
        ]
        
        results = []
        for endpoint in endpoints:
            for param_test in param_tests:
                for value in param_test['values']:
                    test_url = urljoin(self.base_url, f"{endpoint}?{param_test['param']}={value}")
                    try:
                        response = self.session.get(test_url, timeout=5)
                        
                        if response.status_code == 200:
                            content = response.text[:500]
                            # Check for admin access indicators
                            admin_indicators = ['admin', 'manage', 'delete', 'config', 'settings', 'control']
                            if any(indicator in content.lower() for indicator in admin_indicators):
                                results.append({
                                    'url': test_url,
                                    'param': param_test['param'],
                                    'value': value,
                                    'status': 'VULNERABLE',
                                    'evidence': 'Parameter-based privilege escalation'
                                })
                                print(f"❌ {test_url} -> VULNERABLE - Param bypass")
                            else:
                                print(f"✅ {test_url} -> SECURED")
                        elif response.status_code in [401, 403]:
                            print(f"✅ {test_url} -> SECURED - Access denied")
                        else:
                            print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                            
                    except Exception as e:
                        print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
