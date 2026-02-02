#!/usr/bin/env python3
# file_permissions_tests.py
# Tests pour CWE-276, CWE-281, CWE-282, CWE-283, CWE-732, CWE-377, CWE-379

import requests
import os
import tempfile
from urllib.parse import urljoin

class FilePermissionsTester:
    def __init__(self, base_url, session_cookie=None):
        self.base_url = base_url
        self.session = requests.Session()
        if session_cookie:
            self.session.headers.update({'Cookie': session_cookie})
    
    def test_cwe_276_incorrect_default_permissions(self, endpoints):
        """CWE-276: Incorrect Default Permissions"""
        print("\n[🔍] CWE-276: Incorrect Default Permissions Tests")
        print("=" * 60)
        
        # Test for files with overly permissive default permissions
        test_files = [
            '/uploads/test.txt',
            '/temp/test.txt',
            '/logs/test.log',
            '/cache/test.tmp',
            '/backup/test.bak',
            '/tmp/test.txt',
            '/var/tmp/test.txt'
        ]
        
        results = []
        
        # Try to create/access test files through the application
        for test_file in test_files:
            test_url = urljoin(self.base_url, test_file)
            
            # Test if we can read the file
            try:
                response = self.session.get(test_url, timeout=5)
                if response.status_code == 200:
                    results.append({
                        'file': test_file,
                        'status': 'VULNERABLE',
                        'evidence': 'File accessible without proper permissions'
                    })
                    print(f"❌ {test_url} -> VULNERABLE - File readable")
                else:
                    print(f"✅ {test_url} -> SECURED - Access denied")
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_281_improper_permission_preservation(self, endpoints):
        """CWE-281: Improper Preservation of Permissions"""
        print("\n[🔍] CWE-281: Improper Permission Preservation Tests")
        print("=" * 60)
        
        # Test file upload functionality for permission preservation
        upload_endpoints = [
            '/upload',
            '/api/upload',
            '/file/upload',
            '/admin/upload',
            '/user/upload'
        ]
        
        results = []
        
        for upload_endpoint in upload_endpoints:
            upload_url = urljoin(self.base_url, upload_endpoint)
            
            # Create a temporary test file
            try:
                with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as temp_file:
                    temp_file.write("Test content for permission check")
                    temp_file_path = temp_file.name
                
                # Try to upload the file
                with open(temp_file_path, 'rb') as f:
                    files = {'file': ('test.txt', f, 'text/plain')}
                    try:
                        response = self.session.post(upload_url, files=files, timeout=5)
                        
                        if response.status_code in [200, 201]:
                            # Check if uploaded file is accessible
                            uploaded_url = urljoin(self.base_url, f"/uploads/test.txt")
                            access_response = self.session.get(uploaded_url, timeout=5)
                            
                            if access_response.status_code == 200:
                                results.append({
                                    'endpoint': upload_endpoint,
                                    'status': 'VULNERABLE',
                                    'evidence': 'Uploaded file accessible without proper permissions'
                                })
                                print(f"❌ {upload_url} -> VULNERABLE - Upload accessible")
                            else:
                                print(f"✅ {upload_url} -> SECURED - Upload protected")
                        else:
                            print(f"ℹ️  {upload_url} -> Upload failed (HTTP {response.status_code})")
                            
                    except Exception as e:
                        print(f"⚠️  {upload_url} -> Upload ERROR: {str(e)[:50]}")
                
                # Clean up
                os.unlink(temp_file_path)
                
            except Exception as e:
                print(f"⚠️  File creation ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_732_incorrect_permission_assignment(self, endpoints):
        """CWE-732: Incorrect Permission Assignment for Critical Resource"""
        print("\n[🔍] CWE-732: Incorrect Permission Assignment Tests")
        print("=" * 60)
        
        # Test access to critical resources
        critical_resources = [
            '/config',
            '/admin/config',
            '/etc',
            '/system',
            '/backup',
            '/database',
            '/logs',
            '/private',
            '/keys',
            '/certificates'
        ]
        
        results = []
        
        for resource in critical_resources:
            test_url = urljoin(self.base_url, resource)
            
            try:
                response = self.session.get(test_url, timeout=5)
                
                if response.status_code == 200:
                    content = response.text[:500]
                    critical_indicators = ['config', 'password', 'key', 'secret', 'database', 'private']
                    if any(indicator in content.lower() for indicator in critical_indicators):
                        results.append({
                            'resource': resource,
                            'status': 'VULNERABLE',
                            'evidence': 'Critical resource accessible without proper permissions'
                        })
                        print(f"❌ {test_url} -> VULNERABLE - Critical resource exposed")
                    else:
                        print(f"✅ {test_url} -> SECURED - No critical content")
                elif response.status_code in [401, 403]:
                    print(f"✅ {test_url} -> SECURED - Access properly denied")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                    
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_377_insecure_temporary_file(self, endpoints):
        """CWE-377: Insecure Temporary File"""
        print("\n[🔍] CWE-377: Insecure Temporary File Tests")
        print("=" * 60)
        
        # Test for temporary file exposure
        temp_patterns = [
            '/tmp/',
            '/temp/',
            '/var/tmp/',
            '/windows/temp/',
            '/app/tmp/',
            '/cache/tmp/',
            '/upload/tmp/'
        ]
        
        # Common temporary file names
        temp_files = [
            'tmp',
            'temp',
            'upload_tmp',
            'cache_tmp',
            'session_tmp',
            'file_tmp',
            'temp_file',
            'tmp_file'
        ]
        
        results = []
        
        for pattern in temp_patterns:
            for temp_file in temp_files:
                test_url = urljoin(self.base_url, f"{pattern}{temp_file}")
                
                try:
                    response = self.session.get(test_url, timeout=5)
                    
                    if response.status_code == 200:
                        content = response.text[:500]
                        # Check for sensitive data in temporary files
                        sensitive_indicators = ['password', 'session', 'token', 'key', 'secret', 'user']
                        if any(indicator in content.lower() for indicator in sensitive_indicators):
                            results.append({
                                'file': f"{pattern}{temp_file}",
                                'status': 'VULNERABLE',
                                'evidence': 'Temporary file contains sensitive data'
                            })
                            print(f"❌ {test_url} -> VULNERABLE - Sensitive temp file")
                        else:
                            print(f"⚠️  {test_url} -> ACCESSIBLE temp file")
                    elif response.status_code in [401, 403]:
                        print(f"✅ {test_url} -> SECURED - Access denied")
                    else:
                        print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                        
                except Exception as e:
                    print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_379_temp_file_insecure_permissions(self, endpoints):
        """CWE-379: Creation of Temporary File in Directory with Insecure Permissions"""
        print("\n[🔍] CWE-379: Temporary File Insecure Permissions Tests")
        print("=" * 60)
        
        # Test directories that might have insecure permissions
        insecure_dirs = [
            '/tmp',
            '/temp',
            '/var/tmp',
            '/windows/temp',
            '/upload',
            '/cache',
            '/logs',
            '/backup'
        ]
        
        results = []
        
        for directory in insecure_dirs:
            # Test directory listing
            test_url = urljoin(self.base_url, f"{directory}/")
            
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
                        'name                    size'
                    ]
                    
                    if any(indicator in content.lower() for indicator in listing_indicators):
                        results.append({
                            'directory': directory,
                            'status': 'VULNERABLE',
                            'evidence': 'Directory with listing enabled (insecure permissions)'
                        })
                        print(f"❌ {test_url} -> VULNERABLE - Directory listing enabled")
                    else:
                        print(f"✅ {test_url} -> SECURED - No directory listing")
                elif response.status_code in [401, 403]:
                    print(f"✅ {test_url} -> SECURED - Access denied")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                    
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
    
    def test_cwe_282_283_ownership_management(self, endpoints):
        """CWE-282, CWE-283: Improper Ownership Management and Unverified Ownership"""
        print("\n[🔍] CWE-282/283: Ownership Management Tests")
        print("=" * 60)
        
        # Test for ownership-related vulnerabilities
        ownership_tests = [
            '/user/files',
            '/api/files',
            '/download',
            '/api/download',
            '/files',
            '/documents'
        ]
        
        results = []
        
        for test_endpoint in ownership_tests:
            # Test with different user IDs/parameters
            test_params = [
                '?user_id=1',
                '?user_id=admin',
                '?user_id=root',
                '?owner=1',
                '?owner=admin',
                '?user=root',
                '?uid=0',
                '?uid=1'
            ]
            
            for param in test_params:
                test_url = urljoin(self.base_url, f"{test_endpoint}{param}")
                
                try:
                    response = self.session.get(test_url, timeout=5)
                    
                    if response.status_code == 200:
                        content = response.text[:500]
                        # Check for file listings or content
                        file_indicators = ['.txt', '.pdf', '.doc', '.jpg', '.png', 'file:', 'document']
                        if any(indicator in content.lower() for indicator in file_indicators):
                            results.append({
                                'url': test_url,
                                'status': 'VULNERABLE',
                                'evidence': 'Ownership bypass - unauthorized file access'
                            })
                            print(f"❌ {test_url} -> VULNERABLE - Ownership bypass")
                        else:
                            print(f"✅ {test_url} -> SECURED")
                    elif response.status_code in [401, 403, 404]:
                        print(f"✅ {test_url} -> SECURED - Access denied")
                    else:
                        print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                        
                except Exception as e:
                    print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
        
        return results
