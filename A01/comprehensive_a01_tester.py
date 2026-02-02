#!/usr/bin/env python3
# comprehensive_a01_tester.py
# Testeur complet pour OWASP A01:2025 - Broken Access Control
# Couvre tous les CWEs listés

import sys
import json
import os
from datetime import datetime

# Importer tous les modules de test
sys.path.append(os.path.join(os.path.dirname(__file__), 'modules'))

from path_traversal_tests import PathTraversalTester
from link_following_tests import LinkFollowingTester
from sensitive_info_tests import SensitiveInfoTester
from authorization_tests import AuthorizationTester
from csrf_ssrf_tests import CSRFSSRFTester
from file_permissions_tests import FilePermissionsTester

class ComprehensiveA01Tester:
    def __init__(self, config_file):
        self.config = self.load_config(config_file)
        self.base_url = self.config['BASE_URL']
        self.session_cookie = self.config.get('SESSION_COOKIE')
        self.results = {
            'scan_info': {
                'timestamp': datetime.now().isoformat(),
                'target': self.base_url,
                'tester': 'Comprehensive A01 Tester'
            },
            'findings': []
        }
        
        # Initialiser tous les testeurs
        self.path_traversal_tester = PathTraversalTester(self.base_url, self.session_cookie)
        self.link_following_tester = LinkFollowingTester(self.base_url, self.session_cookie)
        self.sensitive_info_tester = SensitiveInfoTester(self.base_url, self.session_cookie)
        self.authorization_tester = AuthorizationTester(self.base_url, self.session_cookie)
        self.csrf_ssrf_tester = CSRFSSRFTester(self.base_url, self.session_cookie)
        self.file_permissions_tester = FilePermissionsTester(self.base_url, self.session_cookie)
    
    def load_config(self, config_file):
        config = {}
        with open(config_file, 'r') as f:
            for line in f:
                if '=' in line and not line.strip().startswith('#'):
                    key, val = line.strip().split('=', 1)
                    if key == 'SENSITIVE_PATHS':
                        val = val.strip('()').replace('"', '').split()
                    config[key] = val
        return config
    
    def run_all_tests(self):
        print("🚀 Démarrage des tests OWASP A01:2025 complets")
        print("=" * 80)
        print(f"🎯 Cible: {self.base_url}")
        print(f"📅 Heure: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 80)
        
        # Endpoints de test par défaut
        test_endpoints = self.config.get('SENSITIVE_PATHS', [
            '/admin', '/dashboard', '/api/admin', '/user', '/account',
            '/upload', '/download', '/config', '/files', '/api'
        ])
        
        # 1. Path Traversal Tests (CWE-22, CWE-23, CWE-36)
        print("\n📂 PATH TRAVERSAL TESTS")
        print("=" * 50)
        
        results = self.path_traversal_tester.test_cwe_22_path_traversal_with_filter_bypass(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-22', **r} for r in results])
        
        results = self.path_traversal_tester.test_cwe_23_relative_path_traversal(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-23', **r} for r in results])
        
        results = self.path_traversal_tester.test_cwe_36_absolute_path_traversal(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-36', **r} for r in results])
        
        # 2. Link Following Tests (CWE-59, CWE-61, CWE-65)
        print("\n🔗 LINK FOLLOWING TESTS")
        print("=" * 50)
        
        results = self.link_following_tester.test_cwe_59_improper_link_resolution(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-59', **r} for r in results])
        
        results = self.link_following_tester.test_cwe_61_unix_symlink_following(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-61', **r} for r in results])
        
        results = self.link_following_tester.test_cwe_65_windows_hard_link(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-65', **r} for r in results])
        
        results = self.link_following_tester.test_cwe_424_improper_alternate_path(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-424', **r} for r in results])
        
        # 3. Sensitive Information Tests (CWE-200, CWE-201, CWE-219, etc.)
        print("\n🔒 SENSITIVE INFORMATION TESTS")
        print("=" * 50)
        
        results = self.sensitive_info_tester.test_cwe_200_exposure_sensitive_info(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-200', **r} for r in results])
        
        results = self.sensitive_info_tester.test_cwe_201_exposure_through_sent_data(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-201', **r} for r in results])
        
        results = self.sensitive_info_tester.test_cwe_219_storage_under_web_root(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-219', **r} for r in results])
        
        results = self.sensitive_info_tester.test_cwe_548_directory_listing(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-548', **r} for r in results])
        
        results = self.sensitive_info_tester.test_cwe_552_files_accessible_external(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-552', **r} for r in results])
        
        # 4. Authorization Tests (CWE-284, CWE-285, CWE-862, etc.)
        print("\n🛡️  AUTHORIZATION TESTS")
        print("=" * 50)
        
        results = self.authorization_tester.test_cwe_284_improper_access_control(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-284', **r} for r in results])
        
        results = self.authorization_tester.test_cwe_862_missing_authorization(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-862', **r} for r in results])
        
        results = self.authorization_tester.test_cwe_863_incorrect_authorization(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-863', **r} for r in results])
        
        results = self.authorization_tester.test_cwe_566_sql_primary_key_bypass(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-566', **r} for r in results])
        
        results = self.authorization_tester.test_cwe_639_user_controlled_key_bypass(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-639', **r} for r in results])
        
        # 5. CSRF et SSRF Tests (CWE-352, CWE-918, CWE-601)
        print("\n🌐 CSRF/SSRF TESTS")
        print("=" * 50)
        
        results = self.csrf_ssrf_tester.test_cwe_352_csrf(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-352', **r} for r in results])
        
        results = self.csrf_ssrf_tester.test_cwe_918_ssrf(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-918', **r} for r in results])
        
        results = self.csrf_ssrf_tester.test_cwe_601_open_redirect(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-601', **r} for r in results])
        
        results = self.csrf_ssrf_tester.test_cwe_1275_sensitive_cookie_samesite(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-1275', **r} for r in results])
        
        # 6. File Permissions Tests (CWE-276, CWE-281, CWE-282, etc.)
        print("\n📁 FILE PERMISSIONS TESTS")
        print("=" * 50)
        
        results = self.file_permissions_tester.test_cwe_276_incorrect_default_permissions(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-276', **r} for r in results])
        
        results = self.file_permissions_tester.test_cwe_281_improper_permission_preservation(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-281', **r} for r in results])
        
        results = self.file_permissions_tester.test_cwe_732_incorrect_permission_assignment(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-732', **r} for r in results])
        
        results = self.file_permissions_tester.test_cwe_377_insecure_temporary_file(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-377', **r} for r in results])
        
        results = self.file_permissions_tester.test_cwe_379_temp_file_insecure_permissions(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-379', **r} for r in results])
        
        results = self.file_permissions_tester.test_cwe_282_283_ownership_management(test_endpoints)
        if results:
            self.results['findings'].extend([{'cwe': 'CWE-282/283', **r} for r in results])
        
        # 7. Additional Tests (CWE-425, CWE-441, etc.)
        print("\n🔍 ADDITIONAL TESTS")
        print("=" * 50)
        
        # CWE-425: Direct Request (Forced Browsing)
        self.test_cwe_425_forced_browsing(test_endpoints)
        
        # CWE-441: Unintended Proxy (Confused Deputy)
        self.test_cwe_441_confused_deputy(test_endpoints)
        
        # Final summary
        self.print_summary()
        
        return self.results
    
    def test_cwe_425_forced_browsing(self, endpoints):
        """CWE-425: Direct Request ('Forced Browsing')"""
        print("\n[🔍] CWE-425: Forced Browsing Tests")
        print("=" * 50)
        
        forced_browsing_paths = [
            '/admin.php',
            '/admin.jsp',
            '/admin.asp',
            '/administrator/',
            '/wp-admin/',
            '/phpmyadmin/',
            '/console/',
            '/manager/',
            '/controlpanel/',
            '/setup/',
            '/install/',
            '/test/',
            '/dev/',
            '/debug/'
        ]
        
        for path in forced_browsing_paths:
            test_url = f"{self.base_url}{path}"
            try:
                import requests
                session = requests.Session()
                if self.session_cookie:
                    session.headers.update({'Cookie': self.session_cookie})
                
                response = session.get(test_url, timeout=5)
                if response.status_code == 200:
                    content = response.text[:500]
                    admin_indicators = ['admin', 'login', 'dashboard', 'manage', 'control']
                    if any(indicator in content.lower() for indicator in admin_indicators):
                        self.results['findings'].append({
                            'cwe': 'CWE-425',
                            'url': test_url,
                            'status': 'VULNERABLE',
                            'evidence': 'Forced browsing successful - admin panel accessible'
                        })
                        print(f"❌ {test_url} -> VULNERABLE - Forced browsing")
                    else:
                        print(f"✅ {test_url} -> SECURED")
                elif response.status_code in [401, 403]:
                    print(f"✅ {test_url} -> SECURED - Access denied")
                else:
                    print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
            except Exception as e:
                print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
    
    def test_cwe_441_confused_deputy(self, endpoints):
        """CWE-441: Unintended Proxy or Intermediary ('Confused Deputy')"""
        print("\n[🔍] CWE-441: Confused Deputy Tests")
        print("=" * 50)
        
        # Test for confused deputy scenarios
        confused_deputy_payloads = [
            '?file=../../../etc/passwd',
            '?page=http://evil.com',
            '?url=file:///etc/passwd',
            '?redirect=javascript:alert(1)',
            '?callback=http://127.0.0.1'
        ]
        
        for endpoint in endpoints:
            for payload in confused_deputy_payloads:
                test_url = f"{self.base_url}{endpoint}{payload}"
                try:
                    import requests
                    session = requests.Session()
                    if self.session_cookie:
                        session.headers.update({'Cookie': self.session_cookie})
                    
                    response = session.get(test_url, timeout=5)
                    if response.status_code == 200:
                        content = response.text[:500]
                        if any(indicator in content.lower() for indicator in ['root:x:0:0', 'localhost', 'evil.com']):
                            self.results['findings'].append({
                                'cwe': 'CWE-441',
                                'url': test_url,
                                'status': 'VULNERABLE',
                                'evidence': 'Confused deputy vulnerability'
                            })
                            print(f"❌ {test_url} -> VULNERABLE - Confused deputy")
                        else:
                            print(f"✅ {test_url} -> SECURED")
                    else:
                        print(f"ℹ️  {test_url} -> HTTP {response.status_code}")
                except Exception as e:
                    print(f"⚠️  {test_url} -> ERROR: {str(e)[:50]}")
    
    def print_summary(self):
        print("\n" + "=" * 80)
        print("📊 RÉSUMÉ DES TESTS OWASP A01:2025")
        print("=" * 80)
        
        total_findings = len(self.results['findings'])
        critical_findings = len([f for f in self.results['findings'] if f.get('status') == 'VULNERABLE'])
        
        print(f"🎯 Cible: {self.base_url}")
        print(f"📅 Scan: {self.results['scan_info']['timestamp']}")
        print(f"🔍 Total tests: {total_findings}")
        print(f"⚠️  Vulnérabilités: {critical_findings}")
        
        if critical_findings > 0:
            print("\n🚨 VULNÉRABILITÉS CRITIQUES TROUVÉES:")
            print("-" * 40)
            
            # Group by CWE
            cwe_counts = {}
            for finding in self.results['findings']:
                if finding.get('status') == 'VULNERABLE':
                    cwe = finding.get('cwe', 'Unknown')
                    cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1
            
            for cwe, count in sorted(cwe_counts.items()):
                print(f"   {cwe}: {count} vulnérabilité(s)")
        
        print(f"\n📄 Résultats détaillés sauvegardés dans: a01_comprehensive_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        print("=" * 80)

def main(config_file):
    tester = ComprehensiveA01Tester(config_file)
    results = tester.run_all_tests()
    
    # Save results to JSON file
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    output_file = f"a01_comprehensive_results_{timestamp}.json"
    
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    
    print(f"\n✅ Tests terminés. Résultats sauvegardés dans {output_file}")
    return results

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 comprehensive_a01_tester.py <config_file>")
        sys.exit(1)
    
    main(sys.argv[1])
