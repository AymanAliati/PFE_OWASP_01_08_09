#!/usr/bin/env python3
# a01_broken_access_tester.py
import sys
import requests
from urllib.parse import urljoin

def load_config(config_file):
    config = {}
    with open(config_file, 'r') as f:
        for line in f:
            if '=' in line and not line.strip().startswith('#'):
                key, val = line.strip().split('=', 1)
                if key == 'SENSITIVE_PATHS':
                    # Extraire liste entre parenthèses
                    val = val.strip('()').replace('"', '').split()
                config[key] = val
    return config

def test_endpoint(url, session_cookie=None):
    headers = {}
    if session_cookie:
        headers['Cookie'] = session_cookie
    try:
        r = requests.get(url, headers=headers, timeout=5)
        return r.status_code, r.text[:500]  # Premiers 500 caractères
    except Exception as e:
        return None, str(e)

def main(config_file):
    config = load_config(config_file)
    base_url = config['BASE_URL']
    sensitive_paths = config['SENSITIVE_PATHS']
    idor_endpoint = config['IDOR_ENDPOINT']
    user_id = config['USER_ID']
    priv_id = config['PRIVILEGED_ID']
    session_cookie = config['SESSION_COOKIE'] or None

    print("🔍 Démarrage des tests A01: Broken Access Control")
    print("="*60)

    # 1. Force Browsing (non-authentifié)
    print("\n[1] Test de Force Browsing (sans authentification)")
    for path in sensitive_paths:
        url = urljoin(base_url.rstrip('/') + '/', path.lstrip('/'))
        code, content = test_endpoint(url)
        print(f" → {url} → HTTP {code}")
        if code in [200, 302] and any(kw in content.lower() for kw in ['admin', 'dashboard', 'welcome']):
            print("   ❗ CONTENU SENSIBLE EXPOSÉ → VULNÉRABLE")
        elif code in [403, 401]:
            print("   ✅ Accès refusé → SÉCURISÉ")
        else:
            print("   ℹ️  Réponse neutre")

    # 2. Test IDOR (accès compte autre utilisateur)
    if idor_endpoint:
        print("\n[2] Test IDOR (Insecure Direct Object Reference)")
        # Accès normal
        normal_url = f"{base_url}{idor_endpoint}{user_id}"
        priv_url = f"{base_url}{idor_endpoint}{priv_id}"
        
        code1, cont1 = test_endpoint(normal_url, session_cookie)
        code2, cont2 = test_endpoint(priv_url, session_cookie)
        
        print(f" → Compte normal ({user_id}) : HTTP {code1}")
        print(f" → Compte privilégié ({priv_id}) : HTTP {code2}")
        
        if code2 == 200 and code1 == 200:
            print("   ❗ ACCÈS AU COMPTE PRIVILÉGIÉ → VULNÉRABLE (IDOR)")
        elif code2 in [403, 401, 404]:
            print("   ✅ Accès bloqué → SÉCURISÉ")
        else:
            print("   ℹ️  Comportement ambigu")

    print("\n✅ Tests terminés.")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 a01_broken_access_tester.py <config_file>")
        sys.exit(1)
    main(sys.argv[1])
