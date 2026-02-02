# OWASP A01:2025 - Suite Complète de Tests de Sécurité

## 🎯 Vue d'ensemble

Suite complète de tests pour **OWASP A01:2025 - Broken Access Control** couvrant **tous les CWEs** listés dans votre demande.

## 📁 Structure du Projet

```
A01/
├── setup_a01_test.sh                    # Script interactif principal
├── comprehensive_a01_tester.py           # Testeur complet (tous les CWEs)
├── a01_broken_access_tester.py           # Testeur de base (force browsing + IDOR)
├── modules/                              # Modules de test spécialisés
│   ├── path_traversal_tests.py          # CWE-22, CWE-23, CWE-36
│   ├── link_following_tests.py          # CWE-59, CWE-61, CWE-65
│   ├── sensitive_info_tests.py          # CWE-200, CWE-201, CWE-219, etc.
│   ├── authorization_tests.py          # CWE-284, CWE-285, CWE-862, etc.
│   ├── csrf_ssrf_tests.py              # CWE-352, CWE-918, CWE-601
│   └── file_permissions_tests.py        # CWE-276, CWE-281, CWE-732, etc.
├── README.md                            # Documentation de base
└── README_COMPREHENSIVE.md              # Cette documentation
```

## 🚀 Utilisation Rapide

### 1. Préparation sur Kali Linux

```bash
# Transférer tous les fichiers dans un dossier
chmod +x setup_a01_test.sh

# Lancer le script interactif
./setup_a01_test.sh
```

### 2. Options de Test Disponibles

Le script vous propose 5 options :

1. **Test A01 de base** - Force browsing + IDOR (rapide)
2. **Test A01 complet** - Tous les CWEs (complet)
3. **Test Path Traversal** - Uniquement CWE-22, CWE-23, CWE-36
4. **Test Authorization** - Uniquement CWE-284, CWE-862, CWE-863, etc.
5. **Test Sensitive Info** - Uniquement CWE-200, CWE-201, CWE-219, etc.

## 📋 Liste des CWEs Couverts

### 🔍 Path Traversal & File Access
- **CWE-22** - Improper Limitation of a Pathname to a Restricted Directory
- **CWE-23** - Relative Path Traversal  
- **CWE-36** - Absolute Path Traversal
- **CWE-59** - Improper Link Resolution Before File Access
- **CWE-61** - UNIX Symbolic Link Following
- **CWE-65** - Windows Hard Link
- **CWE-424** - Improper Protection of Alternate Path

### 🔒 Information Exposure
- **CWE-200** - Exposure of Sensitive Information to an Unauthorized Actor
- **CWE-201** - Exposure of Sensitive Information Through Sent Data
- **CWE-219** - Storage of File with Sensitive Data Under Web Root
- **CWE-359** - Exposure of Private Personal Information
- **CWE-540** - Inclusion of Sensitive Information in Source Code
- **CWE-548** - Exposure of Information Through Directory Listing
- **CWE-552** - Files or Directories Accessible to External Parties
- **CWE-922** - Insecure Storage of Sensitive Information

### 🛡️ Authorization & Access Control
- **CWE-284** - Improper Access Control
- **CWE-285** - Improper Authorization
- **CWE-862** - Missing Authorization
- **CWE-863** - Incorrect Authorization
- **CWE-566** - Authorization Bypass Through User-Controlled SQL Primary Key
- **CWE-639** - Authorization Bypass Through User-Controlled Key
- **CWE-732** - Incorrect Permission Assignment for Critical Resource

### 🌐 Web Vulnerabilities
- **CWE-352** - Cross-Site Request Forgery (CSRF)
- **CWE-601** - URL Redirection to Untrusted Site (Open Redirect)
- **CWE-918** - Server-Side Request Forgery (SSRF)
- **CWE-1275** - Sensitive Cookie with Improper SameSite Attribute

### 📁 File Permissions & Ownership
- **CWE-276** - Incorrect Default Permissions
- **CWE-281** - Improper Preservation of Permissions
- **CWE-282** - Improper Ownership Management
- **CWE-283** - Unverified Ownership
- **CWE-377** - Insecure Temporary File
- **CWE-379** - Creation of Temporary File in Directory with Insecure Permissions

### 🔍 Additional Tests
- **CWE-425** - Direct Request (Forced Browsing)
- **CWE-441** - Unintended Proxy or Intermediary (Confused Deputy)

## 📊 Format des Résultats

### Résultats en Temps Réel
- Affichage console pendant l'exécution
- Indicateurs visuels : ❌ (Vulnérable), ✅ (Sécurisé), ℹ️ (Info), ⚠️ (Erreur)

### Fichiers de Sortie
- **TXT** : `a01_results_YYYYMMDD_HHMMSS.txt` - Résultats console
- **JSON** : `a01_comprehensive_results_YYYYMMDD_HHMMSS.json` - Résultats structurés

### Structure JSON
```json
{
  "scan_info": {
    "timestamp": "2026-02-02T01:30:00",
    "target": "http://192.168.100.20:8080",
    "tester": "Comprehensive A01 Tester"
  },
  "findings": [
    {
      "cwe": "CWE-22",
      "endpoint": "/api/files",
      "payload": "../../../etc/passwd",
      "status": "VULNERABLE",
      "evidence": "Path traversal successful"
    }
  ]
}
```

## ⚙️ Configuration

### Fichier de Configuration (`target_config.txt`)
```
BASE_URL=http://192.168.100.20:8080
SENSITIVE_PATHS=(/admin /dashboard /api /user /upload)
IDOR_ENDPOINT=/app/accountInfo?acct=
USER_ID=1001
PRIVILEGED_ID=1
SESSION_COOKIE=sessionid=user123
```

### Variables d'Environnement
- `REQUESTS_TIMEOUT` - Timeout pour les requêtes HTTP (défaut: 5s)
- `MAX_RETRIES` - Nombre de tentatives (défaut: 3)

## 🛠️ Personnalisation

### Ajouter de Nouveaux Tests
1. Créer un nouveau module dans `modules/`
2. Implémenter une classe de test avec des méthodes `test_cwe_xxx()`
3. Importer et appeler dans `comprehensive_a01_tester.py`

### Modifier les Payloads
Chaque module contient des listes de payloads modifiables :
- `path_traversal_tests.py` - Payloads path traversal
- `csrf_ssrf_tests.py` - Payloads CSRF/SSRF
- `authorization_tests.py` - Paramètres d'escalade de privilèges

### Adapter les Indicateurs
Modifiez les listes d'indicateurs dans chaque module pour détecter des réponses spécifiques à votre application.

## 🔧 Dépannage

### Problèmes Communs
1. **ModuleNotFoundError** : Vérifiez que le répertoire `modules/` existe
2. **ImportError** : Installez `pip3 install requests`
3. **Timeout** : Augmentez le timeout dans les modules
4. **Permission denied** : `chmod +x setup_a01_test.sh`

### Logs et Debug
- Les erreurs sont affichées avec `⚠️` dans la console
- Les détails des requêtes peuvent être activés en modifiant les modules

## 📈 Performance

### Temps d'Exécution Estimé
- **Test de base** : 2-5 minutes
- **Test complet** : 15-30 minutes
- **Tests individuels** : 5-10 minutes chacun

### Optimisation
- Tests exécutés en parallèle quand possible
- Timeout configurable pour éviter les blocages
- Cache des réponses pour éviter les doublons

## 🎯 Cas d'Usage

### Pentest Complet
```bash
./setup_a01_test.sh
# Choix 2 - Test complet
```

### Test Spécifique
```bash
./setup_a01_test.sh  
# Choix 3 - Path Traversal uniquement
```

### Intégration CI/CD
```bash
python3 comprehensive_a01_tester.py target_config.txt
# Sortie JSON pour analyse automatisée
```

## 📚 Références

- [OWASP Top 10 2025 - A01 Broken Access Control](https://owasp.org/Top10/A01_2025-Broken_Access_Control/)
- [CWE Mitigation](https://cwe.mitre.org/)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

---

**Auteur** : Ayman Aliati - Lab SSR / Cyber Atlas  
**Version** : 1.0 - Février 2026  
**Licence** : Usage éducatif et recherche en cybersécurité
