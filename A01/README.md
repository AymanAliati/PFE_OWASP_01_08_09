# OWASP A01:2025 - Broken Access Control Testing Scripts

## 📁 Fichiers créés

- `setup_a01_test.sh` - Script interactif pour configurer et lancer les tests
- `a01_broken_access_tester.py` - Script Python qui exécute les tests de sécurité
- `README.md` - Ce fichier d'instructions

## 🚀 Comment utiliser

### 1. Sur Kali Linux

```bash
# Rendre le script exécutable
chmod +x setup_a01_test.sh

# Lancer le test interactif
./setup_a01_test.sh
```

### 2. Suivre les instructions

Le script te demandera :
- **URL de base** de ton application (ex: `http://192.168.100.20:8080`)
- **Endpoints sensibles** à tester (ex: `/admin /dashboard /app/admin_getappInfo`)
- **Endpoint IDOR** avec paramètres (ex: `/app/accountInfo?acct=`)
- **IDs utilisateur** (normal et privilégié)
- **Session cookie** (optionnel)

### 3. Résultats

- Configuration sauvegardée dans `target_config.txt`
- Résultats affichés en direct et sauvegardés dans `a01_results_YYYYMMDD_HHMMSS.txt`

## 🧪 Tests effectués

1. **Force Browsing** - Test d'accès non-autorisé aux endpoints sensibles
2. **IDOR** - Test d'accès direct aux objets (Insecure Direct Object Reference)

## 📋 Exemple d'utilisation

```
🌐 URL de base: http://192.168.100.20:8080
📂 Endpoints: /admin /dashboard /app/admin_getappInfo
🔍 Endpoint IDOR: /app/accountInfo?acct=
🔢 ID normal: 1001
👑 ID privilégié: 1
🍪 Session: sessionid=user123
```

## ⚠️ Prérequis

- Python 3 installé
- Bibliothèque `requests` (installée automatiquement par le script)
- Accès réseau à la cible

## 🔧 Personnalisation

Pour adapter les tests à ton application spécifique, modifie les listes de mots-clés dans `a01_broken_access_tester.py` :
- Mots-clés de contenu sensible : `['admin', 'dashboard', 'welcome']`
- Codes HTTP considérés comme vulnérables : `[200, 302]`
