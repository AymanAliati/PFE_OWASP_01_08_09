#!/bin/bash

# setup_a01_test.sh
# Script interactif pour configurer et lancer les tests OWASP A01:2025
# Auteur : Ayman Aliati – Lab SSR / Cyber Atlas
# Date : Février 2026

# Affichage du logo ASCII art
clear
echo -e "\033[1;36m"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║                                                              ║"
echo "║  ███████╗ █████╗ ██╗  ██╗████████╗ ██████╗ ██████╗ ██╗     ║"
echo "║  ██╔════╝██╔══██╗██║ ██╔╝╚══██╔══╝██╔════╝██╔═══██╗██║     ║"
echo "║  █████╗  ███████║█████╔╝    ██║   ██║     ██║   ██║██║     ║"
echo "║  ██╔══╝  ██╔══██║██╔═██╗    ██║   ██║     ██║   ██║██║     ║"
echo "║  ██║     ██║  ██║██║  ██╗   ██║   ╚██████╗╚██████╔╝███████╗║"
echo "║  ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═════╝ ╚══════╝║"
echo "║                                                              ║"
echo "║    ███████╗ █████╗ ██████╗ ███╗   ███╗██╗███╗   ██╗ █████╗ ██╗     ║"
echo "║    ██╔════╝██╔══██╗██╔══██╗████╗ ████║██║████╗  ██║██╔══██╗██║     ║"
echo "║    █████╗  ███████║██████╔╝██╔████╔██║██║██╔██╗ ██║███████║██║     ║"
echo "║    ██╔══╝  ██╔══██║██╔══██╗██║╚██╔╝██║██║██║╚██╗██║██╔══██║██║     ║"
echo "║    ██║     ██║  ██║██║  ██║██║ ╚═╝ ██║██║██║ ╚████║██║  ██║███████╗║"
echo "║    ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝║"
echo "║                                                              ║"
echo "║                    🛡️  AYMAN ALIATI  🛡️                     ║"
echo "║                Lab SSR / Cyber Atlas - 2026                ║"
echo "║                                                              ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "\033[0m"
echo ""
echo -e "\033[1;33m🔧 OWASP A01:2025 - Broken Access Control Testing Suite\033[0m"
echo -e "\033[1;32m📅 Version 1.0 - Février 2026\033[0m"
echo ""
echo -e "\033[1;35m┌─────────────────────────────────────────────────────────────┐\033[0m"
echo -e "\033[1;35m│  🎯 Test complet des vulnérabilités d'accès non autorisé   │\033[0m"
echo -e "\033[1;35m│  🔍 42 CWEs couverts - Path Traversal, IDOR, CSRF, SSRF   │\033[0m"
echo -e "\033[1;35m│  🛡️  Tests d'autorisation, permissions, fuites d'info    │\033[0m"
echo -e "\033[1;35m└─────────────────────────────────────────────────────────────┘\033[0m"
echo ""

# 1. Demander l'URL de base de l'application
read -p "🌐 URL de base de ton application (ex: http://192.168.100.20 ou http://192.168.100.20:8080) : " BASE_URL

# Vérifier que l'URL commence par http:// ou https://
if [[ ! "$BASE_URL" =~ ^http ]]; then
    echo "⚠️  L'URL doit commencer par http:// ou https://"
    exit 1
fi

# 2. Endpoints sensibles à tester (force browsing)
echo ""
echo "📂 Endpoints sensibles à tester (séparés par des espaces, ex: /admin /dashboard /app/admin_getappInfo)"
echo "   💡 Exemples courants:"
echo "      WordPress: /wp-admin /wp-content /wp-includes"
echo "      API: /api /admin /users /config"
echo "      E-commerce: /admin /orders /customers /reports"
echo "      PHP: /admin.php /backup.php /upload.php"
read -p "➡️  Liste des chemins : " -a SENSITIVE_PATHS

# 3. Endpoint avec paramètre IDOR (ex: /app/accountInfo?acct=)
echo ""
echo "🔍 Endpoint avec paramètre utilisateur (IDOR)"
echo "   💡 Exemples:"
echo "      WordPress: /wp-admin/user-edit.php?user_id="
echo "      API: /api/users/ ou /user/profile?id="
echo "      E-commerce: /orders/ ou /account?id="
read -p "➡️  Endpoint avec paramètre (ex: /app/accountInfo?acct=) : " IDOR_ENDPOINT
read -p "🔢 ID utilisateur normal (ex: 1001) : " USER_ID
read -p "👑 ID utilisateur privilégié (ex: 1) : " PRIVILEGED_ID

# 4. Simuler une session ? (optionnel)
echo ""
echo "🍪 Session utilisateur (optionnel)"
echo "   💡 Exemples de cookies:"
echo "      PHP: PHPSESSID=abc123def456"
echo "      Java: JSESSIONID=1A2B3C4D5E6F7G8H"
echo "      WordPress: wordpress_logged_in_12345=admin|1643760000|hash"
echo "      API: Authorization=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
read -p "🍪 Veux-tu simuler une session utilisateur standard ? (o/n) : " USE_SESSION
if [[ "$USE_SESSION" == "o" || "$USE_SESSION" == "O" ]]; then
    read -p "📋 Cookie de session (ex: sessionid=user123) : " SESSION_COOKIE
else
    SESSION_COOKIE=""
fi

# 5. Sauvegarder la configuration
CONFIG_FILE="target_config.txt"
{
    echo "BASE_URL=$BASE_URL"
    echo "SENSITIVE_PATHS=(${SENSITIVE_PATHS[@]})"
    echo "IDOR_ENDPOINT=$IDOR_ENDPOINT"
    echo "USER_ID=$USER_ID"
    echo "PRIVILEGED_ID=$PRIVILEGED_ID"
    echo "SESSION_COOKIE=$SESSION_COOKIE"
} > "$CONFIG_FILE"

echo ""
echo "✅ Configuration sauvegardée dans $CONFIG_FILE"
echo ""
echo "📋 RÉCAPITULATIF DE LA CONFIGURATION:"
echo "   🌐 URL cible: $BASE_URL"
echo "   📂 Endpoints: ${SENSITIVE_PATHS[*]}"
echo "   🔍 IDOR: $IDOR_ENDPOINT"
echo "   👥 IDs: $USER_ID (normal) → $PRIVILEGED_ID (admin)"
if [[ -n "$SESSION_COOKIE" ]]; then
    echo "   🍪 Session: $SESSION_COOKIE"
else
    echo "   🍪 Session: Aucune (test non-authentifié)"
fi

# 6. Vérifier si le script Python existe
if [ ! -f "comprehensive_a01_tester.py" ]; then
    echo "❌ Le script comprehensive_a01_tester.py est manquant."
    echo "👉 Génère-le d'abord avec un prompt IA ou crée-le manuellement."
    exit 1
fi

# 7. Vérifier les modules
if [ ! -d "modules" ]; then
    echo "❌ Le répertoire 'modules' est manquant."
    echo "👉 Crée les modules de test avant de lancer le scan."
    exit 1
fi

# 8. Installer requests si nécessaire
echo ""
echo "📦 Vérification de la dépendance 'requests'..."
if ! python3 -c "import requests" &> /dev/null; then
    echo "📥 Installation de requests..."
    sudo apt update && sudo apt install -y python3-pip
    pip3 install requests
fi

# 9. Choisir le type de test
echo ""
echo "🧪 Choisis le type de test à exécuter:"
echo "1) Test A01 de base (force browsing + IDOR) - RAPIDE"
echo "2) Test A01 complet (tous les CWEs) - COMPLET"
echo "3) Test Path Traversal uniquement (CWE-22,23,36)"
echo "4) Test Authorization uniquement (CWE-284,862,863,etc.)"
echo "5) Test Sensitive Info uniquement (CWE-200,201,219,etc.)"
echo ""
echo "💡 Recommandation pour sites web: Commence par l'option 1"
read -p "➡️  Ton choix (1-5): " TEST_CHOICE

# 10. Exécuter le testeur Python approprié
echo ""
echo "🚀 Lancement des tests..."
OUTPUT_FILE="a01_results_$(date +%Y%m%d_%H%M%S).txt"

case $TEST_CHOICE in
    1)
        if [ -f "a01_broken_access_tester.py" ]; then
            python3 a01_broken_access_tester.py "$CONFIG_FILE" | tee "$OUTPUT_FILE"
        else
            echo "❌ a01_broken_access_tester.py non trouvé"
            exit 1
        fi
        ;;
    2)
        python3 comprehensive_a01_tester.py "$CONFIG_FILE" | tee "$OUTPUT_FILE"
        ;;
    3)
        echo "🔍 Test Path Traversal (CWE-22, CWE-23, CWE-36)"
        python3 -c "
import sys
sys.path.append('modules')
from path_traversal_tests import PathTraversalTester
import json

with open('$CONFIG_FILE', 'r') as f:
    config = {}
    for line in f:
        if '=' in line and not line.strip().startswith('#'):
            key, val = line.strip().split('=', 1)
            if key == 'SENSITIVE_PATHS':
                val = val.strip('()').replace('\"', '').split()
            config[key] = val

tester = PathTraversalTester(config['BASE_URL'], config.get('SESSION_COOKIE'))
endpoints = config.get('SENSITIVE_PATHS', ['/admin', '/api', '/files'])
results = []
results.extend(tester.test_cwe_23_relative_path_traversal(endpoints))
results.extend(tester.test_cwe_36_absolute_path_traversal(endpoints))
results.extend(tester.test_cwe_22_path_traversal_with_filter_bypass(endpoints))
print(json.dumps(results, indent=2))
" | tee "$OUTPUT_FILE"
        ;;
    4)
        echo "🛡️ Test Authorization (CWE-284, CWE-862, CWE-863, etc.)"
        python3 -c "
import sys
sys.path.append('modules')
from authorization_tests import AuthorizationTester
import json

with open('$CONFIG_FILE', 'r') as f:
    config = {}
    for line in f:
        if '=' in line and not line.strip().startswith('#'):
            key, val = line.strip().split('=', 1)
            if key == 'SENSITIVE_PATHS':
                val = val.strip('()').replace('\"', '').split()
            config[key] = val

tester = AuthorizationTester(config['BASE_URL'], config.get('SESSION_COOKIE'))
endpoints = config.get('SENSITIVE_PATHS', ['/admin', '/api', '/user'])
results = []
results.extend(tester.test_cwe_284_improper_access_control(endpoints))
results.extend(tester.test_cwe_862_missing_authorization(endpoints))
results.extend(tester.test_cwe_863_incorrect_authorization(endpoints))
results.extend(tester.test_cwe_566_sql_primary_key_bypass(endpoints))
results.extend(tester.test_cwe_639_user_controlled_key_bypass(endpoints))
print(json.dumps(results, indent=2))
" | tee "$OUTPUT_FILE"
        ;;
    5)
        echo "🔒 Test Sensitive Information (CWE-200, CWE-201, CWE-219, etc.)"
        python3 -c "
import sys
sys.path.append('modules')
from sensitive_info_tests import SensitiveInfoTester
import json

with open('$CONFIG_FILE', 'r') as f:
    config = {}
    for line in f:
        if '=' in line and not line.strip().startswith('#'):
            key, val = line.strip().split('=', 1)
            if key == 'SENSITIVE_PATHS':
                val = val.strip('()').replace('\"', '').split()
            config[key] = val

tester = SensitiveInfoTester(config['BASE_URL'], config.get('SESSION_COOKIE'))
endpoints = config.get('SENSITIVE_PATHS', ['/admin', '/api', '/config'])
results = []
results.extend(tester.test_cwe_200_exposure_sensitive_info(endpoints))
results.extend(tester.test_cwe_201_exposure_through_sent_data(endpoints))
results.extend(tester.test_cwe_219_storage_under_web_root(endpoints))
results.extend(tester.test_cwe_548_directory_listing(endpoints))
results.extend(tester.test_cwe_552_files_accessible_external(endpoints))
print(json.dumps(results, indent=2))
" | tee "$OUTPUT_FILE"
        ;;
    *)
        echo "❌ Choix invalide"
        exit 1
        ;;
esac

echo ""
echo "📄 Résultats sauvegardés dans : $OUTPUT_FILE"
echo "✅ Test terminé."
