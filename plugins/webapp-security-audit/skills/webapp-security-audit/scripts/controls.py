"""Les contrôles couverts par l'audit. L'ordre est celui du rapport."""

CONTROLS = {
    "C01": "Authentification réelle, vérifiée côté serveur",
    "C02": "Clés API et secrets hors du code et du navigateur",
    "C03": "Base de données verrouillée (RLS, règles, réseau)",
    "C04": "HTTPS imposé et certificats vérifiés",
    "C05": "Mots de passe hachés correctement",
    "C06": "Entrées validées côté serveur",
    "C07": "Protection contre le XSS",
    "C08": "Journalisation et surveillance",
    "C09": "Routes d'administration verrouillées",
    "C10": "Requêtes paramétrées",
    "C11": "Variables d'environnement vérifiées",
    "C12": "Limitation de débit (rate limiting)",
    "C13": "CORS restreint",
    "C14": "En-têtes de sécurité",
    "C15": "Cookies de session sécurisés",
    "C16": "Protection CSRF",
    "C17": "Liens de réinitialisation sûrs et expirants",
    "C18": "Uploads limités (type, taille, stockage)",
    "C19": "Prix et paiements vérifiés côté serveur",
    "C20": "Mode debug désactivé en production",
    "C21": "Dépendances vulnérables",
    "C22": "Paquets inutilisés",
    "C23": "Fichiers exposés",
    "C24": "Secrets dans l'historique Git",
    "C25": "Révocation et rotation des clés compromises",
    "C26": "Autres injections (commande, chemin, SSRF, redirection, désérialisation)",
    "C27": "Accès limité à ses propres données (IDOR/BOLA)",
    "C28": "Fonctions IA / LLM",
    "C29": "Chaîne CI/CD",
}

# Contrôles qu'aucun motif ne peut valider : le rapport les affiche toujours
# comme demandant une lecture humaine (ou par Claude) du code.
ALWAYS_REVIEW = {"C01", "C03", "C06", "C08", "C09", "C12", "C17", "C19", "C25", "C27"}
