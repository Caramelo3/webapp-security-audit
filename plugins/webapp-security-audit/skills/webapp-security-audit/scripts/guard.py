#!/usr/bin/env python3
"""Garde-fou (hook PreToolUse) actif dès que le skill est lancé.

Refuse les commandes qui détruisent des données ou attaquent un service, et
demande confirmation pour celles qui touchent la production. C'est un filet de
sécurité contre les accidents, pas une barrière étanche : une commande peut être
déguisée. Les sauvegardes et les permissions de Claude Code restent nécessaires.
"""
import json
import re
import sys

DENY = [
    (r"\brm\s+(?:-\w+\s+|--\w[\w-]*\s+)*(?:-\w*[rR]\w*|--recursive)\b(?!.*\bnode_modules/?\s*$)", "suppression récursive"),
    (r"\bgit\s+(?:\S+\s+)*?(?:reset\s+(?:\S+\s+)*--hard|clean\s+(?:\S+\s+)*-\w*f|checkout\s+(?:--\s+)?\.(?:\s|$)|restore\s+(?:--worktree\s+)?\.(?:\s|$))", "perte de modifications non enregistrées"),
    (r"\bgit\s+(?:\S+\s+)*?push\b.*(?:--force(?!-with-lease)|\s-f\b)", "push forcé"),
    (r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+(?:TABLE\s+)?\w)", "destruction de tables"),
    (r"\bDELETE\s+FROM\s+[\w.\"`]+\s*(?:;|[\"']|$)", "DELETE sans WHERE"),
    (r"\bUPDATE\s+[\w.\"`]+\s+SET\s+(?:(?!\bWHERE\b).)*$", "UPDATE sans WHERE"),
    (r"\bprisma\s+(?:migrate\s+reset|db\s+push\b.*--(?:force-reset|accept-data-loss))", "réinitialisation de la base"),
    (r"\bsupabase\s+db\s+reset\b.*--(?:linked|db-url)", "réinitialisation de la base distante"),
    (r"\bartisan\s+(?:migrate:(?:fresh|reset|refresh)|db:wipe)|manage\.py\s+(?:flush|reset_db)|\b(?:rails|rake)\s+db:(?:drop|reset|schema:load)|\bdropdb\b|\bdropDatabase\b|\bFLUSH(?:ALL|DB)\b", "réinitialisation de la base"),
    (r"\bdocker\s+(?:compose\s+down\b.*(?:\s-v\b|--volumes)|volume\s+(?:rm|prune)|system\s+prune)|docker-compose\s+down\b.*(?:\s-v\b|--volumes)", "suppression de volumes Docker"),
    (r"\bterraform\s+destroy|\bkubectl\s+delete|\baws\s+s3\s+(?:rb|rm)\b", "destruction d'infrastructure"),
    (r"\bnpm\s+audit\s+fix\b.*--force", "mises à jour majeures forcées"),
    (r"(?:^|[;&|]\s*|\bsudo\s+|\bnpx\s+)(?:sqlmap|hydra|nikto|nmap|masscan|ffuf|gobuster|wfuzz|dirb|feroxbuster|metasploit|msfconsole|nuclei|commix|xsstrike|patator|medusa|slowhttptest)\b", "outil offensif ou de scan massif"),
    (r"(?:^|[;&|]\s*|\bnpx\s+)(?:ab|wrk|k6|siege|hey|autocannon|artillery|vegeta)\s", "test de charge"),
]
ASK = [
    (r"\bgit[\s-]filter-(?:repo|branch)\b|\bbfg\b", "réécriture de l'historique Git : prévenir l'équipe et garder une sauvegarde"),
    (r"\bgit\s+(?:\S+\s+)*?push\b", "envoi vers le dépôt distant"),
    (r"\bvercel\b.*--prod|\bnetlify\s+deploy\b.*--prod|\b(?:fly|flyctl|railway|wrangler|firebase|gcloud\s+app|serverless|eb)\s+(?:up|deploy|publish)\b|\bterraform\s+apply", "déploiement"),
    (r"\bsupabase\s+db\s+(?:push|reset)|\bprisma\s+(?:migrate\s+deploy|db\s+(?:push|execute))|\bartisan\s+migrate\b|manage\.py\s+migrate\b|\brails\s+db:migrate|\bdrizzle-kit\s+(?:push|migrate)", "migration : vérifier quelle base est visée"),
    (r"\b(?:npm|pnpm|yarn)\s+publish\b", "publication d'un paquet"),
    (r"\bstripe\b.*--live\b", "action sur le compte Stripe réel"),
    (r"\b(?:vercel|netlify|fly|heroku|railway|supabase|wrangler)\s+(?:env|secrets?|config(?::set)?)\s+(?:rm|remove|unset|set|add|put|delete)", "modification des variables de production"),
]


def decide(command):
    flat = re.sub(r"\\\n", " ", command)
    for rx, why in DENY:
        if re.search(rx, flat, re.I | re.M):
            return "deny", f"Bloqué pendant l'audit : {why}. Propose une alternative réversible, ou laisse l'utilisateur la lancer lui-même."
    for rx, why in ASK:
        if re.search(rx, flat, re.I | re.M):
            return "ask", f"Confirmation nécessaire : {why}."
    if re.search(r"\b(?:curl|wget|https?|xh)\b", flat) and re.search(r"-X\s*[\"']?(?:POST|PUT|PATCH|DELETE)|--request[ =](?:POST|PUT|PATCH|DELETE)|\s(?:-d|--data\S*|--json|-F|--form|-T|--post-data)\b", flat):
        if re.search(r"https?://", flat) and re.search(r"https?://(?!localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)", flat):
            return "ask", "Confirmation nécessaire : cette requête peut modifier des données sur un serveur distant."
    return None


def main():
    try:
        data = json.load(sys.stdin)
        command = data.get("tool_input", {}).get("command", "") if data.get("tool_name") == "Bash" else ""
        verdict = decide(command) if isinstance(command, str) else None
    except Exception:                            # un garde-fou en panne ne bloque pas la session
        return 0
    if verdict:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": verdict[0], "permissionDecisionReason": verdict[1]}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
