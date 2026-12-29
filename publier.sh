#!/bin/sh
# Crée le dépôt sur ton compte GitHub et l'envoie. Usage : sh publier.sh [--private]
set -eu
cd "$(dirname "$0")"
VIS="${1:---public}"
case "$VIS" in --public|--private) ;; *) echo "Usage : sh publier.sh [--private]"; exit 1 ;; esac
command -v gh >/dev/null || { echo "Installe GitHub CLI : https://cli.github.com"; exit 1; }
gh auth status >/dev/null 2>&1 || gh auth login --scopes workflow
# Droit nécessaire pour envoyer des fichiers de workflow.
gh auth status 2>&1 | grep -q "workflow" || gh auth refresh --hostname github.com --scopes workflow
gh auth setup-git
MOI=$(gh api user --jq .login)
if gh repo view "$MOI/webapp-security-audit" >/dev/null 2>&1; then
  git remote get-url origin >/dev/null 2>&1 || git remote add origin "https://github.com/$MOI/webapp-security-audit.git"
  git push -u origin main
else
  gh repo create "$MOI/webapp-security-audit" "$VIS" --source . --remote origin --push \
    --description "Skill Claude Code : audit de sécurité non destructif des apps web"
fi
# Permet au workflow hebdomadaire d'ouvrir ses pull requests (jeton en lecture seule par défaut).
gh api -X PUT "repos/$MOI/webapp-security-audit/actions/permissions/workflow" \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=true
echo
echo "Dépôt en ligne. Dans Claude Code :"
echo "  /plugin marketplace add $MOI/webapp-security-audit"
echo "  /plugin install webapp-security-audit@webapp-security"
