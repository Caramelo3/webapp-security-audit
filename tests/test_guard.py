import json
import subprocess
import sys

import pytest
from conftest import SKILL
from guard import decide


@pytest.mark.parametrize("cmd", [
    "rm -rf .", "rm -fr src", "sudo rm -r /var/data", "git reset --hard HEAD~1", "git clean -fdx", "git push --force origin main", "git push -f",
    "psql -c 'DROP TABLE users'", "psql -c \"DELETE FROM users;\"", "mysql -e 'UPDATE users SET role=1'", "npx prisma migrate reset", "npx prisma db push --accept-data-loss",
    "php artisan migrate:fresh", "python manage.py flush", "docker compose down -v", "terraform destroy", "npm audit fix --force",
    "sqlmap -u http://localhost", "cd x && hydra -l a", "npx autocannon http://localhost:3000", "supabase db reset --linked", "redis-cli FLUSHALL",
])
def test_denied(cmd):
    assert decide(cmd) and decide(cmd)[0] == "deny", cmd


@pytest.mark.parametrize("cmd", [
    "git push origin fix", "git filter-repo --path .env", "vercel deploy --prod", "npx prisma migrate deploy", "supabase db push", "fly deploy",
    "curl -X DELETE https://api.monsite.fr/users/1", "curl https://api.monsite.fr -d '{}'", "vercel env rm KEY",
])
def test_asks(cmd):
    assert decide(cmd) and decide(cmd)[0] == "ask", cmd


@pytest.mark.parametrize("cmd", [
    "npm test", "npm run build", "git status", "git checkout -b fix/csrf", "git commit -m 'ajoute rate limit'", "rm -rf node_modules", "rm /tmp/pre-audit.md",
    "grep -rn 'reset' src", "curl -s http://localhost:3000/api", "curl -X POST http://localhost:3000/login -d '{}'", "curl -I https://monsite.fr",
    "npm audit", "psql -c 'SELECT * FROM users'", "psql -c 'UPDATE t SET a=1 WHERE id=2'", "git log --hard-wrap", "ls -la about", "npm run format", "git restore --staged .",
    "python3 audit.py . --out /tmp/x.md",
])
def test_allowed(cmd):
    assert decide(cmd) is None, (cmd, decide(cmd))


def run(stdin, command=None):
    return subprocess.run(command or [sys.executable, str(SKILL / "scripts/guard.py")], input=stdin, capture_output=True, text=True)


def test_hook_protocol():
    p = run(json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}))
    assert p.returncode == 0 and json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    for harmless in ("", "pas du json", json.dumps({"tool_name": "Read", "tool_input": {}})):
        p = run(harmless)
        assert p.returncode == 0 and not p.stdout


def test_hook_command_in_skill_frontmatter(monkeypatch):
    """La commande exacte du SKILL.md : active dans le plugin, muette si le chemin est absent."""
    yaml = pytest.importorskip("yaml")
    head = yaml.safe_load((SKILL / "SKILL.md").read_text("utf-8").split("---")[1])
    cmd = head["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf src"}})
    monkeypatch.setenv("CLAUDE_PLUGIN_ROOT", str(SKILL.parent.parent))
    assert "deny" in run(payload, ["sh", "-c", cmd]).stdout
    monkeypatch.setenv("CLAUDE_PLUGIN_ROOT", "/inexistant")
    p = run(payload, ["sh", "-c", cmd])
    assert p.returncode == 0 and not p.stdout
