#!/usr/bin/env python3
"""Éprouve le scanner sur trois apps volontairement vulnérables (jamais exécutées).

Vérifie qu'il va au bout, vite, sans modifier un seul fichier, et qu'il voit
toujours les grandes familles de failles connues de chacune.
"""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "plugins/webapp-security-audit/skills/webapp-security-audit/scripts"))
from audit import Audit  # noqa: E402

# Versions figées : un échec vient forcément d'un changement chez nous.
APPS = [
    ("juice-shop/juice-shop", "2ce4a9b3f6eabb27affe2cdb80cee71958142ac2", {"SQL-JS-INTERPOLATION", "VAL-MONGO-WHERE", "SECRET-PRIVATE-KEY", "INJ-EVAL", "IDOR-LOOKUP", "CORS-WILDCARD"}),
    ("OWASP/NodeGoat", "c5cb68a7084e4ae7dcc60e6a98768720a81841e8", {"INJ-EVAL", "INJ-OPEN-REDIRECT", "VAL-MONGO-WHERE", "MISSING-CSRF", "MISSING-HEADERS", "MISSING-RATE-LIMIT", "DEP-VULNERABLE"}),
    ("digininja/DVWA", "5c41a21910ff71d9aabfa356193c2fb9af035661", {"SQL-PHP-INTERPOLATION", "INJ-COMMAND", "PWD-FAST-HASH", "XSS-DOM-SINK"}),
]
MAX_SECONDS = 90


def sh(*args, cwd):
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True, timeout=600).stdout


def main():
    failed = False
    for repo, sha, expected in APPS:
        with tempfile.TemporaryDirectory() as tmp:
            sh("git", "init", "-q", cwd=tmp)
            sh("git", "fetch", "-q", "--depth", "1", f"https://github.com/{repo}.git", sha, cwd=tmp)
            sh("git", "checkout", "-q", "FETCH_HEAD", cwd=tmp)
            start = time.time()
            report = Audit(tmp).run()
            took = time.time() - start
            missing = expected - {f["rule"] for f in report["findings"]}
            changed = sh("git", "status", "--porcelain", "--ignored", cwd=tmp).strip()
            slow = [n for n in report["notes"] if "interrompue" in n]
            ok = not missing and not changed and took < MAX_SECONDS and not slow
            failed |= not ok
            print(f"{'OK   ' if ok else 'ÉCHEC'} {repo} : {report['files']} fichiers en {took:.1f} s, {report['counts']}"
                  + (f" | non détecté : {sorted(missing)}" if missing else "") + (f" | modifié : {changed[:200]}" if changed else "") + (f" | {slow}" if slow else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
