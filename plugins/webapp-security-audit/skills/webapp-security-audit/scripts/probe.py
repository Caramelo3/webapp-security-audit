#!/usr/bin/env python3
"""Vérification passive d'un site : ce qu'un simple visiteur peut voir.

Garanties : uniquement des GET anonymes, 45 requêtes au plus, espacées, sur un
seul hôte ; arrêt dès que le serveur montre un signe de fatigue ; aucun contenu
de fichier trouvé n'est affiché ; aucune tentative d'exploitation.

  python3 probe.py http://localhost:3000
  python3 probe.py https://monsite.fr --autorise monsite.fr
  python3 probe.py http://localhost:3000 --protege /api/admin/users --protege /admin

--autorise confirme que tu possèdes le site ou que son propriétaire t'a donné
l'autorisation. Sans elle, seul localhost est accepté.
"""
import argparse
import http.client
import json
import re
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit import redact, scan_secrets  # noqa: E402

LOCAL = {"localhost", "127.0.0.1", "::1"}
MAX_REQUESTS = 45
MAX_BODY = 3_000_000
TEST_ORIGIN = "https://origine-de-test.invalid"
# Chemin -> signature du contenu. Un site qui répond 200 partout ne déclenche rien.
FILES = {
    "/.env": rb"(?m)^[A-Z][A-Z0-9_]+\s*=", "/.env.local": rb"(?m)^[A-Z][A-Z0-9_]+\s*=", "/.env.production": rb"(?m)^[A-Z][A-Z0-9_]+\s*=",
    "/.git/HEAD": rb"^ref: refs/|^[0-9a-f]{40}\s*$", "/.git/config": rb"\[core\]", "/backup.sql": rb"(?i)create table|insert into",
    "/dump.sql": rb"(?i)create table|insert into", "/database.sqlite": rb"^SQLite format 3", "/package.json": rb"\"dependencies\"\s*:",
    "/.npmrc": rb"_authToken", "/phpinfo.php": rb"PHP Version", "/server-status": rb"Apache Server Status",
    "/actuator/env": rb"propertySources", "/debug/pprof/": rb"goroutine",
}
STACK = re.compile(rb"Traceback \(most recent call last\)|at [\w.<>]+ \([^)]*node_modules|Werkzeug Debugger|DisallowedHost|"
                   rb"You're seeing this error because you have <code>DEBUG|Whoops, looks like something went wrong|Stack trace:|SQLSTATE\[")


class Stop(Exception):
    pass


class Probe:
    def __init__(self, base, delay=0.3):
        u = urlsplit(base)
        self.scheme, self.host, self.port = u.scheme, u.hostname, u.port
        self.path = u.path or "/"
        self.delay, self.count, self.bad = delay, 0, 0
        self.results, self.insecure_cert = [], False

    def get(self, path, headers=None, scheme=None, limit=4096):
        if self.count >= MAX_REQUESTS:
            raise Stop(f"budget de {MAX_REQUESTS} requêtes atteint")
        if self.count:
            time.sleep(self.delay)
        self.count += 1
        scheme = scheme or self.scheme
        port = self.port if scheme == self.scheme else None
        try:
            if scheme == "https":
                c = http.client.HTTPSConnection(self.host, port, timeout=10, context=ssl.create_default_context())
            else:
                c = http.client.HTTPConnection(self.host, port, timeout=10)
            c.request("GET", path, headers={"User-Agent": "webapp-security-audit (verification passive)", "Accept": "*/*", **(headers or {})})
            r = c.getresponse()
            body = r.read(limit)
            c.close()
        except ssl.SSLCertVerificationError as e:
            self.insecure_cert = True
            raise Stop(f"certificat refusé : {e.verify_message}")
        except (OSError, http.client.HTTPException):
            self.bad += 1
            if self.bad >= 3:
                raise Stop("le serveur ne répond plus, arrêt par prudence")
            return None
        if r.status == 429:
            raise Stop("le serveur demande de ralentir (429), arrêt")
        self.bad = self.bad + 1 if r.status >= 500 else 0
        if self.bad >= 3:
            raise Stop("trois erreurs serveur de suite, arrêt par prudence")
        return r.status, r.headers, body

    def add(self, control, severity, title, fix):
        self.results.append(dict(control=control, severity=severity, title=title, fix=fix))

    def run(self, protected=()):
        stopped = ""
        try:
            self.checks(protected)
        except Stop as e:
            stopped = str(e)
            if self.insecure_cert:
                self.add("C04", "high", "Certificat HTTPS invalide", "Renouveler ou corriger le certificat chez l'hébergeur.")
        order = ["critical", "high", "medium", "low", "info"]
        self.results.sort(key=lambda r: order.index(r["severity"]))
        return dict(host=self.host, requests=self.count, stopped=stopped, findings=self.results)

    def checks(self, protected):
        local = self.host in LOCAL
        res = self.get(self.path, {"Origin": TEST_ORIGIN}, limit=MAX_BODY)
        for _ in range(3):
            if not res or res[0] not in (301, 302, 303, 307, 308):
                break
            to = urlsplit(urljoin(f"{self.scheme}://{self.host}{self.path}", res[1].get("Location", "")))
            if to.hostname != self.host:
                raise Stop(f"redirection vers {to.hostname} : relancer sur cet hôte s'il t'appartient")
            if to.scheme != self.scheme:
                self.scheme, self.port = to.scheme, to.port
            self.path = (to.path or "/") + (f"?{to.query}" if to.query else "")
            res = self.get(self.path, {"Origin": TEST_ORIGIN}, limit=MAX_BODY)
        if not res:
            raise Stop("site injoignable")
        status, h, body = res
        if not local:
            if self.scheme != "https":
                self.add("C04", "critical", "Le site répond en HTTP non chiffré", "Activer HTTPS et rediriger tout le trafic.")
            else:
                plain = self.get("/", scheme="http")
                if plain and not (plain[0] in (301, 302, 307, 308) and plain[1].get("Location", "").startswith("https://")):
                    self.add("C04", "high", "HTTP n'est pas redirigé vers HTTPS", "Redirection 301/308 au niveau de l'hébergeur ou du proxy.")
                if not h.get("Strict-Transport-Security"):
                    self.add("C14", "medium", "HSTS absent", "Commencer par max-age=300, puis augmenter par paliers. Ne pas activer preload à la légère.")
        csp = h.get("Content-Security-Policy", "")
        if not csp:
            only = " (présente en mode Report-Only)" if h.get("Content-Security-Policy-Report-Only") else ""
            self.add("C14", "low" if only else "medium", "CSP absente" + only, "Déployer d'abord en Report-Only et observer les rapports.")
        elif re.search(r"script-src[^;]*('unsafe-inline'|\s\*)", csp) and "nonce-" not in csp and "strict-dynamic" not in csp:
            self.add("C14", "low", "CSP permissive pour les scripts", "Passer à des nonces ou des hashs.")
        if "frame-ancestors" not in csp and not h.get("X-Frame-Options"):
            self.add("C14", "medium", "Page intégrable dans un autre site (clickjacking)", "frame-ancestors 'self', sauf si l'app est conçue pour être intégrée.")
        for name, value in (("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "strict-origin-when-cross-origin")):
            if not h.get(name):
                self.add("C14", "low", f"{name} absent", f"Ajouter {name}: {value}. Sans risque pour l'app.")
        if h.get("X-Powered-By"):
            self.add("C14", "info", "X-Powered-By révèle la technologie", "Le désactiver.")
        acao, cred = h.get("Access-Control-Allow-Origin"), h.get("Access-Control-Allow-Credentials") == "true"
        if acao == TEST_ORIGIN:
            self.add("C13", "high" if cred else "medium", "CORS accepte n'importe quelle origine" + (" avec les cookies" if cred else ""), "Liste exacte des origines autorisées.")
        for c in h.get_all("Set-Cookie") or []:
            name, low = c.split("=", 1)[0], c.lower()
            sess = re.search(r"sess|auth|token|jwt|sid", name, re.I)
            miss = [n for n, k in (("HttpOnly", "httponly"), ("SameSite", "samesite"), ("Secure", "secure")) if k not in low and not (k == "secure" and local)]
            if miss:
                self.add("C15", "high" if sess and "HttpOnly" in miss else "low", f"Cookie « {name[:40]} » sans {', '.join(miss)}",
                         "Vérifier qu'aucun script ne le lit avant d'ajouter HttpOnly (un jeton CSRF doit parfois rester lisible).")

        for path, sig in FILES.items():
            r = self.get(path)
            if r and r[0] == 200 and re.search(sig, r[2]) and b"<html" not in r[2][:500].lower() or \
                    r and r[0] == 200 and path in ("/phpinfo.php", "/server-status") and re.search(sig, r[2]):
                self.add("C23", "medium" if path == "/package.json" else "critical", f"{path} est accessible publiquement",
                         "Bloquer l'accès tout de suite, puis remplacer tous les secrets que le fichier contient.")
        r = self.get("/verification-inexistante-%5B7f3a%5D")
        if r and STACK.search(r[2]):
            self.add("C20", "high", "La page d'erreur révèle des détails techniques", "Désactiver le mode debug ; message générique côté client.")

        page = body.decode("utf-8", "replace")
        scripts = []
        for s in re.findall(r"<script[^>]+src=[\"']([^\"']+)", page):
            u = urlsplit(urljoin(f"{self.scheme}://{self.host}{self.path}", s))
            if u.hostname == self.host and u.path not in scripts:
                scripts.append(u.path)
        seen = set()
        for where, text in [("page d'accueil", page)] + [(p, None) for p in scripts[:12]]:
            if text is None:
                r = self.get(where, limit=MAX_BODY)
                text = r[2].decode("utf-8", "replace") if r and r[0] == 200 else ""
                if re.search(r"//# sourceMappingURL=(?!data:)\S+\.map\s*$", text[-300:]) and "map" not in seen and len(seen) < 99:
                    seen.add("map")
                    m = self.get(where + ".map")
                    if m and m[0] == 200 and b'"mappings"' in m[2] + b"" or m and m[0] == 200 and b'"sources"' in m[2]:
                        self.add("C23", "medium", "Source maps publiques : le code d'origine est lisible", "Désactiver en production ou les envoyer seulement à l'outil de suivi d'erreurs.")
            for s, value in scan_secrets(text):
                if value not in seen and s.id not in ("SECRET-GENERIC", "SECRET-GOOGLE"):
                    seen.add(value)
                    self.add("C02", s.severity, f"{s.title} visible dans {where} : {redact(value)}", "Révoquer immédiatement, puis déplacer l'appel côté serveur.")

        for path in protected:
            r = self.get(path if path.startswith("/") else "/" + path)
            if r and r[0] == 200:
                self.add("C09", "high", f"{path} répond 200 sans connexion", "Confirmer que la réponse contient des données protégées (une page de connexion peut répondre 200), puis contrôler l'accès côté serveur.")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Vérification passive d'un site web.")
    ap.add_argument("url")
    ap.add_argument("--autorise", metavar="HOTE", help="confirme l'autorisation du propriétaire pour cet hôte")
    ap.add_argument("--protege", action="append", default=[], metavar="CHEMIN", help="chemin qui doit refuser un visiteur anonyme")
    ap.add_argument("--delay", type=float, default=0.3)
    ap.add_argument("--format", choices=["md", "json"], default="md")
    a = ap.parse_args(argv)
    u = urlsplit(a.url)
    if u.scheme not in ("http", "https") or not u.hostname:
        ap.error("URL attendue, par exemple http://localhost:3000")
    if u.hostname not in LOCAL and (a.autorise or "").lower() != u.hostname:
        print(f"Refusé : {u.hostname} n'est pas local. Si tu en es propriétaire ou autorisé par écrit, ajoute --autorise {u.hostname}", file=sys.stderr)
        return 3
    r = Probe(a.url, max(a.delay, 0.1) if u.hostname not in LOCAL else a.delay).run(a.protege)
    sys.stdout.reconfigure(encoding="utf-8")
    if a.format == "json":
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        print(f"# Vérification passive de {r['host']}\n\n{r['requests']} requêtes GET." + (f" Arrêt : {r['stopped']}." if r["stopped"] else "") + "\n")
        for f in r["findings"]:
            print(f"- **{f['severity']}** · {f['control']} · {f['title']}\n  {f['fix']}")
        if not r["findings"]:
            print("Rien à signaler sur ce que voit un visiteur anonyme.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
