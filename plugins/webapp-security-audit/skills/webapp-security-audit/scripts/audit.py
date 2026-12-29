#!/usr/bin/env python3
"""Audit statique d'une application web. LECTURE SEULE.

N'exécute jamais le code audité, n'installe rien, n'écrit rien dans le projet et
n'ouvre aucune connexion réseau (sauf --osv, demandé explicitement).

  python3 audit.py CHEMIN [--format md|json] [--out FICHIER] [--osv]
                          [--no-history] [--max-commits N] [--fail-on high]
"""
import argparse
import base64
import datetime
import hashlib
import json
import math
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from controls import ALWAYS_REVIEW, CONTROLS  # noqa: E402
from rules import RULES, SECRETS  # noqa: E402
from versions import LOCKFILES, affected, read_lockfile  # noqa: E402

DATA = Path(__file__).resolve().parent.parent / "data"
SEV = ["critical", "high", "medium", "low", "info"]
SEV_FR = {"critical": "Critique", "high": "Élevé", "medium": "Moyen", "low": "Faible", "info": "Info"}
CONF_FR = {"high": "élevée", "medium": "moyenne", "low": "faible"}
SKIP_DIRS = {"node_modules", ".git", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit", "vendor", "venv",
             ".venv", "env", "__pycache__", ".turbo", ".cache", "coverage", ".output", "target", "bower_components",
             ".vercel", ".netlify", "site-packages", ".tox", ".mypy_cache", ".pytest_cache", ".idea", ".vscode"}
TEXT_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".py", ".php", ".rb", ".go",
            ".java", ".kt", ".cs", ".rs", ".sql", ".html", ".htm", ".ejs", ".hbs", ".jinja", ".jinja2", ".j2", ".twig",
            ".erb", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env", ".rules", ".sh", ".xml",
            ".properties", ".prisma", ".graphql", ".md", ".txt", ".pem", ".key", ".tf", ".ipynb"}
TEXT_NAMES = {"Dockerfile", "Procfile", "Gemfile", "Caddyfile", ".htaccess", ".npmrc", ".gitignore", "_headers"}
CODE_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".py", ".php", ".rb")
MAX_BYTES = 1_000_000
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|cypress|fixtures?|mocks?|__mocks__|examples?|docs?|stories)(/|$)"
                       r"|\.(test|spec|stories)\.\w+$", re.I)
PLACEHOLDER = re.compile(r"example|exemple|your[-_ ]?|changeme|placeholder|dummy|xxxx|\*{4}|<[^>]+>|\.\.\.|insert|"
                         r"replace|sample|fake|redacted|1234567890|abcdef0?123|test_?key|lorem|user:pass", re.I)
ENV_NAME = re.compile(r"^\.env(\..+)?$|^.+\.env$")
ENV_SAMPLE = re.compile(r"\.(example|sample|template|dist|exemple)$", re.I)


# ------------------------------------------------------------------- utilitaires

def entropy(s):
    return -sum(s.count(c) / len(s) * math.log2(s.count(c) / len(s)) for c in set(s)) if s else 0.0


def redact(value):
    """Assez pour reconnaître la clé, pas assez pour s'en servir."""
    if value.startswith("-----BEGIN"):
        return "bloc de clé privée"
    h = hashlib.sha256(value.encode()).hexdigest()[:8]
    prefix = re.match(r"sk-ant-|sk-proj-|sk_live_|sk_test_|rk_live_|gh[pousr]_|github_pat_|AKIA|ASIA|AIza|xox\w-|whsec_|"
                      r"sb_secret_|npm_|hf_|SG\.|re_", value)
    return f"{prefix.group(0) if prefix else ''}••• ({len(value)} car., empreinte {h})"


def mask(line, hard=False):
    """Masque les secrets d'un extrait ; hard masque aussi toutes les chaînes."""
    for s in SECRETS:
        line = s.re.sub(lambda m, g=s.group: m.group(0).replace(m.group(g), "•••"), line)
    line = re.sub(r"(?i)((?:secret|passw\w*|token|api_?key|private_?key)[\w-]*[\"']?\s*[:=]+\s*[\"']?)[^\s\"',;)]{6,}(?=[\"',;)\s]|$)",
                  lambda m: m.group(0) if re.search(r"process\.env|environ|getenv|req\.|request\.|\(", m.group(0)) else m.group(1) + "•••", line)
    if hard:
        line = re.sub(r"([\"'`])[^\"'`]{3,}\1", r"\1•••\1", line)
    line = line.strip()
    return line[:180] + ("…" if len(line) > 180 else "")


def jwt_is_service_role(token):
    try:
        body = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))).get("role") == "service_role"
    except Exception:
        return False


def scan_secrets(line):
    """Secrets d'une ligne : (règle, valeur). Un même texte n'est signalé qu'une fois."""
    taken = []
    for s in SECRETS:
        for m in s.re.finditer(line):
            value = m.group(s.group)
            if any(a < m.end() and m.start() < b for a, b in taken):
                continue
            if PLACEHOLDER.search(value) or len(set(value)) < 6 and s.id != "SECRET-PRIVATE-KEY":
                continue
            if s.entropy and (entropy(value) < s.entropy or not re.search(r"\d", value)):
                continue
            if s.id == "SECRET-SUPABASE-SERVICE-JWT" and not jwt_is_service_role(value):
                continue
            taken.append((m.start(), m.end()))
            yield s, value


def git(root, *args, **kw):
    """Git en lecture seule, sans exécuter la configuration du dépôt audité."""
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    cmd = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "log.showSignature=false",
           "-c", "safe.directory=*", "--no-pager", "-C", str(root), *args]
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, **kw)


def git_lines(root, *args):
    try:
        p = git(root, *args)
        out = p.communicate(timeout=60)[0].decode("utf-8", "replace")
        return out.splitlines() if p.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


# ------------------------------------------------------------------------ audit

class Slow(Exception):
    pass


def bounded(iterable, seconds=5):
    """Épuise un itérateur sous limite de temps : un fichier piégé ne doit pas bloquer l'audit."""
    if not hasattr(signal, "setitimer"):
        return list(iterable)

    def stop(*_):
        raise Slow
    try:
        old = signal.signal(signal.SIGALRM, stop)
    except ValueError:                          # hors du fil principal
        return list(iterable)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        return list(iterable)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


class Audit:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.findings, self.notes, self.files = [], [], {}
        self.skipped = 0
        self.reported = set()
        self.fp_seen = {}

    def add(self, rule, control, title, severity, confidence, path="", line=0, snippet="", why="", fix="", cwe=None, key=None):
        if path and TEST_PATH.search(path) and severity in ("critical", "high", "medium"):
            severity, title = "low", title + " (fichier de test ou d'exemple)"
        ident = key if key is not None else re.sub(r"\s+", "", snippet)
        base = f"{rule}|{path}|{ident}"
        n = self.fp_seen[base] = self.fp_seen.get(base, 0) + 1
        fp = hashlib.sha256(f"{base}|{n}".encode()).hexdigest()[:12]
        self.findings.append(dict(fingerprint=fp, rule=rule, control=control, title=title, severity=severity,
                                  confidence=confidence, cwe=cwe, path=path, line=line, snippet=snippet, why=why, fix=fix))

    def load(self):
        for cur, dirs, names in os.walk(self.root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(cur) / d).is_symlink())
            for name in sorted(names):
                p = Path(cur) / name
                rel = p.relative_to(self.root).as_posix()
                if p.is_symlink() or not p.is_file():
                    continue
                lock = name in LOCKFILES
                wanted = p.suffix.lower() in TEXT_EXT or name in TEXT_NAMES or ENV_NAME.match(name) or lock
                if not wanted:
                    self.files[rel] = None      # connu par son nom, contenu ignoré
                    continue
                try:
                    if p.stat().st_size > (40_000_000 if lock else MAX_BYTES):
                        self.files[rel] = None
                        self.skipped += 1
                        continue
                    text = p.read_text("utf-8", "replace").replace("\r\n", "\n")
                except OSError:
                    self.skipped += 1
                    continue
                self.files[rel] = text

    @staticmethod
    def minified(rel, text):
        return ".min." in rel or (len(text) > 5000 and len(text) / (text.count("\n") + 1) > 400)

    def source(self):
        """Fichiers rédigés à la main : ni verrous, ni code minifié."""
        for rel, text in self.files.items():
            if text is not None and rel.rsplit("/", 1)[-1] not in LOCKFILES and not self.minified(rel, text):
                yield rel, text

    # -- motifs et secrets
    def patterns(self):
        for rel, text in self.source():
            lines = text.splitlines()
            for r in RULES:
                if not r.applies(rel) or rel.endswith(".md"):
                    continue
                try:
                    hits = bounded(r.find(text, lines))
                except Slow:
                    self.notes.append(f"{rel} : règle {r.id} interrompue (trop lente), à vérifier à la main.")
                    continue
                for n, _ in hits:
                    src = lines[n - 1] if n <= len(lines) else ""
                    self.add(r.id, r.control, r.title, r.severity, r.confidence, rel, n, mask(src, r.redact), r.why, r.fix, r.cwe)

    def secrets(self, tracked):
        for rel, text in self.files.items():
            name = rel.rsplit("/", 1)[-1]
            if text is None or name in LOCKFILES:
                continue
            local_env = ENV_NAME.match(name) and not ENV_SAMPLE.search(name) and tracked is not None and rel not in tracked
            for n, line in enumerate(text.splitlines(), 1):
                if len(line) > 20000:
                    line = line[:20000]
                for s, value in scan_secrets(line):
                    if local_env:               # à sa place : un .env local non suivi par Git
                        continue
                    self.reported.add((value, rel) if s.id == "SECRET-PRIVATE-KEY" else value)
                    self.add(s.id, "C02", s.title, s.severity, "medium" if s.id == "SECRET-GENERIC" else "high", rel, n,
                             redact(value), "Une clé présente dans le code est lisible par toute personne ayant accès au dépôt ou au site.",
                             "La déplacer dans une variable d'environnement serveur, puis la révoquer et la remplacer : l'effacer ne suffit pas.",
                             798, key=hashlib.sha256(value.encode()).hexdigest())

    def history(self, max_commits):
        if git_lines(self.root, "rev-parse", "--git-dir") is None:
            self.notes.append("Pas de dépôt Git : l'historique n'a pas été vérifié.")
            return
        if (git_lines(self.root, "rev-parse", "--is-shallow-repository") or [""])[0] == "true":
            self.notes.append("Clone partiel (shallow) : l'historique complet n'est pas visible. Lancer « git fetch --unshallow » puis recommencer.")
        total = int((git_lines(self.root, "rev-list", "--all", "--count") or ["0"])[0])
        if total > max_commits:
            self.notes.append(f"Historique limité aux {max_commits} commits les plus récents sur {total} (--max-commits pour élargir).")
        p = git(self.root, "log", "--all", f"--max-count={max_commits}", "-p", "-U0", "--no-color", "--no-ext-diff",
                "--no-textconv", "--no-renames", "--format=%x00%H %as", "--", ".")
        commit = date = path = ""
        found = {}
        for raw in p.stdout:
            line = raw[:20000].decode("utf-8", "replace").rstrip("\n")
            if line.startswith("\0"):
                commit, date = line[1:].split(" ")
            elif line.startswith("+++ "):
                path = line[6:] if line.startswith("+++ b/") else ""
            elif line.startswith("+") and path and path.rsplit("/", 1)[-1] not in LOCKFILES:
                for s, value in scan_secrets(line[1:]):
                    ident = (value, path) if s.id == "SECRET-PRIVATE-KEY" else value
                    if ident not in self.reported:                     # déjà signalé dans les fichiers actuels
                        found[(s.id, ident)] = (s, value, commit, date, path)   # garde le commit le plus ancien
        p.wait()
        state = "retiré du code mais toujours récupérable"
        for (sid, _), (s, value, commit, date, path) in found.items():
            self.add("HIST-" + sid, "C24", f"{s.title} dans l'historique Git", s.severity, "medium" if s.id == "SECRET-GENERIC" else "high",
                     path, 0, f"{redact(value)} — commit {commit[:10]} du {date}, {state}",
                     "Tout clone du dépôt contient encore cette valeur.",
                     "Révoquer et remplacer la clé chez le fournisseur. La réécriture de l'historique vient ensuite, et reste facultative.",
                     798, key=hashlib.sha256(value.encode()).hexdigest())

    # -- fichiers exposés et environnement
    def exposed(self, tracked):
        public = re.compile(r"(^|/)(public|static|www|htdocs|public_html|wwwroot)/")
        risky = re.compile(r"(^|/)(\.env[^/]*|\.git|\.htpasswd|id_rsa|[^/]+\.(sql|sqlite3?|db|bak|old|orig|swp|pem|key|p12|pfx|dump|log|map))$", re.I)
        private = re.compile(r"(^|/)(\.env(\.\w+)?|\.htpasswd|id_rsa|id_ed25519|[^/]+\.(pem|key|p12|pfx|sqlite3?|dump|bak)|"
                             r"service-?account[^/]*\.json|credentials\.json)$", re.I)
        for rel in self.files:
            name = rel.rsplit("/", 1)[-1]
            if ENV_SAMPLE.search(name):
                continue
            if public.search(rel) and risky.search(rel):
                sev = "medium" if name.endswith((".map", ".log")) else "critical"
                self.add("FILE-PUBLIC", "C23", "Fichier sensible dans un dossier public", sev, "high", rel, 0, "",
                         "Ce fichier est téléchargeable par n'importe qui.", "Le sortir du dossier public et remplacer les secrets qu'il contient.", 552)
            elif tracked is not None and rel in tracked and private.search(rel):
                self.add("FILE-TRACKED", "C23", "Fichier sensible suivi par Git", "high", "medium", rel, 0, "",
                         "Il est partagé avec toute personne ayant accès au dépôt.",
                         "git rm --cached + ajout au .gitignore (le fichier local est conservé), puis rotation des secrets.", 538)
        envs = [r for r in self.files if ENV_NAME.match(r.rsplit("/", 1)[-1]) and not ENV_SAMPLE.search(r)]
        ignore = "\n".join(t or "" for r, t in self.files.items() if r.endswith(".gitignore"))
        if tracked is not None and any(self.files[r] is not None for r in self.files if r.endswith(CODE_EXT)) and not re.search(r"^\s*[*/]*\.env", ignore, re.M):
            self.add("ENV-NOT-IGNORED", "C11", ".env absent du .gitignore", "high" if envs else "medium", "high", ".gitignore", 0, "",
                     "Un simple « git add . » publierait les secrets.", "Ajouter .env et .env.* avec une exception !.env.example.", 538)
        used, declared = set(), set()
        for rel, text in self.source():
            name = rel.rsplit("/", 1)[-1]
            if ENV_NAME.match(name) or ENV_SAMPLE.search(name):
                declared |= set(re.findall(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]+)\s*=", text, re.M))
            elif rel.endswith(CODE_EXT) and not TEST_PATH.search(rel):
                used |= set(re.findall(r"(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]+)", text))
                used |= set(re.findall(r"(?:environ(?:\.get)?|getenv)[\[(]\s*[\"']([A-Z][A-Z0-9_]+)", text))
        missing = sorted(used - declared - {"NODE_ENV", "PORT", "CI", "MODE", "DEV", "PROD", "SSR", "BASE_URL", "PATH", "HOME", "VERCEL_URL", "VERCEL_ENV", "NEXT_RUNTIME"})
        if missing:
            self.add("ENV-UNDOCUMENTED", "C11", "Variables d'environnement utilisées mais non documentées", "low", "medium", "", 0,
                     ", ".join(missing[:15]) + ("…" if len(missing) > 15 else ""), "Un oubli au déploiement peut désactiver une protection sans prévenir.",
                     "Compléter .env.example et valider les variables au démarrage.", 1188, key="env")

    # -- protections absentes : une absence se vérifie sur tout le projet
    def structure(self):
        # Un « // app.use(helmet()) » commenté ne protège rien.
        live = lambda t: re.sub(r"^\s*(?://|#(?!!)|--|\*).*$|/\*[\s\S]*?\*/", "", t, flags=re.M)  # noqa: E731
        code = [(r, live(t)) for r, t in self.source() if r.endswith(CODE_EXT) and not TEST_PATH.search(r)]
        conf = [(r, t if r.endswith((".sql", ".json", ".txt", ".toml")) else live(t)) for r, t in self.source() if not r.endswith(".md")]
        blob = "\n".join(t for _, t in code)
        allt = "\n".join(t for _, t in conf)
        has = lambda rx, src=allt: re.search(rx, src, re.I) is not None  # noqa: E731
        # Une protection installée mais jamais appelée ne compte pas : les manifestes sont exclus.
        # Dans une page HTML, seule une vraie balise meta compte, pas un texte qui parle de CSP.
        inuse = "\n".join("\n".join(re.findall(r"<meta[^>]+http-equiv[^>]*>", t, re.I)) if r.endswith((".html", ".htm")) else t
                          for r, t in conf if not re.search(r"(package|composer)\.json$|requirements.*\.txt$|pyproject\.toml$|Gemfile$", r))
        manifests = "\n".join(t for r, t in conf if re.search(r"(package|composer)\.json$|requirements.*\.txt$|pyproject\.toml$|Gemfile$", r))
        nextjs = has(r'"next"\s*:', manifests)
        # Une bibliothèque sans serveur n'a pas besoin de ces protections.
        server = nextjs or has(r'"(express|fastify|koa|hono|@nestjs/core|@sveltejs/kit|nuxt|@remix-run/node)"\s*:|^\s*"?(flask|django|fastapi|laravel/framework|symfony)|\brails\b', manifests) \
            or has(r"\bexpress\(\)|createServer\(|Flask\(__name__|FastAPI\(", blob) or any(r.endswith(".php") for r, _ in code)
        self.stack = [n for n, rx in (("Next.js", r'"next"\s*:'), ("Express", r'"express"\s*:'), ("Fastify", r'"fastify"\s*:'),
                                      ("NestJS", r'"@nestjs/core"'), ("SvelteKit", r'"@sveltejs/kit"'), ("Nuxt", r'"nuxt"\s*:'),
                                      ("React/Vite", r'"vite"\s*:'), ("Supabase", r'"@supabase/'), ("Firebase", r'"firebase(-admin)?"\s*:'),
                                      ("Prisma", r'"@prisma/client"'), ("MongoDB", r'"mongo(ose|db)"\s*:'), ("Stripe", r'"stripe"\s*:|^stripe\b'),
                                      ("Django", r"\bdjango\b"), ("Flask", r"\bflask\b"), ("FastAPI", r"\bfastapi\b"),
                                      ("Laravel", r"laravel/framework"), ("Rails", r"\brails\b"))
                      if re.search(rx, manifests, re.I | re.M)]
        absent = lambda *a: self.add(*a[:5], "", 0, "", a[5], a[6], a[7], key="absent")  # noqa: E731
        if server:
            if not has(r"rate.?limit|throttl|ratelimit|slowapi|flask.?limiter|django.?axes|rack.?attack|arcjet|bottleneck", inuse):
                absent("MISSING-RATE-LIMIT", "C12", "Aucune limitation de débit trouvée", "high", "medium",
                       "Connexion, réinitialisation, envoi d'e-mails et appels IA peuvent être répétés sans fin.",
                       "Commencer par ces routes, avec un compteur partagé (Redis, base) si l'hébergement est serverless. Vérifier si le CDN le fait déjà.", 770)
            if not has(r"content-security-policy|contentSecurityPolicy|helmet|secure_headers|flask.?talisman|SecurityMiddleware", inuse):
                absent("MISSING-HEADERS", "C14", "Aucun en-tête de sécurité configuré", "medium", "medium",
                       "Pas de défense en profondeur contre XSS, clickjacking et déclassement HTTPS.",
                       "nosniff, Referrer-Policy et frame-ancestors tout de suite ; CSP d'abord en Report-Only ; HSTS par paliers.", 693)
            if not has(r"strict-transport-security|\bhsts\b|helmet|SECURE_SSL_REDIRECT|forceScheme|force_ssl|x-forwarded-proto|vercel|netlify|cloudflare|fly\.toml|return 301 https|caddy"):
                absent("MISSING-HTTPS", "C04", "Aucune trace d'une redirection vers HTTPS", "medium", "low",
                       "Souvent assuré par l'hébergeur : à vérifier avec probe.py sur le site.",
                       "Rediriger au niveau de l'hébergeur ou du proxy, puis ajouter HSTS.", 319)
            if not has(r"\b(sentry|winston|pino|bunyan|morgan|datadog|logtail|axiom|newrelic|structlog|loguru|audit_?logs?)\b|logging\.getLogger|Log::"):
                absent("MISSING-LOGS", "C08", "Aucune journalisation structurée trouvée", "medium", "medium",
                       "Une attaque ne laisserait aucune trace exploitable.",
                       "Journaliser échecs de connexion, refus d'accès, actions admin et paiements, avec une alerte sur les pics.", 778)
            if code and any(r.endswith((".js", ".ts", ".tsx", ".mjs")) for r, _ in code) and has(r"req\.body|\.json\(\)", blob) and \
                    not has(r'"(zod|joi|yup|valibot|ajv|class-validator|express-validator|superstruct|@sinclair/typebox|arktype|celebrate|@hapi/joi)"\s*:', manifests):
                absent("MISSING-VALIDATION", "C06", "Aucune bibliothèque de validation trouvée", "medium", "medium",
                       "Les contrôles du formulaire côté navigateur se contournent en une requête.",
                       "Valider chaque entrée côté serveur avec un schéma strict, d'abord en mode « journaliser sans bloquer ».", 20)
            if has(r"express-session|cookie-session|res\.cookie\(", blob) and not has(r"csrf|csurf|sameSite|sec-fetch-site", blob):
                absent("MISSING-CSRF", "C16", "Sessions par cookie sans protection CSRF visible", "high", "medium",
                       "Un autre site peut déclencher des actions au nom de l'utilisateur.",
                       "sameSite: 'lax' + contrôle de l'en-tête Origin sur les écritures ; exclure les webhooks signés.", 352)

        for rel, text in code:
            low = text.lower()
            if re.search(r"(^|/)(app|pages|src|routes)/(.*/)?(api/)?(.*/)?admin(/|\.)", rel) and re.search(r"route\.(ts|js)$|/api/.*\.(ts|js)$|actions?\.(ts|js)$|\+server\.(ts|js)$", rel) \
                    and not re.search(r"session|getuser|getclaims|requireadmin|isadmin|\bauth\b|auth\(|clerk|verifytoken|authorization", low):
                self.add("ADMIN-API-OPEN", "C09", "API d'administration sans contrôle visible", "critical", "medium", rel, 1, "",
                         "Protéger la page ne protège pas l'API qu'elle appelle.",
                         "Vérifier session puis rôle au début de chaque handler, avec une fonction commune.", 862)
            if "stripe" in low and re.search(r"webhook", rel + low) and re.search(r"checkout\.session\.completed|payment_intent\.succeeded|invoice\.paid", low) \
                    and not re.search(r"constructevent|webhooks?\.construct_event", low):
                self.add("PAY-WEBHOOK-UNSIGNED", "C19", "Webhook de paiement sans vérification de signature", "critical", "high", rel, 1, "",
                         "N'importe qui peut simuler un paiement réussi.",
                         "stripe.webhooks.constructEvent avec le corps brut de la requête, et ignorer les événements déjà traités.", 345)
            if re.search(r"reset[-_ ]?password|password[-_ ]?reset|forgot[-_ ]?password", rel + low) and re.search(r"(reset\w*token|token)\w*\s*[:=]", low) \
                    and re.search(r"\breq(uest)?\b", low) and "localstorage" not in low \
                    and not re.search(r"expir|maxage|max_age|\bttl\b|resetpasswordforemail|sendpasswordresetemail", low):
                self.add("RESET-NO-EXPIRY", "C17", "Lien de réinitialisation sans expiration visible", "high", "medium", rel, 1, "",
                         "Un ancien e-mail suffit pour reprendre le compte.",
                         "Durée de 15 à 60 minutes, usage unique, hash du jeton en base, sessions fermées après changement.", 640)

        # RLS : comparer tables créées et tables protégées dans toutes les migrations.
        if has(r"supabase", manifests) or any("supabase/" in r for r in self.files):
            sql = "\n".join(re.sub(r"--[^\n]*", "", t) for r, t in conf if r.endswith(".sql"))
            ident = r"(?:\"?(\w+)\"?\.)?\"?(\w+)\"?"
            made = {t for s, t in re.findall(r"create\s+table\s+(?:if\s+not\s+exists\s+)?" + ident, sql, re.I) if s.lower() in ("", "public")}
            safe = {t for _, t in re.findall(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?" + ident + r"\s+enable\s+row\s+level", sql, re.I)}
            for t in sorted(made - safe):
                self.add("DB-RLS-MISSING", "C03", f"Table « {t} » créée sans RLS", "critical", "medium", "", 0, f"table {t}",
                         "Avec la clé publique du site, n'importe qui peut lire ou modifier cette table.",
                         "Lister les requêtes qui l'utilisent, écrire les policies correspondantes, puis activer la RLS dans la même migration.", 284, key=t)
            if not sql:
                self.notes.append("Supabase détecté, mais aucune migration SQL dans le dépôt : vérifier la RLS dans le tableau de bord (Security Advisor).")

    # -- dépendances
    def dependencies(self, osv):
        packages = {}
        for rel, text in self.files.items():
            name = rel.rsplit("/", 1)[-1]
            if name in LOCKFILES and text:
                try:
                    for (eco, pkg, ver), dev in read_lockfile(name, text).items():
                        k = (eco, pkg, ver)
                        packages[k] = (rel, dev and packages.get(k, ("", True))[1])
                except (ValueError, KeyError, TypeError, AttributeError):
                    self.notes.append(f"{rel} illisible : dépendances non vérifiées.")
        manifests = [r for r in self.files if r.endswith("package.json")]
        if not packages:
            self.notes.append("Aucun fichier de verrouillage exploitable : versions des dépendances non vérifiées.")
            if manifests:
                self.add("DEP-NO-LOCKFILE", "C21", "Pas de fichier de verrouillage", "medium", "high", manifests[0], 0, "",
                         "Chaque installation peut récupérer des versions différentes, donc une version piégée.",
                         "Générer et versionner le lockfile, puis utiliser npm ci en production.", 1357)
        feed = json.loads((DATA / "advisories.json").read_text("utf-8")) if (DATA / "advisories.json").exists() else {}
        self.feed_date = feed.get("generated", "")
        if self.feed_date:
            age = (datetime.date.today() - datetime.date.fromisoformat(self.feed_date)).days
            if age > 21:
                self.notes.append(f"Base d'avis locale vieille de {age} jours : mettre le plugin à jour ou utiliser --osv.")
        hits = {}
        index = feed.get("packages", {})
        for (eco, pkg, ver), (rel, dev) in packages.items():
            for adv in index.get(f"{eco}:{pkg}", []):
                if affected(ver, adv["ranges"]):
                    hits.setdefault((eco, pkg, ver), {})[adv["id"]] = dict(adv, rel=rel, dev=dev)
        if osv and packages:
            self.osv(packages, hits)
        for (eco, pkg, ver), advs in sorted(hits.items()):
            best = min(advs.values(), key=lambda a: (not a.get("kev"), SEV.index(a["sev"])))
            sev = best["sev"] if not best["dev"] else {"critical": "medium", "high": "low"}.get(best["sev"], "low")
            if best.get("kev"):
                sev = "critical"
            fixes = sorted({f for a in advs.values() for i, f, l in a["ranges"] if f and affected(ver, [[i, f, l]])}, key=lambda v: str(v))
            label = "exploitée activement (CISA KEV), " if best.get("kev") else ""
            self.add("DEP-VULNERABLE", "C21", f"{pkg} {ver} : {label}{len(advs)} avis de sécurité" + (" (dépendance de développement)" if best["dev"] else ""),
                     sev, "high", best["rel"], 0, ", ".join(sorted(advs)[:6]) + (f" ; corrigé en {', '.join(fixes[:4])}" if fixes else " ; pas de version corrigée connue"),
                     "Faille publique, donc cherchée par des robots. Vérifier si la fonction touchée est réellement utilisée.",
                     "Mettre à jour vers la plus petite version corrigée, un paquet à la fois, et relancer les tests. Jamais « audit fix --force ».", 1395, key=f"{eco}{pkg}{ver}")
        self.package_count = len(packages)
        self.unused(manifests)

    def osv(self, packages, hits):
        """Interroge osv.dev : envoie les NOMS et VERSIONS des paquets, rien d'autre."""
        import urllib.request
        url = os.environ.get("OSV_URL", "https://api.osv.dev")

        def call(path, body=None):
            req = urllib.request.Request(url + path, data=json.dumps(body).encode() if body else None, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        keys, ids, details = list(packages), {}, {}
        try:
            for i in range(0, len(keys), 500):
                part = keys[i:i + 500]
                res = call("/v1/querybatch", {"queries": [{"package": {"ecosystem": e, "name": p}, "version": v} for e, p, v in part]})
                for k, r in zip(part, res.get("results", [])):
                    for v in (r or {}).get("vulns", []):
                        ids.setdefault(v["id"], []).append(k)
            for vid in list(ids)[:200]:
                details[vid] = call("/v1/vulns/" + vid)
        except Exception as e:
            self.notes.append(f"osv.dev injoignable ({type(e).__name__}) : seule la base locale a été utilisée.")
        if len(ids) > 200:
            self.notes.append(f"osv.dev : {len(ids)} avis trouvés, détail limité aux 200 premiers.")
        for vid, d in details.items():
            level = str((d.get("database_specific") or {}).get("severity", "")).lower()
            sev = "critical" if vid.startswith("MAL-") else {"moderate": "medium"}.get(level, level if level in SEV else "medium")
            for k in ids[vid]:
                names = {vid, *d.get("aliases", [])}
                if names & set(hits.get(k, {})):
                    continue
                rngs = []
                for a in d.get("affected", []):
                    if a.get("package", {}).get("name", "").lower() == k[1].lower():
                        for r in a.get("ranges", []):
                            intro = ""
                            for ev in r.get("events", []):
                                intro = ev.get("introduced", intro)
                                if "fixed" in ev:
                                    rngs.append([intro, ev["fixed"], ""])
                rel, dev = packages[k]
                hits.setdefault(k, {})[vid] = dict(id=vid, sev=sev, ranges=rngs, rel=rel, dev=dev)

    def unused(self, manifests):
        """Paquets npm jamais cités : de simples pistes, car certains se chargent sans import."""
        implicit = re.compile(r"^@types/|eslint|prettier|typescript|tailwind|postcss|autoprefixer|^babel|^@babel|plugin|preset|loader|^react-dom$|"
                              r"^sharp$|^pg$|^mysql2$|^sqlite3$|^better-sqlite3$|husky|lint-staged|^@next/|driver|adapter|^encoding$")
        for m in manifests:
            if TEST_PATH.search(m):
                continue
            try:
                data = json.loads(self.files[m] or "")
                deps, scripts = data.get("dependencies") or {}, " ".join((data.get("scripts") or {}).values())
            except (ValueError, AttributeError):
                continue
            base = m[:-len("package.json")]
            blob = scripts + "\n" + "\n".join(t for r, t in self.files.items() if t and r.startswith(base) and r != m
                                              and r.rsplit("/", 1)[-1] not in LOCKFILES and not r.endswith(".md"))
            names = [d for d in deps if not implicit.search(d) and not re.search(r"(?<![\w@/-])" + re.escape(d) + r"(?![\w-])", blob)]
            if names:
                self.add("DEP-UNUSED", "C22", "Paquets probablement inutilisés", "info", "low", m, 0, ", ".join(sorted(names)[:25]),
                         "Chaque paquet ajoute du code tiers et des failles possibles.",
                         "Confirmer avec une recherche, retirer un par un, puis lancer build et tests.", 1104, key="unused")

    # -- exceptions acceptées
    def exceptions(self):
        text = self.files.get(".security-audit-ignore.json")
        if not text:
            return []
        try:
            items = json.loads(text)["ignore"]
            rules = {i["fingerprint"]: (i["reason"], datetime.date.fromisoformat(i["until"])) for i in items}
        except (ValueError, KeyError, TypeError):
            self.notes.append(".security-audit-ignore.json invalide : aucune exception appliquée (fingerprint, reason et until sont obligatoires).")
            return []
        kept, ignored = [], []
        for f in self.findings:
            r = rules.get(f["fingerprint"])
            if r and r[0] and r[1] >= datetime.date.today():
                ignored.append(dict(f, reason=r[0], until=str(r[1])))
            else:
                kept.append(f)
        self.findings = kept
        return ignored

    def run(self, history=True, max_commits=5000, osv=False):
        self.load()
        listed = git_lines(self.root, "ls-files", "-c")
        tracked = set(listed) if listed is not None else None
        self.patterns()
        self.secrets(tracked)
        self.exposed(tracked)
        self.structure()
        self.dependencies(osv)
        if history:
            self.history(max_commits)
        else:
            self.notes.append("Historique Git non vérifié (--no-history).")
        if self.skipped:
            self.notes.append(f"{self.skipped} fichier(s) trop gros ou illisibles, non analysés.")
        ignored = self.exceptions()
        self.findings.sort(key=lambda f: (SEV.index(f["severity"]), ["high", "medium", "low"].index(f["confidence"]), f["control"], f["path"], f["line"]))
        counts = {s: sum(f["severity"] == s for f in self.findings) for s in SEV}
        controls = {}
        for c, label in CONTROLS.items():
            hit = [f for f in self.findings if f["control"] == c and f["severity"] != "info"]
            status = "signalement" if hit else ("à lire" if c in ALWAYS_REVIEW else "rien détecté")
            if c == "C24" and not hit and any("istorique" in n for n in self.notes):
                status = "partiel"
            if c == "C21" and not hit and not self.package_count:
                status = "à lire"
            controls[c] = dict(label=label, status=status, count=len(hit))
        return dict(root=self.root.name, date=str(datetime.date.today()), files=sum(t is not None for t in self.files.values()), packages=self.package_count,
                    advisories_date=self.feed_date, stack=self.stack, counts=counts, controls=controls, findings=self.findings, ignored=ignored, notes=self.notes)


def markdown(r, limit=15):
    esc = lambda s: str(s).replace("`", "'").replace("|", "\\|").replace("\n", " ")  # noqa: E731
    o = [f"# Pré-audit de sécurité : {esc(r['root'])}", "",
         f"{r['date']} · {r['files']} fichiers · {r['packages']} dépendances · avis du {r['advisories_date'] or 'non disponible'}"
         + (f" · {', '.join(r['stack'])}" if r["stack"] else ""), "",
         "Signalements automatiques, à confirmer en lisant le code. L'absence de signalement ne prouve pas l'absence de faille.", "",
         "| " + " | ".join(SEV_FR[s] for s in SEV) + " |", "|" + "---|" * 5, "| " + " | ".join(str(r["counts"][s]) for s in SEV) + " |", ""]
    if r["notes"]:
        o += ["**Limites de ce passage**", ""] + [f"- {n}" for n in r["notes"]] + [""]
    o += ["## Contrôles", "", "| Contrôle | État |", "|---|---|"]
    o += [f"| {c} {d['label']} | {d['status']}{' (' + str(d['count']) + ')' if d['count'] else ''} |" for c, d in r["controls"].items()] + [""]
    groups = {}
    for f in r["findings"]:
        title = f["rule"] if f["rule"] in ("DEP-VULNERABLE",) else f["title"]
        groups.setdefault((f["severity"], f["rule"], title), []).append(f)
    for sev in SEV:
        part = [(k, v) for k, v in groups.items() if k[0] == sev]
        if part:
            o += [f"## {SEV_FR[sev]}", ""]
        for (_, rule, title), items in part:
            f = items[0]
            o += [f"### {'Dépendances vulnérables' if rule == 'DEP-VULNERABLE' else title} ({len(items)})", "",
                  f"`{rule}` · {f['control']} · CWE-{f['cwe']} · confiance {CONF_FR[f['confidence']]}", "", f["why"], "", f"**Piste :** {f['fix']}", ""]
            for i in items[:limit]:
                where = f"{esc(i['path'])}{':' + str(i['line']) if i['line'] else ''}" or "projet"
                extra = f"{esc(i['title'])} — {esc(i['snippet'])}" if rule == "DEP-VULNERABLE" else esc(i["snippet"])
                o.append(f"- `{where}` [{i['fingerprint']}]" + (f" : `{extra}`" if extra else ""))
            if len(items) > limit:
                o.append(f"- … et {len(items) - limit} autres (voir --format json)")
            o.append("")
    if r["ignored"]:
        o += ["## Exceptions acceptées", ""] + [f"- {i['title']} [{i['fingerprint']}] jusqu'au {i['until']} : {esc(i['reason'])}" for i in r["ignored"]]
    return "\n".join(o) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Audit statique en lecture seule d'une application web.")
    ap.add_argument("path")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out", help="fichier de sortie (par défaut : écran)")
    ap.add_argument("--osv", action="store_true", help="interroger osv.dev (envoie noms et versions des paquets)")
    ap.add_argument("--no-history", action="store_true")
    ap.add_argument("--max-commits", type=int, default=5000)
    ap.add_argument("--fail-on", choices=SEV[:4], help="code de sortie 1 dès ce niveau (pour la CI)")
    a = ap.parse_args(argv)
    if not Path(a.path).is_dir():
        ap.error(f"dossier introuvable : {a.path}")
    r = Audit(a.path).run(not a.no_history, a.max_commits, a.osv)
    text = json.dumps(r, ensure_ascii=False, indent=2) if a.format == "json" else markdown(r)
    if a.out:
        Path(a.out).write_text(text, "utf-8")
        print(f"Rapport écrit : {a.out}")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(text)
    return 1 if a.fail_on and any(r["counts"][s] for s in SEV[:SEV.index(a.fail_on) + 1]) else 0


if __name__ == "__main__":
    sys.exit(main())
