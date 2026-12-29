"""Règles de détection par motif.

Chaque règle porte ses propres exemples : `bad` doit être détecté, `good` ne doit
pas l'être. Les tests et la mise à jour automatique le vérifient pour TOUTES les
règles : une règle sans exemples, ou qui rate les siens, bloque la publication.

Les faux secrets des exemples s'écrivent {A24} (24 caractères alphanumériques) et
sont développés au moment du test : le dépôt ne contient ainsi aucune chaîne
ressemblant à une vraie clé, que GitHub refuserait au push.

confidence : high = presque toujours un vrai problème ; medium = lire le contexte ;
low = simple piste.
"""
import hashlib
import re

JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro")
PY = (".py",)
PHP = (".php",)
RB = (".rb",)
SQL = (".sql",)
TPL = (".html", ".htm", ".ejs", ".hbs", ".jinja", ".jinja2", ".j2", ".twig", ".erb")
YML = (".yml", ".yaml")

# Donnée contrôlée par l'utilisateur, côté JS serveur.
REQ = r"(?:\breq(?:uest)?\.(?:body|query|params)|\bctx\.(?:query|params|request\.body)|searchParams\.get)"
SENSITIVE = r"(?:token|session|jwt|auth|sid)"


def expand(text):
    """Remplace {A24} par 24 caractères déterministes et variés."""
    def rep(m):
        n, out, i = int(m.group(1)), "", 0
        while len(out) < n:
            h = hashlib.sha256(f"exemple-{i}".encode()).hexdigest()
            out += "".join(c.upper() if k % 3 == 0 else c for k, c in enumerate(h))
            i += 1
        return out[:n]
    return re.sub(r"\{A(\d+)\}", rep, text)


class Rule:
    def __init__(self, id, control, title, severity, confidence, cwe, exts, pattern,
                 why, fix, bad, good, not_match=None, not_near=None, near=5,
                 not_file=None, only_path=None, redact=False, flags=0):
        self.id, self.control, self.title = id, control, title
        self.severity, self.confidence, self.cwe = severity, confidence, cwe
        self.exts, self.why, self.fix = exts, why, fix
        self.bad, self.good, self.near, self.redact = bad, good, near, redact
        self.re = re.compile(pattern, re.M | flags)
        self.not_match = re.compile(not_match, re.I) if not_match else None
        self.not_near = re.compile(not_near, re.I) if not_near else None
        self.not_file = re.compile(not_file, re.I) if not_file else None
        self.only_path = re.compile(only_path, re.I) if only_path else None

    def applies(self, path):
        p = path.lower()
        ok = self.exts is None or p.endswith(self.exts)
        return ok and (self.only_path is None or bool(self.only_path.search(path)))

    def find(self, text, lines=None):
        """Renvoie les numéros de ligne (base 1) et le texte trouvé."""
        if self.not_file and self.not_file.search(text):
            return
        lines = lines if lines is not None else text.splitlines()
        seen = set()
        for m in self.re.finditer(text):
            if self.not_match and self.not_match.search(m.group(0)):
                continue
            n = text.count("\n", 0, m.start()) + 1
            # Un motif multiligne peut commencer par un saut de ligne.
            n += len(m.group(0)) - len(m.group(0).lstrip("\n"))
            if n in seen:
                continue
            line = lines[n - 1].strip() if n <= len(lines) else ""
            if line.startswith(("//", "#", "* ", "/*", "--", "<!--")):
                continue
            if self.not_near:
                ctx = "\n".join(lines[max(0, n - 1 - self.near): n + self.near])
                if self.not_near.search(ctx):
                    continue
            seen.add(n)
            yield n, m.group(0)


I = re.I
RULES = [
    # ---------------------------------------------------------------- C01 auth
    Rule("AUTH-JWT-NONE", "C01", "Signature JWT désactivée", "critical", "high", 347, JS + PY + PHP + RB,
         r"algorithms?[\"']?\s*[:=]\s*\[?\s*[\"']none[\"']|verify_signature[\"']?\s*[:=]\s*False",
         "N'importe qui peut fabriquer un jeton et se connecter comme un autre utilisateur.",
         "Vérifier la signature avec un algorithme fixé explicitement (HS256, RS256 ou EdDSA).",
         ["jwt.verify(t, k, { algorithms: ['none'] })", "jwt.decode(t, options={'verify_signature': False})"],
         ["jwt.verify(t, k, { algorithms: ['HS256'] })"], flags=I),
    Rule("AUTH-JWT-DECODE-ONLY", "C01", "JWT décodé sans vérification de signature", "medium", "medium", 347, JS,
         r"\bjwt\.decode\(|\bjwtDecode\(|\bdecodeJwt\(",
         "Décoder n'est pas vérifier : si une décision d'accès en dépend côté serveur, elle est falsifiable.",
         "Utiliser jwt.verify / jwtVerify côté serveur. Décoder reste acceptable pour un simple affichage.",
         ["const u = jwt.decode(token)"], ["const u = jwt.verify(token, secret)"], not_file=r"jwtVerify\(|jwt\.verify\(|localStorage|@angular/|[\"']use client[\"']"),
    Rule("AUTH-JWT-HARDCODED-SECRET", "C01", "Secret JWT écrit dans le code", "critical", "high", 798, JS + PY,
         r"\bjwt\.(?:sign|verify|encode|decode)\([^;\n]{0,200}?,\s*[\"'][^\"'\n]{1,80}[\"']\s*[,)]",
         "Quiconque lit le dépôt peut signer des jetons valides.",
         "Lire le secret depuis l'environnement (32 octets aléatoires ou plus) puis le remplacer : les sessions en cours expireront.",
         ["jwt.sign({ id: 1 }, 'monsecret')", "jwt.encode(payload, \"abc\", algorithm='HS256')"],
         ["jwt.sign({ id: 1 }, process.env.JWT_SECRET)", "jwt.encode(payload, SECRET, algorithm='HS256')", "jwt.encode(payload, SECRET, 'HS256')"],
         not_match=r"[\"'](?:(?:HS|RS|ES|PS)\d{3}|EdDSA)[\"']\s*[,)]$", redact=True),
    Rule("AUTH-CLIENT-ROLE", "C01", "Rôle ou identité lus depuis localStorage", "high", "medium", 602, JS,
         r"localStorage\.getItem\(\s*[\"'`](?:role|userRole|isAdmin|is_admin|admin|isLoggedIn|loggedIn|authenticated)[\"'`]",
         "L'utilisateur modifie localStorage librement : ce n'est pas un contrôle d'accès.",
         "Contrôler session et rôle côté serveur sur chaque route ; ne garder le client que pour l'affichage.",
         ["if (localStorage.getItem('isAdmin')) show()"], ["const theme = localStorage.getItem('theme')"]),
    Rule("AUTH-TOKEN-LOCALSTORAGE", "C01", "Jeton de session stocké dans localStorage", "medium", "medium", 922, JS + TPL,
         r"localStorage\.setItem\(\s*[\"'`][^\"'`]*(?:token|jwt|session)",
         "La moindre faille XSS permet de voler la session.",
         "Préférer un cookie HttpOnly + Secure + SameSite. Prévoir une période où les deux sont acceptés pour ne déconnecter personne.",
         ["localStorage.setItem('access_token', t)"], ["localStorage.setItem('theme', 'dark')"], flags=I),
    Rule("AUTH-HARDCODED-PASSWORD", "C01", "Mot de passe comparé à une valeur en dur", "critical", "high", 798, JS + PY + PHP + RB,
         r"\bpass(?:word|wd)?\s*={2,3}\s*[\"'][^\"'\n]{3,}[\"']",
         "Le mot de passe est lisible par quiconque voit le code, y compris le JavaScript du navigateur.",
         "Passer par une vraie authentification serveur avec mot de passe haché.",
         ["if (password === 'admin123') login()"], ["if (password === '') return", "if (password === confirm) ok()"], redact=True, flags=I),
    Rule("AUTH-SUPABASE-GETSESSION", "C01", "getSession() Supabase utilisé côté serveur", "medium", "low", 345, (".ts", ".js", ".tsx", ".mjs"),
         r"\.auth\.getSession\(\)",
         "Côté serveur, getSession() lit le cookie sans le faire revalider : il est falsifiable.",
         "Côté serveur, utiliser getUser() ou getClaims(), qui vérifient le jeton.",
         ["const { data } = await supabase.auth.getSession()"], ["const { data } = await supabase.auth.getUser()"],
         not_file=r"[\"']use client[\"']|\.auth\.getUser\(|\.auth\.getClaims\(",
         only_path=r"(^|/)(api|server|middleware|proxy|route|actions?|lib)[/.\w-]*"),

    # ------------------------------------------------------------- C02 secrets
    Rule("KEY-PUBLIC-PREFIX", "C02", "Secret exposé au navigateur par son préfixe", "critical", "high", 200, None,
         r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_\w*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|OPENAI|ANTHROPIC|DATABASE_URL)\w*",
         "Ces préfixes copient la valeur dans le JavaScript public : elle est déjà lisible par tous.",
         "Déplacer l'appel dans une route serveur, retirer le préfixe, puis révoquer la clé et la remplacer.",
         ["const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY", "VITE_SUPABASE_SERVICE_ROLE_KEY=x"],
         ["process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY", "process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", "process.env.OPENAI_API_KEY"], redact=True),
    Rule("KEY-DANGEROUS-BROWSER", "C02", "SDK d'IA appelé depuis le navigateur", "high", "high", 200, JS,
         r"dangerouslyAllowBrowser\s*:\s*true",
         "La clé API part dans le navigateur : n'importe qui peut l'utiliser à tes frais.",
         "Créer une route serveur authentifiée et limitée en débit qui fait l'appel.",
         ["new OpenAI({ apiKey, dangerouslyAllowBrowser: true })"], ["new OpenAI({ apiKey })"]),
    Rule("KEY-SERVICE-ROLE-CLIENT", "C02", "Clé service_role dans un composant client", "critical", "high", 200, JS,
         r"\A\s*[\"']use client[\"'][\s\S]{0,40000}?SERVICE_ROLE",
         "service_role contourne toutes les règles RLS : accès complet à la base.",
         "La réserver à un module serveur (import \"server-only\") et la remplacer si elle a été déployée.",
         ["'use client'\nconst c = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY)"],
         ["import 'server-only'\nconst c = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY)"]),

    # ------------------------------------------------------------------ C03 db
    Rule("DB-FIREBASE-OPEN", "C03", "Règles Firebase ouvertes à tous", "critical", "high", 284, (".rules", ".json"),
         r"allow\s+[\w\s,]{3,40}:\s*if\s+true|allow\s+(?:read|write)[\w\s,]*;|\"\.(?:read|write)\"\s*:\s*\"?true\"?",
         "Toute personne connaissant l'identifiant du projet peut lire ou modifier la base.",
         "Exiger request.auth et vérifier le propriétaire. Tester avec l'émulateur avant de déployer.",
         ["allow read, write: if true;", "\".read\": true"],
         ["allow read: if request.auth.uid == userId;", "\".read\": \"auth != null\""]),
    Rule("DB-FIREBASE-TESTMODE", "C03", "Règles Firebase en mode test (date limite)", "high", "high", 284, (".rules",),
         r"if\s+request\.time\s*<\s*timestamp",
         "Base ouverte à tous jusqu'à la date, puis application en panne ensuite.",
         "Remplacer par de vraies règles fondées sur request.auth.",
         ["allow read, write: if request.time < timestamp.date(2026, 1, 1);"], ["allow read: if request.auth != null;"]),
    Rule("DB-RLS-DISABLED", "C03", "RLS désactivée explicitement", "critical", "high", 284, SQL,
         r"disable\s+row\s+level\s+security",
         "Avec Supabase, la clé publique suffit alors pour lire toute la table.",
         "Écrire les policies d'abord, puis activer la RLS dans la même migration pour ne rien couper.",
         ["ALTER TABLE users DISABLE ROW LEVEL SECURITY;"], ["ALTER TABLE users ENABLE ROW LEVEL SECURITY;"], flags=I),
    Rule("DB-RLS-ALWAYS-TRUE", "C03", "Policy RLS toujours vraie", "high", "medium", 284, SQL,
         r"create\s+policy[^;]{0,400}?(?:using|with\s+check)\s*\(\s*true\s*\)",
         "La RLS est active mais laisse tout passer. Légitime seulement pour une lecture de données publiques.",
         "Comparer auth.uid() à la colonne propriétaire. Garder true uniquement en SELECT sur du contenu public.",
         ["CREATE POLICY p ON notes FOR ALL USING (true);"], ["CREATE POLICY p ON notes USING (auth.uid() = user_id);"], flags=I),
    Rule("DB-RLS-USER-METADATA", "C03", "Droit fondé sur user_metadata", "critical", "high", 285, SQL,
         r"\b(?:raw_)?user_meta_?data\b[^;\n]{0,80}(?:role|admin|plan)",
         "Chaque utilisateur peut modifier ses propres user_metadata, donc se nommer administrateur.",
         "Stocker le rôle dans app_metadata ou une table non modifiable par l'utilisateur.",
         ["USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')"], ["USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')"], flags=I),
    Rule("DB-PUBLIC-PORT", "C03", "Port de base de données publié sur toutes les interfaces", "medium", "medium", 668, YML,
         r"^\s*-\s*[\"']?(?:0\.0\.0\.0:)?(?:\d{2,5}:)(?:5432|3306|27017|6379|9200|1433)[\"']?\s*$",
         "Sur un serveur, Docker publie ce port sur Internet, souvent en contournant le pare-feu local.",
         "Retirer 'ports' (le réseau Docker interne suffit) ou préfixer par 127.0.0.1.",
         ["    - \"5432:5432\""], ["    - \"127.0.0.1:5432:5432\"", "    - \"3000:3000\""]),

    # --------------------------------------------------------------- C04 https
    Rule("HTTPS-PLAIN-CALL", "C04", "Appel réseau en HTTP non chiffré", "medium", "medium", 319, JS + PY + PHP,
         r"(?:fetch|axios(?:\.\w+)?|requests\.\w+|curl_init)\(\s*[\"'`]http://(?!localhost|127\.|0\.0\.0\.0|\[::1\]|host\.docker|[\w-]+[:/])[^\"'`]+",
         "Données et jetons lisibles et modifiables sur le réseau.",
         "Passer l'URL en https:// après avoir vérifié que le service l'accepte.",
         ["fetch('http://api.monsite.fr/users')"], ["fetch('https://api.monsite.fr')", "fetch('http://localhost:3000')", "fetch('http://redis:8080/x')"]),
    Rule("HTTPS-CERT-CHECK-OFF", "C04", "Vérification des certificats désactivée", "high", "high", 295, JS + PY + PHP + YML + (".env",),
         r"NODE_TLS_REJECT_UNAUTHORIZED[\"']?\]?\s*[:=]\s*[\"']?0|rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False\b|CURLOPT_SSL_VERIFYPEER\s*(?:,|=>)\s*(?:false|0)",
         "Un intermédiaire peut lire et modifier les échanges malgré HTTPS.",
         "Réactiver la vérification et fournir le certificat de l'autorité si elle est privée.",
         ["ssl: { rejectUnauthorized: false }", "requests.get(u, verify=False)"], ["ssl: { ca: fs.readFileSync('ca.pem') }", "requests.get(u)"]),

    # ----------------------------------------------------------- C05 passwords
    Rule("PWD-FAST-HASH", "C05", "Mot de passe haché avec un algorithme rapide", "high", "high", 916, JS + PY + PHP + RB,
         r"\b(?:md5|sha1|sha256|sha512)\([^;\n]{0,60}pass(?:word|wd)|createHash\(\s*[\"'](?:md5|sha1|sha256|sha512)[\"']\s*\)\s*\.update\([^)\n]*pass(?:word|wd)",
         "Ces fonctions se testent par milliards à la seconde : une fuite de la base révèle les mots de passe.",
         "Argon2id (ou bcrypt coût ≥ 10). Migrer à la connexion : vérifier l'ancien hash, réenregistrer avec le nouveau.",
         ["crypto.createHash('sha256').update(password).digest('hex')", "hashlib.md5(password.encode())"],
         ["await argon2.hash(password)", "crypto.createHash('sha256').update(fileBuffer)"], flags=I),
    Rule("PWD-PLAINTEXT-COMPARE", "C05", "Mot de passe stocké en clair (comparaison directe)", "critical", "medium", 256, JS + PY + PHP + RB,
         r"\b(?:user|account|row|dbUser|existing\w*)(?:\.|\[[\"'])pass(?:word|wd)(?:[\"']\])?\s*(?:!==?|={2,3})\s*(?!null|undefined|None|[\"']{2}|[\w.]*hash)\w",
         "La base contient les mots de passe lisibles.",
         "Hacher avec Argon2id ou bcrypt et comparer avec la fonction de la bibliothèque.",
         ["if (user.password === password) ok()", "if user['password'] == password:"],
         ["if (await bcrypt.compare(password, user.password)) ok()", "if (user.password === null) sso()", "if (user.password !== security.hash(password)) no()"]),
    Rule("PWD-LOW-COST", "C05", "Coût bcrypt trop faible", "medium", "high", 916, JS + PY,
         r"bcrypt\w*\.(?:hash|hashSync|genSalt|genSaltSync|gensalt)\((?:[^)\n]*?,\s*|rounds\s*=\s*)?[1-9]\s*\)",
         "Le hachage devient assez rapide pour être attaqué.",
         "Passer à 10 ou plus, en mesurant le temps de réponse. Les anciens hashs restent vérifiables.",
         ["bcrypt.hash(password, 5)", "bcrypt.genSaltSync(4)"], ["bcrypt.hash(password, 12)", "bcrypt.genSalt(10)"]),

    # ---------------------------------------------------------- C06 validation
    Rule("VAL-MASS-ASSIGNMENT", "C06", "Corps de requête enregistré sans filtrage", "high", "high", 915, JS,
         r"\.(?:create|insert|insertOne|update|updateOne|upsert|findByIdAndUpdate|findOneAndUpdate)\([^;]{0,120}?(?:\.\.\.\s*)?\breq(?:uest)?\.body\s*[,)}\]]",
         "L'utilisateur peut ajouter des champs non prévus, par exemple role: 'admin' ou credits: 9999.",
         "Valider avec un schéma strict (zod, valibot…) et n'enregistrer que les champs listés.",
         ["User.create(req.body)", "prisma.user.update({ where: { id }, data: { ...req.body } })"],
         ["User.create({ name: input.name })", "User.create({ name: req.body.name })"]),
    Rule("VAL-NOSQL-OPERATOR", "C06", "Filtre MongoDB construit depuis la requête", "high", "medium", 943, JS,
         r"\.(?:find|findOne|deleteOne|deleteMany|countDocuments)\(\s*(?:\{[^}\n]*)?\breq(?:uest)?\.(?:body|query)\b",
         "Un objet comme {\"$ne\": null} à la place d'une chaîne contourne le filtre, connexion comprise.",
         "Imposer le type (schéma, ou String(x)) avant la requête.",
         ["User.findOne({ email: req.body.email })", "db.users.find(req.query)"], ["User.findOne({ email: String(input.email) })"],
         not_match=r"String\(|\bwhere\s*:"),
    Rule("VAL-MONGO-WHERE", "C06", "JavaScript exécuté dans une requête MongoDB ($where)", "critical", "medium", 943, JS,
         r"\$where[\"']?\s*:\s*(?:`[^`]*\$\{|[\"'][^\"'\n]*[\"']\s*\+|function|req\.)",
         "Une entrée utilisateur insérée ici s'exécute dans la base.",
         "Remplacer $where par des opérateurs classiques avec des valeurs typées.",
         ["find({ $where: `this.userId == ${id}` })"], ["find({ userId: Number(id) })"]),

    # ----------------------------------------------------------------- C07 xss
    Rule("XSS-REACT-RAW-HTML", "C07", "HTML brut injecté (dangerouslySetInnerHTML)", "high", "medium", 79, JS,
         r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:(?!\s*[\"'`][^$\"'`]*[\"'`]\s*\}\})",
         "Si le contenu vient d'un utilisateur ou d'une IA, il s'exécute dans le navigateur des autres.",
         "Rendre en texte, ou nettoyer avec DOMPurify juste avant l'affichage.",
         ["<div dangerouslySetInnerHTML={{ __html: post.body }} />"],
         ["<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(post.body) }} />", "<div>{post.body}</div>"],
         not_near=r"sanitize|purify|JSON\.stringify", near=3),
    Rule("XSS-DOM-SINK", "C07", "Écriture HTML directe dans la page", "high", "medium", 79, JS + TPL,
         r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*(?![\s\"'`]*[\"'`]{2}|\s*[\"'][^\"'\n]*[\"']\s*;?\s*$|\s*`[^`$]*`)|document\.write\(\s*(?![\"'][^\"']*[\"']\s*\))",
         "Une donnée utilisateur peut y exécuter du JavaScript.",
         "Utiliser textContent, ou DOMPurify si le HTML est voulu.",
         ["el.innerHTML = comment.text", "el.innerHTML = `<b>${name}</b>`"], ["el.textContent = comment.text", "el.innerHTML = ''", "el.innerHTML = '<br>';"],
         not_near=r"sanitize|purify", near=1),
    Rule("XSS-TEMPLATE-RAW", "C07", "Échappement désactivé dans un template", "high", "medium", 79, TPL + PY + JS + PHP,
         r"\|\s*safe\b\s*[}|%]|\bmark_safe\(\s*(?![\"'])|\bv-html\s*=|\{@html\s|<%-(?!\s*include)|\{!!\s*",
         "Le contenu est inséré tel quel dans la page.",
         "Revenir à l'affichage échappé par défaut, ou nettoyer le HTML en amont.",
         ["{{ bio|safe }}", "<p v-html=\"bio\"></p>", "{@html bio}"], ["{{ bio }}", "<%- include('head') %>"]),
    Rule("XSS-PHP-ECHO", "C07", "Paramètre affiché sans échappement", "high", "high", 79, PHP,
         r"(?:echo|print|<\?=)\s*[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b",
         "XSS réfléchi : un lien piégé exécute du code chez la victime.",
         "Encadrer par htmlspecialchars($v, ENT_QUOTES, 'UTF-8').",
         ["echo 'Bonjour ' . $_GET['nom'];"], ["echo htmlspecialchars($_GET['nom'], ENT_QUOTES);"], not_match=r"htmlspecialchars|htmlentities|intval|\(int\)"),

    # ---------------------------------------------------------------- C08 logs
    Rule("LOG-SENSITIVE", "C08", "Donnée sensible écrite dans les logs", "medium", "medium", 532, JS + PY,
         r"(?:console\.\w+|\blog(?:ger|ging)?\.\w+|\bprint)\([^\n]*?(?:\breq\.(?:body|headers)\b\s*[,)]|[,.(+{]\s*(?:\w+\.)?(?:password|passwd|accessToken|access_token|refreshToken|secret|apiKey|api_key)\b\s*[,)}])",
         "Les logs sont souvent moins protégés que la base et gardés longtemps.",
         "Ne journaliser que des identifiants ; masquer les champs sensibles.",
         ["console.log('login', email, password)", "console.log(req.body)"], ["console.log('login', userId)", "logger.info('password changed', userId)"]),
    Rule("LOG-SWALLOWED-ERROR", "C08", "Erreur ignorée en silence", "low", "medium", 390, JS + PY,
         r"catch\s*(?:\([^)]*\))?\s*\{\s*\}|except[^:\n]*:\s*\n\s+pass\b",
         "Une attaque ou une panne passe inaperçue ; un contrôle qui échoue peut laisser passer.",
         "Journaliser l'erreur, et refuser l'accès quand un contrôle de sécurité échoue.",
         ["try { check() } catch (e) {}", "try:\n    x()\nexcept Exception:\n    pass"], ["try { check() } catch (e) { logger.error(e) }"]),

    # --------------------------------------------------------------- C09 admin
    Rule("ADMIN-ROUTE-OPEN", "C09", "Route d'administration sans contrôle visible", "critical", "medium", 862, JS,
         r"\b(?:app|router|server|fastify)\.(?:get|post|put|patch|delete|all)\(\s*[\"'`][^\"'`\n]*\badmin\b[^\"'`\n]*[\"'`]\s*,\s*(?:async\s*)?(?:function\b|\(?\s*_?(?:req|request|ctx|c)\b)",
         "Cacher le lien ne protège pas la route : elle répond à qui connaît l'URL.",
         "Ajouter un middleware serveur : session valide PUIS rôle admin lu en base. Refus par défaut sur tout le préfixe.",
         ["app.get('/admin/users', async (req, res) => {})"], ["app.get('/admin/users', requireAdmin, async (req, res) => {})"],
         not_file=r"\.use\(\s*[\"'`][^\"'`]*admin[^\"'`]*[\"'`]\s*,\s*\w*(?:auth|admin|guard|protect|require)\w*"),
    Rule("ADMIN-DEFAULT-CREDS", "C09", "Identifiants administrateur par défaut", "high", "medium", 1392, JS + PY + PHP + YML + SQL + (".env",),
         r"(?:ADMIN_)?PASSWORD[\"']?\s*[:=]\s*[\"']?(?:admin|password|changeme|123456|root|admin123|secret)[\"']?\s*(?:$|[,;}])",
         "Ce sont les premiers identifiants essayés.",
         "Lire la valeur dans l'environnement et refuser de démarrer si elle est absente.",
         ["ADMIN_PASSWORD=admin", "password: 'changeme',"], ["ADMIN_PASSWORD=", "password: process.env.ADMIN_PASSWORD,"], flags=I),

    # ----------------------------------------------------------------- C10 sql
    Rule("SQL-JS-INTERPOLATION", "C10", "Requête SQL construite par concaténation", "critical", "high", 89, JS,
         r"\.(?:query|execute|raw|unsafe|exec|all|get|run|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*(?:`[^`]*?\b(?:select\s|insert\s+into\s|update\s+\S+\s+set\s|delete\s+from\s|where\s)[^`]*\$\{|[\"'][^\"\n]*\b(?:select\s|insert\s+into\s|update\s+\S+\s+set\s|delete\s+from\s)[^\n]*?[\"']\s*\+)",
         "Un champ peut modifier la requête : lecture ou suppression de toute la base.",
         "Passer les valeurs en paramètres ($1, ?), ou utiliser l'ORM. Pour un nom de colonne, une liste autorisée.",
         ["db.query(`SELECT * FROM users WHERE id = ${id}`)", "db.query(\"SELECT * FROM u WHERE n = '\" + name + \"'\")"],
         ["db.query('SELECT * FROM users WHERE id = $1', [id])", "prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`", "axios.get(`/api/select/${id}`)"], flags=I),
    Rule("SQL-PY-INTERPOLATION", "C10", "Requête SQL construite par formatage", "critical", "high", 89, PY,
         r"\.(?:execute|executemany|raw|text)\(\s*(?:f[\"']{1,3}[^\n]*\b(?:select|insert|update|delete)\b[^\n]*\{|[\"']{1,3}[^\n]*\b(?:select|insert|update|delete)\b[^\n]*[\"']\s*(?:%\s*[\w(]|\.format\(|\+))",
         "Un champ peut modifier la requête : lecture ou suppression de toute la base.",
         "execute(\"… WHERE id = %s\", (id,)) : la valeur est un argument séparé.",
         ["cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")", "cur.execute(\"SELECT * FROM u WHERE n = '%s'\" % name)"],
         ["cur.execute(\"SELECT * FROM users WHERE id = %s\", (uid,))"], flags=I),
    Rule("SQL-PHP-INTERPOLATION", "C10", "Variable insérée dans une requête SQL", "critical", "medium", 89, PHP,
         r"=\s*\"\s*(?:select|insert|update|delete)\b[^\";]*(?:\$\w+|\{\$)|(?:->query|mysqli_query)\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)",
         "Un champ peut modifier la requête : lecture ou suppression de toute la base.",
         "Requêtes préparées PDO ou mysqli avec paramètres liés.",
         ["$q = \"SELECT * FROM users WHERE id = '$id'\";"], ["$s = $pdo->prepare('SELECT * FROM users WHERE id = ?');"], flags=I),

    # ----------------------------------------------------------------- C11 env
    Rule("ENV-SECRET-FALLBACK", "C11", "Valeur de secours en dur pour un secret", "high", "high", 1188, JS + PY,
         r"\b\w*(?:SECRET|PASSWORD|PRIVATE_KEY|API_KEY|JWT\w*)[\"']?\]?\s*(?:\|\||\?\?)\s*[\"'`][^\"'`\n]+[\"'`]|(?:environ\.get|getenv)\(\s*[\"']\w*(?:SECRET|PASSWORD|API_KEY|PRIVATE_KEY)\w*[\"']\s*,\s*[\"'][^\"'\n]+[\"']",
         "Si la variable manque en production, l'app démarre avec un secret connu de tous.",
         "Refuser de démarrer si la variable manque. Vérifier d'abord qu'elle est bien définie en production.",
         ["const s = process.env.JWT_SECRET || 'dev-secret'", "os.environ.get('SECRET_KEY', 'dev')"],
         ["const s = process.env.JWT_SECRET", "os.environ['SECRET_KEY']"], redact=True),

    # ---------------------------------------------------------------- C13 cors
    Rule("CORS-REFLECT", "C13", "CORS : toute origine acceptée par réflexion", "high", "high", 942, JS + PHP,
         r"\borigin\s*:\s*true\b|Access-Control-Allow-Origin[\"']?\s*[,:]\s*(?:req|request)\.(?:headers|header|get)|callback\(\s*null\s*,\s*true\s*\)(?=[\s\S]{0,200}credentials)|Access-Control-Allow-Origin:\s*[\"']?\s*\.\s*\$_SERVER",
         "Avec les cookies, n'importe quel site peut lire les données de l'utilisateur connecté.",
         "Liste exacte des domaines autorisés. Relever d'abord les origines réelles dans les logs.",
         ["cors({ origin: true, credentials: true })", "res.setHeader('Access-Control-Allow-Origin', req.headers.origin)"],
         ["cors({ origin: ['https://monsite.fr'] })"], flags=I),
    Rule("CORS-WILDCARD", "C13", "CORS ouvert à toutes les origines", "medium", "medium", 942, JS + PY + PHP + YML + (".json", ".toml"),
         r"Access-Control-Allow-Origin[\"']?\s*(?:[,:]\s*(?:\"value\"\s*:\s*)?|\"\s*,\s*\"value\"\s*:\s*)[\"']?\*|\borigin\s*:\s*[\"']\*[\"']|allow_origins\s*=\s*\[\s*[\"']\*[\"']|CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True|\bcors\(\s*\)",
         "Acceptable pour une API publique sans connexion, risqué sinon.",
         "Limiter aux domaines du site. Penser aux apps mobiles, webhooks et environnements de préversion.",
         ["app.use(cors())", "allow_origins=['*']"], ["app.use(cors(corsOptions))", "allow_origins=['https://monsite.fr']"], flags=I),

    # ------------------------------------------------------------- C15 cookies
    Rule("COOKIE-FLAG-OFF", "C15", "Protection de cookie désactivée", "medium", "medium", 1004, JS + PY,
         r"\bhttpOnly\s*:\s*false|\bsecure\s*:\s*false|SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False",
         "Cookie lisible par un script (httpOnly) ou transmis en clair (secure).",
         "httpOnly: true et secure actif en production. Derrière un proxy Express, régler aussi 'trust proxy'.",
         ["cookie: { secure: false }", "SESSION_COOKIE_SECURE = False"], ["cookie: { secure: true, httpOnly: true }"]),
    Rule("COOKIE-SESSION-NO-HTTPONLY", "C15", "Cookie de session sans httpOnly", "high", "medium", 1004, JS,
         r"\bres\.cookie\(\s*[\"'`][^\"'`]*" + SENSITIVE + r"[^\"'`]*[\"'`][^;]{0,300}?\)\s*(?:;|$)|document\.cookie\s*=\s*[\"'`]\s*\w*" + SENSITIVE,
         "Une faille XSS suffit pour voler la session.",
         "res.cookie(nom, valeur, { httpOnly: true, secure: true, sameSite: 'lax' }).",
         ["res.cookie('session', id);"], ["res.cookie('session', id, { httpOnly: true, secure: true });", "res.cookie('theme', t);"],
         not_match=r"httpOnly\s*:\s*true|cookieOptions|\.\.\.", flags=I),

    # ---------------------------------------------------------------- C16 csrf
    Rule("CSRF-DISABLED", "C16", "Protection CSRF désactivée", "high", "medium", 352, PY + RB + PHP + JS + (".java", ".kt"),
         r"@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|skip_before_action\s+:verify_authenticity_token|\bcsrf\s*:\s*false|csrf\(\)\s*\.disable\(\)|csrf\s*->\s*csrf\.disable",
         "Un autre site peut déclencher des actions au nom de l'utilisateur connecté.",
         "Réactiver. Exception normale : un webhook, à condition que sa signature soit vérifiée.",
         ["@csrf_exempt\ndef pay(r): ...", "http.csrf().disable()"], ["@csrf_protect\ndef pay(r): ..."]),

    # --------------------------------------------------------------- C17 reset
    Rule("RESET-WEAK-RANDOM", "C17", "Jeton généré avec un hasard prévisible", "high", "high", 338, JS + PY + PHP,
         r"\b\w*(?:token|reset|otp|secret|session|nonce|verif\w*code|password)\w*\s*[:=][^;\n]{0,80}(?:Math\.random\(\)|\brandom\.(?:choice|choices|randint|random)\(|\b(?:mt_rand|rand|uniqid)\()",
         "Le jeton peut être deviné, donc le compte pris.",
         "crypto.randomBytes(32), secrets.token_urlsafe(32) ou random_bytes(32). Ne stocker que le hash du jeton.",
         ["const resetToken = Math.random().toString(36)", "otp = random.randint(100000, 999999)"],
         ["const resetToken = crypto.randomBytes(32).toString('hex')", "const x = Math.random()"], flags=I),
    Rule("RESET-HOST-HEADER", "C17", "Lien construit depuis l'en-tête Host", "high", "medium", 640, JS + PY + PHP,
         r"https?://\$\{\s*req\.(?:headers\.host|get\(\s*[\"']host[\"']\s*\)|hostname)|https?://[\"']\s*\.\s*\$_SERVER\[[\"']HTTP_HOST",
         "En falsifiant Host, on fait envoyer à la victime un lien pointant vers un autre domaine.",
         "Utiliser une URL de base fixe, issue de la configuration.",
         ["const link = `https://${req.headers.host}/reset?t=${t}`"], ["const link = `${process.env.APP_URL}/reset?t=${t}`"]),

    # -------------------------------------------------------------- C18 upload
    Rule("UPLOAD-NO-LIMIT", "C18", "Upload sans limite de taille", "medium", "medium", 770, JS,
         r"\bmulter\(\s*(?:\)|\{(?![\s\S]{0,500}?\blimits\b)[^;]{0,500}\))",
         "Quelques gros fichiers suffisent à saturer le serveur ou la facture de stockage.",
         "limits: { fileSize } + liste de types autorisés. Regarder la taille des fichiers existants avant de fixer la limite.",
         ["const up = multer({ dest: 'uploads/' })"], ["const up = multer({ dest: 'u/', limits: { fileSize: 5e6 } })"]),
    Rule("UPLOAD-ORIGINAL-NAME", "C18", "Nom de fichier fourni par l'utilisateur réutilisé", "high", "medium", 434, JS + PHP + PY,
         r"(?:path\.join|cb|callback|writeFile\w*|createWriteStream)\([^;\n]*\boriginalname\b|move_uploaded_file\([^;]*\$_FILES\[[^\]]+\]\[[\"']name[\"']\]|\.save\([^\n]*\bfile\.filename\b",
         "Permet d'écraser un fichier ou de déposer un script exécutable.",
         "Générer le nom (UUID), déduire l'extension du contenu réel, stocker hors du dossier public.",
         ["cb(null, file.originalname)", "f.save(os.path.join(UP, file.filename))"], ["cb(null, randomUUID() + ext)", "f.save(os.path.join(UP, secure_filename(file.filename)))"],
         not_match=r"secure_filename|randomUUID|uuid"),

    # ------------------------------------------------------------- C19 payment
    Rule("PAY-CLIENT-PRICE", "C19", "Prix fourni par le navigateur", "critical", "medium", 602, JS + PY,
         r"\b(?:unit_amount|amount|price|total|prix|montant)\b[\"']?\s*[:=]\s*[^,;\n}]*(?:\breq(?:uest)?\.(?:body|query|json|form)|\bbody\.(?:price|amount|total))",
         "Le client peut payer 1 centime au lieu du vrai prix.",
         "Ne recevoir que l'identifiant et la quantité (entier positif) ; relire le prix en base ou via un Price ID Stripe.",
         ["price_data: { unit_amount: req.body.price * 100 }", "amount = request.json['amount']"], ["unit_amount: product.price_cents"]),
    Rule("PAY-CLIENT-PRICE-DESTRUCTURED", "C19", "Prix extrait du corps de la requête", "high", "medium", 602, JS,
         r"\{[^{}\n]*\b(?:price|amount|total|unitPrice|discount)\b[^{}\n]*\}\s*=\s*(?:await\s+)?(?:req|request)\.(?:body|json\(\))",
         "Si ce prix sert au paiement ou à la commande, le client choisit ce qu'il paie.",
         "Recalculer le montant côté serveur depuis la base ; ignorer la valeur reçue.",
         ["const { productId, price } = req.body", "const { amount } = await req.json()"], ["const { productId, quantity } = req.body"]),

    # --------------------------------------------------------------- C20 debug
    Rule("DEBUG-ENABLED", "C20", "Mode debug activé", "high", "medium", 489, PY + PHP + JS + (".env", ".env.production"),
         r"app\.run\([^)\n]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b|^\s*APP_DEBUG\s*=\s*true|display_errors[\"']?\s*,\s*[\"']?(?:1|on)|productionBrowserSourceMaps\s*:\s*true",
         "Expose code, variables et chemins ; le débogueur Flask permet même d'exécuter du code.",
         "Piloter par variable d'environnement, désactivé par défaut. Garder les détails dans les logs serveur.",
         ["app.run(debug=True)", "DEBUG = True"], ["app.run()", "DEBUG = os.environ.get('DEBUG') == '1'"]),
    Rule("DEBUG-STACK-LEAK", "C20", "Trace d'erreur renvoyée au client", "medium", "high", 209, JS + PY,
         r"\.(?:json|send)\([^;\n]*\b(?:err|error|e)\.stack\b|return\s+[^\n]*traceback\.format_exc\(",
         "Révèle la structure interne à un attaquant.",
         "Message générique + identifiant d'erreur au client ; trace complète dans les logs.",
         ["res.status(500).json({ error: err.stack })"], ["res.status(500).json({ error: 'Erreur interne', id })"]),

    # -------------------------------------------------------------- C23 exposed
    Rule("FILES-SERVE-ROOT", "C23", "Racine du projet servie publiquement", "critical", "high", 552, JS,
         r"express\.static\(\s*(?:__dirname|process\.cwd\(\)|[\"']\.?/?[\"'])\s*[,)]",
         "Le fichier .env, le code et la base SQLite deviennent téléchargeables.",
         "Servir un dossier dédié (public/) ne contenant que des fichiers publics.",
         ["app.use(express.static(__dirname))", "app.use(express.static('.'))"], ["app.use(express.static('public'))", "app.use(express.static(path.join(__dirname, 'public')))"]),

    # ---------------------------------------------------- C26 autres injections
    Rule("INJ-COMMAND", "C26", "Commande système construite avec une variable", "critical", "medium", 78, JS + PY + PHP,
         r"(?:(?<![.\w])|child_process\.|\bcp\.)(?:exec|execSync)\(\s*(?:`[^`]*\$\{|[\"'][^\"'\n]*[\"']\s*\+)|\bos\.(?:system|popen)\(\s*(?:f[\"']|[^)\n]*[\"']\s*[+%])|subprocess\.\w+\(\s*f[\"'][^\n]*shell\s*=\s*True|(?<![.\w>])(?:shell_exec|system|passthru|exec)\([^;\n]*\$_?[a-zA-Z]\w*",
         "Permet d'exécuter des commandes sur le serveur.",
         "execFile / subprocess.run avec une liste d'arguments, sans shell, et valeurs validées.",
         ["exec(`convert ${file} out.png`)", "os.system(f'ping {host}')"], ["execFile('convert', [file, 'out.png'])", "subprocess.run(['ping', host])", "const m = re.exec(`${a}`)"]),
    Rule("INJ-TEMPLATE", "C26", "Template construit avec une donnée variable (SSTI)", "critical", "medium", 1336, PY + JS + PHP,
         r"\brender_template_string\(\s*(?![\"'][^\"'\n]*[\"']\s*[,)])(?!\s*[A-Z_]+\s*[,)])|\b(?:ejs\.render|pug\.render|[Hh]andlebars\.compile|_\.template)\(\s*" + REQ,
         "L'utilisateur peut faire exécuter du code par le moteur de template.",
         "Garder un template fixe et passer les données comme variables.",
         ["render_template_string(f'Bonjour {name}')", "ejs.render(req.body.tpl)"], ["render_template_string('Bonjour {{ n }}', n=name)", "render_template('a.html')"]),
    Rule("INJ-EVAL", "C26", "Évaluation de code dynamique", "high", "medium", 95, JS + PY + PHP,
         r"(?<![.\w])eval\(\s*(?![\"')])|\bnew\s+Function\(\s*(?![\"')])",
         "Si une entrée externe y arrive, elle s'exécute avec les droits de l'app.",
         "Utiliser JSON.parse, ast.literal_eval ou une table de fonctions autorisées.",
         ["eval(req.body.code)", "new Function(src)"], ["JSON.parse(s)", "model.eval()"]),
    Rule("INJ-SSRF", "C26", "URL appelée par le serveur choisie par l'utilisateur", "high", "medium", 918, JS + PY,
         r"\b(?:fetch|axios(?:\.\w+)?|got)\(\s*" + REQ + r"|\brequests\.\w+\(\s*request\.",
         "Permet d'atteindre le réseau interne ou les métadonnées du cloud.",
         "Liste de domaines autorisés, blocage des IP privées après résolution DNS, redirections désactivées.",
         ["fetch(req.query.url)", "requests.get(request.args['u'])"], ["fetch(API_URL)"]),
    Rule("INJ-OPEN-REDIRECT", "C26", "Redirection vers une URL fournie par l'utilisateur", "medium", "medium", 601, JS + PY + PHP,
         r"\b(?:res\.redirect|redirect|NextResponse\.redirect)\(\s*(?:\d+\s*,\s*)?(?:" + REQ + r"|request\.args)|header\(\s*[\"']Location:\s*[\"']\s*\.\s*\$_",
         "Sert à l'hameçonnage et au vol de jetons OAuth depuis ton propre domaine.",
         "N'accepter que des chemins internes : résoudre l'URL et comparer l'origine.",
         ["res.redirect(req.query.next)", "redirect(request.args.get('next'))"], ["res.redirect('/dashboard')"]),
    Rule("INJ-PATH-TRAVERSAL", "C26", "Chemin de fichier choisi par l'utilisateur", "high", "medium", 22, JS + PHP + PY,
         r"\b(?:readFile|readFileSync|sendFile|createReadStream|unlink|unlinkSync)\([^;\n]*" + REQ + r"|\b(?:include|require|readfile|file_get_contents)(?:_once)?\s*\(?\s*[^;\n]*\$_(?:GET|POST|REQUEST)|\bopen\(\s*request\.",
         "Avec ../ on peut lire .env ou les fichiers du système.",
         "Résoudre le chemin puis vérifier qu'il reste dans le dossier prévu, ou passer par un identifiant.",
         ["res.sendFile(path.join(dir, req.params.name))", "include($_GET['page']);"], ["res.sendFile(path.join(dir, doc.storageKey))"]),
    Rule("INJ-DESERIALIZE", "C26", "Désérialisation non sûre", "high", "medium", 502, PY + PHP + RB,
         r"\bpickle\.loads?\(|\byaml\.load\((?![^)\n]*Safe)|\bunserialize\(\s*\$_|\bMarshal\.load\(",
         "Un contenu piégé peut exécuter du code.",
         "JSON, ou yaml.safe_load.", ["yaml.load(data)", "pickle.loads(body)"], ["yaml.safe_load(data)", "yaml.load(d, Loader=SafeLoader)"]),

    # ---------------------------------------------------------------- C27 idor
    Rule("IDOR-LOOKUP", "C27", "Objet chargé par identifiant sans vérifier le propriétaire", "high", "low", 639, JS,
         r"\.(?:findUnique|findById|findByPk|findFirst|findOne|findByIdAndUpdate|findByIdAndDelete|delete|update)\([^;]{0,120}?\breq(?:uest)?\.params\b",
         "En changeant l'identifiant dans l'URL, on accède aux données d'un autre.",
         "Ajouter le propriétaire au filtre : where: { id, userId: session.user.id }. Répondre 404 sinon.",
         ["const o = await Order.findById(req.params.id)"],
         ["const o = await prisma.order.findFirst({ where: { id: req.params.id, userId: req.user.id } })"],
         not_near=r"user_?id|owner|req\.(?:user|auth|session)|session\.(?:user|id)|tenant|requireAdmin|isAdmin", near=6),

    # ------------------------------------------------------------------ C28 ai
    Rule("AI-USER-IN-SYSTEM", "C28", "Texte utilisateur inséré dans le prompt système", "medium", "medium", 1427, JS + PY,
         r"[\"']?(?:role[\"']?\s*:\s*[\"']system[\"']\s*,\s*[\"']?content|system)[\"']?\s*[:=]\s*(?:`[^`]*\$\{[^}]*(?:req\.|body\.|input|message|user)|f[\"'][^\n]*\{[^}\n]*(?:request|input|message|user))",
         "L'utilisateur peut réécrire les consignes du modèle.",
         "Le placer dans un message 'user' délimité ; contrôler les droits dans le code, jamais dans le prompt.",
         ["{ role: 'system', content: `Tu aides ${req.body.name}` }"], ["{ role: 'system', content: SYSTEM_PROMPT }"], flags=I),

    # ------------------------------------------------------------------ C29 ci
    Rule("CI-PR-TARGET-CHECKOUT", "C29", "Code d'une PR externe exécuté avec les secrets", "critical", "high", 829, YML,
         r"pull_request_target[\s\S]{0,4000}?ref:\s*\$\{\{\s*github\.(?:event\.pull_request\.head|head_ref)",
         "Une pull request d'un inconnu peut voler les secrets du dépôt.",
         "Utiliser pull_request, ou ne jamais récupérer le code de la PR dans ce déclencheur.",
         ["on: pull_request_target\nsteps:\n  - uses: actions/checkout@v4\n    with:\n      ref: ${{ github.event.pull_request.head.sha }}"],
         ["on: pull_request\nsteps:\n  - uses: actions/checkout@v4"], only_path=r"\.github/workflows/|^x\."),
    Rule("CI-SCRIPT-INJECTION", "C29", "Texte externe injecté dans une commande CI", "high", "high", 94, YML,
         r"^(?![ \t]*(?:- )?(?:[\w-]+:[ \t]*[\"']?\$\{\{|(?:group|ref|name|key|if|title|branch)[ \t]*:))[^\n]*\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review)\.(?:title|body)|head_ref)",
         "Un titre d'issue piégé exécute des commandes dans la CI.",
         "Passer la valeur par env: puis utiliser \"$VAR\".",
         ["run: echo \"${{ github.event.issue.title }}\""], ["run: echo \"$TITLE\"", "      TITLE: ${{ github.event.issue.title }}"], only_path=r"\.github/workflows/|^x\."),
]


class Secret:
    def __init__(self, id, title, severity, pattern, bad, group=0, entropy=0.0):
        self.id, self.title, self.severity = id, title, severity
        self.re, self.bad, self.group, self.entropy = re.compile(pattern), bad, group, entropy


SECRETS = [
    Secret("SECRET-AWS", "Clé d'accès AWS", "critical", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "AKIA" + "Q7ZX" * 4),
    Secret("SECRET-GITHUB", "Jeton GitHub", "critical", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})", "ghp_{A36}"),
    Secret("SECRET-ANTHROPIC", "Clé API Anthropic", "critical", r"\bsk-ant-[A-Za-z0-9_-]{24,}", "sk-ant-{A40}"),
    Secret("SECRET-OPENAI", "Clé API OpenAI", "critical", r"\bsk-(?:proj-|svcacct-)[A-Za-z0-9_-]{24,}|\bsk-[A-Za-z0-9]{40,}\b", "sk-proj-{A40}"),
    Secret("SECRET-STRIPE-LIVE", "Clé Stripe de production", "critical", r"\b[sr]k_live_[A-Za-z0-9]{16,}", "sk_live_{A24}"),
    Secret("SECRET-STRIPE-TEST", "Clé Stripe de test", "low", r"\b[sr]k_test_[A-Za-z0-9]{16,}", "sk_test_{A24}"),
    Secret("SECRET-STRIPE-WEBHOOK", "Secret de webhook Stripe", "high", r"\bwhsec_[A-Za-z0-9+/=]{24,}", "whsec_{A32}"),
    Secret("SECRET-SUPABASE", "Clé secrète Supabase", "critical", r"\bsb_secret_[A-Za-z0-9_-]{20,}", "sb_secret_{A30}"),
    Secret("SECRET-GOOGLE", "Clé API Google (vérifier ses restrictions)", "medium", r"\bAIza[A-Za-z0-9_-]{35}", "AIza{A35}"),
    Secret("SECRET-SLACK", "Jeton ou webhook Slack", "high", r"\bxox[abprs]-[A-Za-z0-9-]{20,}|hooks\.slack\.com/services/T\w+/B\w+/\w{16,}", "xoxb-{A40}"),
    Secret("SECRET-SENDGRID", "Clé SendGrid", "high", r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}", "SG.{A22}.{A43}"),
    Secret("SECRET-RESEND", "Clé Resend", "high", r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{20,}", "re_{A8}_{A24}"),
    Secret("SECRET-NPM", "Jeton npm", "critical", r"\bnpm_[A-Za-z0-9]{36}\b", "npm_{A36}"),
    Secret("SECRET-HUGGINGFACE", "Jeton Hugging Face", "high", r"\bhf_[A-Za-z0-9]{30,}", "hf_{A34}"),
    Secret("SECRET-DISCORD", "Webhook Discord", "medium", r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{40,}", "discord.com/api/webhooks/123456/{A60}"),
    Secret("SECRET-PRIVATE-KEY", "Clé privée", "critical", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----", "-----BEGIN " + "PRIVATE KEY-----"),
    Secret("SECRET-DB-URL", "URL de base de données avec mot de passe", "critical",
           r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp)://[^\s:/@\"'`]*:([^\s@\"'`${}<>]{4,})@(?!localhost|127\.0\.0\.1|db[:/]|postgres[:/]|mysql[:/]|mongo[:/]|redis[:/])[^\s\"'`]+",
           "postgres://app:{A16}@db.prod.fr/app", group=1),
    # Un JWT n'est retenu que si sa charge utile dit role=service_role (voir audit.py).
    Secret("SECRET-SUPABASE-SERVICE-JWT", "Clé Supabase service_role", "critical", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}", None),
    Secret("SECRET-GENERIC", "Secret probable écrit en dur", "high",
           r"(?i)\b[\w-]*(?:secret|api_?key|access_?token|auth_?token|private_?key|passwd|password)[\w-]*[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/_=.-]{20,})[\"']",
           "const apiKey = '{A32}'", group=1, entropy=3.6),
]
