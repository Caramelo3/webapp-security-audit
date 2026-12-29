"""Deux versions de la même petite app : l'une vulnérable, l'autre corrigée.

Elles sont écrites dans un dossier temporaire et ne sont jamais exécutées. Les
faux secrets passent par expand() : rien ici ne ressemble à une vraie clé.
"""
import subprocess

from rules import expand

VULNERABLE = {
    "package.json": '{"dependencies":{"express":"4.0.0","next":"15.0.0","stripe":"1.0.0","@supabase/supabase-js":"2.0.0","jamais-utilise":"1.0.0"}}',
    "package-lock.json": '{"lockfileVersion":3,"packages":{"":{},"node_modules/next":{"version":"15.0.0"},"node_modules/express":{"version":"4.0.0"}}}',
    "server.js": """
const app = express()
// app.use(helmet())
app.use(cors({ origin: true, credentials: true }))
app.use(express.static('.'))
app.get('/admin/users', async (req, res) => { res.json(await db.query(`SELECT * FROM users WHERE name = '${req.query.q}'`)) })
app.post('/login', async (req, res) => {
  if (user.password === req.body.password) res.cookie('session', user.id);
})
app.post('/register', (req, res) => User.create(req.body))
app.get('/invoice/:id', async (req, res) => {
  res.json(await Invoice.findById(req.params.id))
})
app.post('/pay', (req, res) => stripe.checkout.sessions.create({ line_items: [{ price_data: { unit_amount: req.body.price } }] }))
""",
    "app/api/webhook/route.ts": "import Stripe from 'stripe'\nexport async function POST(req) { const e = await req.json(); if (e.type === 'checkout.session.completed') grant(e) }\n",
    "app/api/admin/stats/route.ts": "export async function GET() { return Response.json(await stats()) }\n",
    "lib/reset.js": "module.exports = async (req) => { const resetToken = Math.random().toString(36); await sendMail(`reset password ${resetToken}`) }\n",
    "components/Chat.tsx": "'use client'\nconst ai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY, dangerouslyAllowBrowser: true })\n",
    "supabase/migrations/1.sql": "create table public.notes (id int);\ncreate table orders (id int);\nalter table orders enable row level security;\n",
    "public/backup.sql": "INSERT INTO users VALUES (1)",
    "config.js": "const stripe = '{SK}'\n",
}
EXPECTED = {
    "CORS-REFLECT", "FILES-SERVE-ROOT", "ADMIN-ROUTE-OPEN", "SQL-JS-INTERPOLATION", "PWD-PLAINTEXT-COMPARE",
    "COOKIE-SESSION-NO-HTTPONLY", "VAL-MASS-ASSIGNMENT", "IDOR-LOOKUP", "PAY-CLIENT-PRICE", "PAY-WEBHOOK-UNSIGNED",
    "ADMIN-API-OPEN", "RESET-WEAK-RANDOM", "RESET-NO-EXPIRY", "KEY-PUBLIC-PREFIX", "KEY-DANGEROUS-BROWSER",
    "DB-RLS-MISSING", "FILE-PUBLIC", "SECRET-STRIPE-LIVE", "HIST-SECRET-GITHUB", "ENV-NOT-IGNORED", "MISSING-RATE-LIMIT",
    "MISSING-HEADERS", "MISSING-CSRF", "MISSING-LOGS", "MISSING-VALIDATION", "DEP-VULNERABLE", "DEP-UNUSED",
}

SECURE = {
    "package.json": '{"dependencies":{"express":"99.0.0","stripe":"99.0.0","@supabase/supabase-js":"99.0.0","zod":"99.0.0","helmet":"99.0.0","express-rate-limit":"99.0.0","pino":"99.0.0"}}',
    "package-lock.json": '{"lockfileVersion":3,"packages":{"":{},"node_modules/express":{"version":"99.0.0"}}}',
    ".gitignore": "node_modules\n.env\n.env.*\n!.env.example\n",
    ".env.example": "SESSION_SECRET=\nSTRIPE_KEY=\nAPP_URL=\n",
    ".env": "STRIPE_KEY={SK}\n",
    "server.js": """
import { createClient } from '@supabase/supabase-js'
import rateLimit from 'express-rate-limit'
import helmet from 'helmet'
import pino from 'pino'
import { z } from 'zod'
const app = express()
app.use(helmet())
app.use(cors({ origin: ALLOWED, credentials: true }))
app.use(express.static('public'))
app.use('/login', rateLimit({ limit: 10 }))
const cookieOptions = { httpOnly: true, secure: true, sameSite: 'lax' }
app.get('/admin/users', requireAdmin, async (req, res) => res.json(await db.query('SELECT * FROM users WHERE name = $1', [req.query.q])))
app.post('/login', async (req, res) => {
  const input = Login.parse(req.body)
  if (await argon2.verify(user.password, input.password)) res.cookie('session', id, cookieOptions);
})
app.post('/register', (req, res) => { const input = Register.parse(req.body); return User.create({ email: input.email }) })
app.get('/invoice/:id', async (req, res) => {
  const invoice = await prisma.invoice.findFirst({ where: { id: req.params.id, userId: req.user.id } })
})
app.post('/pay', async (req, res) => { const p = await product(Pay.parse(req.body).productId); stripe.create({ unit_amount: p.cents }) })
""",
    "app/api/webhook/route.ts": "import Stripe from 'stripe'\nexport async function POST(req) { const e = stripe.webhooks.constructEvent(await req.text(), sig, secret); if (e.type === 'checkout.session.completed') grant(e) }\n",
    "app/api/admin/stats/route.ts": "export async function GET() { await requireAdmin(); return Response.json(await stats()) }\n",
    "lib/reset.js": "module.exports = async (req) => { const resetToken = crypto.randomBytes(32).toString('hex'); await save({ expiresAt }); await sendMail(`reset password ${process.env.APP_URL}`) }\n",
    "supabase/migrations/1.sql": "create table public.notes (id int);\nalter table public.notes enable row level security;\ncreate policy p on notes using (auth.uid() = user_id);\n",
    "public/logo.svg": "<svg/>",
}


def git(root, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args], cwd=root, check=True, capture_output=True)


def write(root, files):
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text.replace("{SK}", expand("sk_live_{A24}")), "utf-8")


def vulnerable(root):
    write(root, VULNERABLE)
    old = root / "old.js"
    old.write_text(f"const t = '{expand('ghp_{A36}')}'\n")
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "a")
    old.unlink()                                 # retiré, mais toujours dans l'historique
    git(root, "commit", "-qam", "b")
    return root


def secure(root):
    write(root, SECURE)
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "a")
    return root
