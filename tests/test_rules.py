import time

import pytest
from controls import CONTROLS
from rules import RULES, SECRETS, expand


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_examples(rule):
    assert rule.bad and rule.good, "chaque règle doit porter ses exemples"
    for text in rule.bad:
        assert list(rule.find(expand(text))), f"non détecté : {text}"
    for text in rule.good:
        assert not list(rule.find(expand(text))), f"faux positif : {text}"
    assert rule.control in CONTROLS and rule.why and rule.fix
    assert rule.severity in ("critical", "high", "medium", "low") and rule.confidence in ("high", "medium", "low")


def test_unique_ids():
    ids = [r.id for r in RULES] + [s.id for s in SECRETS]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("secret", [s for s in SECRETS if s.bad], ids=lambda s: s.id)
def test_secret_detected(secret):
    from audit import scan_secrets
    assert secret.id in [s.id for s, _ in scan_secrets(expand(secret.bad))]


@pytest.mark.parametrize("line", [
    "const apiKey = process.env.STRIPE_SECRET_KEY", "API_KEY=your-api-key-goes-here-please", "password: 'motdepasse'",
    "postgres://user:password@localhost:5432/db", "const url = `postgres://${u}:${p}@host/db`", "NEXT_PUBLIC_KEY=pk_live_abcdefghijklmnop1234",
])
def test_no_false_secret(line):
    from audit import scan_secrets
    assert not list(scan_secrets(line))


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_no_catastrophic_regex(rule):
    """Un fichier piégé ou généré ne doit pas bloquer l'audit."""
    seeds = ["a", " ", "\n      ", "{", "(", "'", "`", "${", "a='", "query(`", "select ", "req.body ", "token = ", "run: |\n      x\n", "\"a\" "]
    start = time.time()
    for s in seeds + [b[:12] for b in rule.bad]:
        list(rule.find((s * 4000)[:12000]))
    assert time.time() - start < 6
