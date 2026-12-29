#!/usr/bin/env python3
"""Met à jour la base d'avis de sécurité à partir de deux dépôts publics :

  - github/advisory-database : avis relus par GitHub (npm, PyPI, Packagist, RubyGems)
  - cisagov/kev-data         : failles dont l'exploitation active est confirmée

SÉCURITÉ. Ces données finissent dans le contexte de Claude. Elles ne doivent donc
transporter ni texte libre ni consigne : seuls des identifiants, des noms de
paquets, des versions et des niveaux de gravité sont gardés, et chacun doit
respecter un format strict. Titres et descriptions sont ignorés volontairement.
Ce script n'écrit que dans data/ : il ne modifie ni les règles, ni le skill.
"""
import argparse
import collections
import datetime
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "plugins/webapp-security-audit/skills/webapp-security-audit"
sys.dont_write_bytecode = True
sys.path.insert(0, str(SKILL / "scripts"))
from rules import RULES  # noqa: E402
from versions import norm  # noqa: E402

ECOSYSTEMS = {"npm", "PyPI", "Packagist", "RubyGems"}
OK_ID = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
OK_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
OK_NAME = re.compile(r"^@?[A-Za-z0-9][\w.\-]{0,100}(/[\w.\-]{1,100})?$|^@[\w.\-]{1,100}/[\w.\-]{1,100}$")
OK_VERSION = re.compile(r"^$|^[0-9][0-9A-Za-z.+\-]{0,50}$")
# CWE traités par des contrôles autres que les motifs (structure, dépendances, revue guidée).
COVERED_ELSEWHERE = {20, 200, 269, 284, 285, 287, 306, 319, 345, 352, 384, 538, 552, 613, 639, 640, 693, 770, 778, 798, 862, 863, 1104, 1357, 1395}
# Sans objet dans une app web en langage managé (mémoire, ressources, analyse).
NOT_ACTIONABLE = {119, 120, 121, 122, 125, 190, 191, 400, 401, 407, 415, 416, 476, 617, 674, 703, 754, 755, 787, 834, 835, 843, 1050, 1321, 1333, 248, 409, 789}


def sh(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.DEVNULL, timeout=900)


def fetch(tmp, months):
    adv, kev = Path(tmp) / "adv", Path(tmp) / "kev"
    sh("git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout", "https://github.com/github/advisory-database.git", str(adv))
    sh("git", "sparse-checkout", "set", "--no-cone", *[f"/advisories/github-reviewed/{m}/" for m in months], cwd=adv)
    sh("git", "checkout", "-q", cwd=adv)
    sh("git", "clone", "-q", "--depth", "1", "https://github.com/cisagov/kev-data.git", str(kev))
    return adv / "advisories/github-reviewed", kev / "known_exploited_vulnerabilities.json"


def last_months(today, n):
    y, m = today.year, today.month
    for _ in range(n):
        yield f"{y}/{m:02d}"
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)


def parse(doc, exploited, stats):
    """Un avis OSV -> [(clé, entrée)]. Tout champ hors format fait rejeter l'entrée."""
    if doc.get("withdrawn"):
        return []
    spec = doc.get("database_specific") or {}
    sev = {"CRITICAL": "critical", "HIGH": "high"}.get(spec.get("severity"))
    if not sev or not OK_ID.match(doc.get("id", "")):
        return []
    cves = [a for a in doc.get("aliases") or [] if OK_CVE.match(a)]
    cwes = sorted(int(c[4:]) for c in spec.get("cwe_ids") or [] if re.fullmatch(r"CWE-\d{1,4}", c))
    out = {}
    for a in doc.get("affected") or []:
        eco, name = a.get("package", {}).get("ecosystem"), a.get("package", {}).get("name", "")
        if eco not in ECOSYSTEMS:
            continue
        if not OK_NAME.match(name):
            stats["rejetés"] += 1
            continue
        ranges = []
        for r in a.get("ranges") or []:
            intro = None
            for ev in r.get("events") or []:
                if "introduced" in ev:
                    if intro is not None:
                        ranges.append([intro, "", ""])
                    intro = ev["introduced"]
                elif "fixed" in ev or "last_affected" in ev:
                    ranges.append([intro or "0", ev.get("fixed", ""), ev.get("last_affected", "")])
                    intro = None
            if intro is not None:
                last = str((a.get("database_specific") or {}).get("last_known_affected_version_range", ""))
                m = re.fullmatch(r"(<=?)\s*(\S+)", last)
                ranges.append([intro, m.group(2) if m and m.group(1) == "<" else "", m.group(2) if m and m.group(1) == "<=" else ""])
        if not ranges:                          # avis limité à des versions précises
            ranges = [[v, "", v] for v in (a.get("versions") or [])[:50]]
        if not ranges or not all(isinstance(v, str) and OK_VERSION.match(v) for r in ranges for v in r):
            stats["rejetés"] += 1
            continue
        k = f"{eco}:{norm(eco, name)}"
        if k in out:
            out[k]["ranges"] += ranges
            continue
        out[k] = {"id": doc["id"], "sev": sev, "ranges": ranges}
        if cwes:
            out[k]["cwe"] = cwes
        if exploited & set(cves):
            out[k]["kev"] = True
            out[k]["cve"] = sorted(exploited & set(cves))[0]
    return list(out.items())


def build(adv_dir, kev_file, today):
    exploited = {v.get("cveID") for v in json.loads(Path(kev_file).read_text("utf-8"))["vulnerabilities"]}
    exploited = {c for c in exploited if isinstance(c, str) and OK_CVE.match(c)}
    packages, stats, recent = collections.defaultdict(list), collections.Counter(), collections.Counter()
    since = str(today - datetime.timedelta(days=90))
    for f in sorted(Path(adv_dir).rglob("GHSA-*.json")):
        try:
            doc = json.loads(f.read_text("utf-8"))
            entries = parse(doc, exploited, stats)
        except (ValueError, KeyError, TypeError, AttributeError):
            stats["rejetés"] += 1
            continue
        for k, e in entries:
            packages[k].append(e)
            stats["entrées"] += 1
            stats["exploitées"] += bool(e.get("kev"))
        if entries and doc.get("published", "") >= since:
            recent.update(set(entries[0][1].get("cwe", [])))
    feed = {"generated": str(today), "sources": ["github/advisory-database (CC-BY-4.0)", "cisagov/kev-data (CC0)"],
            "packages": {k: sorted(v, key=lambda e: e["id"]) for k, v in sorted(packages.items())}}
    covered = {r.cwe for r in RULES} | COVERED_ELSEWHERE | {73, 74, 77, 80, 88, 116, 346}   # variantes de 22, 78, 79, 89, 942
    gaps = [{"cwe": c, "avis_90j": n} for c, n in recent.most_common() if c not in covered | NOT_ACTIONABLE and n >= 5]
    return feed, {"generated": str(today), "gaps": gaps}, stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--months", type=int, default=48)
    ap.add_argument("--out", type=Path, default=SKILL / "data")
    a = ap.parse_args()
    today = datetime.date.today()
    with tempfile.TemporaryDirectory() as tmp:
        feed, coverage, stats = build(*fetch(tmp, last_months(today, a.months)), today)
    # Une source vide ou cassée ne doit pas remplacer une bonne base.
    old_file = a.out / "advisories.json"
    if old_file.exists():
        old = sum(map(len, json.loads(old_file.read_text("utf-8"))["packages"].values()))
        if stats["entrées"] < old * 0.7:
            sys.exit(f"Abandon : {stats['entrées']} avis contre {old} auparavant, source probablement incomplète.")
    if stats["entrées"] < 500:
        sys.exit(f"Abandon : seulement {stats['entrées']} avis récupérés.")
    a.out.mkdir(parents=True, exist_ok=True)
    pk = ",\n".join(f"{json.dumps(k)}:{json.dumps(v, separators=(',', ':'))}" for k, v in feed["packages"].items())
    old_file.write_text(f'{{"generated":"{feed["generated"]}","sources":{json.dumps(feed["sources"])},"packages":{{\n{pk}\n}}}}\n', "utf-8")
    (a.out / "coverage.json").write_text(json.dumps(coverage, indent=2) + "\n", "utf-8")
    print(dict(stats), "| paquets :", len(feed["packages"]), "| familles non couvertes :", coverage["gaps"][:10])


if __name__ == "__main__":
    main()
