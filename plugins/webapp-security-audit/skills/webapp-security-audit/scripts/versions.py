"""Lecture des fichiers de verrouillage et comparaison de versions (sans dépendance)."""
import json
import re

ORDER = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "pre": -1, "preview": -1,
         "canary": -1, "next": -1, "rc": -1, "c": -1}


def key(version):
    """Clé de tri : 1.2.0-beta < 1.2.0 < 1.2.0.post1 < 1.2.1."""
    v = str(version).strip().lower().lstrip("v=").split("+")[0]
    m = re.match(r"\d+(?:\.\d+)*", v)
    if not m:
        return None
    nums = [int(x) for x in m.group(0).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    rest = [t for t in re.findall(r"\d+|[a-z]+", v[m.end():])]
    if not rest:
        return (tuple(nums), (0,), ())
    if rest[0] in ("post", "p", "patch", "pl"):
        return (tuple(nums), (1,), tuple(int(t) for t in rest[1:] if t.isdigit()))
    if rest[0].isdigit():                       # 1.2.3-20240101 : préversion semver
        return (tuple(nums), (-5,), tuple(int(t) for t in rest if t.isdigit()))
    return (tuple(nums), (ORDER.get(rest[0], -1),), tuple(int(t) for t in rest[1:] if t.isdigit()))


def affected(version, ranges):
    """ranges : [[introduced, fixed, last_affected], ...], '' = borne absente."""
    v = key(version)
    if v is None:
        return False
    for intro, fixed, last in ranges:
        if intro not in ("", "0") and (key(intro) is None or v < key(intro)):
            continue
        if fixed and (key(fixed) is None or v >= key(fixed)):
            continue
        if last and (key(last) is None or v > key(last)):
            continue
        return True
    return False


def norm(eco, name):
    name = name.strip()
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if eco == "Packagist" else name


def _npm(text):
    data = json.loads(text)
    for path, p in (data.get("packages") or {}).items():
        if "node_modules/" in path and isinstance(p, dict) and p.get("version") and not p.get("link"):
            yield p.get("name") or path.rsplit("node_modules/", 1)[1], p["version"], bool(p.get("dev"))

    def walk(deps):
        for n, d in (deps or {}).items():
            if isinstance(d, dict) and d.get("version"):
                yield n, d["version"], bool(d.get("dev"))
                yield from walk(d.get("dependencies"))
    if not data.get("packages"):
        yield from walk(data.get("dependencies"))


def _yarn(text):
    for m in re.finditer(r'^"?(@?[^@\s"]+)@[^\n]*:\n\s+version:?\s+"?([^"\s]+)', text, re.M):
        yield m.group(1), m.group(2), False


def _pnpm(text):
    block = re.search(r"^packages:\s*\n((?:[ \t]+.*\n|\s*\n)*)", text + "\n", re.M)
    for m in re.finditer(r"^  ['\"]?/?(@?[^@\s'\"]+)@(\d[^:('\"\s]*)", block.group(1) if block else "", re.M):
        yield m.group(1), m.group(2), False


def _bun(text):
    for m in re.finditer(r'^\s+"[^"]+":\s*\["(@?[^@"]+)@(\d[^"]*)"', text, re.M):
        yield m.group(1), m.group(2), False


def _requirements(text):
    for m in re.finditer(r"^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*===?\s*([^\s;#\\*]+)", text, re.M):
        yield m.group(1), m.group(2), False


def _toml_lock(text):                           # poetry.lock, uv.lock
    for m in re.finditer(r'\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"', text):
        yield m.group(1), m.group(2), False


def _pipfile(text):
    data = json.loads(text)
    for section in ("default", "develop"):
        for n, d in (data.get(section) or {}).items():
            if isinstance(d, dict) and str(d.get("version", "")).startswith("=="):
                yield n, d["version"][2:], section == "develop"


def _composer(text):
    data = json.loads(text)
    for section in ("packages", "packages-dev"):
        for p in data.get(section) or []:
            yield p["name"], p["version"], section == "packages-dev"


def _gemfile(text):
    for m in re.finditer(r"^    ([\w.-]+) \(([^)\s]+)\)", text, re.M):
        yield m.group(1), m.group(2), False


LOCKFILES = {
    "package-lock.json": ("npm", _npm), "npm-shrinkwrap.json": ("npm", _npm),
    "yarn.lock": ("npm", _yarn), "pnpm-lock.yaml": ("npm", _pnpm), "bun.lock": ("npm", _bun),
    "requirements.txt": ("PyPI", _requirements), "poetry.lock": ("PyPI", _toml_lock),
    "uv.lock": ("PyPI", _toml_lock), "Pipfile.lock": ("PyPI", _pipfile),
    "composer.lock": ("Packagist", _composer), "Gemfile.lock": ("RubyGems", _gemfile),
}


def read_lockfile(name, text):
    eco, parser = LOCKFILES[name]
    out = {}
    for pkg, version, dev in parser(text):
        k = (eco, norm(eco, pkg), version.lstrip("v") if eco == "Packagist" else version)
        out[k] = out.get(k, True) and dev      # prod dès qu'un usage est en prod
    return out
