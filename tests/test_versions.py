import pytest
from versions import affected, key, read_lockfile


@pytest.mark.parametrize("version,ranges,expected", [
    ("1.2.3", [["0", "1.2.4", ""]], True), ("1.2.4", [["0", "1.2.4", ""]], False), ("1.10.0", [["1.9.0", "2.0.0", ""]], True),
    ("2.0.0-rc.1", [["1.0.0", "2.0.0", ""]], True), ("2.0.0", [["0", "", "2.0.0"]], True), ("2.0.1", [["0", "", "2.0.0"]], False),
    ("3.0", [["3.0.0", "3.0.1", ""]], True), ("5.0", [["0", "4.0", ""], ["5.0", "5.1", ""]], True), ("workspace", [["0", "", ""]], False),
    ("1.0.0.post1", [["0", "", "1.0.0"]], False), ("4.2.1", [["4.2.1", "", "4.2.1"]], True),
])
def test_affected(version, ranges, expected):
    assert affected(version, ranges) is expected


def test_order():
    v = ["1.0.0-alpha", "1.0.0-beta.2", "1.0.0-beta.10", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2", "1.10"]
    assert v == sorted(v, key=key)


@pytest.mark.parametrize("name,text", [
    ("package-lock.json", '{"packages":{"":{"name":"app"},"node_modules/@a/b":{"version":"1.2.3"}}}'),
    ("package-lock.json", '{"dependencies":{"@a/b":{"version":"1.2.3"}}}'),
    ("yarn.lock", '"@a/b@^1.0.0", "@a/b@^1.2.0":\n  version "1.2.3"\n'),
    ("yarn.lock", '"@a/b@npm:^1.0.0":\n  version: 1.2.3\n'),
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  '@a/b@1.2.3':\n    resolution: {}\n\nsnapshots:\n"),
    ("bun.lock", '{\n  "packages": {\n    "@a/b": ["@a/b@1.2.3", "", {}]\n  }\n}'),
])
def test_npm_lockfiles(name, text):
    assert ("npm", "@a/b", "1.2.3") in read_lockfile(name, text)


@pytest.mark.parametrize("name,text,expected", [
    ("requirements.txt", "Django[argon2]==4.2.1 ; python_version > '3'\nflask>=2\n", ("PyPI", "django", "4.2.1")),
    ("poetry.lock", '[[package]]\nname = "Django"\nversion = "4.2.1"\n', ("PyPI", "django", "4.2.1")),
    ("Pipfile.lock", '{"default":{"django":{"version":"==4.2.1"}}}', ("PyPI", "django", "4.2.1")),
    ("composer.lock", '{"packages":[{"name":"laravel/framework","version":"v10.1.0"}]}', ("Packagist", "laravel/framework", "10.1.0")),
    ("Gemfile.lock", "GEM\n  specs:\n    rails (7.0.1)\n      rack (>= 2)\n", ("RubyGems", "rails", "7.0.1")),
])
def test_other_lockfiles(name, text, expected):
    assert list(read_lockfile(name, text)) == [expected]
