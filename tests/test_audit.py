import datetime
import hashlib
import json
import socket
import subprocess
import sys

import apps
import pytest
from audit import Audit, bounded, main, markdown, mask
from conftest import SKILL
from rules import expand


def snapshot(root):
    return {str(p.relative_to(root)): (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
            for p in root.rglob("*") if p.is_file()}


def rules_of(report, *sev):
    return {f["rule"] for f in report["findings"] if not sev or f["severity"] in sev}


def test_finds_every_planted_flaw(tmp_path):
    report = Audit(apps.vulnerable(tmp_path)).run()
    assert not apps.EXPECTED - rules_of(report)


def test_secure_app_is_quiet(tmp_path):
    report = Audit(apps.secure(tmp_path)).run()
    assert not [f for f in report["findings"] if f["severity"] in ("critical", "high", "medium")]


def test_read_only_and_offline(tmp_path, monkeypatch):
    root = apps.vulnerable(tmp_path)
    before = snapshot(root)
    monkeypatch.setattr(socket.socket, "connect", lambda *a: pytest.fail("connexion réseau interdite"))
    Audit(root).run()
    assert snapshot(root) == before


def test_never_prints_secrets(tmp_path):
    report = Audit(apps.vulnerable(tmp_path)).run()
    out = json.dumps(report) + markdown(report)
    for key in ("sk_live_{A24}", "ghp_{A36}"):
        assert expand(key) not in out and expand(key)[8:20] not in out
    assert expand("{A24}") not in mask(f"jwt.sign(x, '{expand('{A24}')}')", hard=True)


def test_hostile_repository_config_is_not_executed(tmp_path):
    root, proof = apps.secure(tmp_path / "app") if (tmp_path / "app").mkdir() is None else None, tmp_path / "execute"
    script = tmp_path / "x.sh"
    script.write_text(f"#!/bin/sh\ntouch {proof}\n")
    script.chmod(0o755)
    for k in ("core.fsmonitor", "core.pager", "diff.external", "diff.x.textconv", "core.sshCommand"):
        apps.git(root, "config", k, str(script))
    (root / ".gitattributes").write_text("* diff=x\n")
    Audit(root).run()
    assert not proof.exists()


def test_time_limit():
    from audit import Slow
    with pytest.raises(Slow):
        bounded((i for i in iter(int, 1)), seconds=0.2)


def test_symlink_outside_project_ignored(tmp_path):
    (tmp_path / "secret.js").write_text(f"const k='{expand('sk_live_{A24}')}'")
    root = tmp_path / "app"
    root.mkdir()
    (root / "lien.js").symlink_to(tmp_path / "secret.js")
    assert not rules_of(Audit(root).run())


def test_exceptions_need_reason_and_date(tmp_path):
    root = apps.vulnerable(tmp_path)
    target = next(f for f in Audit(root).run()["findings"] if f["rule"] == "CORS-REFLECT")["fingerprint"]
    ignore = root / ".security-audit-ignore.json"
    for until, hidden in ((datetime.date.today() + datetime.timedelta(9), True), (datetime.date(2020, 1, 1), False)):
        ignore.write_text(json.dumps({"ignore": [{"fingerprint": target, "reason": "test", "until": str(until)}]}))
        assert ("CORS-REFLECT" not in rules_of(Audit(root).run())) is hidden
    ignore.write_text(json.dumps({"ignore": [{"fingerprint": target}]}))
    assert "CORS-REFLECT" in rules_of(Audit(root).run())


def test_cli(tmp_path, capsys):
    root = apps.vulnerable(tmp_path)
    assert main([str(root), "--fail-on", "critical"]) == 1
    assert "Pré-audit" in capsys.readouterr().out
    p = subprocess.run([sys.executable, str(SKILL / "scripts/audit.py"), str(root), "--format", "json"], capture_output=True, text=True)
    assert p.returncode == 0 and json.loads(p.stdout)["counts"]["critical"] > 5


def test_osv_failure_is_reported_not_fatal(tmp_path, monkeypatch):
    monkeypatch.setenv("OSV_URL", "http://127.0.0.1:9")
    report = Audit(apps.vulnerable(tmp_path)).run(osv=True)
    assert any("osv.dev injoignable" in n for n in report["notes"])


def test_osv_results_are_used(tmp_path, monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    sent = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def reply(self, data):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_POST(self):
            q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["queries"]
            sent.extend(q)
            self.reply({"results": [{"vulns": [{"id": "MAL-1"}]} if x["package"]["name"] == "express" else {} for x in q]})

        def do_GET(self):
            self.reply({"id": "MAL-1", "affected": []})
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("OSV_URL", f"http://127.0.0.1:{srv.server_port}")
    report = Audit(apps.vulnerable(tmp_path)).run(osv=True)
    srv.shutdown()
    hit = [f for f in report["findings"] if f["rule"] == "DEP-VULNERABLE" and f["title"].startswith("express")]
    assert hit and hit[0]["severity"] == "critical"
    assert all(set(q) == {"package", "version"} for q in sent)
