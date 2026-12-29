import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import probe
import pytest
from rules import expand


def serve(handler):
    log = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def handle_any(self):
            log.append((self.command, self.path))
            status, headers, body = handler(self.path, self.headers)
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = handle_any
    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"http://127.0.0.1:{s.server_port}", log


def weak(path, headers):
    if path == "/":
        return 200, [("Set-Cookie", "session=1"), ("Access-Control-Allow-Origin", headers.get("Origin", "")), ("Access-Control-Allow-Credentials", "true")], b"<html><script src='/a.js'></script></html>"
    if path == "/a.js":
        return 200, [], f"const k='{expand('sk_live_{A24}')}'\n//# sourceMappingURL=a.js.map".encode()
    if path == "/a.js.map":
        return 200, [], b'{"version":3,"sources":["a.ts"]}'
    if path == "/.env":
        return 200, [], b"DATABASE_URL=valeur-tres-secrete\n"
    if path == "/api/admin":
        return 200, [], b"[]"
    return 404, [], b"Traceback (most recent call last)" if "inexistante" in path else b"non"


def test_finds_problems_with_safe_requests_only(capsys):
    s, url, log = serve(weak)
    assert probe.main([url, "--delay", "0", "--format", "json", "--protege", "/api/admin"]) == 0
    s.shutdown()
    out = capsys.readouterr().out
    r = json.loads(out)
    text = " ".join(f["title"] for f in r["findings"])
    for expected in ("CORS accepte", "Cookie « session »", "/.env est accessible", "Source maps", "Stripe", "page d'erreur", "CSP absente", "/api/admin répond 200"):
        assert expected in text, expected
    assert {m for m, _ in log} == {"GET"} and len(log) <= probe.MAX_REQUESTS
    assert "valeur-tres-secrete" not in out and expand("{A24}") not in out


def test_single_page_app_has_no_fake_exposed_files():
    s, url, _ = serve(lambda p, h: (200, [], b"<html>app</html>"))
    r = probe.Probe(url, 0).run()
    s.shutdown()
    assert not [f for f in r["findings"] if f["control"] == "C23"]


@pytest.mark.parametrize("status,maximum", [(500, 3), (429, 1)])
def test_stops_when_server_struggles(status, maximum):
    s, url, log = serve(lambda p, h: (status, [], b""))
    r = probe.Probe(url, 0).run()
    s.shutdown()
    assert r["stopped"] and len(log) <= maximum


def test_does_not_follow_other_hosts():
    s, url, log = serve(lambda p, h: (302, [("Location", "https://autre-site.invalid/")], b""))
    r = probe.Probe(url, 0).run()
    s.shutdown()
    assert "autre-site.invalid" in r["stopped"] and len(log) == 1


@pytest.mark.parametrize("args", [["https://example.com"], ["https://example.com", "--autorise", "autre.com"]])
def test_remote_needs_authorization(args, monkeypatch):
    monkeypatch.setattr(probe.Probe, "get", lambda *a, **k: pytest.fail("requête envoyée sans autorisation"))
    assert probe.main(args) == 3
