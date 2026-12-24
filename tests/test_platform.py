import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from qshield.research.chsh import run_chsh
from qshield.research.qseal import SealAuthority, add_noise, attack_inspect, experiment


class TestQuantumResearch(unittest.TestCase):
    def test_chsh_beats_classical_limit(self):
        r = run_chsh(shots=1500)
        self.assertGreater(r.S, 2.4)       # classical max is 2.0
        self.assertLess(r.S, 3.0)          # Tsirelson bound 2.83 (+ noise)

    def test_qseal_honest_passes_and_rotates(self):
        auth = SealAuthority(64)
        v, fresh = auth.verify(auth.issue("abc"))
        self.assertEqual(v.verdict, "INTACT")
        self.assertIsNotNone(fresh)
        self.assertEqual(auth.verify(fresh)[0].verdict, "INTACT")

    def test_qseal_detects_inspection(self):
        auth = SealAuthority(64)
        v, _ = auth.verify(attack_inspect(auth.issue("abc")))
        self.assertEqual(v.verdict, "TAMPERED")

    def test_qseal_used_seal_cannot_be_replayed(self):
        auth = SealAuthority(32)
        s = auth.issue("abc")
        auth.verify(s)
        self.assertEqual(auth.verify(s)[0].verdict, "TAMPERED")

    def test_qseal_tolerates_small_noise(self):
        auth = SealAuthority(64)
        self.assertTrue(auth.verify(add_noise(auth.issue("abc"), 0.005))[0].accepted)

    def test_forgery_bound_matches_experiment(self):
        from qshield.research.qseal import forgery_bound
        self.assertAlmostEqual(forgery_bound(64), 0.005, delta=0.004)
        self.assertLess(forgery_bound(256), 1e-6)
        # zero tolerance case reduces to (3/4)^n
        self.assertAlmostEqual(forgery_bound(8), sum(
            __import__("math").comb(8, k) * .25**k * .75**(8 - k) for k in range(1)), places=12)

    def test_qseal_experiment(self):
        r = experiment(trials=60, n_qubits=64, noise=0.01)
        self.assertGreater(r["honest"], 0.95)
        self.assertLess(r["inspected"], 0.05)
        self.assertEqual(r["clone_B_after_A"], 0.0)


def _post(url, body, token=None, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read()), r.headers


class TestEndToEnd(unittest.TestCase):
    """Dashboard server + employee agent + hook, all on this machine."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["QSHIELD_HOME"] = str(Path(cls.tmp.name) / "employee")
        from qshield.server import App, Store, make_handler
        store = Store(Path(cls.tmp.name) / "server")
        cls.code = store.init("admin-pass-123")
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(App(store)))
        cls.url = f"http://127.0.0.1:{cls.httpd.server_port}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

        from qshield.agent import AgentHandler
        cls.agent_httpd = ThreadingHTTPServer(("127.0.0.1", 0), AgentHandler)
        cls.agent_url = f"http://127.0.0.1:{cls.agent_httpd.server_port}"
        threading.Thread(target=cls.agent_httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.httpd, cls.agent_httpd):
            srv.shutdown()
            srv.server_close()
        os.environ.pop("QSHIELD_HOME", None)
        cls.tmp.cleanup()

    def admin_cookie(self):
        _, _, headers = _post(self.url + "/api/login", {"password": "admin-pass-123"})
        return headers["Set-Cookie"].split(";")[0]

    def stats(self):
        req = urllib.request.Request(self.url + "/api/stats", headers={"Cookie": self.admin_cookie()})
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())

    def test_full_flow(self):
        from qshield import agent, hooks

        # wrong code rejected
        with self.assertRaises(urllib.error.HTTPError):
            agent.enroll(self.url, "WRONG-CODE-X", "Mallory")

        agent.enroll(self.url, self.code, "Ravi")

        # browser extension -> agent /protect
        status, res, _ = _post(self.agent_url + "/protect",
                               {"text": "key: AKIAIOSFODNN7EXAMPLE and password=hunter22",
                                "source": "browser_paste", "site": "chatgpt.com"},
                               headers={"Origin": "chrome-extension://abc"})
        self.assertEqual(res["count"], 2)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", res["text"])

        # Claude Code hook blocks a prompt with a secret, allows a clean one
        self.assertEqual(hooks.claude_code_hook(json.dumps({"prompt": "use ghp_" + "x" * 36})), 2)
        self.assertEqual(hooks.claude_code_hook(json.dumps({"prompt": "hello"})), 0)

        # agent sends queued events to dashboard (part may already be sent by the
        # background "send now" thread; the flush lock guarantees no duplicates)
        agent.flush_outbox()
        s = self.stats()
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["by_employee"][0]["employee"], "Ravi")
        kinds = {k["kind"] for k in s["by_kind"]}
        self.assertEqual(kinds, {"aws_access_key", "assigned_secret", "github_token"})
        # the dashboard never received the secret itself
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(s))

    def test_website_cannot_use_agent(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            _post(self.agent_url + "/protect", {"text": "x"}, headers={"Origin": "https://evil.com"})
        self.assertEqual(ctx.exception.code, 403)

    def test_stats_require_login(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self.url + "/api/stats", timeout=5)
        self.assertEqual(ctx.exception.code, 401)

    def test_wrong_admin_password(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            _post(self.url + "/api/login", {"password": "nope"})
        self.assertEqual(ctx.exception.code, 401)

    def test_events_need_device_token(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            _post(self.url + "/api/events", {"events": []}, token="fake")
        self.assertEqual(ctx.exception.code, 401)


if __name__ == "__main__":
    unittest.main()
