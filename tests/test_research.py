import hashlib
import io
import json
import re
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
import tempfile

from qshield import qasm
from qshield.challenge import build_challenge
from qshield.hwpackage import build_run_package


class TestRunKit(unittest.TestCase):
    def test_kit_contents_and_circuits_roundtrip(self):
        z = zipfile.ZipFile(io.BytesIO(build_run_package(1000)))
        names = z.namelist()
        for i in range(1, 5):
            for v in (2, 3):
                path = f"qshield-hardware-kit/circuits/chsh_{i}_qasm{v}.qasm"
                self.assertIn(path, names)
                c = qasm.parse_qasm(z.read(path).decode())
                self.assertEqual(c["qubits"], 2)
        for f in ("run_ibm.py", "run_braket.py", "README.md"):
            self.assertIn("qshield-hardware-kit/" + f, names)
        ibm = z.read("qshield-hardware-kit/run_ibm.py").decode()
        compile(ibm, "run_ibm.py", "exec")                       # valid Python
        compile(z.read("qshield-hardware-kit/run_braket.py").decode(), "run_braket.py", "exec")
        self.assertIn("default=1000", ibm)
        self.assertNotIn("__SHOTS__", ibm)


class TestChallenge(unittest.TestCase):
    def test_package_hides_flag_and_key(self):
        data, meta = build_challenge()
        z = zipfile.ZipFile(io.BytesIO(data))
        names = [n.split("/", 1)[1] for n in z.namelist()]
        self.assertEqual(sorted(names), ["CHALLENGE.md", "key_info.json", "leaked_prompt.txt", "vault.json"])
        everything = b"".join(z.read(n) for n in z.namelist()).decode()
        self.assertNotIn("QSHIELD{", everything.replace("QSHIELD{{", "").replace("`QSHIELD{...}`", ""))
        self.assertIn(meta["flag_sha256"], everything)
        self.assertRegex(everything, r"\[QS_SECRET:[a-z_]+:[0-9a-f]{12}\]")
        vault = json.loads(z.read([n for n in z.namelist() if n.endswith("vault.json")][0]))
        self.assertEqual(len(vault["entries"]), 1)


def _post(url, body, cookie=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **({"Cookie": cookie} if cookie else {})})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read()), r.headers


class TestHardwareArea(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from qshield.server import App, Store, make_handler
        cls.tmp = tempfile.TemporaryDirectory()
        store = Store(Path(cls.tmp.name))
        store.init("admin-pass-123")
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(App(store, local=True)))
        cls.url = f"http://127.0.0.1:{cls.httpd.server_port}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        _, h = _post(cls.url + "/api/login", {"password": "admin-pass-123"})
        cls.cookie = h["Set-Cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown(); cls.httpd.server_close(); cls.tmp.cleanup()

    def hw(self, action, body=None):
        return _post(f"{self.url}/api/local/hardware/{action}", body or {}, self.cookie)[0]

    def test_lock_flow_and_import(self):
        self.assertEqual(self.hw("status"), {"password_set": False, "unlocked": False, "demo": False})
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.hw("runs")
        self.assertEqual(e.exception.code, 403)
        self.hw("set-password", {"password": "hardware-pw-1"})
        self.assertTrue(self.hw("status")["unlocked"])
        # results in the exact format the runner scripts write
        counts = [qasm.run_circuit(c, 800) for c in qasm.chsh_circuits()]
        res = self.hw("import", {"results": {"qshield": "hardware-results-v1", "provider": "IBM Quantum",
                                             "backend": "test", "dry_run": True, "shots": 800, "counts": counts}})
        self.assertGreater(res["chsh"]["S"], 2.3)
        self.assertEqual(len(self.hw("runs")["runs"]), 1)
        # kit download needs unlock
        req = urllib.request.Request(self.url + "/api/local/hardware/kit.zip", headers={"Cookie": self.cookie})
        with urllib.request.urlopen(req, timeout=10) as r:
            self.assertTrue(zipfile.is_zipfile(io.BytesIO(r.read())))
        self.hw("lock")
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(e.exception.code, 403)
        with self.assertRaises(urllib.error.HTTPError):
            self.hw("unlock", {"password": "wrong-password"})
        self.assertTrue(self.hw("unlock", {"password": "hardware-pw-1"})["unlocked"])


class TestPublicDemo(unittest.TestCase):
    """The hosted demo: visitors get in without a password but cannot change anything that matters."""

    @classmethod
    def setUpClass(cls):
        import os
        from qshield.server import App, Store, make_handler, seed_sample_data
        cls.tmp = tempfile.TemporaryDirectory()
        cls._old_home = os.environ.get("QSHIELD_HOME")
        os.environ["QSHIELD_HOME"] = str(Path(cls.tmp.name) / "agent")
        store = Store(Path(cls.tmp.name) / "server")
        store.init("owner-pass-123")
        seed_sample_data(store)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(App(store, demo=True)))
        cls.url = f"http://127.0.0.1:{cls.httpd.server_port}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        import os
        cls.httpd.shutdown(); cls.httpd.server_close()
        if cls._old_home is None:
            os.environ.pop("QSHIELD_HOME", None)
        else:
            os.environ["QSHIELD_HOME"] = cls._old_home
        cls.tmp.cleanup()

    def visitor(self):
        _, h = _post(self.url + "/api/demo", {})
        return h["Set-Cookie"].split(";")[0]

    def refused(self, path, body, cookie):
        with self.assertRaises(urllib.error.HTTPError) as e:
            _post(self.url + path, body, cookie)
        return e.exception.code

    def test_visitor_access_and_limits(self):
        a = self.visitor()
        req = urllib.request.Request(self.url + "/api/stats", headers={"Cookie": a})
        with urllib.request.urlopen(req, timeout=10) as r:
            stats = json.loads(r.read())
        self.assertGreater(stats["total"], 0)                     # sample data is there
        self.assertEqual(stats["enroll_code"], "HIDDEN-IN-DEMO")  # visitors can't enroll devices
        for path in ("/api/rotate-code", "/api/password", "/api/local/integrations/claude",
                     "/api/local/open-folder", "/api/local/hardware/set-password"):
            self.assertEqual(self.refused(path, {"install": True, "password": "x" * 10}, a), 403, path)

    def test_visitors_cannot_restore_each_others_secrets(self):
        a, b = self.visitor(), self.visitor()
        secret = "AKIA" + "ABCDEFGHIJKLMNOP"
        prot = _post(self.url + "/api/local/protect", {"text": f"key={secret}"}, a)[0]
        self.assertNotIn(secret, prot["text"])
        self.assertIn(secret, _post(self.url + "/api/local/restore", {"text": prot["text"]}, a)[0]["text"])
        other = _post(self.url + "/api/local/restore", {"text": prot["text"]}, b)[0]
        self.assertNotIn(secret, other["text"])
        self.assertEqual(other["count"], 0)


if __name__ == "__main__":
    unittest.main()
