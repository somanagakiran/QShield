import math
import tempfile
import unittest
from pathlib import Path

from qshield.bb84 import EavesdropperDetected, run_bb84
from qshield.detector import find_secrets
from qshield.quantum import QuantumRegister
from qshield.vault import Vault


class TestQuantumEngine(unittest.TestCase):
    def test_starts_in_zero(self):
        self.assertEqual(QuantumRegister(1).measure(), 0)

    def test_x_flips(self):
        self.assertEqual(QuantumRegister(1).x().measure(), 1)

    def test_hadamard_amplitudes(self):
        q = QuantumRegister(1).h()
        self.assertAlmostEqual(abs(q.state[0]), 1 / math.sqrt(2))
        self.assertAlmostEqual(abs(q.state[1]), 1 / math.sqrt(2))

    def test_hadamard_is_50_50(self):
        ones = sum(QuantumRegister(1).h().measure() for _ in range(4000))
        self.assertTrue(1700 < ones < 2300, ones)

    def test_hh_interference_returns_zero(self):
        for _ in range(200):
            self.assertEqual(QuantumRegister(1).h().h().measure(), 0)

    def test_measurement_collapses(self):
        q = QuantumRegister(1).h()
        first = q.measure()
        for _ in range(20):
            self.assertEqual(q.measure(), first)

    def test_bell_pair_correlated(self):
        for _ in range(200):
            a, b = QuantumRegister(2).h(0).cnot(0, 1).measure_all()
            self.assertEqual(a, b)


class TestBB84(unittest.TestCase):
    def test_clean_channel_gives_key(self):
        r = run_bb84(n_qubits=2048)
        self.assertEqual(r.qber, 0)
        self.assertEqual(len(r.key), 32)

    def test_eavesdropper_detected(self):
        with self.assertRaises(EavesdropperDetected) as ctx:
            run_bb84(n_qubits=2048, eavesdropper=True)
        self.assertGreater(ctx.exception.result.qber, 0.15)  # theory: ~25%


class TestDetector(unittest.TestCase):
    def kinds(self, text):
        return [f.kind for f in find_secrets(text)]

    def test_finds_common_keys(self):
        text = (
            "aws = AKIAIOSFODNN7EXAMPLE\n"
            "gh = ghp_" + "a" * 36 + "\n"
            "key = sk-ant-api03-" + "b" * 30 + "\n"
            "DATABASE_URL=postgres://admin:S3cretPass@db.local:5432/app\n"
            'password = "hunter2xyz"\n'
        )
        kinds = self.kinds(text)
        for k in ["aws_access_key", "github_token", "anthropic_key", "url_password", "assigned_secret"]:
            self.assertIn(k, kinds)

    def test_password_value_only(self):
        f = find_secrets('db_password = "Tr0ub4dor&3"')[0]
        self.assertEqual(f.value, "Tr0ub4dor&3")

    def test_url_password_containing_at_sign(self):
        f = find_secrets("postgres://admin:P@ss@w0rd@db.local:5432/app")[0]
        self.assertEqual(f.value, "P@ss@w0rd")

    def test_ignores_env_references(self):
        self.assertEqual(find_secrets("password = os.environ['DB_PASS']"), [])
        self.assertEqual(find_secrets("token = ${GITHUB_TOKEN}"), [])

    def test_private_key_block(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----"
        self.assertEqual(self.kinds(text), ["private_key"])


class TestVault(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = Vault(Path(self.tmp.name) / "vault")
        self.vault.init(n_qubits=1024)

    def tearDown(self):
        self.tmp.cleanup()

    def test_protect_and_restore_roundtrip(self):
        original = 'API_KEY = "sk-proj-abcdefghijklmnopqrstuvwx"\nhost = example.com\n'
        clean, findings = self.vault.protect(original)
        self.assertEqual(len(findings), 1)
        self.assertNotIn("sk-proj", clean)
        self.assertIn("[QS_SECRET:", clean)
        restored, n, unknown = self.vault.restore(clean)
        self.assertEqual(restored, original)
        self.assertEqual((n, unknown), (1, []))

    def test_same_secret_same_placeholder(self):
        a = self.vault.store("x", "same-secret-value")
        b = self.vault.store("x", "same-secret-value")
        self.assertEqual(a, b)

    def test_vault_file_has_no_plaintext(self):
        self.vault.protect("password = SuperSecret123")
        self.assertNotIn("SuperSecret123", self.vault.data_file.read_text())

    def test_protect_is_idempotent(self):
        clean, _ = self.vault.protect("token = abcdef123456")
        again, findings = self.vault.protect(clean)
        self.assertEqual(again, clean)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
