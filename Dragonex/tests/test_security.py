import hashlib, tempfile, unittest
from pathlib import Path
from security.risk_assessment import assess_url
from security.hash_scanner import HashScanner

class SecurityTests(unittest.TestCase):
    def test_https_is_not_declared_safe(self):
        result = assess_url("https://example.com")
        self.assertIn("Heuristic", result["note"])
        self.assertEqual(result["category"], "LOW RISK")

    def test_http_has_warning(self):
        self.assertGreater(assess_url("http://example.com")["score"], 0)

    def test_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.txt"; p.write_text("dragonex test")
            cfg = Path(d) / "security.json"; cfg.write_text('{"known_bad_sha256":[]}')
            result = HashScanner(cfg).scan(p)
            self.assertEqual(result["sha256"], hashlib.sha256(b"dragonex test").hexdigest())

if __name__ == "__main__": unittest.main()
