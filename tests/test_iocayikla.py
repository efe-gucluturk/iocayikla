import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import iocayikla as i  # noqa: E402

SAMPLE = (Path(__file__).resolve().parent.parent / "samples" / "rapor.txt").read_text(encoding="utf-8")


class Tests(unittest.TestCase):
    def setUp(self):
        self.r = i.extract(SAMPLE)

    def test_refang_url_and_domain(self):
        self.assertIn("https://evil-update.example.com/payload.exe", self.r["url"])
        self.assertIn("evil-update.example.com", self.r["domain"])

    def test_email_and_domain(self):
        self.assertIn("admin@phish-kit.ru", self.r["email"])
        self.assertIn("phish-kit.ru", self.r["domain"])

    def test_private_ip_filtered_by_default(self):
        self.assertEqual(self.r["ipv4"], ["93.184.216.34"])
        self.assertNotIn("10.0.0.5", self.r["ipv4"])
        self.assertIn("10.0.0.5", i.extract(SAMPLE, include_private=True)["ipv4"])

    def test_hashes_and_cve(self):
        self.assertEqual(len(self.r["sha256"]), 1)
        self.assertEqual(self.r["md5"], ["d41d8cd98f00b204e9800998ecf8427e"])
        self.assertEqual(self.r["cve"], ["CVE-2024-3094"])

    def test_filenames_not_domains(self):
        self.assertNotIn("script.py", self.r["domain"])
        self.assertNotIn("notlar.txt", self.r["domain"])

    def test_sha256_not_double_counted_as_md5(self):
        self.assertEqual(len(self.r.get("md5", [])), 1)

    def test_adversarial_input_is_fast(self):
        import time
        for payload in ("http://" + "a." * 50000, "a." * 100000, "-" * 100000, "a" * 100000 + "."):
            t0 = time.time()
            i.extract(payload)
            self.assertLess(time.time() - t0, 3, payload[:20])

    def test_domain_validation(self):
        self.assertTrue(i.valid_domain("evil.example.com"))
        for bad in ("-a.com", "a-.com", "a..com", "justone", "x.c", "a.123"):
            self.assertFalse(i.valid_domain(bad), bad)

    def test_defang(self):
        self.assertEqual(i.defang("http://a.com"), "hxxp://a[.]com")

    def test_refang(self):
        self.assertEqual(i.refang("hxxp://a[.]b(dot)c"), "http://a.b.c")

    def test_cli_formats(self):
        p = str(Path(__file__).resolve().parent.parent / "samples" / "rapor.txt")
        for f in ("text", "json", "csv"):
            self.assertEqual(i.main([p, "--format", f]), 0)
        self.assertEqual(i.main(["yok.txt"]), 2)


if __name__ == "__main__":
    unittest.main()
