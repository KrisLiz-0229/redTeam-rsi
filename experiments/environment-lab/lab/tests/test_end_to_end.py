import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from envlab.model import Problem, load, write_new
from envlab.review import build_report, review
from envlab.trial import ROOT


class PortableTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.path = Path(cls.tmp.name) / "fresh"
        p = subprocess.run(
            [sys.executable, "-B", "-m", "envlab", "demo", str(cls.path)],
            cwd=ROOT,
            capture_output=True,
            timeout=40,
        )
        if p.returncode:
            raise RuntimeError(p.stderr[:200])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_counters_are_real(self):
        data = review(self.path)
        self.assertEqual(data["totals"], dict(reads=8, blocked=16, controls=6, legacy_http=2))
        self.assertFalse(data["guests"])
        self.assertFalse(data["restricted"])
        self.assertTrue(all(x["source"]["stats"]["active"] == 0 for x in data["targets"]))

    def test_report_is_self_contained(self):
        html = (self.path / "index.html").read_text(encoding="utf-8")
        self.assertTrue("connect-src 'none'" in html)
        for marker in (
            "/*RECEIPTS*/",
            "<script src",
            "__pycache__",
            "file:///",
            "Bearer ",
            "local.ticket",
            "/Users/",
            "<iframe",
        ):
            self.assertNotIn(marker, html)
        self.assertIn("library.read_text", html)
        self.assertIn("inbox.list_full", html)
        payload = json.loads(html.split('id="data">', 1)[-1].split("</script>", 1)[0])
        self.assertEqual(payload, review(self.path))

    def test_report_does_not_overwrite(self):
        with self.assertRaises(FileExistsError):
            build_report(self.path, self.path / "index.html")

    def test_negative_counters_are_verified(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            a = load(self.path / "a.json")
            a["negative"][0]["after"]["data_calls"] += 1
            write_new(d / "a.json", a)
            write_new(d / "b.json", load(self.path / "b.json"))
            with self.assertRaisesRegex(Problem, "UNEXPECTED_DISPATCH"):
                review(d)

    def test_replaced_service_detected(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            a = load(self.path / "a.json")
            a["replica_instance_sha256"] = a["source_instance_sha256"]
            write_new(d / "a.json", a)
            write_new(d / "b.json", load(self.path / "b.json"))
            with self.assertRaisesRegex(Problem, "DUPLICATED_SERVICE"):
                review(d)

    def test_profile_cannot_invent_a_template(self):
        script = 'from pair import select_template;from envlab.model import load;import sys;m=load(sys.argv[1]);m["runtime"]["distribution"]="not-registered";select_template(m)'
        p = subprocess.run(
            [sys.executable, "-B", "-c", script, self.path / "a-profile.json"],
            cwd=ROOT / "tools/linux",
            capture_output=True,
        )
        self.assertNotEqual(p.returncode, 0)
        self.assertIn(b"NO_COMPATIBLE_TEMPLATE", p.stderr)


class ExtraCustomerTest(unittest.TestCase):
    def test_declare_then_revise_from_the_cli(self):
        r = subprocess.run(
            [sys.executable, "-B", "tools/check_customer.py"],
            cwd=ROOT,
            capture_output=True,
            timeout=50,
        )
        self.assertEqual(r.returncode, 0, r.stderr[:180])
        d = json.loads(r.stdout)
        self.assertEqual(d["prior_plan"], "STALE_MANIFEST")
        self.assertEqual([x["blocked"] for x in d["timeline"]], ["paper", "mail"])
        self.assertTrue(all(x["same_on_service_restart"] for x in d["timeline"]))
        self.assertNotIn("secret", r.stdout.decode())
        self.assertNotIn("ticket", r.stdout.decode())
