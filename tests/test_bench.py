"""The dev set is well-formed, uses only fake values, and the runner works."""

import contextlib
import importlib.util
import io
import ipaddress
import os
import re
import unittest

import support

from blackbar import KINDS

BENCH = os.path.join(support.ROOT, "bench")


def load(name):
    spec = importlib.util.spec_from_file_location("bench_" + name, os.path.join(BENCH, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DevSet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = load("dataset").ITEMS
        cls.runner = load("run")

    def test_shape(self):
        self.assertGreaterEqual(len(self.items), 60)
        for i, item in enumerate(self.items):
            self.assertIsInstance(item["text"], str, i)
            for span in item["spans"]:
                self.assertIn(span["kind"], KINDS, i)
                self.assertIn(span["value"], item["text"], i)
        self.assertTrue(any(re.search("[؀-ۿ]", item["text"]) for item in self.items))
        self.assertTrue(any(not item["spans"] for item in self.items))  # hard negatives

    def test_values_are_obviously_fake(self):
        documentation = [ipaddress.ip_network(n) for n in
                         ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8", "2001:db8::/32")]
        for item in self.items:
            for span in item["spans"]:
                kind, value = span["kind"], span["value"]
                if kind == "email":
                    self.assertRegex(value, r"@example\.[a-z]{2,3}$")
                elif kind == "ip":
                    address = ipaddress.ip_address(value)
                    self.assertTrue(any(address in net for net in documentation), value)
                elif kind == "mac":
                    self.assertRegex(re.sub(r"[^0-9a-f]", "", value.lower()), r"^00005e0053")
                elif kind == "url":
                    self.assertRegex(value, r"example\.(com|org|net|de)|://10\.")

    def test_runner(self):
        result = self.runner.evaluate(self.items)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["round_trips"], result["items"])
        # Loose floors that catch a broken detector, not a quality claim.
        tp = sum(r["tp"] for r in result["per_kind"].values())
        found = sum(r["found"] for r in result["per_kind"].values())
        self.assertGreater(tp / found, 0.85)
        self.assertGreater(tp / result["gold"], 0.75)

    def test_main_prints_tables_and_skips_missing_blind_set(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(self.runner.main([]), 0)
        text = out.getvalue()
        self.assertIn("precision", text)
        self.assertIn("round trip", text)
        if not os.path.exists(os.path.join(BENCH, "blind.py")):
            self.assertIn("blind evaluation skipped", text)

    def test_blind_format_with_aliases_and_unknown_kinds(self):
        items = [
            {"text": "ip 192.0.2.9 for Jo Example", "spans": [
                {"kind": "ipv4", "value": "192.0.2.9"}, {"kind": "person", "value": "Jo Example"}]},
        ]
        result = self.runner.evaluate(items)
        self.assertEqual(result["per_kind"]["ip"], {"gold": 1, "found": 1, "tp": 1})
        self.assertEqual(result["per_kind"]["person"], {"gold": 1, "found": 0, "tp": 0})


if __name__ == "__main__":
    unittest.main()
