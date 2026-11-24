"""Command line.  Files live in tempfile.TemporaryDirectory()."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

import support

from blackbar import KINDS, Vault
from blackbar.cli import main

SAMPLE = (
    "From: jane.doe@example.com\r\n"
    "الهاتف: +١ ٢٠٢ ٥٥٥ ٠١٤٧\n"
    "Server 192.0.2.17, password=Example-Pass-7\n"
    "Acme Logistics — شركة النور\n"
)
SECRETS = ["jane.doe@example.com", "+١ ٢٠٢ ٥٥٥ ٠١٤٧", "192.0.2.17", "Example-Pass-7"]


def run(argv, stdin_text=""):
    """Run the CLI in-process.  Returns (exit code, stdout, stderr)."""
    stdin = io.TextIOWrapper(io.BytesIO(stdin_text.encode("utf-8")), encoding="utf-8")
    out_bytes, err_bytes = io.BytesIO(), io.BytesIO()
    stdout = io.TextIOWrapper(out_bytes, encoding="utf-8", newline="")
    stderr = io.TextIOWrapper(err_bytes, encoding="utf-8", newline="")
    old_stdin = sys.stdin
    sys.stdin = stdin
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = main(argv)
            except SystemExit as exc:  # argparse errors
                code = exc.code
        stdout.flush()
        stderr.flush()
    finally:
        sys.stdin = old_stdin
    return code, out_bytes.getvalue().decode("utf-8"), err_bytes.getvalue().decode("utf-8")


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def path(self, name):
        return os.path.join(self.tmp, name)

    def write(self, name, text):
        with open(self.path(name), "wb") as fh:
            fh.write(text.encode("utf-8"))
        return self.path(name)

    def read(self, name):
        with open(self.path(name), "rb") as fh:
            return fh.read().decode("utf-8")


class MaskUnmask(CliTestCase):
    def test_file_round_trip_keeps_bytes(self):
        src = self.write("in.txt", SAMPLE)
        vault = self.path("vault.json")
        code, out, err = run(["mask", src, "--vault", vault, "-o", self.path("masked.txt")])
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        masked = self.read("masked.txt")
        for secret in SECRETS:
            self.assertNotIn(secret, masked)
            self.assertNotIn(secret, err)
        self.assertIn("[EMAIL_1]", masked)
        self.assertIn("\r\n", masked)
        self.assertIn("keep it private", err)
        self.assertTrue(os.path.exists(vault))

        code, out, err = run(["unmask", self.path("masked.txt"), "--vault", vault, "-o", self.path("back.txt")])
        self.assertEqual(code, 0, err)
        with open(self.path("back.txt"), "rb") as a, open(src, "rb") as b:
            self.assertEqual(a.read(), b.read())

    def test_stdin_stdout(self):
        vault = self.path("v.json")
        code, masked, err = run(["mask", "--vault", vault], SAMPLE)
        self.assertEqual(code, 0, err)
        self.assertIn("[PHONE_1]", masked)
        code, back, err = run(["unmask", "-", "--vault", vault], masked)
        self.assertEqual(code, 0, err)
        self.assertEqual(back, SAMPLE)

    def test_vault_is_extended_not_replaced(self):
        vault = self.path("v.json")
        run(["mask", "--vault", vault, "-q"], "a@example.com")
        code, out, err = run(["mask", "--vault", vault, "-q"], "b@example.com a@example.com")
        self.assertEqual((code, out, err), (0, "[EMAIL_2] [EMAIL_1]", ""))
        self.assertEqual(len(Vault.load(vault)), 2)

    def test_terms_file_and_term_option(self):
        terms = self.write("terms.txt", "﻿# people and companies\nAcme Logistics\n\nالنور\n")
        code, out, err = run(
            ["mask", "--vault", self.path("v.json"), "--terms-file", terms, "--term", "Server", "-q"], SAMPLE
        )
        self.assertEqual(code, 0, err)
        self.assertIn("[TERM_2] — شركة [TERM_3]", out)
        self.assertIn("[TERM_1] [IP_1]", out)

    def test_kinds_and_exclude(self):
        code, out, _ = run(["mask", "--vault", self.path("a.json"), "--kinds", "email,ip", "-q"], SAMPLE)
        self.assertEqual(code, 0)
        self.assertIn("[EMAIL_1]", out)
        self.assertIn("[IP_1]", out)
        self.assertIn("Example-Pass-7", out)
        code, out, _ = run(["mask", "--vault", self.path("b.json"), "--exclude", "email", "-q"], SAMPLE)
        self.assertIn("jane.doe@example.com", out)
        self.assertNotIn("192.0.2.17", out)
        code, out, _ = run(["mask", "--vault", self.path("c.json"), "--kinds", "default,uuid", "-q"],
                           "id 123e4567-e89b-12d3-a456-426614174000")
        self.assertEqual(out, "id [UUID_1]")
        code, _, err = run(["mask", "--vault", self.path("d.json"), "--kinds", "emial"], SAMPLE)
        self.assertEqual(code, 2)
        self.assertIn("unknown kind", err)
        self.assertFalse(os.path.exists(self.path("d.json")))

    def test_output_is_never_overwritten_without_force(self):
        src = self.write("in.txt", SAMPLE)
        out_path = self.write("out.txt", "precious")
        vault = self.path("v.json")
        code, _, err = run(["mask", src, "--vault", vault, "-o", out_path])
        self.assertEqual(code, 2)
        self.assertIn("--force", err)
        self.assertEqual(self.read("out.txt"), "precious")
        self.assertFalse(os.path.exists(vault))  # nothing was done at all
        code, _, err = run(["mask", src, "--vault", vault, "-o", out_path, "--force"])
        self.assertEqual(code, 0, err)
        self.assertIn("[EMAIL_1]", self.read("out.txt"))

        back = self.write("back.txt", "precious")
        code, _, err = run(["unmask", out_path, "--vault", vault, "-o", back])
        self.assertEqual(code, 2)
        self.assertEqual(self.read("back.txt"), "precious")
        code, _, _ = run(["unmask", out_path, "--vault", vault, "-o", back, "--force"])
        self.assertEqual(code, 0)
        self.assertEqual(self.read("back.txt"), SAMPLE)

    def test_output_must_not_be_the_input_or_the_vault(self):
        src = self.write("in.txt", SAMPLE)
        vault = self.path("v.json")
        for out_path in (src, vault):
            code, _, err = run(["mask", src, "--vault", vault, "-o", out_path, "--force"])
            self.assertEqual(code, 2)
            self.assertIn("also an input or the vault", err)
        self.assertEqual(self.read("in.txt"), SAMPLE)

    def test_errors(self):
        code, _, err = run(["unmask", "--vault", self.path("missing.json")], "x")
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

        code, _, err = run(["mask", self.path("nope.txt"), "--vault", self.path("v.json")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

        bad = self.write("bad.json", "{}")
        code, _, err = run(["mask", "--vault", bad], "a@example.com")
        self.assertEqual(code, 2)
        self.assertEqual(self.read("bad.json"), "{}")  # a foreign file is not overwritten

        with open(self.path("latin1.txt"), "wb") as fh:
            fh.write("caf\xe9".encode("latin-1"))
        code, _, err = run(["mask", self.path("latin1.txt"), "--vault", self.path("v.json")])
        self.assertEqual(code, 2)
        self.assertIn("UTF-8", err)

        code, _, _ = run(["mask"], "x")  # --vault is required
        self.assertEqual(code, 2)

    def test_unknown_placeholders_are_reported(self):
        vault = self.path("v.json")
        run(["mask", "--vault", vault, "-q"], "a@example.com")
        code, out, err = run(["unmask", "--vault", vault], "to [email 1] and [EMAIL_9]")
        self.assertEqual(code, 0)
        self.assertEqual(out, "to a@example.com and [EMAIL_9]")
        self.assertIn("[EMAIL_9]", err)
        code, _, _ = run(["unmask", "--vault", vault, "--strict"], "[EMAIL_9]")
        self.assertEqual(code, 3)

    def test_keyed_mode_from_environment(self):
        os.environ["BLACKBAR_TEST_KEY"] = "cli-test-key-" + "0" * 20
        self.addCleanup(os.environ.pop, "BLACKBAR_TEST_KEY", None)
        _, one, _ = run(["mask", "--vault", self.path("a.json"), "--key-env", "BLACKBAR_TEST_KEY", "-q"], "a@example.com")
        _, two, _ = run(["mask", "--vault", self.path("b.json"), "--key-env", "BLACKBAR_TEST_KEY", "-q"], "a@example.com")
        self.assertEqual(one, two)
        self.assertRegex(one, r"^\[EMAIL_[0-9a-f]{10}\]$")
        self.assertNotIn("cli-test-key", self.read("a.json"))
        code, _, err = run(["mask", "--vault", self.path("c.json"), "--key-env", "BLACKBAR_NO_SUCH_VAR"], "x")
        self.assertEqual(code, 2)
        self.assertIn("not set", err)


class Scan(CliTestCase):
    def test_scan_never_prints_values(self):
        text = SAMPLE + f"card 4111 1111 1111 1111 iban {support.GB_IBAN} key {support.SK_TOKEN}\n"
        secrets = SECRETS + ["4111 1111 1111 1111", support.GB_IBAN, support.SK_TOKEN, "Acme Logistics"]
        for extra in ([], ["--json"]):
            code, out, err = run(["scan", "--term", "Acme Logistics"] + extra, text)
            self.assertEqual(code, 0, err)
            for secret in secrets:
                self.assertNotIn(secret, out + err)
            self.assertNotIn("jane", out)
            self.assertNotIn("Example-Pass", out)
        code, out, err = run(["scan"], text)
        self.assertIn("1:7\temail\t0.95\tj***@e***.com", out)
        self.assertIn("phone", out)
        self.assertIn("finding(s)", err)

    def test_scan_json_and_positions(self):
        code, out, _ = run(["scan", "--json"], "x\nab jane@example.com")
        rows = json.loads(out)
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            rows[0],
            {"line": 2, "column": 4, "start": 5, "end": 21, "kind": "email", "confidence": 0.95, "redacted": "j***@e***.com"},
        )

    def test_scan_exit_status_and_no_vault(self):
        code, _, _ = run(["scan", "--fail-on-findings"], "a@example.com")
        self.assertEqual(code, 1)
        code, out, _ = run(["scan", "--fail-on-findings"], "nothing here")
        self.assertEqual((code, out), (0, ""))
        self.assertEqual(os.listdir(self.tmp), [])


class KindsCommand(CliTestCase):
    def test_lists_every_kind(self):
        code, out, _ = run(["kinds"])
        self.assertEqual(code, 0)
        for name, info in KINDS.items():
            self.assertRegex(out, rf"(?m)^{name}\s+{'yes' if info.default else 'no'}\s")
        code, out, _ = run(["kinds", "--aliases"])
        self.assertIn("alias ipv4 -> ip", out)


class RealProcess(CliTestCase):
    """End to end through ``python -m blackbar`` with real pipes."""

    def run_module(self, args, data):
        env = dict(os.environ)
        env["PYTHONPATH"] = support.SRC + os.pathsep + env.get("PYTHONPATH", "")
        env.pop("PYTHONIOENCODING", None)  # the tool must cope on its own
        env.pop("PYTHONUTF8", None)
        return subprocess.run(
            [sys.executable, "-m", "blackbar"] + args,
            input=data, capture_output=True, env=env, cwd=self.tmp, timeout=120,
        )

    def test_utf8_pipes(self):
        vault = self.path("v.json")
        data = SAMPLE.encode("utf-8")
        p = self.run_module(["mask", "--vault", vault, "--term", "النور"], data)
        self.assertEqual(p.returncode, 0, p.stderr)
        masked = p.stdout.decode("utf-8")
        self.assertIn("شركة [TERM_1]", masked)
        self.assertIn("\r\n", masked)
        for secret in SECRETS:
            self.assertNotIn(secret, masked)
        p = self.run_module(["unmask", "--vault", vault], p.stdout)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, data)

    def test_scan_and_version(self):
        p = self.run_module(["scan"], "راسل sara@example.com".encode("utf-8"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(b"s***@e***.com", p.stdout)
        self.assertNotIn(b"sara@", p.stdout + p.stderr)
        p = self.run_module(["--version"], b"")
        self.assertIn(b"blackbar 0.1.0", p.stdout)


if __name__ == "__main__":
    unittest.main()
