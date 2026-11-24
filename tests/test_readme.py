"""The README is executed: Python examples, command lines, quoted outputs."""

import contextlib
import doctest
import importlib.util
import io
import os
import re
import tempfile
import unittest

import support

from blackbar import KINDS
from blackbar.checks import IBAN_LENGTHS
from blackbar.cli import main
from blackbar.detectors import _JWT, _PRIVKEY, _TOKEN_PATTERNS

README = os.path.join(support.ROOT, "README.md")

TICKET = (
    "Customer Maria Example (maria@example.com, +1 202 555 0164) cannot log in.\n"
    "She connects from 198.51.100.23 and her temporary password: Tmp-Example-553\n"
    "Logs are in C:\\Users\\mexample\\AppData\\Local\\acme\\app.log\n"
)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def block_after(text, marker):
    m = re.search(re.escape(marker) + r"\s*```text\n(.*?)```", text, re.S)
    assert m, marker
    return m.group(1)


class ReadmeExamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = read(README)

    def test_python_examples(self):
        result = doctest.testfile(README, module_relative=False, encoding="utf-8", verbose=False)
        self.assertGreaterEqual(result.attempted, 25)
        self.assertEqual(result.failed, 0)

    def test_package_docstring_example(self):
        import blackbar

        result = doctest.testmod(blackbar, verbose=False)
        self.assertGreaterEqual(result.attempted, 3)
        self.assertEqual(result.failed, 0)

    def test_command_lines_run(self):
        commands = []
        for block in re.findall(r"```sh\n(.*?)```", self.readme, re.S):
            commands += [line for line in block.splitlines() if line.startswith("blackbar ")]
        self.assertGreaterEqual(len(commands), 4)
        with tempfile.TemporaryDirectory() as tmp:
            old = os.getcwd()
            os.chdir(tmp)
            try:
                for name, content in {
                    "ticket.txt": TICKET,
                    "terms.txt": "# names\nMaria Example\nacme\n",
                }.items():
                    with open(name, "w", encoding="utf-8", newline="") as fh:
                        fh.write(content)
                for command in commands:
                    if command.startswith("blackbar unmask answer.txt"):
                        with open("answer.txt", "w", encoding="utf-8") as fh:
                            fh.write("Ask [TERM_1] to try [email_1] again.")
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        code = main(command.split()[1:])
                    self.assertEqual(code, 0, f"{command}: {err.getvalue()}")
                    if command.startswith("blackbar scan"):
                        self.assertEqual(out.getvalue(), block_after(self.readme, "<!-- scan-output -->"))
                masked = read("ticket.masked.txt")
                self.assertNotIn("maria@example.com", masked)
                self.assertNotIn("Maria Example", masked)
                self.assertEqual(read("answer.restored.txt"), "Ask Maria Example to try maria@example.com again.")
            finally:
                os.chdir(old)

    def test_dev_set_numbers_come_from_the_runner(self):
        spec = importlib.util.spec_from_file_location("bench_run", os.path.join(support.ROOT, "bench", "run.py"))
        run = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(run)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            run.main([])
        dev_part = out.getvalue().split("\n\n")[0] + "\n"
        self.assertEqual(block_after(self.readme, "<!-- dev-set-numbers -->"), dev_part)

    def test_facts_stated_in_the_readme(self):
        text = self.readme
        self.assertIn("pip install git+https://github.com/RealAoss/blackbar", text)
        self.assertIn("not published on a package index", text)
        self.assertIn("does not detect names of people", text)
        self.assertIn("## What it does not do", text)
        self.assertIn(f"{len(IBAN_LENGTHS)} codes", text)
        for name in KINDS:
            self.assertIn(f"| `{name}` |", text)
        self.assertNotRegex(text, "[\U0001F300-\U0001FAFF\u2600-\u27BF]")  # no emojis


class RepositoryHygiene(unittest.TestCase):
    """No realistic credential is written literally anywhere in the repository."""

    def test_no_literal_tokens_or_keys(self):
        patterns = [rx for rx, _ in _TOKEN_PATTERNS] + [_PRIVKEY, _JWT]
        checked = 0
        for folder, dirs, files in os.walk(support.ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "build", "dist") and not d.endswith(".egg-info")]
            for name in files:
                if not name.endswith((".py", ".md", ".toml", ".yml", ".txt", ".json", ".cfg")) and name not in ("LICENSE", ".gitignore"):
                    continue
                if name == "blind.py":
                    continue
                content = read(os.path.join(folder, name))
                checked += 1
                for rx in patterns:
                    m = rx.search(content)
                    self.assertIsNone(m, f"{name}: literal credential-like text {m.group(0)[:12] if m else ''}...")
        self.assertGreater(checked, 20)


if __name__ == "__main__":
    unittest.main()
