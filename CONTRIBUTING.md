# Contributing

Thank you for looking at blackbar. It is a small project with a narrow job:
find sensitive values with rules, replace them, and put them back.

## Setup

Python 3.10 or newer. There are no dependencies and nothing to install.

```sh
python -m unittest discover -s tests -v
python bench/run.py --verbose
```

The tests add `src/` to the import path themselves.

## Rules for test data

These are strict, because this repository is about not leaking things.

- Every value must be invented and obviously fake: `example.com` /
  `example.org` addresses, documentation IP ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), phone numbers from
  ranges reserved for fiction (US `555-01xx`, UK `020 7946 0xxx` and
  `07700 900xxx`, Australia `0491 570 xxx`), public test card numbers, IBANs
  computed for a made-up account with `blackbar.checks.iban_check_digits`.
- Never write a realistic credential literally, not even a revoked one.
  Assemble token-like strings at run time from harmless pieces, the way
  `tests/support.py` does.
- No real names, addresses, machine paths or customer text. If a bug report
  needs a real-looking example, rewrite it with fake values first.
- Use `tempfile.TemporaryDirectory()` for files. Tests must not touch the
  network or anything outside their temporary directory.

## Changing a detector

- Add positives and negatives to the tests. A detector change without a
  negative test is not finished: false positives damage the text people send
  to an assistant, and they are the main way a rule-based tool becomes
  useless.
- Prefer precision. If a pattern cannot be told apart from ordinary numbers
  or words without guessing, make it opt-in or give it a low confidence, and
  say so in the README table.
- Run `python bench/run.py --verbose` before and after, and put both results
  in the pull request. If the README numbers change, update them from a real
  run (a test compares the README block with the runner's output).
- Do not tune against `bench/blind.py`. A blind set is only worth something
  while the person changing the detectors has not read it: report its
  numbers, do not look at its items.
- If you add a table or a token prefix from memory, mark it as such in the
  code and in the README. If you checked it against a primary source, name
  the source in the pull request.

## Style

Standard library only. Plain code, type hints, short docstrings that say what
the limits are. Plain words in documentation; no claims the tests do not back.

## Security issues

See `SECURITY.md`.
