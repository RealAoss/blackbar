# Changelog

## 0.1.3 - 2026-11-30

No code changes.

- Package metadata lists Python 3.10 to 3.14 and links the changelog and the
  browser demo; CI tests all five versions.

## 0.1.2 - 2026-11-30

Published on PyPI: `pip install blackbar-redact`. No code changes; this release adds the
workflow that builds the package and uploads it from GitHub releases.

## 0.1.1

Fixes.

- Terms: two terms that differ only by case folding (`Straße` and
  `Strasse`, `ﬁle` and `file`) are both matched. 0.1.0 de-duplicated them
  with `casefold()` and skipped the second one, so its spelling was left
  unmasked. Terms are now also matched in decomposed (NFD) and as-given form.
- Placeholder-looking text in the input is reserved in every form `unmask`
  reads as the same placeholder: `[EMAIL_01]` in the input no longer lets
  `[EMAIL_1]` be handed out (the round trip rewrote the literal text).
- Identity keys use NFC instead of NFKC, so `x²` and `x2`, or `ﬁ` and `fi`,
  no longer share a placeholder. Term keys use `str.lower` instead of
  `casefold`; IBAN keys fold ASCII case only; phone, card and MAC keys drop
  punctuation only, never letters. The README lists exactly which spellings
  are merged.
- Keyed mode respects reserved placeholders: if the input already contains
  the keyed placeholder of a value, the value gets a longer HMAC prefix
  instead of the same placeholder.
- The blind set was re-run for this version after these fixes (made once it
  had been seen); the numbers are unchanged.

## 0.1.0 - 2026-11-24

First version.

- `mask`, `unmask`, `unmask_report`, `scan`, `redact`.
- `Vault`: stable placeholders, JSON save/load, merge, keyed (HMAC) mode.
- Detectors: email, URL (with credentials), IPv4/IPv6, MAC, phone
  (Western, Arabic-Indic and Persian digits), payment card (Luhn), IBAN
  (mod-97), secrets (private-key blocks, JWTs, authorization headers,
  secret-looking `key=value`, `--flag value`, known token prefixes, short
  codes after CVV/PIN/OTP), user name in home paths, caller-supplied terms
  with Unicode boundaries and Arabic prefix clitics.
- On request only: bare domain names, UUIDs, high-entropy strings.
- Command line: `blackbar mask | unmask | scan | kinds`.
- Development set and runner in `bench/`.

Known limits are listed in the README under "What it does not do".
- Blind set (`bench/blind.py`), written without access to the code and run once:
  precision 0.98, recall 0.98 on 179 labelled values; the seven errors are listed
  in the README.
