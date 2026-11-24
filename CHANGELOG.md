# Changelog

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
