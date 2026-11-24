"""Shared helpers for the tests.

Importing this module makes ``blackbar`` importable from the source tree, so
``python -m unittest discover -s tests`` works without installing anything.

Every value used in the tests is invented.  Token-like strings are assembled
here at run time from harmless pieces so that nothing that looks like a real
credential is written literally anywhere in the repository.
"""

from __future__ import annotations

import base64
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from blackbar import scan  # noqa: E402
from blackbar.checks import iban_check_digits, luhn_check_digit  # noqa: E402


def found(text, **kwargs):
    """[(kind, matched text), ...] in text order."""
    return [(f.kind, text[f.start:f.end]) for f in scan(text, **kwargs)]


def values(text, kind, **kwargs):
    return [v for k, v in found(text, **kwargs) if k == kind]


# -- fake values -----------------------------------------------------------

def fake_iban(country: str, bban: str, spaced: bool = False) -> str:
    """A checksum-valid IBAN for an invented account."""
    compact = country + iban_check_digits(country, bban) + bban
    if spaced:
        return " ".join(compact[i:i + 4] for i in range(0, len(compact), 4))
    return compact


def fake_card(prefix: str, length: int = 16) -> str:
    """A Luhn-valid number: the prefix, zeros, and the check digit."""
    body = prefix + "0" * (length - len(prefix) - 1)
    return body + luhn_check_digit(body)


def _b64(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def fake_jwt() -> str:
    return _b64({"alg": "none", "typ": "JWT"}) + "." + _b64({"sub": "test-user"}) + "." + "TEST" * 6


def fake_private_key() -> str:
    dashes = "-" * 5
    body = "\n".join(["TESTKEY0" * 8] * 3)
    return f"{dashes}BEGIN " + f"PRIVATE KEY{dashes}\n{body}\n{dashes}END " + f"PRIVATE KEY{dashes}"


def fake_token(prefix: str, sep: str, body: str) -> str:
    return prefix + sep + body


SK_TOKEN = fake_token("sk", "-", "TEST" * 8)
GH_TOKEN = fake_token("ghp", "_", "TEST" * 9)
AWS_KEY_ID = fake_token("AKIA", "", "TEST" * 4)
SLACK_TOKEN = fake_token("xoxb", "-", "0000-TEST-" + "TEST" * 3)
STRIPE_TOKEN = fake_token("sk", "_", "test_" + "TEST" * 6)

# Public, widely documented test card numbers.
TEST_CARDS = [
    "4111111111111111",
    "4242424242424242",
    "5555555555554444",
    "378282246310005",
    "6011111111111117",
    "3530111333300000",
]

GB_IBAN = fake_iban("GB", "TEST00001234567890")
DE_IBAN = fake_iban("DE", "000000000012345678")
SA_IBAN = fake_iban("SA", "00000000001234567890")
