"""Normalisation: decide when two spellings are "the same value".

Two occurrences get the same placeholder when ``normalize(kind, a) ==
normalize(kind, b)``.  The rules are deliberately conservative: only
differences that never change the meaning are folded.

The key starts from NFC (canonical composition), never NFKC: compatibility
folding merges distinct values such as ``x²`` and ``x2`` or ``ﬁle`` and
``file``.  On top of NFC, exactly these spellings are merged (README,
"Same value, other spelling"):

* email: letter case (``str.lower``)
* phone: separators (spaces, dashes, dots, brackets, slashes), Arabic-Indic
  and Persian digits, a leading ``00`` written as ``+`` for numbers with more
  than ten digits
* iban: spaces and ASCII letter case
* card: separators
* mac: separators and letter case
* ip: the canonical (compressed) form of the address
* domain, uuid: letter case
* url: letter case of the scheme and the host
* term: letter case (``str.lower``), Arabic/Hebrew diacritics and tatweel,
  runs of whitespace
* secret, entropy, user: nothing (exact)

Letters are never dropped from a key, so values that differ by a letter
always get different keys.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata

__all__ = ["ascii_digits", "normalize", "strip_marks"]

# Arabic-Indic (U+0660..) and Persian/Extended Arabic-Indic (U+06F0..) digits.
_DIGIT_MAP = str.maketrans(
    "٠١٢٣٤٥٦٧٨٩"
    "۰۱۲۳۴۵۶۷۸۹",
    "01234567890123456789",
)

# Arabic harakat, superscript alef and tatweel; Hebrew points and accents.
_MARKS = re.compile("[ً-ٰٟـ֑-ׇ]")
# Separators dropped from phone, card and MAC keys: whitespace and punctuation
# (not letters, not digits of any script).
_SEPARATORS = re.compile(r"[\W_]")
_ASCII_UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_URL_HEAD =re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)([^/?#]*)(.*)", re.S)


def ascii_digits(s: str) -> str:
    """Replace Arabic-Indic and Persian digits by ASCII digits (same length)."""
    return s.translate(_DIGIT_MAP)


def strip_marks(s: str) -> str:
    """Remove Arabic/Hebrew diacritics and the Arabic tatweel."""
    return _MARKS.sub("", s)


def normalize(kind: str, value: str) -> str:
    """Return the comparison key of ``value`` for the given kind."""
    if kind in ("secret", "entropy", "user"):
        return value  # exact: case and every character matter
    # NFC only: NFKC would merge distinct values (x² / x2, ﬁ / fi).
    v = unicodedata.normalize("NFC", value)
    if kind == "email":
        return v.lower()
    if kind == "phone":
        v = ascii_digits(v).strip()
        digits = _SEPARATORS.sub("", v)
        if v.startswith("+"):
            return "+" + digits
        if digits.startswith("00") and len(digits) > 10:
            return "+" + digits[2:]
        return digits
    if kind == "iban":
        # ASCII letter case only: str.upper() would turn the fi ligature into "FI".
        return re.sub(r"\s", "", v).translate(_ASCII_UPPER)
    if kind == "card":
        return _SEPARATORS.sub("", ascii_digits(v))
    if kind == "mac":
        return _SEPARATORS.sub("", v.lower())
    if kind == "ip":
        try:
            return ipaddress.ip_address(v).compressed
        except ValueError:
            return v.lower()
    if kind in ("domain", "uuid"):
        return v.lower()
    if kind == "url":
        m = _URL_HEAD.match(v)
        if not m:
            return v
        scheme, authority, rest = m.groups()
        creds, at, host = authority.rpartition("@")
        return scheme.lower() + creds + at + host.lower() + rest
    if kind == "term":
        # str.lower, not casefold: casefold merges Straße/STRASSE and ﬁ/fi.
        return " ".join(strip_marks(v).lower().split())
    return v
