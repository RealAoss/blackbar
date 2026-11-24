"""Normalisation: decide when two spellings are "the same value".

Two occurrences get the same placeholder when ``normalize(kind, a) ==
normalize(kind, b)``.  The rules are deliberately conservative: only
differences that never change the meaning are folded.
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
_URL_HEAD = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)([^/?#]*)(.*)", re.S)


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
    v = unicodedata.normalize("NFKC", value)
    if kind == "email":
        return v.lower()
    if kind == "phone":
        v = ascii_digits(v).strip()
        digits = re.sub(r"\D", "", v)
        if v.startswith("+"):
            return "+" + digits
        if digits.startswith("00") and len(digits) > 10:
            return "+" + digits[2:]
        return digits
    if kind == "iban":
        return re.sub(r"\s", "", v).upper()
    if kind == "card":
        return re.sub(r"\D", "", ascii_digits(v))
    if kind == "mac":
        return re.sub(r"[^0-9a-f]", "", v.lower())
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
        return " ".join(strip_marks(v).casefold().split())
    return v
