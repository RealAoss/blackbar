"""Checksums and small validators used by the detectors.

The tables in this module (IBAN lengths, card prefixes) were written from
memory, not copied from a registry.  They are believed to be right but have
not been checked against the official sources.  See README, "Tables written
from memory".
"""

from __future__ import annotations

import math
from collections import Counter

__all__ = [
    "IBAN_LENGTHS",
    "card_brand",
    "iban_check_digits",
    "iban_ok",
    "luhn_check_digit",
    "luhn_ok",
    "shannon_entropy",
]

_ASCII_DIGITS = "0123456789"

# Total IBAN length per country code.  WRITTEN FROM MEMORY.
# A country that is missing here is still accepted on the mod-97 checksum
# alone, with lower confidence.
IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
    "BG": 22, "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
    "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24,
    "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18,
    "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23,
    "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22,
    "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24,
    "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24,
    "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28,
    "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}


def luhn_ok(number: str) -> bool:
    """True if the ASCII digits in ``number`` satisfy the Luhn checksum."""
    digits = [ord(c) - 48 for c in number if c in _ASCII_DIGITS]
    if len(digits) < 2:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(partial: str) -> str:
    """Return the digit that, appended to ``partial``, satisfies Luhn."""
    for c in _ASCII_DIGITS:
        if luhn_ok(partial + c):
            return c
    raise ValueError("no digits in input")


def _iban_number(s: str) -> int:
    out = []
    for c in s:
        if c in _ASCII_DIGITS:
            out.append(c)
        elif "A" <= c <= "Z":
            out.append(str(ord(c) - 55))
        else:
            raise ValueError("invalid IBAN character")
    return int("".join(out))


def iban_ok(compact: str) -> bool:
    """mod-97 check of an IBAN given without spaces (any letter case)."""
    s = compact.upper()
    if not (15 <= len(s) <= 34):
        return False
    if not (s[:2].isalpha() and s[:2].isascii() and s[2] in _ASCII_DIGITS and s[3] in _ASCII_DIGITS):
        return False
    try:
        return _iban_number(s[4:] + s[:4]) % 97 == 1
    except ValueError:
        return False


def iban_check_digits(country: str, bban: str) -> str:
    """Two check digits that make ``country + digits + bban`` a valid IBAN."""
    rest = _iban_number(bban.upper() + country.upper() + "00") % 97
    return f"{98 - rest:02d}"


def card_brand(digits: str) -> str | None:
    """Guess the card scheme from prefix and length.  WRITTEN FROM MEMORY.

    Returns None when the prefix/length combination is not one we know,
    in which case the number is not reported as a card even if it passes
    the Luhn check.
    """
    n = len(digits)
    if n < 12 or n > 19 or not digits.isascii() or not digits.isdigit():
        return None
    p2, p3, p4 = int(digits[:2]), int(digits[:3]), int(digits[:4])
    if digits[0] == "4" and n in (13, 16, 19):
        return "visa"
    if (51 <= p2 <= 55 or 2221 <= p4 <= 2720) and n == 16:
        return "mastercard"
    if p2 in (34, 37) and n == 15:
        return "amex"
    if (p4 == 6011 or p2 == 65 or 644 <= p3 <= 649) and 16 <= n <= 19:
        return "discover"
    if 3528 <= p4 <= 3589 and 16 <= n <= 19:
        return "jcb"
    if (300 <= p3 <= 305 or p2 in (36, 38, 39)) and 14 <= n <= 19:
        return "diners"
    if p2 == 62 and 16 <= n <= 19:
        return "unionpay"
    if (p2 == 50 or 56 <= p2 <= 69) and 12 <= n <= 19:
        return "maestro"
    return None


def shannon_entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())
