"""Detectors: regular expressions plus checks.  No language model.

Every detector yields candidates ``(kind, start, end, confidence)``.
``detect`` runs the selected detectors, removes overlaps (the longer span
wins, ties go to the more specific kind) and returns ``Finding`` objects in
text order.

Confidence is a rough, hand-assigned number between 0 and 1.  It is not a
calibrated probability.
"""

from __future__ import annotations

import base64
import bisect
import binascii
import ipaddress
import itertools
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, NamedTuple

from .checks import IBAN_LENGTHS, card_brand, iban_ok, luhn_ok, shannon_entropy
from .normalize import ascii_digits, strip_marks

__all__ = ["ALIASES", "DEFAULT_KINDS", "Finding", "KINDS", "KindInfo", "detect", "resolve_kinds"]


@dataclass(frozen=True)
class Finding:
    """One detected value: its kind, where it is, and how sure we are."""

    kind: str
    start: int
    end: int
    confidence: float
    placeholder: str = ""

    @property
    def span(self) -> tuple[int, int]:
        return (self.start, self.end)


class KindInfo(NamedTuple):
    name: str
    label: str
    default: bool
    description: str


KINDS: dict[str, KindInfo] = {
    k.name: k
    for k in (
        KindInfo("email", "EMAIL", True, "email addresses"),
        KindInfo("url", "URL", True, "URLs with a scheme or starting with www., whole URL including credentials"),
        KindInfo("ip", "IP", True, "IPv4 and IPv6 addresses (not loopback, not netmasks)"),
        KindInfo("mac", "MAC", True, "MAC addresses"),
        KindInfo("phone", "PHONE", True, "phone numbers, international and common national formats"),
        KindInfo("card", "CARD", True, "payment card numbers (Luhn + known prefix and length)"),
        KindInfo("iban", "IBAN", True, "IBANs (mod-97 checksum)"),
        KindInfo("secret", "SECRET", True, "private keys, JWTs, bearer values, secret-looking key=value, known token prefixes"),
        KindInfo("user", "USER", True, "user name inside a home path (C:\\Users\\NAME, /home/NAME, /Users/NAME)"),
        KindInfo("term", "TERM", True, "literal terms supplied by the caller (names, companies, projects)"),
        KindInfo("domain", "DOMAIN", False, "bare domain names (noisy; on request)"),
        KindInfo("uuid", "UUID", False, "UUIDs (on request)"),
        KindInfo("entropy", "SECRET", False, "long high-entropy strings (noisy; on request)"),
    )
}

DEFAULT_KINDS: frozenset[str] = frozenset(k.name for k in KINDS.values() if k.default)

# Other names people use for the same kinds.  Accepted wherever a kind name is.
ALIASES: dict[str, str] = {
    "emails": "email", "mail": "email", "email_address": "email",
    "urls": "url", "link": "url", "uri": "url",
    "ipv4": "ip", "ipv6": "ip", "ip_address": "ip", "ips": "ip",
    "mac_address": "mac",
    "phones": "phone", "phone_number": "phone", "tel": "phone",
    "cards": "card", "credit_card": "card", "card_number": "card", "pan": "card",
    "ibans": "iban",
    "secrets": "secret", "token": "secret", "password": "secret", "api_key": "secret",
    "jwt": "secret", "private_key": "secret", "credential": "secret",
    "path": "user", "home_path": "user", "user_path": "user", "username": "user",
    "terms": "term", "name": "term",
    "domains": "domain", "hostname": "domain",
    "uuids": "uuid", "guid": "uuid",
    "high_entropy": "entropy",
}


def resolve_kinds(kinds: Iterable[str] | str | None) -> frozenset[str]:
    """Turn a user-facing kinds selection into a set of kind names.

    ``None`` means the default set.  The words ``default`` and ``all`` are
    accepted as items, so ``["default", "domain"]`` adds one kind.
    """
    if kinds is None:
        return DEFAULT_KINDS
    if isinstance(kinds, str):
        kinds = kinds.split(",")
    out: set[str] = set()
    for raw in kinds:
        name = raw.strip().lower().replace("-", "_")
        if not name:
            continue
        if name == "default":
            out |= DEFAULT_KINDS
        elif name == "all":
            out |= set(KINDS)
        else:
            name = ALIASES.get(name, name)
            if name not in KINDS:
                raise ValueError(f"unknown kind {raw!r}; known kinds: {', '.join(KINDS)}")
            out.add(name)
    return frozenset(out)


Candidate = tuple[str, int, int, float]


class _Ctx:
    """The text plus a same-length copy with Arabic-Indic/Persian digits as ASCII."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.digits = ascii_digits(text)


# --------------------------------------------------------------------------
# email

_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24})(?![A-Za-z0-9\-])"
)
# "logo@2x.png" is a file name, not an address.
_FILE_EXTS = frozenset(
    "png jpg jpeg gif svg webp ico bmp css js ts json html htm py rb go rs md txt pdf zip gz".split()
)


def _emails(ctx: _Ctx) -> Iterator[Candidate]:
    for m in _EMAIL.finditer(ctx.text):
        if m.group(1).lower() in _FILE_EXTS:
            continue
        yield ("email", m.start(), m.end(), 0.95)


# --------------------------------------------------------------------------
# url

_URL_STOP = "\\s<>\"'`\u060c\u061b\u061f\u00ab\u00bb"
_URL = re.compile(r"(?<![A-Za-z0-9+.\-])[A-Za-z][A-Za-z0-9+.\-]{1,15}://[^" + _URL_STOP + "]+")
_WWW = re.compile(
    r"(?<![\w@./\-])www\.[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+(?:[/?#][^" + _URL_STOP + "]*)?",
    re.I,
)
_URL_CRED = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{1,15}://([^/\s:@?#]*):([^/\s@?#]+)@")
_PAIRS = {")": "(", "]": "[", "}": "{"}


def _trim_url(s: str) -> str:
    while s:
        c = s[-1]
        if c in ".,;:!?*_~|\\":
            s = s[:-1]
        elif c in _PAIRS and s.count(c) > s.count(_PAIRS[c]):
            s = s[:-1]
        else:
            break
    return s


def _urls(ctx: _Ctx) -> Iterator[Candidate]:
    t = ctx.text
    for m in _URL.finditer(t):
        s = _trim_url(m.group(0))
        if len(s) <= s.index("://") + 3:
            continue
        conf = 0.99 if _URL_CRED.match(s) else 0.9
        yield ("url", m.start(), m.start() + len(s), conf)
    for m in _WWW.finditer(t):
        s = _trim_url(m.group(0))
        yield ("url", m.start(), m.start() + len(s), 0.8)


# --------------------------------------------------------------------------
# domain (on request).  TLD list WRITTEN FROM MEMORY and far from complete.

_TLDS = frozenset(
    """com org net edu gov mil int info biz io dev app ai co me tv cc xyz online site tech cloud
    example test invalid localhost local internal lan
    uk de fr es it nl be ch at se no dk fi pl pt ie gr cz hu ro bg ru ua tr il
    sa ae eg jo lb sy iq kw qa bh om ye ps ma dz tn ly sd ir
    us ca mx br ar cl au nz jp cn kr in pk sg hk tw za ng ke""".split()
)
_DOMAIN = re.compile(
    r"(?<![\w@.\-/\\])(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24})(?![\w\-]|\.[A-Za-z0-9])"
)
_COMMON_TLDS = frozenset("com org net edu gov io example test".split())


def _domains(ctx: _Ctx) -> Iterator[Candidate]:
    for m in _DOMAIN.finditer(ctx.text):
        tld = m.group(1).lower()
        if tld not in _TLDS:
            continue
        if ctx.text[m.end():m.end() + 1] == "(":
            continue  # looks like a method call
        yield ("domain", m.start(), m.end(), 0.8 if tld in _COMMON_TLDS else 0.6)


# --------------------------------------------------------------------------
# ip

_IPV4 = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w]|\.\d)")
_VERSION_BEFORE = re.compile(
    r"(?i)(?:\bv|\bver(?:sion)?\.?|\brelease|\bbuild|\bfirmware|\bpython|\bkernel|[A-Za-z][\w.\-]*/)\s*[:=]?\s*$"
)
_VERSION_AFTER = re.compile(r"[\-+](?:alpha|beta|rc|dev|snapshot|pre|b\d|r\d)", re.I)
_IPV6 = re.compile(
    r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:]{2,39}(?:(?<=:)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})?(?![0-9A-Za-z:]|\.\d)"
)


def _likely_address(octets: list[int]) -> bool:
    if octets[0] in (10, 192, 198, 203, 169, 172, 100):
        return True
    return any(o >= 20 for o in octets)


def _ips(ctx: _Ctx) -> Iterator[Candidate]:
    t = ctx.text
    for m in _IPV4.finditer(t):
        parts = m.groups()
        if any(len(p) > 1 and p[0] == "0" for p in parts):
            continue
        octets = [int(p) for p in parts]
        if any(o > 255 for o in octets):
            continue
        if octets[0] in (0, 127) or (octets[0] == 255 and octets[1] == 255):
            continue  # unspecified, loopback, netmask: not identifying
        if _VERSION_BEFORE.search(t[max(0, m.start() - 24):m.start()]):
            continue
        if _VERSION_AFTER.match(t, m.end()):
            continue
        yield ("ip", m.start(), m.end(), 0.9 if _likely_address(octets) else 0.6)
    for m in _IPV6.finditer(t):
        s = m.group(0)
        if s.count(":") < 2:
            continue
        cand = s
        addr = None
        for _ in range(2):
            try:
                addr = ipaddress.IPv6Address(cand)
                break
            except ValueError:
                if cand.endswith(":") and not cand.endswith("::"):
                    cand = cand[:-1]
                else:
                    break
        if addr is None or addr.is_unspecified or addr.is_loopback:
            continue
        groups = [g for g in cand.split(":") if g]
        if len(groups) < 2:
            continue
        yield ("ip", m.start(), m.start() + len(cand), 0.9 if len(groups) >= 3 else 0.6)


# --------------------------------------------------------------------------
# mac

_MAC = re.compile(
    r"(?<![0-9A-Za-z:.\-])(?:[0-9A-Fa-f]{2}([:\-]))(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Za-z]|[:\-][0-9A-Fa-f])"
    r"|(?<![0-9A-Za-z:.\-])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Za-z]|\.[0-9A-Fa-f])"
)


def _macs(ctx: _Ctx) -> Iterator[Candidate]:
    for m in _MAC.finditer(ctx.text):
        hexes = re.sub(r"[^0-9a-f]", "", m.group(0).lower())
        if hexes in ("0" * 12, "f" * 12):
            continue
        conf = 0.9
        if hexes.isdigit() or "." in m.group(0):
            conf = 0.7  # all-decimal or dotted groups could be something else
        yield ("mac", m.start(), m.end(), conf)


# --------------------------------------------------------------------------
# phone -- the hard one.  Precision is preferred over recall.

_AR_PHONE_WORDS = (
    "\u0647\u0627\u062a\u0641|\u062c\u0648\u0627\u0644|\u0645\u0648\u0628\u0627\u064a\u0644|"
    "\u062a\u0644\u064a\u0641\u0648\u0646|\u062a\u0644\u0641\u0648\u0646|\u0627\u062a\u0635\u0644|"
    "\u0648\u0627\u062a\u0633\u0627\u0628|\u0648\u0627\u062a\u0633|\u0641\u0627\u0643\u0633|"
    "\u0645\u062d\u0645\u0648\u0644|\u062a\u0644\u0641\u0646|\u0645\u0648\u0628\u0627\u06cc\u0644|"
    "\u0631\u0642\u0645\u064a"
)  # hatif, jawwal, mobile, telephone, call, whatsapp, fax, mahmul, (fa) telefon/mobile, "my number"
_PHONE_CTX = re.compile(
    r"(?i)(?:(?<![A-Za-z])(?:phone|telephone|tel|mobile|cell|cellphone|fax|whatsapp|call|sms|dial)(?![A-Za-z])|"
    + _AR_PHONE_WORDS + ")"
)
_AR_NEG_WORDS = (
    "\u0637\u0644\u0628|\u0641\u0627\u062a\u0648\u0631\u0629|\u062a\u0630\u0643\u0631\u0629|"
    "\u0645\u0631\u062c\u0639|\u062d\u0633\u0627\u0628|\u0634\u062d\u0646\u0629|\u062a\u062a\u0628\u0639|"
    "\u0645\u0639\u0627\u0645\u0644\u0629|\u062d\u062c\u0632"
)  # order, invoice, ticket, reference, account, shipment, tracking, transaction, booking
_NEG_CTX = re.compile(
    r"(?i)(?:(?<![A-Za-z])(?:order|invoice|ref|reference|ticket|tracking|case|sku|serial|account|acct|id|isbn|po|"
    r"part|model|build|pid|code|zip|postal|transaction|txn|receipt|booking|confirmation)|" + _AR_NEG_WORDS + ")"
    r"(?:\s*(?:no\.?|number|num|nr\.?|#|id|\u0631\u0642\u0645))?\s*[:#=\-]?\s*$"
)
_PH_PLUS = re.compile(
    r"(?<![\w+])\+(?:\(\d{1,4}\)|\d{1,4})(?:[ \u00a0.\-/]?(?:\(\d{1,5}\)|\d{1,14}))+"
)
_PH_00 = re.compile(r"(?<![\w.,:+\-/#])00[1-9]\d{0,3}(?:[ \u00a0.\-]?\d{1,12})+(?![\w]|[.\-/:,]\d)")
_PH_NANP = re.compile(
    r"(?<![\w.+\-/#:,])(?:1[ .\-])?\(?[2-9]\d{2}\)?[ .\-]?\d{3}[ .\-]\d{4}(?![\w]|[.\-/:,]\d)"
)
_PH_ZERO = re.compile(
    r"(?<![\w.+\-/#:,])\(?0[1-9]\d{0,4}\)?(?:[ \u00a0.\-]\d{2,8}){1,4}(?![\w]|[.\-/:,]\d)"
)
_PH_KEYWORD = re.compile(
    r"(?i)(?:(?<![A-Za-z])(?:phone|telephone|tel|mobile|cell|fax|whatsapp|sms|"
    r"call\s+(?:(?:me|us|him|her|them)\s+)?(?:at|on))(?![A-Za-z])|" + _AR_PHONE_WORDS + ")"
    r"[^\d\n+]{0,20}?(\(?\d[\d ().\-]{5,18}\d)(?![\w]|[.\-/:,]\d)"
)
_PH_LOCAL = re.compile(  # "call 555-0123": a seven-digit local number after a verb
    r"(?i)(?<![A-Za-z])(?:call|ring|dial|text)\s+(\d{3}[ .\-]\d{4})(?![\w]|[.\-/:,]\d)"
)
_DATE_LIKE = re.compile(r"\d{4}[.\-/]\d{1,2}[.\-/]\d{1,2}|\d{1,2}[.\-/]\d{1,2}[.\-/]\d{2,4}")
_DIGIT_GROUP = re.compile(r"\(?\d+\)?")


def _count_digits(s: str) -> int:
    return sum(1 for c in s if c in "0123456789")


def _fix_parens(t: str, s: int, e: int) -> tuple[int, int] | None:
    seg = t[s:e]
    if seg.count("(") == seg.count(")"):
        return s, e
    if seg.startswith("(") and seg.count("(") == seg.count(")") + 1:
        return s + 1, e
    return None


def _between_digit_groups(t: str, s: int, e: int) -> bool:
    """True when the candidate is one piece of a longer run of digit groups."""
    return bool(re.search(r"\d{3}[ \-]$", t[max(0, s - 4):s]) or re.match(r"[ \-]\d{3}", t[e:e + 4]))


def _phones(ctx: _Ctx) -> Iterator[Candidate]:
    t = ctx.digits

    def context(s: int) -> tuple[bool, bool]:
        before = t[max(0, s - 40):s]
        return bool(_PHONE_CTX.search(before)), bool(_NEG_CTX.search(before))

    # 1. "+" international.  Strong signal.
    for m in _PH_PLUS.finditer(t):
        seg = m.group(0)
        groups = list(_DIGIT_GROUP.finditer(seg))
        totals = []
        n = 0
        for g in groups:
            n += _count_digits(g.group(0))
            totals.append(n)
        first_digit = next(c for c in seg if c.isdigit())
        if first_digit == "0":
            continue
        if first_digit in "17":  # +1 and +7 numbers have exactly 11 digits
            want = [i for i, d in enumerate(totals) if d == 11]
        else:
            want = [i for i, d in enumerate(totals) if 9 <= d <= 15]
        if not want:
            continue
        idx = want[-1]
        end = m.start() + groups[idx].end()
        fixed = _fix_parens(t, m.start(), end)
        if fixed is None or re.match(r"\w", t[end:end + 1] or " "):
            continue
        trimmed = idx != len(groups) - 1
        conf = 0.75 if trimmed else 0.9
        if len(groups) == 1 and totals[idx] < 10:
            conf = 0.7
        yield ("phone", fixed[0], fixed[1], conf)

    # 2. "00" international prefix: needs separators or a phone word nearby.
    for m in _PH_00.finditer(t):
        seg = m.group(0)
        d = _count_digits(seg)
        has_ctx, neg = context(m.start())
        if not 11 <= d <= 17 or _DATE_LIKE.search(seg):
            continue
        if has_ctx:
            yield ("phone", m.start(), m.end(), 0.85)
        elif re.search(r"[ \u00a0\-]", seg) and not neg and not _between_digit_groups(t, m.start(), m.end()):
            yield ("phone", m.start(), m.end(), 0.7)

    # 3. North American national format: 3-3-4 with separators.
    for m in _PH_NANP.finditer(t):
        fixed = _fix_parens(t, m.start(), m.end())
        if fixed is None:
            continue
        s, e = fixed
        has_ctx, neg = context(s)
        if (neg and not has_ctx) or _between_digit_groups(t, s, e):
            continue
        seg = t[s:e]
        if has_ctx or "(" in seg or "-" in seg:
            conf = 0.85
        else:
            conf = 0.7
        yield ("phone", s, e, conf)

    # 4. National format with a leading zero, written in groups.
    for m in _PH_ZERO.finditer(t):
        fixed = _fix_parens(t, m.start(), m.end())
        if fixed is None:
            continue
        s, e = fixed
        seg = t[s:e]
        d = _count_digits(seg)
        has_ctx, neg = context(s)
        if _DATE_LIKE.fullmatch(seg) or _between_digit_groups(t, s, e):
            continue
        if has_ctx:
            if 9 <= d <= 12:
                yield ("phone", s, e, 0.85)
        elif 10 <= d <= 11 and not neg:
            only_dots = "." in seg and not re.search(r"[ \u00a0\-]", seg)
            yield ("phone", s, e, 0.6 if only_dots else 0.7)

    # 5. Any plausible number right after a phone word ("Tel: 5550100").
    for m in _PH_KEYWORD.finditer(t):
        fixed = _fix_parens(t, m.start(1), m.end(1))
        if fixed is None:
            continue
        s, e = fixed
        seg = t[s:e]
        if not 7 <= _count_digits(seg) <= 15 or _DATE_LIKE.search(seg):
            continue
        if re.search(r"[ .\-]{2}|\(\)", seg):
            continue
        yield ("phone", s, e, 0.75)
    for m in _PH_LOCAL.finditer(t):
        yield ("phone", m.start(1), m.end(1), 0.7)


# --------------------------------------------------------------------------
# card

_CARD = re.compile(r"(?<![\w.+\-/])\d(?:[ \-]?\d){11,22}(?![\w]|\.\d)")


def _card_confidence(seg: str) -> float | None:
    seps = set(re.findall(r"[ \-]", seg))
    if len(seps) > 1:
        return None
    digits = re.sub(r"\D", "", seg)
    if seps:
        lens = [len(g) for g in re.split(r"[ \-]", seg)]
        if not (all(n == 4 for n in lens[:-1]) and 1 <= lens[-1] <= 4) and lens not in ([4, 6, 5], [4, 6, 4]):
            return None
    if len(set(digits)) == 1:
        return None
    brand = card_brand(digits)
    if brand is None or not luhn_ok(digits):
        return None
    return 0.6 if brand == "maestro" else 0.95


def _cards(ctx: _Ctx) -> Iterator[Candidate]:
    t = ctx.digits
    for m in _CARD.finditer(t):
        seg = m.group(0)
        # Try the whole run, then drop trailing groups ("4111 ... 1111 50 items").
        ends = [len(seg)] + [g.start() for g in reversed(list(re.finditer(r"[ \-]", seg)))]
        for i, end in enumerate(ends):
            conf = _card_confidence(seg[:end])
            if conf is not None:
                # Less sure when more digit groups follow the number.
                yield ("card", m.start(), m.start() + end, conf if i == 0 else min(conf, 0.8))
                break


# --------------------------------------------------------------------------
# iban

_IBAN_START = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?=[ \u00a0]?[A-Za-z0-9])")


def _walk_alnum(t: str, pos: int, want: int, upper_only: bool) -> list[int]:
    """Consume up to ``want`` alphanumerics allowing single spaces between them.

    Returns the end offset after each consumed character.
    """
    ends: list[int] = []
    n = len(t)
    while len(ends) < want and pos < n:
        c = t[pos]
        if c in " \u00a0" and pos + 1 < n and t[pos + 1] not in " \u00a0":
            c = t[pos + 1]
            nxt = pos + 2
        else:
            nxt = pos + 1
        if not (c.isascii() and c.isalnum()) or (upper_only and c.islower()):
            break
        ends.append(nxt)
        pos = nxt
    return ends


def _ibans(ctx: _Ctx) -> Iterator[Candidate]:
    t = ctx.text
    for m in _IBAN_START.finditer(t):
        country = m.group(0)[:2]
        length = IBAN_LENGTHS.get(country)
        if length is not None:
            ends = _walk_alnum(t, m.end(), length - 4, upper_only=False)
            if len(ends) != length - 4:
                continue
            end = ends[-1]
            if re.match(r"[A-Za-z0-9]", t[end:end + 1] or " "):
                continue
            if iban_ok(re.sub(r"[ \u00a0]", "", t[m.start():end])):
                yield ("iban", m.start(), end, 0.97)
            continue
        # Unknown country: accept on checksum alone, lower confidence.
        ends = _walk_alnum(t, m.end(), 30, upper_only=True)
        for k in range(len(ends), 10, -1):
            end = ends[k - 1]
            nxt = t[end:end + 1]
            if nxt and (nxt.isascii() and nxt.isalnum()):
                continue  # must end at a token boundary
            if nxt in (" ", "\u00a0") and k < len(ends) and (k + 4) % 4 != 0:
                continue  # with spaces, only stop at the end of a group of four
            if iban_ok(re.sub(r"[ \u00a0]", "", t[m.start():end])):
                yield ("iban", m.start(), end, 0.6)
                break


# --------------------------------------------------------------------------
# secrets

_PRIVKEY = re.compile(
    r"-----BEGIN (?P<type>(?:[A-Z0-9]+ )*?)PRIVATE KEY(?P<blk> BLOCK|)-----"
    r"(?:[\s\S]{0,20000}?-----END (?P=type)PRIVATE KEY(?P=blk)-----|(?:(?:\\n|\s)*[A-Za-z0-9+/=]{16,})*)"
)
_JWT = re.compile(r"(?<![\w\-.])(eyJ[A-Za-z0-9_\-]{5,})\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*(?![\w\-])")
_AUTH = re.compile(
    r"(?i)\b(?:proxy-)?authorization\b[\"']?\s*[:=]\s*[\"']?(?:(bearer|basic|token|apikey|digest)\s+)?"
    r"([A-Za-z0-9._~+/=\-]{8,})"
)
_BEARER = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/\-]{16,}=*)(?![A-Za-z0-9_])")

# Token prefixes.  WRITTEN FROM MEMORY; only prefixes the author is sure of.
_TOKEN_PATTERNS: list[tuple[re.Pattern[str], float]] = [
    (re.compile(p), c)
    for p, c in (
        (r"(?<![A-Za-z0-9_\-])gh[pousr]_[A-Za-z0-9]{30,255}(?![A-Za-z0-9_])", 0.97),
        (r"(?<![A-Za-z0-9_\-])github_pat_[A-Za-z0-9_]{30,255}(?![A-Za-z0-9_])", 0.97),
        (r"(?<![A-Za-z0-9_\-])glpat-[A-Za-z0-9_\-]{20,}", 0.95),
        (r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])", 0.9),
        (r"(?<![A-Za-z0-9_\-])xox[abprs]-[A-Za-z0-9\-]{10,}", 0.95),
        (r"(?<![A-Za-z0-9_\-])sk-(?=[A-Za-z0-9_\-]*[A-Z0-9])[A-Za-z0-9_\-]{20,}", 0.9),
        (r"(?<![A-Za-z0-9_\-])[sr]k_(?:live|test)_[A-Za-z0-9]{16,}", 0.95),
        (r"(?<![A-Za-z0-9_\-])AIza[A-Za-z0-9_\-]{35}(?![A-Za-z0-9_\-])", 0.9),
        (r"(?<![A-Za-z0-9_\-])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])", 0.95),
        (r"(?<![A-Za-z0-9_\-])hf_[A-Za-z0-9]{30,}(?![A-Za-z0-9])", 0.9),
        (r"(?<![A-Za-z0-9_\-])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{20,}", 0.97),
    )
]

_KV = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_.\-])
    (?=[A-Za-z0-9_.\-]{0,60}?(?:pass|pwd|secret|token|key|credential|session|pin|otp|cvv|cvc))
    (?P<key>[A-Za-z0-9_][A-Za-z0-9_.\-]{1,63}?)
    (?P<kq>["']?)
    \s{0,3}(?P<sep>=>|:=|[:=])\s{0,3}
    (?: "(?P<dq>(?:[^"\\\n]|\\.){1,400})"
      | '(?P<sq>(?:[^'\\\n]|\\.){1,400})'
      | (?P<bare>[^\s"'`,;&<>(){}\[\]]{1,400}) )
    """
)
# The key is split into words (snake_case, kebab-case, dotted, camelCase) and
# must contain a secret word and no word that says "this is about secrets,
# not a secret" (max_tokens, token_type, password_policy, secret_name ...).
_KEY_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_SECRET_WORDS = frozenset(
    """password passwd passphrase passcode pwd pass secret token apikey secretkey accesskey privatekey
    credential credentials sessionid pin otp cvv cvc""".split()
)
_SECRET_ENDINGS = ("password", "passwd", "token", "secret", "apikey")
_KEY_QUALIFIERS = frozenset(
    "api access private auth signing encryption master secret consumer license app session".split()
)
_KEY_NEG_WORDS = frozenset(
    """max min num count len length ttl has is use no require required requires enable enabled disable
    disabled type expiry expires expire expiration timeout limit limits policy hint url uri endpoint path
    file name field prompt label usage budget size age strength valid validation format pattern regex
    header prefix suffix placeholder version algorithm alg scheme mode store manager provider source dir
    lifetime rotation tokens passwords secrets keys""".split()
)
_FLAG = re.compile(
    r"(?i)(?<![\w\-])--?(?P<key>(?:[a-z0-9]+[\-_])*(?:password|passwd|pwd|token|secret|api[\-_]?key))[ \t]+"
    r"(?:\"(?P<dq>[^\"\n]{3,200})\"|'(?P<sq>[^'\n]{3,200})'|(?P<bare>[^\s\"'\-][^\s\"']{2,200}))"
)
_SHORT_CODE = re.compile(
    r"(?i)(?<![A-Za-z])(?:cvv2?|cvc2?|pin(?:\s+code)?|otp|passcode|security\s+code|verification\s+code)"
    r"\s*(?:is|:|=|-)?\s*(\d{3,8})(?![\w]|[.\-/:]\d)"
)


def _secret_key(key: str) -> bool:
    words = [w.lower() for w in _KEY_WORDS.findall(key)]
    if any(w in _KEY_NEG_WORDS for w in words):
        return False
    for i, w in enumerate(words):
        if w in _SECRET_WORDS or w.endswith(_SECRET_ENDINGS):
            return True
        if w == "key" and i > 0 and words[i - 1] in _KEY_QUALIFIERS:
            return True
        if w == "id" and i > 0 and words[i - 1] == "session":
            return True
    return False
_NON_SECRETS = frozenset(
    """none null nil true false undefined required optional str string int bool bytes yes no on off
    redacted hidden masked removed empty example placeholder changeme secret password token
    invalid incorrect wrong expired missing reset changed here unknown todo tbd n/a""".split()
)
_VAR_REF = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_.]*\}?|%[A-Za-z_]\w*%|@\w+@|\$\(.*")
_DOTTED_REF = re.compile(r"[A-Za-z_][A-Za-z_]*(?:\.[A-Za-z_][A-Za-z_]*)+")
_FILLER = re.compile(r"[*xX\u2022\u00b7.\-_#?]+")
_PLACEHOLDER_SHAPE = re.compile(r"\\?[\[\uff3b]\s*[A-Za-z]{2,12}[\s_\-]*[0-9A-Fa-f]{1,64}\s*\\?[\]\uff3d]")
_AR_KV = re.compile(
    "(?:\u0643\u0644\u0645\u0629\\s+(?:\u0627\u0644\u0645\u0631\u0648\u0631|\u0627\u0644\u0633\u0631)|"
    "\u0627\u0644\u0631\u0642\u0645\\s+\u0627\u0644\u0633\u0631\u064a|"
    "\u0631\u0645\u0632\\s+(?:\u0627\u0644\u062f\u062e\u0648\u0644|\u0627\u0644\u062a\u062d\u0642\u0642))"
    "(?:\\s+(?:\u0647\u064a|\u0647\u0648|\u0627\u0644\u062c\u062f\u064a\u062f\u0629|\u0627\u0644\u0645\u0624\u0642\u062a\u0629)){0,2}"
    "\\s*[:=]\\s*([^\\s\"'\u060c\u061b,;]{3,})"
)  # "kalimat al-murur / al-sirr", "al-raqm al-sirri", "ramz al-dukhul / al-tahaqquq" then ":" or "="
_ENV_LEAD = re.compile(r"\s*(?:export\s+|set\s+|setx\s+|\$env:|-\s+)?", re.I)


def _jwt_header_ok(segment: str) -> bool:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return False
    return isinstance(obj, dict) and ("alg" in obj or "typ" in obj)


def _kv_confidence(t: str, key: str, value: str, end: int, quoted: bool) -> float | None:
    low = value.lower()
    if len(value) < 3 or low in _NON_SECRETS or low == key.lower():
        return None
    if _FILLER.fullmatch(value) or _VAR_REF.fullmatch(value) or _PLACEHOLDER_SHAPE.fullmatch(value):
        return None
    if value.startswith(("{{", "<", "%(")):
        return None
    if quoted:
        words = value.split()
        if len(words) >= 3 and all(w.strip(".,!?:").isalpha() for w in words):
            return None  # user-interface text, not a secret
        return 0.85
    if t[end:end + 1] in ("(", "["):
        return None  # function call or index: code, not a literal
    if _DOTTED_REF.fullmatch(value):
        return None  # attribute reference such as config.password
    if value.isalpha():
        line_end = t.find("\n", end)
        rest = t[end:line_end if line_end != -1 else len(t)]
        if rest.strip():
            return None  # "password: must be ..." is prose
        return 0.8 if len(value) >= 16 else 0.6
    return 0.8


def _secrets(ctx: _Ctx) -> Iterator[Candidate]:
    t = ctx.text
    for m in _PRIVKEY.finditer(t):
        yield ("secret", m.start(), m.end(), 0.99)
    for m in _JWT.finditer(t):
        yield ("secret", m.start(), m.end(), 0.98 if _jwt_header_ok(m.group(1)) else 0.7)
    for m in _AUTH.finditer(t):
        value = m.group(2)
        if m.group(1) is None and len(value) < 20:
            continue
        if value.lower() in ("bearer", "basic", "token"):
            continue
        yield ("secret", m.start(2), m.end(2), 0.9)
    for m in _BEARER.finditer(t):
        value = m.group(1)
        if re.fullmatch(r"[a-z_\-]+", value):
            continue
        if value.isalpha() and (len(value) < 20 or value.istitle()):
            continue
        yield ("secret", m.start(1), m.end(1), 0.8)
    for m in _URL_CRED.finditer(t):
        value = m.group(2)
        if _FILLER.fullmatch(value) or _VAR_REF.fullmatch(value):
            continue
        yield ("secret", m.start(2), m.end(2), 0.9)
    for rx, conf in _TOKEN_PATTERNS:
        for m in rx.finditer(t):
            yield ("secret", m.start(), m.end(), conf)
    for m in _KV.finditer(t):
        key = m.group("key")
        if not _secret_key(key):
            continue
        quoted = m.group("bare") is None
        if quoted:
            s, e = m.span("dq") if m.group("dq") is not None else m.span("sq")
        else:
            s, e = m.span("bare")
            line_start = t.rfind("\n", 0, m.start()) + 1
            tight = t[m.end("key"):s] == "="
            if tight and _ENV_LEAD.fullmatch(t[line_start:m.start()]):
                # KEY=value at the start of a line: the value runs to the next blank.
                while e < len(t) and not t[e].isspace():
                    e += 1
                while e - s > 1 and t[e - 1] in ";,":
                    e -= 1
            while e - s > 1 and t[e - 1] == ".":
                e -= 1
        conf = _kv_confidence(t, key, t[s:e], e, quoted)
        if conf is not None:
            yield ("secret", s, e, conf)
    for m in _FLAG.finditer(t):  # --password VALUE
        name = "dq" if m.group("dq") is not None else "sq" if m.group("sq") is not None else "bare"
        s, e = m.span(name)
        conf = _kv_confidence(t, m.group("key"), t[s:e], e, name != "bare")
        if conf is not None:
            yield ("secret", s, e, min(conf, 0.75))
    for m in _SHORT_CODE.finditer(ctx.digits):  # "CVV 123", "PIN: 4821"
        yield ("secret", m.start(1), m.end(1), 0.7)
    for m in _AR_KV.finditer(t):
        value = m.group(1)
        if any(c.isascii() and c.isalnum() for c in ascii_digits(value)):
            yield ("secret", m.start(1), m.end(1), 0.8)


# --------------------------------------------------------------------------
# high-entropy strings (on request)

_ENTROPY = re.compile(r"(?<![A-Za-z0-9+/_=\-])[A-Za-z0-9+/_\-]{24,512}={0,2}(?![A-Za-z0-9+/_=\-])")
_UUID_SHAPE = r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"


def _entropy(ctx: _Ctx) -> Iterator[Candidate]:
    t = ctx.text
    for m in _ENTROPY.finditer(t):
        s = m.group(0)
        body = s.rstrip("=")
        if re.fullmatch(r"[0-9A-Fa-f]+", body) or re.fullmatch(_UUID_SHAPE, s):
            continue  # hashes, commit ids, UUIDs
        if t[max(0, m.start() - 7):m.start()].lower().endswith("base64,"):
            continue  # data: URI payload
        if not (any(c.isdigit() for c in body) and any(c.isalpha() for c in body)):
            continue
        parts = [p for p in re.split(r"[_\-/+]", body) if p]
        if len(parts) >= 3 and sum(1 for p in parts if p.isalpha()) >= 0.6 * len(parts):
            continue  # an identifier or a path made of words
        if shannon_entropy(body) < 3.6:
            continue
        yield ("entropy", m.start(), m.end(), 0.5)


# --------------------------------------------------------------------------
# user name in a home path

_NAME_CHARS = "[^\\\\/\\s:*?\"<>|]"
_WIN_HOME = re.compile(
    r"(?i)(?<![A-Za-z0-9])[A-Z]:(?P<sep>[\\/]+)(?:Users|Documents and Settings)(?P=sep)"
    r"(?P<name>" + _NAME_CHARS + r"{1,32}(?: " + _NAME_CHARS + r"{1,32}){1,2}(?=(?P=sep))"
    r"|[^\\/\s:*?\"<>|,;)'\]]{1,64})"
)
_UNIX_HOME = re.compile(
    r"(?:(?<![\w.\-~])|(?<=/[A-Za-z])|(?<=/mnt/[A-Za-z]))/(?:home|Users)/(?P<name>[A-Za-z0-9_][A-Za-z0-9._\-]{0,63})"
)
_GENERIC_USERS = frozenset(
    """public default shared user username name you me yourname your_username runner ubuntu root admin
    administrator guest ec2-user www-data vagrant""".split()
) | {"all users", "default user"}


def _users(ctx: _Ctx) -> Iterator[Candidate]:
    t = ctx.text
    for rx, conf in ((_WIN_HOME, 0.85), (_UNIX_HOME, 0.8)):
        for m in rx.finditer(t):
            s, e = m.span("name")
            while e > s and t[e - 1] == ".":
                e -= 1
            name = t[s:e]
            if not name or name.lower() in _GENERIC_USERS or name.startswith(("%", "$", "{", "[", "<")):
                continue
            yield ("user", s, e, conf - 0.1 if " " in name else conf)


# --------------------------------------------------------------------------
# uuid (on request)

_UUID = re.compile(r"(?<![0-9A-Za-z\-])" + _UUID_SHAPE + r"(?![0-9A-Za-z\-])")


def _uuids(ctx: _Ctx) -> Iterator[Candidate]:
    for m in _UUID.finditer(ctx.text):
        yield ("uuid", m.start(), m.end(), 0.9)


# --------------------------------------------------------------------------
# caller-supplied terms

_AR_MARK_RUN = "[\u064b-\u065f\u0670\u0640]*"
_HE_MARK_RUN = "[\u0591-\u05c7]*"
# wa/fa, then bi/li/ka, then the article (al, or a bare lam after li-).
_AR_CLITICS = "(?:[\u0648\u0641])?(?:[\u0628\u0644\u0643])?(?:\u0627\u0644|\u0644)?"


_AR_CONJ = "(?:[وف])?"
_AR_ARTICLE = "ال"
_AR_LAM = "ل"


def _has(s: str, lo: str, hi: str) -> bool:
    return any(lo <= c <= hi for c in s)


def _term_pattern(
    term: str, arabic_clitics: bool, assimilated: bool = False, form: str | None = "NFC"
) -> re.Pattern[str] | None:
    if form != "NFC" and _has(term, "֐", "ۿ"):
        # Arabic/Hebrew: a decomposed hamza or point would be removed by
        # strip_marks and widen the match; those scripts use NFC only.
        return None
    words = strip_marks(unicodedata.normalize(form, term) if form else term).split()
    if not words:
        return None
    if assimilated:
        # li- + al-X is written "llX": the alef of the article is dropped.
        # That whole word is matched as its own value (own placeholder).
        if not (arabic_clitics and words[0].startswith(_AR_ARTICLE) and len(words[0]) > 2):
            return None
        words[0] = _AR_LAM + _AR_LAM + words[0][2:]
    arabic = _has(term, "\u0600", "\u06ff")
    hebrew = _has(term, "\u0590", "\u05ff")
    marks = _AR_MARK_RUN if arabic else _HE_MARK_RUN if hebrew else ""

    def word(w: str) -> str:
        if not marks:
            return re.escape(w)
        return "".join(re.escape(c) + marks for c in w)

    body = r"\s+".join(word(w) for w in words)
    prefix = r"(?<!\w)"
    if assimilated:
        prefix += _AR_CONJ
    elif arabic and arabic_clitics:
        prefix += _AR_CLITICS
    return re.compile(prefix + "(" + body + r")(?!\w)", re.IGNORECASE)


def _terms(text: str, terms: Iterable[str], arabic_clitics: bool) -> Iterator[Candidate]:
    # De-duplicate on the compiled pattern itself, i.e. after exactly the
    # normalisation used for matching.  A coarser key (such as casefold)
    # would skip a term that the case-insensitive regex does not cover
    # ("Strasse" after "Straße") and leave its spelling unmasked.
    seen: set[str] = set()
    for term in terms:
        if not isinstance(term, str):
            raise TypeError("terms must be strings")
        # Composed (NFC), decomposed (NFD) and as-given spellings, so that
        # the term is found whichever form the text and the caller use.
        for assimilated, form in itertools.product((False, True), ("NFC", "NFD", None)):
            rx = _term_pattern(term, arabic_clitics, assimilated, form)
            if rx is None or rx.pattern in seen:
                continue
            seen.add(rx.pattern)
            for m in rx.finditer(text):
                yield ("term", m.start(1), m.end(1), 1.0)


# --------------------------------------------------------------------------
# driver

_DETECTORS: list[tuple[str, Callable[[_Ctx], Iterator[Candidate]]]] = [
    ("secret", _secrets),
    ("url", _urls),
    ("email", _emails),
    ("iban", _ibans),
    ("card", _cards),
    ("ip", _ips),
    ("mac", _macs),
    ("phone", _phones),
    ("user", _users),
    ("uuid", _uuids),
    ("domain", _domains),
    ("entropy", _entropy),
]
_RANK = {"term": 0, **{name: i + 1 for i, (name, _) in enumerate(_DETECTORS)}}


def _resolve(cands: Iterable[Candidate], min_confidence: float) -> list[Finding]:
    best: dict[tuple[int, int], Candidate] = {}
    for c in cands:
        kind, s, e, conf = c
        if e <= s or conf < min_confidence:
            continue
        old = best.get((s, e))
        if old is None or (_RANK[kind], -conf) < (_RANK[old[0]], -old[3]):
            best[(s, e)] = c
    ordered = sorted(best.values(), key=lambda c: (-(c[2] - c[1]), _RANK[c[0]], c[1]))
    starts: list[int] = []
    kept: list[Candidate] = []
    for c in ordered:
        _, s, e, _ = c
        i = bisect.bisect_left(starts, s)
        if i > 0 and kept[i - 1][2] > s:
            continue
        if i < len(kept) and kept[i][1] < e:
            continue
        starts.insert(i, s)
        kept.insert(i, c)
    return [Finding(kind, s, e, round(conf, 2)) for kind, s, e, conf in kept]


def detect(
    text: str,
    kinds: Iterable[str] | str | None = None,
    terms: Iterable[str] | None = None,
    *,
    min_confidence: float = 0.0,
    arabic_clitics: bool = True,
) -> list[Finding]:
    """Return non-overlapping findings in text order.  Nothing is modified."""
    selected = resolve_kinds(kinds)
    ctx = _Ctx(text)
    cands: list[Candidate] = []
    for kind, fn in _DETECTORS:
        if kind in selected:
            cands.extend(fn(ctx))
    if terms:
        if isinstance(terms, str):
            terms = [terms]
        cands.extend(_terms(text, terms, arabic_clitics))
    return _resolve(cands, min_confidence)
