"""mask / unmask."""

from __future__ import annotations

import dataclasses
import re
import unicodedata
from dataclasses import dataclass
from typing import Iterable

from .detectors import KINDS, Finding, detect
from .normalize import ascii_digits, normalize
from .vault import Vault

__all__ = ["Masked", "Unmasked", "mask", "redact", "scan", "unmask", "unmask_report"]

_LABELS = frozenset(k.label for k in KINDS.values())
_LABELS_BY_LENGTH = sorted(_LABELS, key=len, reverse=True)

# ASCII, full-width and lenticular brackets, each optionally backslash-escaped
# (Markdown).  What is inside is parsed by ``_parse_placeholder``.
_OPEN = "\\[\\uff3b\\u3010"  # [  full-width [  lenticular [
_CLOSE = "\\]\\uff3d\\u3011"
_BRACKETED = re.compile(
    r"(\\)?[" + _OPEN + "]([^" + _OPEN + _CLOSE + r"\n]{3,48}?)(\\)?[" + _CLOSE + "]"
)
_DASHES = "".join(chr(c) for c in range(0x2010, 0x2016))  # hyphen ... horizontal bar
_WITH_SEPARATOR = re.compile(r"([A-Z]{2,12})[\s_\-:#." + _DASHES + r"]+([0-9A-F]{1,64})")
_HEX = re.compile(r"[0-9A-F]{1,64}")


def _parse_placeholder(inner: str) -> tuple[str, str] | None:
    """Parse the text between brackets; return ``(LABEL, id)`` or None.

    Tolerates what language models do: other letter case, spaces, an escaped
    or missing underscore, a dash instead of it, Markdown emphasis or
    backticks inside the brackets, full-width characters, Arabic-Indic digits.
    """
    s = ascii_digits(unicodedata.normalize("NFKC", inner)).replace("\\", "")
    s = s.strip(" \t*`_~").upper()
    m = _WITH_SEPARATOR.fullmatch(s)
    if m:
        label, ident = m.groups()
        return (label, ident.lower()) if label in _LABELS else None
    for label in _LABELS_BY_LENGTH:  # no separator: "[EMAIL1]"
        if s.startswith(label) and _HEX.fullmatch(s[len(label):]):
            return label, s[len(label):].lower()
    return None


@dataclass(frozen=True)
class Masked:
    """Result of ``mask``."""

    text: str
    vault: Vault
    findings: list[Finding]
    respelled: int = 0

    @property
    def counts(self) -> dict[str, int]:
        """Number of masked occurrences per kind."""
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.kind] = out.get(f.kind, 0) + 1
        return out

    @property
    def exact(self) -> bool:
        """True when ``unmask(self.text, self.vault)`` gives back the input exactly.

        False when a value occurred in a spelling that differs from the one
        stored in the vault (for example the same phone number with other
        spacing): it will be restored in the stored spelling.
        """
        return self.respelled == 0


@dataclass(frozen=True)
class Unmasked:
    """Result of ``unmask_report``."""

    text: str
    restored: int
    unknown: list[str]


def scan(
    text: str,
    *,
    kinds: Iterable[str] | str | None = None,
    terms: Iterable[str] | None = None,
    min_confidence: float = 0.0,
    arabic_clitics: bool = True,
) -> list[Finding]:
    """Report what ``mask`` would replace, without changing anything."""
    return detect(text, kinds, terms, min_confidence=min_confidence, arabic_clitics=arabic_clitics)


def mask(
    text: str,
    *,
    kinds: Iterable[str] | str | None = None,
    terms: Iterable[str] | None = None,
    vault: Vault | None = None,
    min_confidence: float = 0.0,
    arabic_clitics: bool = True,
) -> Masked:
    """Replace detected values by placeholders.

    ``kinds``  names from ``blackbar kinds``; None means the default set.
    ``terms``  literal strings to mask (names, companies, projects).
               blackbar does not find names on its own.
    ``vault``  reuse a vault to keep placeholders stable across calls.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if vault is None:
        vault = Vault()
    findings = detect(text, kinds, terms, min_confidence=min_confidence, arabic_clitics=arabic_clitics)

    # Placeholder-looking text already present in the input must never be
    # handed out for a new value, or restoring would rewrite it.  Reserve
    # every canonical form ``unmask`` could resolve it to (``[EMAIL_01]``
    # resolves to ``[EMAIL_1]``), in numbered and in keyed mode.
    for m in _BRACKETED.finditer(text):
        parsed = _parse_placeholder(m.group(2))
        if parsed is not None:
            vault.reserve_parsed(*parsed)

    pieces: list[str] = []
    done: list[Finding] = []
    pos = 0
    respelled = 0
    for f in findings:
        value = text[f.start:f.end]
        placeholder = vault.placeholder_for(f.kind, value)
        if vault.get(placeholder) != value:
            respelled += 1
        pieces.append(text[pos:f.start])
        pieces.append(placeholder)
        pos = f.end
        done.append(dataclasses.replace(f, placeholder=placeholder))
    pieces.append(text[pos:])
    return Masked("".join(pieces), vault, done, respelled)


def unmask_report(text: str, vault: Vault) -> Unmasked:
    """Like ``unmask`` but also says what was restored and what was not."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    restored = 0
    unknown: list[str] = []

    def replace(m: re.Match[str]) -> str:
        nonlocal restored
        parsed = _parse_placeholder(m.group(2))
        if parsed is None:
            return m.group(0)
        value = vault.lookup(*parsed)
        if value is None:
            canonical = f"[{parsed[0]}_{parsed[1]}]"
            if canonical not in unknown:
                unknown.append(canonical)
            return m.group(0)
        restored += 1
        # A backslash on both sides is a Markdown-escaped placeholder: drop both.
        # A backslash only in front, as in a Windows path, belongs to the text.
        lead = m.group(1) if (m.group(1) and not m.group(3)) else ""
        return lead + value

    return Unmasked(_BRACKETED.sub(replace, text), restored, unknown)


def unmask(text: str, vault: Vault) -> str:
    """Put the original values back.

    Placeholders that are not in the vault are left as they are; use
    ``unmask_report`` to get their list.
    """
    return unmask_report(text, vault).text


def redact(kind: str, value: str) -> str:
    """A short hint of a value that is safe to print (used by ``scan``)."""
    if kind == "email":
        local, _, domain = value.partition("@")
        labels = domain.split(".")
        return f"{local[:1]}***@{labels[0][:1]}***.{labels[-1]}"
    if kind in ("secret", "entropy"):
        return f"*** ({len(value)} chars)"
    if kind == "phone":
        digits = normalize("phone", value)
        return ("+" if digits.startswith("+") else "") + "***" + digits[-2:]
    if kind == "card":
        return "***" + normalize("card", value)[-4:]
    if kind == "iban":
        return value[:2] + "***"
    if kind == "url":
        m = re.match(r"([A-Za-z][A-Za-z0-9+.\-]*://)(?:[^/@\s]*@)?(.?)", value)
        return f"{m.group(1)}{m.group(2)}***" if m else value[:1] + "***"
    return value[:1] + "***"
