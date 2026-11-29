"""The vault: the mapping between placeholders and the original values.

THE VAULT CONTAINS THE SECRETS.  A saved vault file holds every original
value in plain text.  Treat it like a password file: keep it out of version
control, out of shared folders and out of anything you send to someone else.
blackbar never writes a vault anywhere unless you call ``save`` with a path.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from typing import Iterator

from .detectors import KINDS
from .normalize import normalize

__all__ = ["Vault"]

_FORMAT = 1
_PLACEHOLDER = re.compile(r"\[([A-Z]{2,12})_([0-9a-f]{1,64})\]")
_LABEL = re.compile(r"[A-Z]{2,12}")
_KEY_CHECK_MESSAGE = b"blackbar key check v1"
_KEYED_ID_LENGTH = 10


def label_for(kind: str) -> str:
    """Placeholder label for a kind name (``email`` -> ``EMAIL``)."""
    info = KINDS.get(kind)
    label = info.label if info else kind.upper()
    if not _LABEL.fullmatch(label):
        raise ValueError(f"invalid kind {kind!r}: a kind is 2-12 ASCII letters")
    return label


class Vault:
    """Placeholder <-> value mapping.

    ``Vault()`` numbers placeholders in order of first appearance:
    ``[EMAIL_1]``, ``[EMAIL_2]``.

    ``Vault(key=...)`` is the keyed mode: the identifier is the first hex
    digits of ``HMAC-SHA256(key, kind + NUL + normalised value)``, for example
    ``[EMAIL_3f9a1c0b7e]``.  Two runs with the same key give the same
    placeholder to the same value without sharing the vault.  The key is
    never stored in the vault file.

    Reserved placeholders (text already in the input) are never handed out
    in either mode: numbered mode skips to the next number, keyed mode uses
    a longer digest prefix for that value.
    """

    def __init__(self, key: bytes | str | None = None) -> None:
        if isinstance(key, str):
            key = key.encode("utf-8")
        if key is not None and len(key) == 0:
            raise ValueError("the key must not be empty")
        self._key: bytes | None = key
        self._needs_key = False
        self._stored_check: str | None = None
        self._entries: dict[str, tuple[str, str]] = {}  # placeholder -> (label, value)
        self._index: dict[tuple[str, str], str] = {}  # (label, normalised) -> placeholder
        self._counters: dict[str, int] = {}
        self._reserved: set[str] = set()

    # -- introspection -----------------------------------------------------

    @property
    def keyed(self) -> bool:
        return self._key is not None or self._needs_key

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, placeholder: object) -> bool:
        return placeholder in self._entries

    def __iter__(self) -> Iterator[str]:
        return iter(self._entries)

    def __repr__(self) -> str:  # never show values
        return f"<Vault entries={len(self._entries)} keyed={self.keyed}>"

    def items(self) -> list[tuple[str, str, str]]:
        """``(placeholder, kind, value)`` triples.  Contains the secrets."""
        return [(ph, label.lower(), value) for ph, (label, value) in self._entries.items()]

    def get(self, placeholder: str) -> str | None:
        """Original value for an exact, canonical placeholder such as ``[EMAIL_1]``."""
        entry = self._entries.get(placeholder)
        return entry[1] if entry else None

    @staticmethod
    def candidates(label: str, ident: str) -> list[str]:
        """Canonical placeholders that a parsed ``(label, id)`` may resolve to.

        ``lookup`` tries them in this order: the id as written, then, for an
        all-digit id, the id without leading zeros (``[EMAIL_01]`` ->
        ``[EMAIL_1]``).  ``reserve_parsed`` reserves all of them.
        """
        out = [f"[{label}_{ident}]"]
        if ident.isdigit():
            stripped = f"[{label}_{ident.lstrip('0') or '0'}]"
            if stripped != out[0]:
                out.append(stripped)
        return out

    def lookup(self, label: str, ident: str) -> str | None:
        """Original value for a parsed placeholder (label upper, id lower)."""
        for placeholder in self.candidates(label, ident):
            entry = self._entries.get(placeholder)
            if entry is not None:
                return entry[1]
        return None

    # -- allocation --------------------------------------------------------

    def placeholder_for(self, kind: str, value: str) -> str:
        """Return the placeholder of ``value``, allocating one if it is new."""
        if not isinstance(value, str) or value == "":
            raise ValueError("value must be a non-empty string")
        label = label_for(kind)
        norm = normalize(label.lower(), value)
        existing = self._index.get((label, norm))
        if existing is not None:
            return existing
        placeholder = self._allocate(label, norm)
        self._entries[placeholder] = (label, value)
        self._index[(label, norm)] = placeholder
        return placeholder

    def _allocate(self, label: str, norm: str) -> str:
        if self._needs_key:
            raise ValueError("this vault was created in keyed mode; load it with the key to add values")
        if self._key is not None:
            digest = hmac.new(self._key, f"{label}\x00{norm}".encode("utf-8"), hashlib.sha256).hexdigest()
            # A placeholder already present in the input (reserved) is left
            # alone, as in numbered mode: the value then gets a longer prefix
            # of the digest, so this run's placeholder differs from other runs.
            for n in range(_KEYED_ID_LENGTH, len(digest) + 1, 2):
                placeholder = f"[{label}_{digest[:n]}]"
                if placeholder not in self._entries and placeholder not in self._reserved:
                    return placeholder
            raise RuntimeError("could not allocate a keyed placeholder")
        n = self._counters.get(label, 0)
        while True:
            n += 1
            placeholder = f"[{label}_{n}]"
            if placeholder not in self._entries and placeholder not in self._reserved:
                self._counters[label] = n
                return placeholder

    def reserve(self, placeholder: str) -> None:
        """Never hand out ``placeholder``.

        ``mask`` calls this for placeholder-looking text that is already in
        the input, so that restoring does not touch it by accident.
        """
        if placeholder not in self._entries:
            self._reserved.add(placeholder)

    def reserve_parsed(self, label: str, ident: str) -> None:
        """Reserve every placeholder that ``lookup(label, ident)`` could resolve to."""
        for placeholder in self.candidates(label, ident):
            self.reserve(placeholder)

    # -- merge -------------------------------------------------------------

    def merge(self, other: "Vault") -> dict[str, str]:
        """Add the entries of ``other``.

        Returns ``{placeholder in other: placeholder here}`` for every entry
        whose placeholder had to change, so that text masked with ``other``
        can be rewritten.  An empty dict means both vaults already agree.
        """
        remap: dict[str, str] = {}
        for placeholder, (label, value) in other._entries.items():
            norm = normalize(label.lower(), value)
            mine = self._index.get((label, norm))
            if mine is None:
                if placeholder in self._entries or placeholder in self._reserved:
                    mine = self._allocate(label, norm)
                else:
                    mine = placeholder
                self._entries[mine] = (label, value)
                self._index[(label, norm)] = mine
            if mine != placeholder:
                remap[placeholder] = mine
        self._reserved |= {p for p in other._reserved if p not in self._entries}
        return remap

    # -- persistence -------------------------------------------------------

    def _key_check(self) -> str | None:
        if self._key is None:
            return None
        return hmac.new(self._key, _KEY_CHECK_MESSAGE, hashlib.sha256).hexdigest()[:8]

    def to_dict(self) -> dict:
        """JSON-ready form.  Contains the secrets.  Never contains the key."""
        data = {
            "blackbar_vault": _FORMAT,
            "warning": "This file contains the original values. Keep it private.",
            "keyed": self.keyed,
            "entries": [
                {"placeholder": ph, "kind": label.lower(), "value": value}
                for ph, (label, value) in self._entries.items()
            ],
            "reserved": sorted(self._reserved),
        }
        check = self._key_check() or self._stored_check
        if check:
            data["key_check"] = check
        return data

    @classmethod
    def from_dict(cls, data: dict, key: bytes | str | None = None) -> "Vault":
        if not isinstance(data, dict) or data.get("blackbar_vault") != _FORMAT:
            raise ValueError("not a blackbar vault (or an unsupported format version)")
        keyed = bool(data.get("keyed"))
        if key is not None and not keyed:
            raise ValueError("this vault was not created in keyed mode; load it without a key")
        vault = cls(key=key)
        stored = data.get("key_check")
        if keyed and key is None:
            vault._needs_key = True
            vault._stored_check = stored
        elif keyed and stored and not hmac.compare_digest(str(stored), vault._key_check() or ""):
            raise ValueError("wrong key for this vault")
        for entry in data.get("entries", []):
            placeholder, value = entry.get("placeholder"), entry.get("value")
            m = _PLACEHOLDER.fullmatch(placeholder) if isinstance(placeholder, str) else None
            if m is None or not isinstance(value, str) or value == "":
                raise ValueError("malformed vault entry")
            label, ident = m.groups()
            if placeholder in vault._entries:
                raise ValueError(f"duplicate placeholder {placeholder} in vault")
            vault._entries[placeholder] = (label, value)
            vault._index.setdefault((label, normalize(label.lower(), value)), placeholder)
            if ident.isdigit() and len(ident) < 9:
                vault._counters[label] = max(vault._counters.get(label, 0), int(ident))
        for placeholder in data.get("reserved", []):
            if isinstance(placeholder, str) and _PLACEHOLDER.fullmatch(placeholder):
                vault.reserve(placeholder)
        return vault

    def save(self, path: str | os.PathLike) -> None:
        """Write the vault as JSON to ``path`` (replacing an existing file).

        The file is created with mode 0600 where the operating system
        supports it.  On Windows the mode bits are mostly ignored and the
        file gets the permissions of its folder, so choose the folder with
        care.  THE FILE CONTAINS THE ORIGINAL VALUES IN PLAIN TEXT.
        """
        payload = json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n"
        fd = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    @classmethod
    def load(cls, path: str | os.PathLike, key: bytes | str | None = None) -> "Vault":
        """Read a vault written by ``save``.

        A keyed vault loaded without its key can restore text but cannot
        mask new values.
        """
        with open(path, "r", encoding="utf-8") as fh:
            try:
                data = json.load(fh)
            except json.JSONDecodeError as exc:
                raise ValueError(f"not a blackbar vault: {exc}") from None
        return cls.from_dict(data, key=key)
