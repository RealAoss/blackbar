"""blackbar: reversible redaction of sensitive values in text.

    >>> from blackbar import mask, unmask
    >>> m = mask("Write to jane@example.com")
    >>> m.text
    'Write to [EMAIL_1]'
    >>> unmask("Sure, I will write to [EMAIL_1].", m.vault)
    'Sure, I will write to jane@example.com.'

blackbar is a set of regular expressions and checksums.  It has no language
model and does not find names of people; pass them as ``terms``.
"""

from .core import Masked, Unmasked, mask, redact, scan, unmask, unmask_report
from .detectors import ALIASES, DEFAULT_KINDS, KINDS, Finding, KindInfo, resolve_kinds
from .vault import Vault

__version__ = "0.1.0"

__all__ = [
    "ALIASES",
    "DEFAULT_KINDS",
    "Finding",
    "KINDS",
    "KindInfo",
    "Masked",
    "Unmasked",
    "Vault",
    "__version__",
    "mask",
    "redact",
    "resolve_kinds",
    "scan",
    "unmask",
    "unmask_report",
]
