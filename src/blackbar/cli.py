"""Command line interface: blackbar mask | unmask | scan | kinds."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .core import mask, redact, scan, unmask_report
from .detectors import ALIASES, KINDS
from .vault import Vault

__all__ = ["main"]


class CliError(Exception):
    pass


def _utf8_streams() -> None:
    """Make messages safe on consoles whose default encoding is not UTF-8."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="backslashreplace")
            except (ValueError, OSError):
                pass


def _read_input(path: str | None) -> str:
    """Read bytes and decode as UTF-8, keeping line endings exactly as they are."""
    try:
        if path in (None, "-"):
            buffer = getattr(sys.stdin, "buffer", None)
            data = buffer.read() if buffer is not None else sys.stdin.read().encode("utf-8")
        else:
            with open(path, "rb") as fh:
                data = fh.read()
    except OSError as exc:
        raise CliError(f"cannot read {path}: {exc.strerror or exc}") from None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise CliError("input is not valid UTF-8") from None


def _check_output(path: str | None, force: bool, *others: str | None) -> None:
    if path is None:
        return
    for other in others:
        if other not in (None, "-") and os.path.abspath(other) == os.path.abspath(path):
            raise CliError(f"output file {path} is also an input or the vault")
    if os.path.exists(path) and not force:
        raise CliError(f"{path} exists; use --force to overwrite it")


def _write_output(text: str, path: str | None, force: bool) -> None:
    data = text.encode("utf-8")
    if path is None:
        buffer = getattr(sys.stdout, "buffer", None)
        if buffer is not None:
            sys.stdout.flush()
            buffer.write(data)
            buffer.flush()
        else:
            sys.stdout.write(text)
        return
    try:
        with open(path, "wb" if force else "xb") as fh:
            fh.write(data)
    except FileExistsError:
        raise CliError(f"{path} exists; use --force to overwrite it") from None
    except OSError as exc:
        raise CliError(f"cannot write {path}: {exc.strerror or exc}") from None


def _kinds_arg(args: argparse.Namespace) -> list[str] | None:
    kinds = None
    if args.kinds:
        kinds = [k for part in args.kinds for k in part.split(",") if k.strip()]
    if args.exclude:
        from .detectors import resolve_kinds

        drop = resolve_kinds([k for part in args.exclude for k in part.split(",")])
        kinds = sorted(resolve_kinds(kinds) - drop)
    return kinds


def _load_terms(args: argparse.Namespace) -> list[str]:
    terms: list[str] = list(args.term or [])
    for path in args.terms_file or []:
        for line in _read_input(path).lstrip("﻿").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                terms.append(line)
    return terms


def _load_vault(path: str, key: bytes | None, must_exist: bool) -> Vault:
    if not os.path.exists(path):
        if must_exist:
            raise CliError(f"vault {path} does not exist")
        return Vault(key=key)
    try:
        return Vault.load(path, key=key)
    except (OSError, ValueError) as exc:
        raise CliError(f"cannot load vault {path}: {exc}") from None


def _key_from_env(name: str | None) -> bytes | None:
    if not name:
        return None
    value = os.environ.get(name)
    if not value:
        raise CliError(f"environment variable {name} is not set or empty")
    return value.encode("utf-8")


def _cmd_mask(args: argparse.Namespace) -> int:
    _check_output(args.output, args.force, args.file, args.vault)
    text = _read_input(args.file)
    vault = _load_vault(args.vault, _key_from_env(args.key_env), must_exist=False)
    try:
        result = mask(
            text,
            kinds=_kinds_arg(args),
            terms=_load_terms(args),
            vault=vault,
            min_confidence=args.min_confidence,
        )
    except ValueError as exc:
        raise CliError(str(exc)) from None
    # Save the vault first: masked text without its vault cannot be restored.
    try:
        vault.save(args.vault)
    except OSError as exc:
        raise CliError(f"cannot write vault {args.vault}: {exc.strerror or exc}") from None
    _write_output(result.text, args.output, args.force)
    if not args.quiet:
        counts = ", ".join(f"{kind} {n}" for kind, n in sorted(result.counts.items())) or "nothing"
        print(f"blackbar: masked {len(result.findings)} value(s): {counts}", file=sys.stderr)
        print(f"blackbar: vault {args.vault} holds {len(vault)} original value(s); keep it private", file=sys.stderr)
        if not result.exact:
            print(
                f"blackbar: {result.respelled} value(s) will be restored in the spelling first seen",
                file=sys.stderr,
            )
    return 0


def _cmd_unmask(args: argparse.Namespace) -> int:
    _check_output(args.output, args.force, args.file, args.vault)
    text = _read_input(args.file)
    vault = _load_vault(args.vault, None, must_exist=True)
    result = unmask_report(text, vault)
    _write_output(result.text, args.output, args.force)
    if result.unknown and not args.quiet:
        print(
            "blackbar: not in the vault, left as is: " + " ".join(result.unknown),
            file=sys.stderr,
        )
    return 3 if (result.unknown and args.strict) else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    text = _read_input(args.file)
    try:
        findings = scan(text, kinds=_kinds_arg(args), terms=_load_terms(args), min_confidence=args.min_confidence)
    except ValueError as exc:
        raise CliError(str(exc)) from None
    rows = []
    for f in findings:
        line = text.count("\n", 0, f.start) + 1
        col = f.start - (text.rfind("\n", 0, f.start) + 1) + 1
        rows.append(
            {
                "line": line,
                "column": col,
                "start": f.start,
                "end": f.end,
                "kind": f.kind,
                "confidence": f.confidence,
                "redacted": redact(f.kind, text[f.start:f.end]),
            }
        )
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for r in rows:
            print(f"{r['line']}:{r['column']}\t{r['kind']}\t{r['confidence']:.2f}\t{r['redacted']}")
        print(f"blackbar: {len(rows)} finding(s)", file=sys.stderr)
    return 1 if (rows and args.fail_on_findings) else 0


def _cmd_kinds(args: argparse.Namespace) -> int:
    print(f"{'kind':<9}{'default':<9}{'placeholder':<13}description")
    for k in KINDS.values():
        print(f"{k.name:<9}{'yes' if k.default else 'no':<9}{'[' + k.label + '_1]':<13}{k.description}")
    if args.aliases:
        print()
        for alias, name in sorted(ALIASES.items()):
            print(f"alias {alias} -> {name}")
    return 0


def _add_detection_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--kinds", action="append", metavar="LIST",
                   help="comma-separated kinds; 'default' and 'all' are accepted (see: blackbar kinds)")
    p.add_argument("--exclude", action="append", metavar="LIST", help="comma-separated kinds to leave out")
    p.add_argument("--terms-file", action="append", metavar="PATH",
                   help="UTF-8 file with one literal term per line (# starts a comment line)")
    p.add_argument("--term", action="append", metavar="TEXT", help="one literal term; repeatable")
    p.add_argument("--min-confidence", type=float, default=0.0, metavar="X",
                   help="ignore findings below this confidence (0..1, default 0)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blackbar",
        description="Reversible redaction of sensitive values in text. "
        "No name detection: pass names with --term or --terms-file.",
    )
    parser.add_argument("--version", action="version", version=f"blackbar {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("mask", help="replace values by placeholders and record them in a vault")
    p.add_argument("file", nargs="?", default="-", metavar="FILE", help="input file, or - for standard input")
    p.add_argument("--vault", required=True, metavar="PATH",
                   help="vault file to create or extend; IT CONTAINS THE ORIGINAL VALUES")
    _add_detection_options(p)
    p.add_argument("--key-env", metavar="NAME",
                   help="keyed mode: read the HMAC key from this environment variable")
    p.add_argument("-o", "--output", metavar="OUT", help="write here instead of standard output")
    p.add_argument("--force", action="store_true", help="overwrite OUT if it exists")
    p.add_argument("-q", "--quiet", action="store_true", help="no summary on standard error")
    p.set_defaults(func=_cmd_mask)

    p = sub.add_parser("unmask", help="put the original values back")
    p.add_argument("file", nargs="?", default="-", metavar="FILE", help="input file, or - for standard input")
    p.add_argument("--vault", required=True, metavar="PATH", help="vault file written by 'mask'")
    p.add_argument("-o", "--output", metavar="OUT", help="write here instead of standard output")
    p.add_argument("--force", action="store_true", help="overwrite OUT if it exists")
    p.add_argument("--strict", action="store_true", help="exit with status 3 if a placeholder is not in the vault")
    p.add_argument("-q", "--quiet", action="store_true", help="no messages on standard error")
    p.set_defaults(func=_cmd_unmask)

    p = sub.add_parser("scan", help="report findings without changing anything; values are shown redacted")
    p.add_argument("file", nargs="?", default="-", metavar="FILE", help="input file, or - for standard input")
    _add_detection_options(p)
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--fail-on-findings", action="store_true", help="exit with status 1 if anything is found")
    p.set_defaults(func=_cmd_scan)

    p = sub.add_parser("kinds", help="list the kinds of values blackbar knows")
    p.add_argument("--aliases", action="store_true", help="also list accepted alternative names")
    p.set_defaults(func=_cmd_kinds)
    return parser


def main(argv: list[str] | None = None) -> int:
    _utf8_streams()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except CliError as exc:
        print(f"blackbar: error: {exc}", file=sys.stderr)
        return 2
