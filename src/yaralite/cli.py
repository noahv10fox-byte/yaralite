"""Command line interface for yaralite."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from yaralite import __version__
from yaralite.rules import RuleError, parse_rules
from yaralite.scanner import scan_files


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="yaralite",
        description="Offline YARA-subset rule engine with JSON output.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser("scan", help="Scan files with a rule file.")
    scan_parser.add_argument("rules", help="YARA-subset rule file.")
    scan_parser.add_argument("targets", nargs="+", help="Files or directories to scan.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_usage(sys.stderr)
        return 2
    try:
        rules_text = Path(args.rules).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: {args.rules}: {exc}", file=sys.stderr)
        return 2
    try:
        rules = parse_rules(rules_text)
    except RuleError as exc:
        print(f"error: {args.rules}: {exc}", file=sys.stderr)
        return 2
    result = scan_files(rules, args.targets)
    for error in result["errors"]:
        print(f"warning: {error['path']}: {error['error']}", file=sys.stderr)
    payload = {
        "tool": "yaralite",
        "version": __version__,
        "rules_loaded": result["rules_loaded"],
        "scanned_files": result["scanned_files"],
        "matches": result["matches"],
        "errors": result["errors"],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    if result["scanned_files"] == 0 and result["errors"]:
        return 2
    return 0
