"""Command-line interface for StranTag."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
from . import __version__
from .scanner import scan


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="strantag", description="Local repository security hygiene checks.")
    parser.add_argument("path", nargs="?", default=".", help="Repository directory")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--exclude", action="append", default=[], help="Skip a file or directory by basename (repeatable)")
    parser.add_argument("--fail-on", choices=("low", "medium", "high", "never"), default="high")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        result = scan(Path(args.path), tuple(args.exclude))
    except (OSError, ValueError) as error:
        print(f"strantag: {error}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(asdict(result), indent=2))
    else:
        for f in result.findings:
            print(f"{f.path}:{f.line} [{f.severity.upper()}] {f.rule} {f.message}")
        print(f"Scanned {result.scanned} files; skipped {result.skipped}; {len(result.findings)} findings.")
        for error in result.errors:
            print(error, file=sys.stderr)
    if result.errors:
        return 2
    rank = {"low": 1, "medium": 2, "high": 3, "never": 4}
    return int(any(rank[f.severity] >= rank[args.fail_on] for f in result.findings))
