"""Command-line interface: compile a Sigma rule file into a target query language."""
from __future__ import annotations
import argparse
import sys
from typing import List, Optional

from .rule import load_rule
from .translate import translate, BACKENDS


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sigmatrans",
        description="Compile a Sigma detection rule into SPL, KQL, DQL, Elasticsearch, or QRadar AQL.",
    )
    parser.add_argument("rule", help="path to a Sigma rule YAML file, or '-' for stdin")
    parser.add_argument(
        "-b", "--backend", choices=sorted(BACKENDS), default="spl",
        help="target query language (default: spl)",
    )
    parser.add_argument(
        "--all", action="store_true", help="emit every backend, labeled",
    )
    parser.add_argument(
        "-m", "--map", action="append", metavar="SIGMA=TARGET", default=[],
        help="rename a Sigma field to the target schema (repeatable), e.g. Image=process.executable",
    )
    args = parser.parse_args(argv)

    field_map = {}
    for pair in args.map:
        if "=" not in pair:
            print(f"error: --map expects SIGMA=TARGET, got {pair!r}", file=sys.stderr)
            return 2
        k, v = pair.split("=", 1)
        field_map[k.strip()] = v.strip()

    try:
        text = sys.stdin.read() if args.rule == "-" else open(args.rule, encoding="utf-8").read()
    except OSError as e:
        print(f"error: cannot read {args.rule}: {e}", file=sys.stderr)
        return 1

    try:
        rule = load_rule(text)
    except Exception as e:  # noqa: BLE001 - surface any YAML/parse error cleanly
        print(f"error: invalid Sigma rule: {e}", file=sys.stderr)
        return 1

    if args.all:
        for name in sorted(BACKENDS):
            print(f"# {name}")
            print(translate(rule, name, field_map))
            print()
    else:
        print(translate(rule, args.backend, field_map))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
