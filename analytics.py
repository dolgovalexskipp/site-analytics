"""Command line tool for summarising website visitor analytics from logs."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Iterable

from site_analytics.log_parser import parse_log_file
from site_analytics.report import build_report, report_to_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a visitor analytics summary from web server access logs",
    )
    parser.add_argument(
        "logfiles",
        metavar="LOG",
        nargs="+",
        help="One or more access log files to parse",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of top entries to show for paths, referrers and user agents",
    )
    return parser


def iter_logs(paths: Iterable[str]):
    for path in paths:
        resolved = Path(path)
        if not resolved.exists():
            raise FileNotFoundError(f"Log file not found: {path}")
        yield from parse_log_file(str(resolved))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    entries = list(iter_logs(args.logfiles))
    report = build_report(entries, top_n=args.top)
    print(report_to_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
