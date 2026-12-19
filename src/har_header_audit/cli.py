"""CLI: har-header-audit capture.har [--assets] [--fail-on high|medium|low] [--json]."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from har_header_audit.har import HarError, load_har
from har_header_audit.rules import SEVERITY_ORDER, audit_entries, summarize

FAIL_LEVELS = {"high": 0, "medium": 1, "low": 2}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="har-header-audit",
        description=(
            "Audit a HAR capture for missing or weak security headers, unsafe cookies "
            "and pages that may be cached. Offline: it reads the file, it does not "
            "replay requests."
        ),
    )
    parser.add_argument("har", help="path to a .har file exported from DevTools")
    parser.add_argument(
        "--assets",
        action="store_true",
        help="audit every entry, not just HTML documents",
    )
    parser.add_argument(
        "--fail-on",
        choices=sorted(FAIL_LEVELS),
        help="exit 1 when a finding at this severity or higher exists",
    )
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        entries = load_har(args.har)
    except HarError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    findings = audit_entries(entries, include_assets=args.assets)

    if args.json:
        payload = [
            {
                "entry": f.entry_index,
                "url": f.url,
                "code": f.code,
                "severity": f.severity,
                "title": f.title,
                "detail": f.detail,
            }
            for f in findings
        ]
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for finding in findings:
            print(f"{finding.severity:>6}  {finding.code}  {finding.url}")
            print(f"        {finding.title}")
            print(f"        {finding.detail}")
        print(f"\n{summarize(findings)}")

    if args.fail_on:
        threshold = FAIL_LEVELS[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
