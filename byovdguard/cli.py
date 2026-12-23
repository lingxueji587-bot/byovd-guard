"""Command-line interface for byovd-guard."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import catalog, export, scan


def _cmd_catalog(args: argparse.Namespace) -> int:
    data = catalog.catalog_dict()
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0
    print(f"byovd-guard {catalog.VERSION}  profile: {catalog.PROFILE}")
    print("devices:")
    for d in data["device_paths"]:
        print(f"  {d}")
    print("ioctls:")
    for code, fn in data["ioctls"].items():
        print(f"  {code}  function {fn}")
    print("landing paths:")
    for p in data["landing_paths"]:
        print(f"  {p}")
    print(f"known signed driver hashes: {len(data['driver_hashes'])} (context only)")
    print(
        f"av process names bundled: {data['av_process_count']} "
        f"({data['av_process_entries']} entries)"
    )
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        snapshot = scan.load_snapshot(args.snapshot)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read snapshot: {exc}", file=sys.stderr)
        return 2
    findings = scan.scan_snapshot(snapshot)
    counts = scan.counts(findings)
    if args.json:
        payload = {
            "tool": "byovdguard",
            "version": catalog.VERSION,
            "profile": catalog.PROFILE,
            "snapshot": str(args.snapshot),
            "host": snapshot.get("host"),
            "counts": counts,
            "findings": [f.to_dict() for f in findings],
        }
        text = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        text = scan.render_text(snapshot, findings, source=str(args.snapshot))
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)

    if args.fail_on == "never":
        return 0
    threshold = scan.SEVERITY_RANK[args.fail_on]
    return 1 if any(scan.SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings) else 0


def _cmd_wdac(args: argparse.Namespace) -> int:
    names = list(args.deny_name or [])
    hashes = list(args.deny_hash or [])
    if not names and not hashes:
        names = list(export.DEFAULT_DENY_NAMES)
    try:
        xml = export.wdac_policy(
            deny_names=names,
            deny_hashes=hashes,
            audit=args.audit,
            unsigned_ok=args.unsigned_ok,
            policy_id=args.policy_id,
            friendly_name=args.friendly_name,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out in ("-", None):
        print(xml, end="")
    else:
        Path(args.out).write_text(xml, encoding="utf-8")
        print(f"wrote {args.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="byovdguard",
        description=(
            "Detect BYOVD abuse (SilverFox TrueSight profile) in host snapshots "
            "and export a WDAC deny policy."
        ),
    )
    parser.add_argument("--version", action="version", version=f"byovdguard {catalog.VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("catalog", help="show the reference profile (devices, IOCTLs, paths)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_catalog)

    p = sub.add_parser("scan", help="scan a host snapshot JSON for BYOVD indicators")
    p.add_argument("snapshot", help="snapshot JSON (see docs/snapshot.md)")
    p.add_argument("--json", action="store_true", help="emit JSON findings")
    p.add_argument("--out", help="write findings to this file")
    p.add_argument(
        "--fail-on",
        choices=["never", *scan.SEVERITIES],
        default="high",
        help="exit 1 when a finding at or above this severity is present (default: high)",
    )
    p.set_defaults(func=_cmd_scan)

    p = sub.add_parser("wdac", help="generate a WDAC base-policy XML with deny rules")
    p.add_argument("--out", default="-", help="output XML path, or - for stdout (default)")
    p.add_argument("--deny-name", action="append", default=[], help="file name to deny (repeatable)")
    p.add_argument(
        "--deny-hash",
        action="append",
        default=[],
        help="SHA-256 to deny, 64 hex chars (repeatable)",
    )
    p.add_argument("--audit", action="store_true", help="set the policy to audit mode")
    p.add_argument(
        "--unsigned-ok",
        action="store_true",
        help="allow deploying the unsigned policy (Enabled:Unsigned System Integrity Policy)",
    )
    p.add_argument("--policy-id", default=None, help="override the deterministic policy GUID")
    p.add_argument("--friendly-name", default="byovd-guard")
    p.set_defaults(func=_cmd_wdac)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
