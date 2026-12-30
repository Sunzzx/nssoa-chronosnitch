from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyze import analyze_dir, to_pretty_json


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="chronosnitch",
        description=(
            "Detect authoritative NS/SOA serial drift from dig text dumps. "
            "Provide delegation NS dump + one SOA dump per nameserver."
        ),
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="Analyze a directory of dig dumps")
    a.add_argument("input_dir", type=Path, help="Directory containing delegation + SOA dumps")
    a.add_argument(
        "--apex",
        type=str,
        default=None,
        help="Zone apex (required if apex cannot be inferred from delegation dump)",
    )
    a.add_argument(
        "--delegation-filename",
        type=str,
        default="delegation.ns.txt",
        help="File name for the delegation NS dump",
    )
    a.add_argument(
        "--soa-glob",
        type=str,
        default="soa-*.txt",
        help="Glob for SOA dumps under input_dir",
    )
    a.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit machine-readable JSON only",
    )
    a.add_argument(
        "--exit-on-drift",
        action="store_true",
        help="Exit 1 if any nameserver lags/ahead the chosen majority serial",
    )

    return p


def _emit_human(report: dict) -> None:
    apex = report["apex"]
    maj = report["majority_serial"]
    missing = report["missing_nameservers"]
    unexpected = report["unexpected_nameservers"]

    print(f"Apex: {apex}")
    print(f"Majority serial: {maj if maj is not None else 'AMBIGUOUS (tie)'}")

    if missing:
        print(f"Missing SOA dumps ({len(missing)}): {', '.join(missing)}")
    if unexpected:
        print(f"Unexpected SOA dumps ({len(unexpected)}): {', '.join(unexpected)}")

    print("\nPer-nameserver serials:")
    for row in report["nameserver_serials"]:
        ns = row["nameserver"]
        st = row["status"]
        serial = row["serial"]
        delta = row["delta_from_majority"]
        if delta is None:
            print(f"- {ns}: serial={serial} status={st}")
        else:
            sign = "+" if delta > 0 else ""
            print(f"- {ns}: serial={serial} status={st} delta={sign}{delta}")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "analyze":
        report = analyze_dir(
            args.input_dir,
            delegation_filename=args.delegation_filename,
            apex=args.apex,
            soa_glob=args.soa_glob,
        )

        if args.json_output:
            print(to_pretty_json(report))
        else:
            _emit_human(report)

        if args.exit_on_drift:
            maj = report["majority_serial"]
            if maj is None:
                return 0
            # Drift if any status != match.
            for row in report["nameserver_serials"]:
                if row["status"] in {"ahead", "lag"}:
                    return 1
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
