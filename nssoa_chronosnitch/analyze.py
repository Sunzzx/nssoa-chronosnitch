from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

from .parsers import parse_delegation_ns, parse_soa_serial, parse_nameserver_from_filename


@dataclass(frozen=True)
class NsSerial:
    nameserver: str
    serial: int
    source_file: str


def majority_serial(serials: Dict[str, int]) -> Tuple[Optional[int], Dict[int, int]]:
    """Pick a deterministic majority serial.

    Returns (majority_serial_or_none, counts_by_serial).
    """
    counts: Dict[int, int] = {}
    for s in serials.values():
        counts[s] = counts.get(s, 0) + 1
    if not counts:
        return None, {}

    max_count = max(counts.values())
    top = [ser for ser, c in counts.items() if c == max_count]
    if len(top) != 1:
        # Tie: too ambiguous.
        return None, counts
    return top[0], counts


def analyze_dir(
    input_dir: Path,
    *,
    delegation_filename: str = "delegation.ns.txt",
    apex: Optional[str] = None,
    soa_glob: str = "soa-*.txt",
) -> dict:
    input_dir = input_dir.resolve()

    delegation_path = input_dir / delegation_filename
    if not delegation_path.exists():
        raise FileNotFoundError(f"Missing delegation NS dump: {delegation_path}")

    delegation_text = delegation_path.read_text(encoding="utf-8", errors="replace")
    parsed = parse_delegation_ns(delegation_text, apex_hint=apex)

    soa_paths = sorted(input_dir.glob(soa_glob))
    if not soa_paths:
        raise FileNotFoundError(f"No SOA dumps matched glob '{soa_glob}' under {input_dir}")

    found: Dict[str, NsSerial] = {}
    for p in soa_paths:
        ns = parse_nameserver_from_filename(p.name)
        if not ns:
            # Keep going; filename parsing is best-effort.
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        serial = parse_soa_serial(text)
        found[ns] = NsSerial(nameserver=ns, serial=serial, source_file=str(p))

    expected = parsed.ns_hosts
    present = set(found.keys())

    missing = sorted(expected - present)
    unexpected = sorted(present - expected)

    serial_map = {ns: rec.serial for ns, rec in found.items() if ns in expected}

    maj, counts = majority_serial(serial_map)

    ns_results = []
    for ns in sorted(expected):
        rec = found.get(ns)
        if not rec:
            continue
        delta = None if maj is None else (rec.serial - maj)
        status = "unknown_majority" if maj is None else ("match" if delta == 0 else ("ahead" if delta > 0 else "lag"))
        ns_results.append(
            {
                "nameserver": ns,
                "serial": rec.serial,
                "majority_serial": maj,
                "status": status,
                "delta_from_majority": delta,
                "source_file": rec.source_file,
            }
        )

    return {
        "apex": parsed.apex,
        "expected_nameservers": sorted(expected),
        "found_nameservers": sorted(present),
        "missing_nameservers": missing,
        "unexpected_nameservers": unexpected,
        "serial_counts": {str(k): v for k, v in sorted(counts.items())},
        "majority_serial": maj,
        "nameserver_serials": ns_results,
        "input": {
            "delegation_filename": delegation_filename,
            "soa_glob": soa_glob,
            "input_dir": str(input_dir),
        },
    }


def to_pretty_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True)
