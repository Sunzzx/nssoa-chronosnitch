from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional, Set


_SOA_RE = re.compile(
    r"\bSOA\b\s+(?P<mname>\S+)\s+(?P<rname>\S+)\s+(?P<serial>\d+)\b",
    re.IGNORECASE,
)

_NS_RE = re.compile(r"\bIN\b\s+NS\s+(?P<ns>\S+)", re.IGNORECASE)


def _strip_trailing_dot(host: str) -> str:
    return host[:-1] if host.endswith(".") else host


def parse_soa_serial(dig_text: str) -> int:
    """Extract the SOA serial from a dig SOA response text dump."""
    m = _SOA_RE.search(dig_text)
    if not m:
        raise ValueError("Could not find SOA record serial in provided dig text")
    return int(m.group("serial"))


def parse_ns_hosts(dig_text: str) -> Set[str]:
    """Extract NS hostnames from a dig NS response text dump."""
    hosts = {_strip_trailing_dot(m.group("ns")) for m in _NS_RE.finditer(dig_text)}
    if not hosts:
        raise ValueError("Could not find any NS hosts in provided dig text")
    return hosts


def parse_optional_apex_from_dig(dig_text: str) -> Optional[str]:
    """Best-effort: infer the zone apex from the first line containing 'IN NS'."""
    # Example line: "example.com. 3600 IN NS ns1.example.com." -> capture apex before whitespace.
    m = re.search(r"^(?P<apex>\S+)\s+\d+\s+IN\s+NS\s+\S+", dig_text, re.IGNORECASE | re.MULTILINE)
    if not m:
        return None
    return _strip_trailing_dot(m.group("apex"))


@dataclass(frozen=True)
class ParsedDelegation:
    apex: str
    ns_hosts: Set[str]


def parse_delegation_ns(dig_text: str, *, apex_hint: Optional[str] = None) -> ParsedDelegation:
    ns_hosts = parse_ns_hosts(dig_text)
    apex = apex_hint or parse_optional_apex_from_dig(dig_text)
    if not apex:
        raise ValueError("Apex could not be inferred; pass --apex or provide a filename-derived hint")
    return ParsedDelegation(apex=apex, ns_hosts=ns_hosts)


def parse_nameserver_from_filename(filename: str) -> Optional[str]:
    """Infer a nameserver hostname from a file name like soa-ns1.example.com.txt."""
    # Accept patterns:
    #   soa-ns1.example.com.txt
    #   soa_ns1.example.com.txt
    #   ns1.example.com.txt
    base = filename
    for suffix in (".txt", ".dig", ".out", ".log"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    base = base.lower()
    prefixes = ["soa-", "soa_", "soa.", "soa"]
    for p in prefixes:
        if base.startswith(p):
            base = base[len(p) :]
            break
    base = base.strip("-_")
    if not base:
        return None
    # Very light validation.
    if "." not in base and base not in {"localhost"}:
        return None
    return base


def iter_nonempty_texts(texts: Iterable[str]) -> Iterable[str]:
    for t in texts:
        if t and t.strip():
            yield t
