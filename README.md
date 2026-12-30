# nssoa-chronosnitch

*Detect authoritative DNS NS/SOA serial drift from `dig` text dumps.*

When a zone is propagated inconsistently, some operators only notice after users complain or secondary checks time out. Chronosnitch makes drift visible by comparing SOA serials across the nameservers listed in delegation.

## What it does

Given a directory containing:

- `delegation.ns.txt` — output of `dig <apex> NS`
- `soa-<nameserver>.txt` — output of `dig <apex> SOA @<nameserver>`

…it:

- Parses the expected nameservers from the delegation dump
- Extracts each SOA serial from each nameserver dump
- Picks a deterministic majority serial (or marks it ambiguous on ties)
- Flags any nameserver that is **ahead** or **lagging** relative to the majority

## Install

```bash
pip install -e .
```

## CLI

### Analyze a directory

```bash
chronosnitch analyze ./dumps --apex example.com --exit-on-drift
```

Options:

- `--delegation-filename` (default: `delegation.ns.txt`)
- `--soa-glob` (default: `soa-*.txt`)
- `--json` emits JSON only
- `--exit-on-drift` exits with code `1` when any nameserver is ahead/lagging the chosen majority serial

## Example input directory

- `delegation.ns.txt`
- `soa-ns1.example.com.txt`
- `soa-ns2.example.com.txt`
- `soa-ns3.example.com.txt`

## Exit codes

- `0` success (or drift not found / ambiguous majority)
- `1` drift found (only with `--exit-on-drift`)