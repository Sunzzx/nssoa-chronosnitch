from __future__ import annotations

import json
import tempfile
from pathlib import Path
import unittest

from nssoa_chronosnitch.analyze import analyze_dir
from nssoa_chronosnitch.parsers import parse_soa_serial, parse_ns_hosts


class TestParsers(unittest.TestCase):
    def test_parse_soa_serial(self):
        dig_soa = """
example.com.      3600    IN      SOA     ns1.example.com. hostmaster.example.com. 2026123001 3600 1800 604800 300
"""
        self.assertEqual(parse_soa_serial(dig_soa), 2026123001)

    def test_parse_ns_hosts(self):
        dig_ns = """
example.com.      3600    IN      NS      ns1.example.com.
example.com.      3600    IN      NS      ns2.example.com.
"""
        hosts = parse_ns_hosts(dig_ns)
        self.assertEqual(hosts, {"ns1.example.com", "ns2.example.com"})


class TestAnalyzeDir(unittest.TestCase):
    def test_analyze_majority_and_drift(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            (d / "delegation.ns.txt").write_text(
                """
example.com.      3600    IN      NS      ns1.example.com.
example.com.      3600    IN      NS      ns2.example.com.
example.com.      3600    IN      NS      ns3.example.com.
""".lstrip(),
                encoding="utf-8",
            )

            (d / "soa-ns1.example.com.txt").write_text(
                """example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 2026123001 1 1 1 1\n""",
                encoding="utf-8",
            )
            (d / "soa-ns2.example.com.txt").write_text(
                """example.com. 3600 IN SOA ns2.example.com. hostmaster.example.com. 2026123001 1 1 1 1\n""",
                encoding="utf-8",
            )
            (d / "soa-ns3.example.com.txt").write_text(
                """example.com. 3600 IN SOA ns3.example.com. hostmaster.example.com. 2026122999 1 1 1 1\n""",
                encoding="utf-8",
            )

            report = analyze_dir(d, apex="example.com")

            self.assertEqual(report["majority_serial"], 2026123001)
            self.assertIn("ns3.example.com", report["expected_nameservers"])

            row3 = next(r for r in report["nameserver_serials"] if r["nameserver"] == "ns3.example.com")
            self.assertEqual(row3["status"], "lag")
            self.assertEqual(row3["delta_from_majority"], -2)

            # Ensure no missing/unexpected
            self.assertEqual(report["missing_nameservers"], [])
            self.assertEqual(report["unexpected_nameservers"], [])

    def test_analyze_tie_majority_serial_none(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "delegation.ns.txt").write_text(
                """
example.org.      3600    IN      NS      ns-a.example.org.
example.org.      3600    IN      NS      ns-b.example.org.
""".lstrip(),
                encoding="utf-8",
            )
            (d / "soa-ns-a.example.org.txt").write_text(
                """example.org. 3600 IN SOA ns-a.example.org. hostmaster.example.org. 111 1 1 1 1\n""",
                encoding="utf-8",
            )
            (d / "soa-ns-b.example.org.txt").write_text(
                """example.org. 3600 IN SOA ns-b.example.org. hostmaster.example.org. 222 1 1 1 1\n""",
                encoding="utf-8",
            )
            report = analyze_dir(d, apex="example.org")
            self.assertIsNone(report["majority_serial"])
            row_a = next(r for r in report["nameserver_serials"] if r["nameserver"] == "ns-a.example.org")
            self.assertEqual(row_a["status"], "unknown_majority")


if __name__ == "__main__":
    unittest.main()
