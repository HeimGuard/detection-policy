import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from wizguard import catalog


class Export(unittest.TestCase):
    def test_tracker_and_kev(self):
        cves = {"CVE-2025-1234": {"kev": True, "severity": "high", "products": {"vendor:name": [[None, "1.2", None]]}}}
        distro = {"debian": {"CVE-2025-1234": {"severity": "high", "packages": {"foo": {
            "bookworm": ["released", "1.2-1+deb12u1"], "trixie": ["needed", ""]}}}}}
        result = catalog(cves, distro, {})
        self.assertEqual(["CVE-2025-1234"], result["Exploited"])
        self.assertEqual({"Windows": "1.2", "Debian:12": "1.2-1+deb12u1", "Debian:13": None},
                         {r["Ecosystem"]: r["Fixed"] for r in result["Rules"]})
