import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import cves  # noqa: E402

OPENSSL = {"id": "CVE-2025-9230", "ranges": [["1.1.1", "3.5.4", None]], "debian": {"openssl": {"bookworm": ["released", "3.0.17-1~deb12u3"]}}}
ITEM = {"Name": "openssl", "Version": "1.1.1w-0+deb11u8", "Source": "dpkg", "Origin": "Debian"}


class EndedDebianReleaseTest(unittest.TestCase):
    def found(self, item=ITEM, rel="bullseye", os_id="osmc"):
        return cves.affecting([OPENSSL], item, rel, os_id)

    def test_no_line_of_an_ended_release_is_no_answer(self):
        self.assertEqual("not_triaged", self.found()["CVE-2025-9230"]["status"])
        offered = dict(ITEM, Candidate="1.1.1w-0+deb11u9")
        self.assertEqual("update_available", self.found(offered)["CVE-2025-9230"]["status"])

    def test_no_line_of_a_followed_release_means_not_affected(self):
        self.assertEqual({}, self.found(rel="trixie", os_id="debian"))


if __name__ == "__main__":
    unittest.main()
