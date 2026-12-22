"""Export reviewed package intervals and distribution tracker evidence for the Repairs view."""
import argparse
import json
from pathlib import Path

import cve2feed

DATA = Path(__file__).resolve().parents[1] / "data"
RELEASES = {
    "debian": {"bullseye": "Debian:11", "bookworm": "Debian:12", "trixie": "Debian:13", "forky": "Debian:14"},
    "ubuntu": {"focal": "Ubuntu:20.04", "jammy": "Ubuntu:22.04", "noble": "Ubuntu:24.04",
               "questing": "Ubuntu:25.10", "resolute": "Ubuntu:26.04"},
}


def catalog(cves, distro, overrides):
    rows = []
    for cid, record in cves.items():
        for product, intervals in record["products"].items():
            for start, end, through in cve2feed.apply_override(overrides, cid, product, cve2feed.norm_ranges(intervals)):
                rows.append(dict(Ecosystem="Windows", Package=product, Cve=cid, Severity=record["severity"],
                                 Start=start, Fixed=end, Through=through))
    for os, releases in RELEASES.items():
        for cid, record in distro.get(os, {}).items():
            for package, series in record["packages"].items():
                for release, (status, target) in series.items():
                    if release in releases and status in ("released", "needed", "pending"):
                        rows.append(dict(Ecosystem=releases[release], Package=package, Cve=cid,
                                         Severity=record["severity"], Fixed=target if status == "released" else None))
    return dict(Exploited=sorted(cid for cid, record in cves.items() if record.get("kev")), Rules=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output
    result = catalog(json.loads((DATA / "cves.json").read_text())["cves"],
                     json.loads((DATA / "distro.json").read_text()), cve2feed.load_overrides())
    temp = output.with_name(output.name + ".tmp")
    temp.write_text(json.dumps(result, separators=(",", ":")), encoding="utf-8")
    temp.replace(output)
    print(f"{len(result['Rules'])} intervals, {len(result['Exploited'])} KEV IDs")
