#!/usr/bin/env python3
"""The MITRE ATT&CK techniques the rules may name, from the STIX data of MITRE.

  python scripts/attack2feed.py                  # fetch enterprise-attack.json, write data/attack.json
  python scripts/attack2feed.py --file FILE      # the same from a STIX bundle on disk

data/attack.json is only the list of technique ids with their name and tactics (a rule says `"attack": ["T1110"]`, `feed.py check`
refuses an id that is not in the list). Nothing of the descriptions or the other objects of ATT&CK is copied.

MITRE ATT&CK(R) is (c) The MITRE Corporation, reproduced with permission under https://attack.mitre.org/resources/terms-of-use/
(see NOTICE). Revoked and deprecated techniques are left out.
"""
import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "attack.json"
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def techniques(bundle):
    """-> {"T1110": {"name": "Brute Force", "tactics": ["credential-access"]}, ...} of a STIX bundle."""
    found = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ids = [r.get("external_id") for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if not ids or not ids[0]:
            continue
        found[ids[0]] = {
            "name": str(obj.get("name", "")).strip()[:100],
            "tactics": sorted(p["phase_name"] for p in obj.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"),
        }
    return dict(sorted(found.items()))


def version(bundle):
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection" and obj.get("x_mitre_version"):
            return str(obj["x_mitre_version"])
    return ""


def fetch(url):
    last = None
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "heimguard-detection-policy"})
            with urllib.request.urlopen(request, timeout=180) as response:
                return json.load(response)
        except Exception as e:  # noqa: BLE001 - a network problem is retried, then reported
            last = e
            time.sleep(5 * (attempt + 1))
    raise SystemExit(f"cannot fetch {url}: {last}")


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", help="a STIX bundle on disk instead of the download")
    args = ap.parse_args(argv)
    bundle = json.load(open(args.file, encoding="utf-8")) if args.file else fetch(URL)
    found = techniques(bundle)
    if len(found) < 100:
        raise SystemExit(f"only {len(found)} techniques: not what the STIX data of ATT&CK looks like, nothing written")
    text = json.dumps({"version": version(bundle), "techniques": found}, indent=1, ensure_ascii=False) + "\n"
    if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
        OUT.write_text(text, encoding="utf-8")
        print(f"{len(found)} techniques, ATT&CK {version(bundle)}")
    else:
        print("data/attack.json is up to date")


if __name__ == "__main__":
    main(sys.argv[1:])
