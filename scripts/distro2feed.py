#!/usr/bin/env python3
"""Turn what the security trackers of Ubuntu and Debian say into `software` rules of the feed.

  python scripts/distro2feed.py                 # fetch both trackers, update data/distro.json, regenerate
  python scripts/distro2feed.py --no-debian     # only Ubuntu
  python scripts/distro2feed.py --import-debian FILE   # the Debian tracker data (JSON) from a file
  python scripts/distro2feed.py --offline       # regenerate rules / fixtures from data/distro.json only

cve2feed.py starts from the NVD, which has no product for a third of the new CVEs yet and none at all for the kernel, while the
trackers know every CVE of every source package of their distribution. These rules start from them: for the critical and high
CVEs that a supported release has not fixed (and the ones it fixed lately) every source package gets the CVEs with their status
per release. Same format as the rules of cve2feed.py (`select` and `cves`, no ranges, no `when`), judged by the server one CVE
at a time: installed < fixed, a changelog that names the CVE is a fix, the tracker of the device's distribution decides.

The source packages are spread over 32 rules by a hash of their name (org.distro-ubuntu-07), so a rule keeps its key when a
package comes or goes and its findings keep their acknowledgements; the kernels have a rule per release (org.distro-ubuntu-kernel-noble). The rules are a pure function of data/distro.json.
"""
import argparse
import gzip
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import feed  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / "data" / "distro.json"
UBUNTU_LIST = "https://ubuntu.com/security/cves.json"
UBUNTU_CVE = "https://ubuntu.com/security/cves/{}.json"
DEBIAN_API = "https://security-tracker.debian.org/tracker/data/json"
UBUNTU_RELEASES = ["focal", "jammy", "noble", "questing", "resolute"]
DEBIAN_RELEASES = ["bullseye", "bookworm", "trixie", "forky"]
BUCKETS = 32
RELEASED_DAYS = 365  # what a release fixed this long ago is still reported for a package below the fix
BYTES = {"ubuntu": 2_000_000, "debian": 1_000_000}  # of the rules of a distribution as written (compact): the server takes 8 MB of the whole feed
MAX_RULE = 900_000  # of one rule: the server takes 1 MB of one file
MAX_CVES = 3000  # of one rule: feed.py takes 3000
SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "low", "untriaged": "medium",
            "not yet assigned": "medium", "unimportant": "low"}
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
BY_RANK = {v: k for k, v in RANK.items()}


def band(score):
    """The severity band of a CVSS score (9.0 critical, 7.0 high, 4.0 medium, below low), None for no score."""
    if not isinstance(score, (int, float)) or isinstance(score, bool) or not 0 < score <= 10:
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def worse(*levels):
    """The most severe of the severities (None is no word)."""
    known = [level for level in levels if level in RANK]
    return max(known, key=RANK.get) if known else "medium"


def enrich(cves, nvd):
    """The CVEs of a tracker with what the NVD (data/cves.json, cve2feed.py) says of the same CVE: its CVSS band counts when it is
    more severe than the word of the tracker (the priority of a distribution is its own opinion, Debian says "medium" to a CVE
    the NVD scores 9.8), and a CVE of the CISA list of the exploited ones is at least high. The CVSS score is kept (Ubuntu gives it
    itself) and "kev" is set when it is on the list. A pure function of the two states, so a regeneration gives the same files."""
    out = {}
    for cid, e in cves.items():
        known = (nvd or {}).get(cid) or {}
        entry = dict(e)
        score = entry.get("cvss") if band(entry.get("cvss")) else known.get("cvss")
        level = worse(entry["severity"], band(score), known.get("severity") if known.get("severity") in RANK else None, "high" if known.get("kev") else None)
        entry["severity"] = level
        if band(score):
            entry["cvss"] = round(float(score), 1)
        else:
            entry.pop("cvss", None)
        if known.get("kev"):
            entry["kev"] = True
        if GUEST_AGENT.search(str(known.get("desc") or "")):
            entry["guest_agent"] = True
        if known.get("os"):
            entry["os"] = known["os"]
        elif known.get("desc"):
            import cve2feed
            if cve2feed.windows_only(known["desc"]):
                entry["os"] = ["windows"]
        out[cid] = entry
    return out
# The kernels a CVE lists by the hundred (linux-aws-5.4, linux-azure-fde, ...): the generic and the usual flavours.
KERNEL = re.compile(r"^linux(?:-(?:aws|azure|gcp|oracle|raspi|lowlatency|kvm|hwe|oem|nvidia|ibm|gke|riscv)(?:-[\d.]+)?)?$")


# CVEs of one CPU family: the tracker says nothing of the architecture, the description names the cores ("Arm Neoverse-N1 ... may allow
# writes to resources owned by a higher exception level"). The server judges such a CVE only on a device of that architecture.
ARM_CORES = re.compile(r"\b(?:Cortex-[AXR]\d|Neoverse[ -]|C1-(?:Ultra|Premium|Pro|Nano))", re.I)


def arch_of(description):
    """['arm64'] for a CVE of Arm cores, None for the rest (it is not a word that it affects every architecture)."""
    return ["arm64"] if ARM_CORES.search(str(description or "")) else None


# Packages built from the source of QEMU that hold none of it: a meta package (documentation only) and the apt hooks of Ubuntu.
# A device with them and no QEMU was reported the holes of the emulator.
QEMU_SOURCES = {"qemu", "qemu-hwe"}
QEMU_NO_PROGRAM = "ubuntu-virt|ubuntu-helper-virt(-hwe)?"
# The guest agent (qemu-ga) is a program of its own that runs inside a virtual machine, it emulates no device: the CVEs of the
# emulator are not holes of it. A rule with a CVE the NVD says is about the agent keeps it.
GUEST_AGENT = re.compile(r"\bguest[ -]agent\b|\bqemu-ga\b", re.I)


class FetchError(Exception):
    pass


def fetch(url, attempts=4, timeout=180):
    """A JSON document, gzip accepted (a page of the Ubuntu list is 4 MB without it); retries with a growing wait."""
    reason = ""
    for attempt in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "detection-policy-distro2feed", "Accept-Encoding": "gzip"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                return json.loads(gzip.decompress(raw) if r.headers.get("Content-Encoding") == "gzip" else raw)
        except urllib.error.HTTPError as e:
            reason = f"HTTP {e.code}"
            if e.code not in (429, 500, 502, 503, 504):
                break
        except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError) as e:
            reason = str(e)
        time.sleep(min(60, 5 * 2 ** attempt))
    raise FetchError(f"{url.split('?')[0]}: {reason}")


# ---------------------------------------------------------------------------------------------------------------
# Ubuntu


def ubuntu_record(rec, releases=UBUNTU_RELEASES):
    """{'severity', 'published', 'packages': {source: {release: [status, fixed version]}}} of a CVE of the list, None when
    no supported release has anything to report (open: needed / pending, or fixed: released)."""
    packages = {}
    for package in rec.get("packages", []):
        name = package["name"]
        if name.startswith("linux") and not KERNEL.match(name):
            continue
        lines = {}
        for s in package.get("statuses", []):
            if s.get("release_codename") not in releases:
                continue
            status = s.get("status")
            if status in ("needed", "pending"):
                lines[s["release_codename"]] = [status, ""]
            elif status == "released" and s.get("description"):
                lines[s["release_codename"]] = ["released", str(s["description"]).strip()]
        if lines:
            packages[name] = dict(sorted(lines.items()))
    if not packages:
        return None
    score = rec.get("cvss3")
    entry = {"severity": worse(SEVERITY.get(str(rec.get("priority", "")).lower(), "medium"), band(score)),
             "published": str(rec.get("published", ""))[:10], "packages": dict(sorted(packages.items()))}
    if band(score):
        entry["cvss"] = round(float(score), 1)
    if arch_of(rec.get("description")):
        entry["arch"] = arch_of(rec.get("description"))
    return entry


def merge(state, cid, entry):
    """Take an entry of a CVE; what two releases said of the same package is put together."""
    old = state.setdefault(cid, {"severity": entry["severity"], "published": entry["published"], "packages": {}})
    if entry.get("arch"):
        old["arch"] = entry["arch"]
    if entry.get("cvss") and entry["cvss"] > old.get("cvss", 0):
        old["cvss"] = entry["cvss"]
    old["severity"] = worse(old["severity"], entry["severity"])
    for name, lines in entry["packages"].items():
        old["packages"].setdefault(name, {}).update(lines)
        old["packages"][name] = dict(sorted(old["packages"][name].items()))
    old["packages"] = dict(sorted(old["packages"].items()))


def crawl_ubuntu(releases=UBUNTU_RELEASES, max_pages=None, today=None, minutes=60):
    """(CVEs, complete) of the Ubuntu tracker (critical and high): open in a release, and released lately (the list is newest first).

    The list is slow and often answers 504: a page that fails ends the list of its release and kind, not the whole crawl, and
    complete is False - the caller then keeps the old data beside what arrived (see update_ubuntu).

    The crawl has `minutes` at most: on a day the tracker is slow it took longer than the job may run (150 minutes), the job was
    cancelled and nothing was published. The newest releases go first, so what is cut off is the oldest ones."""
    cutoff = ((today or datetime.now(timezone.utc)) - timedelta(days=RELEASED_DAYS)).strftime("%Y-%m-%d")
    cves, complete = {}, True
    deadline = time.monotonic() + minutes * 60
    for release in reversed(releases):
        for statuses, recent_only in ((("needed", "pending"), False), (("released",), True)):
            offset, pages = 0, 0
            while True:
                if time.monotonic() >= deadline:
                    print(f"::warning::Ubuntu tracker: {release} {'/'.join(statuses)} from {offset}: out of time", file=sys.stderr)
                    complete = False
                    break
                url = (f"{UBUNTU_LIST}?limit=20&offset={offset}&version={release}&priority=critical&priority=high&"
                       + "&".join(f"status={s}" for s in statuses))
                try:
                    page = fetch(url, attempts=3, timeout=90)
                except FetchError as e:
                    print(f"::warning::Ubuntu tracker: {release} {'/'.join(statuses)} from {offset}: {e}", file=sys.stderr)
                    complete = False
                    break
                recs = page.get("cves", [])
                for rec in recs:
                    if recent_only and str(rec.get("published", ""))[:10] < cutoff:
                        continue
                    entry = ubuntu_record(rec, releases)
                    if entry:
                        merge(cves, rec["id"], entry)
                offset += 20
                pages += 1
                older = recs and all(str(r.get("published", ""))[:10] < cutoff for r in recs)
                if not recs or offset >= page.get("total_results", 0) or (recent_only and older) or (max_pages and pages >= max_pages):
                    break
    return cves, complete


def is_open(entry):
    """Whether a release has not fixed a package of the CVE yet."""
    return any(line[0] != "released" for lines in entry["packages"].values() for line in lines.values())


def refresh_open(state, minutes=45, workers=6):
    """Ask the tracker about every CVE that was open, one at a time (that answers in a second when the list does not): a fix
    released since is what turns "no fix available" into "update available". The ones asked the longest ago first ("checked",
    else never), the most urgent of them first (prioritise()), until the time is up: the tracker is too slow for all of them in
    one run, so the next run goes on where this one ended. The record replaces the entry; a CVE with nothing left to report goes. Returns (asked, changed)."""
    ids = sorted((cid for cid in prioritise(state) if is_open(state[cid])), key=lambda cid: state[cid].get("checked", ""))
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    deadline = time.monotonic() + minutes * 60

    def one(cid):
        if time.monotonic() > deadline:
            return cid, None
        try:
            return cid, fetch(UBUNTU_CVE.format(cid), attempts=2, timeout=60)
        except FetchError:
            return cid, None

    asked, changed = 0, 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for cid, rec in pool.map(one, ids):
            if rec is None or rec.get("id") != cid:
                continue
            asked += 1
            entry = ubuntu_record(rec)
            old = state[cid]
            if entry is None:
                del state[cid]
                changed += 1
                continue
            if old.get("cvss") and not entry.get("cvss"):
                entry["cvss"] = old["cvss"]
            entry["severity"] = worse(entry["severity"], old["severity"])
            changed += entry != {k: v for k, v in old.items() if k != "checked"}
            state[cid] = {**entry, "checked": today}
    return asked, changed


def update_ubuntu(state, max_pages=None, minutes=45):
    """The new data of Ubuntu from the old one: what the lists say when all of them answered, else the old data with what did
    arrive on top and the open CVEs asked one by one. An error when nothing at all arrived."""
    crawled, complete = crawl_ubuntu(max_pages=max_pages)
    if complete:
        return crawled
    merged = json.loads(json.dumps(state))
    for cid, entry in crawled.items():
        merge(merged, cid, entry)
    asked, changed = refresh_open(merged, minutes)
    print(f"Ubuntu tracker: the lists are incomplete, {len(crawled)} CVE(s) from them, {asked} open CVE(s) asked one by one, {changed} changed")
    if not crawled and not asked:
        print("::error::Ubuntu tracker: nothing arrived, the data stays as it was (fixes released since are reported as not available)", file=sys.stderr)
    return merged


# ---------------------------------------------------------------------------------------------------------------
# Debian


def debian_record(releases_info, releases=DEBIAN_RELEASES, year=None):
    """({release: [status, fixed version]}, severity) of a CVE of one source package in the Debian tracker: open (not unimportant /
    end-of-life) with urgency medium or more, and fixed of this year or last, None when there is nothing to report."""
    lines, severity = {}, "low"
    for release, info in releases_info.items():
        if release not in releases:
            continue
        status, fixed, urgency = info.get("status"), str(info.get("fixed_version") or ""), str(info.get("urgency") or "").lower()
        level = SEVERITY.get(urgency.split("*")[0].strip(), "medium")
        if urgency.startswith(("unimportant", "end-of-life")) or RANK[level] < RANK["medium"]:
            continue
        if status == "open":
            lines[release] = ["needed", ""]
        elif status == "resolved" and fixed not in ("", "0"):
            lines[release] = ["released", fixed]
        else:
            continue
        if RANK[level] > RANK[severity]:
            severity = level
    return (dict(sorted(lines.items())), severity) if lines else None


def ingest_debian(data, today=None):
    """{CVE: {'severity', 'published', 'packages'}} of the Debian tracker JSON ({source: {CVE: {'releases': {...}}}})."""
    year = (today or datetime.now(timezone.utc)).year
    cves = {}
    for source, records in data.items():
        if source.startswith("linux") and not KERNEL.match(source):
            continue
        for cid, record in records.items():
            if not cid.startswith("CVE-"):
                continue
            found = debian_record(record.get("releases", {}))
            if not found:
                continue
            lines, severity = found
            # What is fixed is reported for this year's CVEs and last year's, what is open for all.
            if all(line[0] == "released" for line in lines.values()) and int(cid.split("-")[1]) < year - 1:
                continue
            entry = cves.setdefault(cid, {"severity": severity, "published": "", "packages": {}})
            if RANK[severity] > RANK[entry["severity"]]:
                entry["severity"] = severity
            entry["packages"][source] = lines
    for entry in cves.values():
        entry["packages"] = dict(sorted(entry["packages"].items()))
    return cves


# ---------------------------------------------------------------------------------------------------------------
# The rules


def bucket(source):
    """The rule a source package is in: the kernels together (one CVE has the same lines for all of them, see group), the rest by a hash."""
    return "kernel" if source.startswith("linux") else f"{int(hashlib.sha1(source.encode()).hexdigest()[:8], 16) % BUCKETS:02d}"


def prioritise(cves):
    """The CVE ids in the order they are given room: open ones first, the more severe, the newer."""
    def order(item):
        cid, e = item
        return (not is_open(e), -RANK[e["severity"]], -int(e.get("published", "").replace("-", "") or 0), cid)
    return [cid for cid, _ in sorted(cves.items(), key=order)]


def actionable(source, severity, lines):
    """The lines worth a finding. The kernel has hundreds of high CVEs that a release has not fixed (the tracker lists every one of
    kernel.org's): they would be a finding of 600 CVEs nobody can act on, so an open kernel CVE counts when it is critical, a fixed one
    (the kernel is below the fix: update and reboot) when it is high or critical."""
    if source.startswith("linux") and severity != "critical":
        return {release: line for release, line in lines.items() if line[0] == "released"}
    return lines


def group(packages):
    """{source package: lines} with the sources that have the same lines as one key ("linux,linux-aws,linux-gcp")."""
    same = {}
    for source, lines in sorted(packages.items()):
        same.setdefault(json.dumps(lines, sort_keys=True), []).append(source)
    return {",".join(sources): packages[sources[0]] for sources in same.values()}


def signed(sources):
    """The names the signed kernel packages are built from: linux-signed, linux-signed-amd64, linux-signed-aws."""
    out = set()
    for s in sources:
        if s == "linux":
            out |= {"linux-signed", "linux-signed-amd64", "linux-signed-arm64"}
        elif s.startswith("linux-"):
            out.add("linux-signed-" + s[len("linux-"):])
    return out


def covered():
    """{(tracker, CVE, source package)} the rules of cve2feed.py (from the NVD) already judge with the word of a tracker: a CVE is
    one entry for a package, so the rules of the trackers leave these out."""
    pairs = set()
    for path in (ROOT / "rules" / "any").glob("org.cve-*.json"):
        for cve in json.loads(path.read_text()).get("cves", []):
            for tracker in ("ubuntu", "debian"):
                pairs |= {(tracker, cve["id"], source.lower()) for names in cve.get(tracker, {}) for source in names.split(",")}
    return pairs


def build(distro, cves, taken=frozenset()):
    """({key: rule}, {key: fixture}) of the CVEs of one distribution ('ubuntu' or 'debian'); `taken`: see covered().

    The rules take as many CVEs as fit in BYTES[distro] as written, in the order of prioritise()."""
    cves = {cid: {**e, "packages": {s: l for s, l in ((s, actionable(s, e["severity"], l)) for s, l in e["packages"].items())
                                    if l and (distro, cid, s.lower()) not in taken}} for cid, e in cves.items()}
    ids = [cid for cid in prioritise(cves) if cves[cid]["packages"]]

    def fits(rules):
        sizes = [len(json.dumps(r, separators=(",", ":"))) for r in rules.values()]
        return sum(sizes) <= BYTES[distro] and max(sizes, default=0) <= MAX_RULE

    best = _build(distro, cves, ids)
    if fits(best[0]):
        return best
    low, high, best = 0, len(ids), ({}, {})
    while low < high:  # the most CVEs that fit
        mid = (low + high + 1) // 2
        built = _build(distro, cves, ids[:mid])
        if fits(built[0]):
            low, best = mid, built
        else:
            high = mid - 1
    return best


def _build(distro, cves, ids):
    buckets = {}
    for cid in ids:  # the order of prioritise(): a rule that is full leaves out the least urgent CVEs
        e = cves[cid]
        for source, lines in e["packages"].items():
            # A kernel CVE has a line per release and flavour: one rule per release keeps the files small (a device is of one release,
            # so only the rule of its release finds anything).
            parts = {f"kernel-{release}": {release: line} for release, line in lines.items()} if bucket(source) == "kernel" else {bucket(source): lines}
            for n, part in parts.items():
                b = buckets.setdefault(n, {"sources": set(), "cves": {}, "guest_agent": False})
                if cid not in b["cves"] and len(b["cves"]) >= MAX_CVES:
                    continue
                b["sources"].add(source)
                b["guest_agent"] |= source in QEMU_SOURCES and bool(e.get("guest_agent"))
                b["cves"].setdefault(cid, {"id": cid, "severity": e["severity"], "ranges": [],
                                           **({"cvss": e["cvss"]} if e.get("cvss") else {}), **({"kev": True} if e.get("kev") else {}),
                                           **({"arch": e["arch"]} if e.get("arch") else {}),
                                           **({"os": e["os"]} if e.get("os") else {}), distro: {}})[distro][source] = part
    rules, fixtures = {}, {}
    label = distro.capitalize()
    for n, b in sorted(buckets.items()):
        key = f"org.distro-{distro}-{n}"
        names = sorted(b["sources"] | signed(b["sources"]))
        select = {"all": [
            {"field": "Source", "op": "eq", "value": "dpkg"},
            {"any": [{"field": "SourcePackage", "op": "in", "value": names},
                     {"all": [{"field": "SourcePackage", "op": "empty"}, {"field": "Name", "op": "in", "value": names}]}]},
        ]}
        if b["sources"] & QEMU_SOURCES:
            other = QEMU_NO_PROGRAM + ("" if b["guest_agent"] else "|qemu-guest-agent")
            select["all"].append({"not": {"field": "Name", "op": "matches", "value": f"^({other})$"}})
        cve_list = [{**c, distro: group(c[distro])} for _, c in sorted(b["cves"].items())]  # by id, as the files always were
        rule = {
            "key": key,
            "name": f"{label} kernel: known vulnerabilities" if n.startswith("kernel") else f"{label} packages: known vulnerabilities",
            "description": f"What the {label} security tracker says of the source packages of this rule: the critical and high CVEs that a supported "
                           f"release has not fixed, and the ones it fixed lately. Judged one CVE at a time (installed < fixed), the changelog of the package "
                           f"counts as a fix; {len(cve_list)} CVEs of {len(b['sources'])} source packages.",
            "severity": max((c["severity"] for c in cve_list), key=RANK.get),
            "platform": "linux",
            "source": "software",
            "select": select,
            "cves": cve_list,
            "remediation": "Update the package: sudo apt update && sudo apt full-upgrade" + (" (then sudo apt autoremove --purge removes the old kernels)." if n.startswith("kernel") else "."),
            "urls": [f"https://nvd.nist.gov/vuln/detail/{cve_list[0]['id']}"],
        }
        if feed.rule_errors(rule, False):
            raise SystemExit(f"{key}: {'; '.join(feed.rule_errors(rule, False))}")
        rules[key] = rule
        fixtures[key] = fixture(rule, distro)
    return rules, fixtures


def fixture(rule, distro):
    """A fixture proven against the rule itself: a package that a release has an open CVE of (else one that is below a fix)
    must be found, and a package of another rule, a snap of the same name and a package whose changelog names the CVEs must not."""
    import cves as evaluator
    candidates = [(names.split(",")[0], release, line) for cve in rule["cves"] for names, lines in cve[distro].items() for release, line in lines.items()]
    source, release, _ = sorted(candidates, key=lambda c: c[2][0] == "released")[0]
    origin = distro.capitalize()
    item = {"Name": source, "Version": "0.0.1", "Source": "dpkg", "Origin": origin}
    named = [c["id"] for c in rule["cves"] if any(source in names.split(",") for names in c[distro])]
    negative = [{"Name": "not-a-package-of-this-rule", "Version": "1.0", "Source": "dpkg", "Origin": origin},
                {**item, "Source": "snap"},
                {**item, "FixedCves": "," + ",".join(named) + ","}]
    affects = lambda i: feed.test(rule["select"], i) and bool(evaluator.affecting(rule["cves"], i, release, distro))
    # A fixture is kept only when the rule really does what it says.
    assert affects(item) and not any(affects(n) for n in negative), rule["key"]
    return {"key": rule["key"], "context": {"release": release, "os": distro}, "positive": [item], "negative": negative}


def write(rules, fixtures):
    """Replace the generated files by these; True when something changed."""
    changed = False
    rule_dir, fixture_dir = ROOT / "rules" / "linux", ROOT / "tests" / "fixtures"
    wanted = {rule_dir / f"{k}.json": json.dumps(r, separators=(",", ":")) + "\n" for k, r in rules.items()}
    wanted |= {fixture_dir / f"{k.removeprefix('org.')}.json": json.dumps(f, indent=1) + "\n" for k, f in fixtures.items()}
    for old in list(rule_dir.glob("org.distro-*.json")) + list(fixture_dir.glob("distro-*.json")):
        if old not in wanted:
            old.unlink()
            changed = True
    for path, text in wanted.items():
        if not path.exists() or path.read_text() != text:
            path.write_text(text)
            changed = True
    return changed


def load_nvd():
    """The CVEs the NVD was asked about (data/cves.json): {CVE id: {severity, cvss, kev, ...}}."""
    path = ROOT / "data" / "cves.json"
    return json.loads(path.read_text()).get("cves", {}) if path.exists() else {}


def load_state():
    return json.loads(STATE.read_text()) if STATE.exists() else {"ubuntu": {}, "debian": {}}


def save_state(state):
    STATE.parent.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, indent=None, sort_keys=True, separators=(",", ":")) + "\n")


def generate(state):
    rules, fixtures = {}, {}
    taken = covered()
    nvd = load_nvd()
    for distro in ("ubuntu", "debian"):
        if state.get(distro):
            r, f = build(distro, enrich(state[distro], nvd), taken)
            rules |= r
            fixtures |= f
    return rules, fixtures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true", help="only regenerate from data/distro.json")
    ap.add_argument("--no-ubuntu", action="store_true")
    ap.add_argument("--no-debian", action="store_true")
    ap.add_argument("--import-debian", help="take the Debian tracker data of this JSON file instead of downloading it")
    ap.add_argument("--max-pages", type=int, help="at most N pages of the Ubuntu list per release and kind (to try it out)")
    args = ap.parse_args()

    state = load_state()
    if not args.offline:
        if not args.no_ubuntu:
            state["ubuntu"] = update_ubuntu(state.get("ubuntu", {}), max_pages=args.max_pages)
            print(f"{len(state['ubuntu'])} CVE(s) of the Ubuntu tracker")
        if not args.no_debian:
            try:
                data = json.loads(Path(args.import_debian).read_text()) if args.import_debian else fetch(DEBIAN_API, timeout=600)
                state["debian"] = ingest_debian(data)
                print(f"{len(state['debian'])} CVE(s) of the Debian tracker")
            except (FetchError, OSError, ValueError) as e:
                print(f"::warning::Debian tracker: {e}; the data stays as it was", file=sys.stderr)
        save_state(state)
    rules, fixtures = generate(state)
    changed = write(rules, fixtures)
    if changed and not args.offline:
        manifest = ROOT / "manifest.json"
        if manifest.exists():
            import cve2feed
            m = json.loads(manifest.read_text())
            manifest.write_text(json.dumps({"version": cve2feed.bump(m["version"]), "files": m["files"]}, indent=2) + "\n")
    print(f"{sum(len(state.get(d, {})) for d in ('ubuntu', 'debian'))} CVE(s) -> {len(rules)} rule(s)")


if __name__ == "__main__":
    main()
