#!/usr/bin/env python3
"""Turn CVEs from the NVD into `software` rules of the feed.

  python scripts/cve2feed.py [--days 4] [--limit 500]    # nightly: fetch what the NVD changed, update, regenerate
  python scripts/cve2feed.py --cve CVE-2026-1 CVE-2026-2   # take these CVEs too
  python scripts/cve2feed.py --offline                     # regenerate rules / fixtures from data/cves.json only

data/cves.json is the state: for every CVE what the NVD said (products with version ranges, severity, ...)
and what the Ubuntu security tracker says about its packages (fixed versions per release). The rules and
fixtures under rules/any/org.cve-*.json and tests/fixtures/cve-*.json are a pure function of it, so a CVE the
NVD corrects is corrected in its rule, and CI checks that nobody edited a generated file (`--offline`).
Write a rule by hand under another key (`org.<source>-<what>`), not `org.cve-`.

CVEs of one product with the same version ranges and the same Ubuntu fixes become one rule (320 Chrome CVEs
fixed in one release are one finding, not 320). Only CVEs with a product and a version range in their CPE
configuration (versionEndExcluding / versionEndIncluding) produce a rule. Set NVD_API_KEY for a higher rate limit.
"""
import argparse
import hashlib
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import feed  # noqa: E402  (the same rule checks and matching as CI)

ROOT = Path(__file__).resolve().parent.parent
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UBUNTU_API = "https://ubuntu.com/security/cves/{}.json"
DEBIAN_API = "https://security-tracker.debian.org/tracker/data/json"
STATE = ROOT / "data" / "cves.json"
# Corrections of the NVD ranges by hand (data/overrides.json), see apply_override.
OVERRIDES = ROOT / "data" / "overrides.json"
# What a product is called on a device when that is not its CPE name (data/aliases.json), see load_aliases.
ALIASES = ROOT / "data" / "aliases.json"
TARGET_SW = {"*", "-", "windows", "linux", "debian", "ubuntu"}
SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
# Products whose name alone says nothing ("tools" is VMware Tools, and also initramfs-tools): no rule can find them.
GENERIC = {"tools", "tool", "core", "server", "client", "agent", "manager", "service", "services", "contracts",
           "platform", "engine", "framework", "library", "libs", "utils", "utilities", "common", "base", "data",
           "system", "console", "portal", "gateway", "network", "desktop", "web", "app", "application", "plugin",
           "plugins", "extension", "sdk", "api", "cli", "gui", "linux", "windows", "kernel", "mobile", "cloud"}
# Version of how a source package of the tracker is taken as the product (2: grub2 / grub2 is one, php8.5 / php).
UBUNTU_RELATION = 3
# Ubuntu releases, oldest first: when a rule is too big the fixes of the oldest are dropped first.
RELEASES = ["trusty", "xenial", "bionic", "focal", "jammy", "noble", "oracular", "plucky", "questing", "resolute"]
# Debian releases, oldest first (sid is no release: it has no fixed version a package could be compared with).
DEBIAN_RELEASES = ["buster", "bullseye", "bookworm", "trixie", "forky"]
MAX_FIXED_CVES = 30  # a group of more CVEs is not hidden by a changelog (the conditions would not fit)


class NvdError(Exception):
    """The NVD did not answer after all retries."""


RETRY_STATUS = {403, 429, 500, 502, 503, 504}  # NVD answers 403 / 429 when the rate limit is hit
ATTEMPTS = 8
WINDOW_DAYS = 30  # the NVD refuses a date range over 120 days; short windows keep every page small


def request(url, headers, missing=None, attempts=ATTEMPTS, timeout=60):
    """GET a JSON document; waits and retries (exponential backoff with jitter, Retry-After honoured).

    A 404 gives `missing` when that is not None."""
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404 and missing is not None:
                return missing
            if e.code not in RETRY_STATUS:
                raise NvdError(f"{url.split('?')[0]} answered {e.code}") from e
            reason, retry_after = f"HTTP {e.code}", e.headers.get("Retry-After", "")
        except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError) as e:
            reason, retry_after = str(e), ""
        if attempt == attempts - 1:
            raise NvdError(f"{url.split('?')[0]} unavailable after {attempts} attempts ({reason})")
        wait = float(retry_after) if retry_after.isdigit() else min(120, 6 * 2 ** attempt)
        wait = min(wait, 300) * random.uniform(0.75, 1.25)
        print(f"{url.split('?')[0]}: {reason}; attempt {attempt + 1}/{attempts}, waiting {wait:.0f}s", file=sys.stderr)
        time.sleep(wait)


def nvd_headers():
    headers = {"User-Agent": "detection-policy-cve2feed"}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    return headers


def nvd_pause():
    return 0.7 if os.environ.get("NVD_API_KEY") else 6.5  # the limit is 5 requests per 30 s (50 with a key)


def fetch(days, extra):
    """Yield CVEs matching the NVD query `extra` changed in the last `days` days, newest window first, page by page.

    Raises NvdError when the NVD stops answering; what was yielded before is still good.
    """
    headers, pause = nvd_headers(), nvd_pause()
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    end = datetime.now(timezone.utc)
    oldest = end - timedelta(days=min(days, 120))
    while end > oldest:
        begin = max(oldest, end - timedelta(days=WINDOW_DAYS))
        start = 0
        while True:
            query = urllib.parse.urlencode({"lastModStartDate": begin.strftime(fmt), "lastModEndDate": end.strftime(fmt),
                                            "resultsPerPage": 200, "startIndex": start}) + extra
            page = request(f"{API}?{query}", headers)
            yield from page.get("vulnerabilities", [])
            start += page.get("resultsPerPage", 0)
            time.sleep(pause)
            if not page.get("resultsPerPage") or start >= page.get("totalResults", 0):
                break
        end = begin


WATCHLIST = ROOT / "data" / "watchlist.json"


def load_watchlist():
    """The products (vendor:product of a CPE) whose whole history is wanted, not only what the NVD changed lately."""
    if not WATCHLIST.exists():
        return []
    return [p for p in json.loads(WATCHLIST.read_text()).get("products", []) if re.match(r"^[a-z0-9_.+~-]+:[a-z0-9_.+~-]+$", str(p))]


def fetch_product(product):
    """Yield every CVE of one product (vendor:product), whatever its age: the nightly window only sees what changed in the last
    days, so a product that is in no recent CVE (nginx, Apache httpd, OpenSSL) would have no rule at all."""
    headers, pause = nvd_headers(), nvd_pause()
    start = 0
    while True:
        query = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:a:{product}", "noRejected": "", "resultsPerPage": 200, "startIndex": start})
        page = request(f"{API}?{query}", headers)
        yield from page.get("vulnerabilities", [])
        start += page.get("resultsPerPage", 0)
        time.sleep(pause)
        if not page.get("resultsPerPage") or start >= page.get("totalResults", 0):
            break


def backfill(state, products, limit, fetcher=None):
    """The history of up to `limit` products of the watchlist that were not taken yet (state["watched"]); returns the number of CVEs
    that are new or changed. A product is marked only when all its pages came, so a failure is tried again the next night."""
    fetcher = fetcher or fetch_product
    watched = state.setdefault("watched", [])
    changed = 0
    for product in [p for p in products if p not in watched][:limit]:
        changed += ingest(state, fetcher(product))
        watched.append(product)
    state["watched"] = sorted(set(watched))
    return changed


def fetch_ids(ids):
    """Yield the NVD records of these CVE ids."""
    headers, pause = nvd_headers(), nvd_pause()
    for cid in ids:
        page = request(f"{API}?cveId={urllib.parse.quote(cid)}", headers)
        yield from page.get("vulnerabilities", [])
        time.sleep(pause)


# ---------------------------------------------------------------------------------------------------------------
# What the NVD says


def products(cve):
    """{(vendor, product): [(start_incl, end_excl, end_incl), ...]} of the vulnerable application ranges."""
    found = {}
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m["criteria"].split(":")
                if not m.get("vulnerable") or len(parts) < 12 or parts[2] != "a" or parts[10] not in TARGET_SW:
                    continue
                rng = (m.get("versionStartIncluding"), m.get("versionEndExcluding"), m.get("versionEndIncluding"))
                if rng[1] or rng[2]:
                    found.setdefault((parts[3], parts[4]), []).append(rng)
    return found


def severity(cve):
    for kind in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for m in cve.get("metrics", {}).get(kind, []):
            s = str(m.get("cvssData", {}).get("baseSeverity") or m.get("baseSeverity", "")).upper()
            if s in SEVERITY:
                return SEVERITY[s]
    return "high"  # on the KEV list: exploited in the wild


def cvss_score(cve):
    """The base score of the metric `severity()` takes (the newest version first), None when the NVD gives none."""
    for kind in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for m in cve.get("metrics", {}).get(kind, []):
            score = m.get("cvssData", {}).get("baseScore")
            if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 < score <= 10:
                return round(float(score), 1)
    return None


# The words by which the NVD says a bug is of the Windows build only ("On Windows, PHP's filesystem APIs ...", "This bug only affects
# Firefox on Windows. ..."): the versions are the same on every system, so without this a Linux package was reported for it.
WINDOWS_ONLY = re.compile(r"^On (?:Microsoft )?Windows(?: systems| \d+)?,"
                          r"|\b[Tt]his (?:bug|issue|attack|vulnerability) only affects (?:(?:Firefox|Thunderbird|Firefox and Thunderbird) (?:on|for) )?"
                          r"Windows(?: operating systems)?\."
                          r"|\bon Windows applications that indirectly depend on the CreateProcess function\b")


def windows_only(description):
    """True when the description says the bug is in the Windows build only."""
    return bool(WINDOWS_ONLY.search(str(description or "")))


def state_entry(cve):
    """What the state keeps of an NVD record, None when it gives no product with a version range."""
    found = products(cve)
    if not found:
        return None
    desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), cve["id"])
    return {
        "severity": severity(cve),
        **({"cvss": cvss_score(cve)} if cvss_score(cve) is not None else {}),
        "kev": bool(cve.get("cisaExploitAdd")),
        "desc": desc[:400],
        # Read from the whole description: the sentence is often after what the state keeps of it.
        **({"os": ["windows"]} if windows_only(desc) else {}),
        "refs": [r["url"] for r in cve.get("references", [])
                 if re.match(r"^https?://[^/\s]+\S*$", r.get("url", "")) and len(r["url"]) <= 500][:4],
        "products": {f"{v}:{p}": [list(r) for r in sorted(set(rs), key=lambda r: tuple(x or "" for x in r))]
                     for (v, p), rs in sorted(found.items())},
        "modified": cve.get("lastModified", ""),
    }


# What may follow the numbers of a bound: letters (1.1.1w, 1.0.2zk, 9.8p1) or a pre-release (2.0-rc1, 1.0b2), the words feed.version_tuple reads.
BOUND = re.compile(r"\d+(\.\d+)*([a-z]{1,2}\d*|[-_.~]?(%s)[-_.]?\d*)?" % "|".join(feed.PRE_WORDS), re.I)


def norm_bound(version):
    """A bound the server reads right: numbers and dots, and what feed.version_tuple knows after them ("1.1.1w", "9.8p1", "2.0-rc1").
    "7.1.2-31" is written 7.1.2.31, the way Debian numbers it. None when there is no bound, False when it cannot be written
    that way (b7653, r81, a date, 2023.q3.1)."""
    if version is None:
        return None
    version = re.sub(r"(?<=\d)-(?=\d)", ".", str(version).strip().lstrip("vV"))
    return version if BOUND.fullmatch(version) and feed.version_tuple(version) is not None else False


def norm_ranges(ranges):
    """The ranges of the state as (start, end_excl, end_incl) with representable bounds, sorted, at most 8."""
    out = set()
    for start, end_excl, end_incl in ranges:
        rng = (norm_bound(start), norm_bound(end_excl), norm_bound(end_incl))
        if False in rng or not (rng[1] or rng[2]):
            continue
        out.add(rng)
    return sorted(out, key=lambda r: tuple(x or "" for x in r))[:8]


def load_overrides():
    """data/overrides.json: {"CVE-2025-1": {"lxd": {"fixed_in": ["5.0.5"], "not_affected": [["4.0.0", "4.0.12"]]}}}.

    The NVD gives one range for what a vendor fixed per release series (lxd: 4.0.0 up to 5.21.4, while 5.0.5 and later 5.0.x
    are fixed): "fixed_in" says the versions at which a series got its fix (what is at or after one, up to the next minor
    series, is not vulnerable), "not_affected" ranges [start, end excluding] that are not vulnerable whatever the NVD says."""
    return json.loads(OVERRIDES.read_text()) if OVERRIDES.exists() else {}


def load_aliases():
    """data/aliases.json: {"nodejs:node.js": {"names": [regex], "exact": true, "dpkg": [regex], "exclude": [regex], "examples": [{Name, Source}]}}, without its "_" comment."""
    data = json.loads(ALIASES.read_text()) if ALIASES.exists() else {}
    return {k: v for k, v in data.items() if not k.startswith("_") and isinstance(v, dict)}


def _tuple(version):
    return feed.version_tuple(version)


def subtract(ranges, low, high):
    """The ranges without [low, high): versions at or after low and below high. Ranges are (start, end_excl, end_incl)."""
    out = []
    for start, end_excl, end_incl in ranges:
        end = end_excl or end_incl
        lo_t, end_t = (_tuple(start) if start else None), _tuple(end)
        cmp = feed.version_compare
        # no overlap
        if cmp(end_t, _tuple(low)) < 0 or (end_excl and cmp(end_t, _tuple(low)) == 0) or (lo_t is not None and cmp(lo_t, _tuple(high)) >= 0):
            out.append((start, end_excl, end_incl))
            continue
        if lo_t is None or cmp(lo_t, _tuple(low)) < 0:  # what is below low stays
            out.append((start, low, None))
        if cmp(end_t, _tuple(high)) > 0 or (end_incl and cmp(end_t, _tuple(high)) == 0):  # what is at or after high stays
            out.append((high, end_excl, end_incl))
    return out


def bump_minor(version):
    """5.0.5 -> 5.1: the end of the series a fixed version belongs to."""
    parts = (_tuple(version) or ((0,), None))[0] or (0,)
    return f"{parts[0]}.{(parts[1] if len(parts) > 1 else 0) + 1}"


def apply_override(overrides, cid, product, ranges):
    """The ranges after the corrections of data/overrides.json for this CVE and product."""
    rule = (overrides.get(cid) or {}).get(product)
    if not rule:
        return ranges
    for version in rule.get("fixed_in", []):
        ranges = subtract(ranges, version, bump_minor(version))
    for low, high in rule.get("not_affected", []):
        ranges = subtract(ranges, low, high)
    return sorted(set(ranges), key=lambda r: tuple(x or "" for x in r))


def generic(product):
    words = [w for w in re.split(r"[\s_-]+", product.lower()) if w]
    return not words or all(w in GENERIC or len(w) < 3 for w in words)


# ---------------------------------------------------------------------------------------------------------------
# What Ubuntu says


def related(product, source):
    """Whether an Ubuntu source package is the product (php8.5 / php, glib2.0 / glib, expat / libexpat, grub2 / grub2), or one of
    the "sources" data/aliases.json names for it (apache2 is http_server, python-django is django)."""
    if source in alias_of(product).get("sources", []):
        return True
    flat = lambda text: re.sub(r"[^a-z0-9]", "", text.lower())
    prod = flat(product)
    names = {flat(source), flat(re.sub(r"[0-9.]+$", "", source))} - {""}  # with and without its version (php8.5, php)
    return any(len(name) >= 3 and (name == prod or "lib" + name == prod or name == "lib" + prod) for name in names)


# What may follow the name of a source package in the name of one of its binary packages: a number (libexpat1, libsoup-3.0-0,
# php8.5), t64 and the usual words (-dev, -common, -data, -doc, -man ...). NOT any word: `file` is no source of libfile-fcntllock-perl
# (a Perl module of its own) and `git` is none of git-butler (another program), which is what "anything after the dash" found.
SOURCE_SUFFIXES = (r"[0-9][a-z0-9.+_~]*|t64|cli|common|bin|core|server|client|dev|data|doc|docs|man|tiny|runtime|minimal|utils|tools|base|"
                   r"libs?|dbg|headers|extra|modules|image|plugins?|gui|nox|x11|embed|fpm|cgi|apache2|openssl|gnutls|nss|mysql|pgsql|sqlite|gtk3?|qt[56]")


def source_regex(source):
    """The binary packages of a source package by their names: php8.5 -> php8.5, php8.5-cli, libphp8.5-embed; glib2.0 ->
    libglib2.0-0t64; libsoup3 -> libsoup-3.0-0; expat -> libexpat1, libexpat1-dev. Only a guess (gir1.2-glib-2.0 is
    glib2.0 on one release and gobject-introspection on another), for agents that do not send SourcePackage."""
    core = ""
    for token in re.findall(r"[a-z]+|\d+(?:\.\d+)*|[^a-z\d]+", source.lower()):
        if token[0].isdigit():
            core += ("[-_.]?" if core and core[-1] != "?" and core[-1:].isalpha() else "") + re.escape(token)
        elif token[0].isalpha():
            core += token
        else:
            core += "[-_.]?"
    return r"^(?:lib)?" + core + r"[0-9.]*(?:t64)?(?:[-_.+](?:" + SOURCE_SUFFIXES + r"))*$"


def ubuntu_lookup(cid, found):
    """{source package: {release: [status, fixed version]}} of the sources that are one of the products of the
    CVE, {} when Ubuntu does not know it, None when it did not answer."""
    try:
        # The tracker is slow for some CVEs: a few quick attempts, the next night asks again.
        page = request(UBUNTU_API.format(cid), {"User-Agent": "detection-policy-cve2feed"}, missing={}, attempts=2, timeout=25)
    except NvdError as e:
        print(f"Ubuntu tracker: {e}", file=sys.stderr)
        return None
    out = {}
    for package in page.get("packages", []):
        if not any(related(p.split(":", 1)[1], package["name"]) for p in found):
            continue
        rel = {s["release_codename"]: [s["status"], s.get("description", "") if s["status"] == "released" else ""]
               for s in package.get("statuses", []) if s["status"] != "DNE"}
        if rel:
            out[package["name"]] = rel
    return out


def dpkg_info(product, ubuntu):
    """What Ubuntu changes in a rule for a dpkg package of the product: the source packages (as name patterns), the
    fixed versions per release and the sources the CVE does not touch."""
    info = {"names": [], "fixes": [], "unaffected": []}
    for source, rel in sorted((ubuntu or {}).get("sources", {}).items()):
        if not related(product, source):
            continue
        pattern = source_regex(source)
        # "upstream" is the project, not a release, and a release that ended ("ignored") says nothing any more: the
        # releases that are left decide whether the CVE touches the package.
        releases = [status for release, (status, _) in rel.items() if release != "upstream" and status != "ignored"]
        if releases and all(status == "not-affected" for status in releases):
            info["unaffected"].append([source, pattern])
            continue
        info["names"].append([source, pattern])
        for release, (status, version) in sorted(rel.items()):
            if status == "released" and version:
                info["fixes"].append([source, pattern, version, release])
    return info


def debian_line(info):
    """What the Debian Security Tracker says of a source package in one release, in the words of the Ubuntu one
    ([status, fixed version]): resolved with a version is released, with 0 not affected, open is needed (urgency
    unimportant: not affected, end-of-life: ignored), undetermined needs triage. None when it says nothing useful."""
    status, fixed, urgency = info.get("status"), str(info.get("fixed_version") or ""), str(info.get("urgency") or "")
    if status == "resolved":
        return ["not-affected", ""] if fixed in ("0", "") else ["released", fixed]
    if status == "open":
        return ["not-affected", ""] if urgency.startswith("unimportant") else ["ignored", ""] if urgency.startswith("end-of-life") else ["needed", ""]
    if status == "undetermined":
        return ["needs-triage", ""]
    return None


def debian_sources(product, records):
    """{source package: {release: [status, fixed version]}} of the sources of the Debian tracker that are the product;
    records: [(source package, {release: info})] of one CVE."""
    out = {}
    for source, releases in records:
        if not related(product, source):
            continue
        lines = {release: line for release, info in releases.items() if release in DEBIAN_RELEASES
                 for line in [debian_line(info)] if line}
        if lines:
            out[source] = dict(sorted(lines.items()))
    return out


def refresh_debian(state, data):
    """Put what the Debian Security Tracker says into the CVEs of the state (data: its JSON, {source: {CVE: record}}).
    Returns how many CVEs changed. The whole file is read every run, so there is no date: a CVE changes when its answer does."""
    index = {}
    for source, cves in data.items():
        for cid, record in cves.items():
            if cid in state["cves"]:
                index.setdefault(cid, []).append((source, record.get("releases", {})))
    changed = 0
    for cid, entry in state["cves"].items():
        found = {}
        for pkey in entry["products"]:
            found.update(debian_sources(pkey.split(":", 1)[1], index.get(cid, [])))
        new = {"sources": dict(sorted(found.items()))} if found else None
        if new != entry.get("debian"):
            changed += 1
            if new is None:
                entry.pop("debian", None)
            else:
                entry["debian"] = new
    return changed


# ---------------------------------------------------------------------------------------------------------------
# The rules


def name_pattern(product):
    """The package / program name as a whole word: 'ray' matches 'ray' and 'python3-ray', not 'libbluray'."""
    parts = [re.escape(x) for x in re.split(r"[\s_-]+", product) if x]
    return r"(^|[^a-z0-9])" + "[ _-]".join(parts) + r"($|[^a-z])"


# What a Debian / Ubuntu binary package of a product is called (google-chrome-stable, python3-ray), as opposed to a
# library that only mentions it (php-enum, node-chrome-trace-event, libaccounts-glib0).
DPKG_SUFFIXES = "cli|common|bin|core|server|client|fpm|cgi|dev|stable|beta|unstable|esr|browser|utils|tools|data|doc"


def dpkg_name_pattern(product):
    """The name pattern of the product as a dpkg package when Ubuntu does not tell: google- or python3- before it,
    an optional version (php8.5) and only the known suffixes after it."""
    parts = [re.escape(x) for x in re.split(r"[\s_-]+", product) if x]
    return r"^(google-|python3?-)?" + "[ _-]".join(parts) + r"[0-9.]*(-(" + DPKG_SUFFIXES + r"))*$"


def alternatives(patterns):
    return patterns[0] if len(patterns) == 1 else "|".join(f"(?:{p})" for p in patterns)


def range_cond(rng):
    start, end_excl, end_incl = rng
    conds = []
    if start:
        conds.append({"field": "Version", "op": "version_gte", "value": start})
    conds.append({"field": "Version", "op": "version_lt" if end_excl else "version_lte", "value": end_excl or end_incl})
    return {"all": conds} if len(conds) > 1 else conds[0]


def fix_prefix(version):
    """'2:2.80.0-6ubuntu3.9' -> '2:2.80.0-': what a version of the same upstream release starts with."""
    head, dash, _ = version.rpartition("-")
    return head + "-" if dash else version


def by_source(sources, pattern):
    """A binary package is one of these source packages: by its SourcePackage (agents 1.24.0+, dpkg) when it has one,
    else (an older agent, or a package that is its own source) by its name."""
    return {"any": [{"field": "SourcePackage", "op": "in", "value": sources},
                    {"all": [{"field": "SourcePackage", "op": "empty"}, {"field": "Name", "op": "matches", "value": pattern}]}]}


def alias_of(product):
    """The alias entry of a product by its name (the vendor does not matter: the same name is the same program for a device)."""
    entry = {}
    for key, value in load_aliases().items():
        if key.split(":", 1)[1] == product:
            for field in ("names", "dpkg", "exclude", "examples", "sources"):
                entry.setdefault(field, []).extend(value.get(field, []))
            if value.get("exact"):
                entry["exact"] = True
    return entry


def other_program(pkey):
    """Whether an "only_vendor" alias says another vendor owns the product name: the NVD's akka:http_server is not apache2, but the
    rules are per product name, so its versions (before 10.5.3) would be judged against every Apache HTTP Server."""
    vendor, product = pkey.split(":", 1)
    owners = [key.split(":", 1)[0] for key, value in load_aliases().items() if key.split(":", 1)[1] == product and value.get("only_vendor")]
    return bool(owners) and vendor not in owners


def build_when(product, ranges, info, cids, fixes, select=False):
    """The condition of a rule. With `select` only which packages the rule is about (the name, the source package, not rpm,
    a dpkg package that is the product itself): a server that knows "cves" decides the versions CVE by CVE, see cve_list."""
    ranged = [range_cond(r) for r in ranges]
    sources = [source for source, _ in info["names"]]
    alias = alias_of(product)
    # An alias that is `exact` says the CPE name is not the program ("docker" is the engine, and "Docker Desktop" has its own versions and
    # its own CVEs: judged by the ranges of the engine its 4.x was in "1.11 - 18.03.1"): only the names it lists are the product.
    own = [] if alias.get("exact") else [name_pattern(product)]
    loose = alternatives(own + [p for _, p in info["names"]] + alias.get("names", []))
    dpkg_names = alternatives([p for _, p in info["names"]] + alias.get("dpkg", [])) if info["names"] else alternatives([dpkg_name_pattern(product)] + alias.get("dpkg", []))
    conds = [
        # What a package is the product by its source package when it says (libssl3t64 is openssl, gir1.2-glib-2.0 is
        # gobject-introspection or glib2.0, by the release), else by its name.
        {"any": [{"field": "SourcePackage", "op": "in", "value": sources},
                 {"all": [{"field": "SourcePackage", "op": "empty"}, {"field": "Name", "op": "matches", "value": loose}]}]}
        if sources else {"field": "Name", "op": "matches", "value": loose},
        *([] if select else [ranged[0] if len(ranged) == 1 else {"any": ranged}]),
        # rpm packages are not read for backported fixes yet, so they stay out of the CVE rules.
        {"field": "Source", "op": "not_in", "value": ["rpm"]},
        # A dpkg package is the product itself, not a library named after it.
        {"any": [{"field": "Source", "op": "ne", "value": "dpkg"}] + (
            [{"field": "SourcePackage", "op": "in", "value": sources},
             {"all": [{"field": "SourcePackage", "op": "empty"}, {"field": "Name", "op": "matches", "value": dpkg_names}]}]
            if sources else [{"field": "Name", "op": "matches", "value": dpkg_names}])},
    ]
    # A helper built from the source package of the product is not the product (xxd is built from vim: a device that has
    # removed the editor and kept xxd has no vim, and the CVEs of the editor are not holes of the hexdump tool).
    if alias.get("exclude"):
        conds.append({"not": {"all": [{"field": "Source", "op": "eq", "value": "dpkg"},
                                      {"field": "Name", "op": "matches", "value": alternatives(alias["exclude"])}]}})
    if select:
        return {"all": conds}
    # Debian / Ubuntu backport fixes without changing the upstream version: a changelog that names the CVE (the agent
    # sends the ids as ",CVE-1,CVE-2,") says the package is fixed.
    if len(cids) <= MAX_FIXED_CVES:
        named = [{"field": "FixedCves", "op": "contains", "value": f",{c},"} for c in cids]
        conds.append({"not": named[0] if len(named) == 1 else {"all": named}})
    # What the Ubuntu tracker says: a package at or after the version that fixed it is fine, and so is one of a
    # source package the CVE does not touch. A Debian revision (+deb12u1) is not comparable with an Ubuntu one.
    # (The conditions are nested at most 6 deep, so the choice of the source package is spelled out per fix.)
    fixed = []
    for source, pattern, version, _ in fixes:
        after = [{"field": "Version", "op": "starts_with", "value": fix_prefix(version)}, {"field": "Version", "op": "dpkg_gte", "value": version}]
        fixed.append({"all": [{"field": "SourcePackage", "op": "eq", "value": source}] + after})
        fixed.append({"all": [{"field": "SourcePackage", "op": "empty"}, {"field": "Name", "op": "matches", "value": pattern}] + after})
    if fixed:
        conds.append({"not": {"all": [{"field": "Source", "op": "eq", "value": "dpkg"},
                                      {"field": "Version", "op": "not_matches", "value": r"[+~]deb\d"},
                                      fixed[0] if len(fixed) == 1 else {"any": fixed}]}})
    if info["unaffected"]:
        conds.append({"not": {"all": [{"field": "Source", "op": "eq", "value": "dpkg"},
                                      by_source([s for s, _ in info["unaffected"]], alternatives([p for _, p in info["unaffected"]]))]}})
    return {"all": conds}


def cve_list(product, cves):
    """The CVEs of a rule for a server that evaluates them one by one (SecurityCves on the server): each with its severity,
    the versions of the project the NVD says are vulnerable (installed < the end of a range, never equal) and what the
    Ubuntu tracker ("ubuntu") and the Debian Security Tracker ("debian") say of the source packages of the product per
    release ([status, fixed version]): the word of the tracker of the device's distribution counts for its packages, the
    ranges for the rest (and for a package the tracker does not know)."""
    out = []
    for cid, entry, ranges in cves:
        item = {"id": cid, "severity": entry["severity"], "ranges": [list(r) for r in ranges]}
        if entry.get("cvss"):
            item["cvss"] = entry["cvss"]
        if entry.get("kev"):
            item["kev"] = True
        if entry.get("os") or windows_only(entry.get("desc")):
            item["os"] = ["windows"]
        tracker = {}
        for source, rel in sorted(((entry.get("ubuntu") or {}).get("sources") or {}).items()):
            if related(product, source):
                lines = {release: [status, version if status == "released" else ""] for release, (status, version) in sorted(rel.items()) if release != "upstream"}
                if lines:
                    tracker[source] = lines
        if tracker:
            item["ubuntu"] = tracker
        debian = {source: lines for source, lines in sorted(((entry.get("debian") or {}).get("sources") or {}).items())
                  if related(product, source)}
        if debian:
            item["debian"] = debian
        out.append(item)
    return out


def union_ranges(range_lists):
    """The ranges all the lists cover: of the ranges that start at the same version only the one that ends last stays."""
    best = {}
    for ranges in range_lists:
        for start, end_excl, end_incl in ranges:
            end = end_excl or end_incl
            key = (feed.version_tuple(end), bool(end_incl))
            if start not in best or key > best[start][0]:
                best[start] = (key, (start, end_excl, end_incl))
    return sorted((r for _, r in best.values()), key=lambda r: tuple(x or "" for x in r))[:8]


def merge_ranges(range_lists):
    """The same versions as all the lists together, with ranges that overlap or touch written as one."""
    def start_key(rng):
        return (rng[0] is not None, feed.version_tuple(rng[0]) if rng[0] else ())

    def end_key(rng):
        return (feed.version_tuple(rng[1] or rng[2]), bool(rng[2]))

    merged = []
    for rng in sorted((tuple(r) for ranges in range_lists for r in ranges), key=start_key):
        last = merged[-1] if merged else None
        if last and (rng[0] is None or feed.version_tuple(rng[0]) <= end_key(last)[0]):
            if end_key(rng) > end_key(last):
                merged[-1] = (last[0], rng[1], rng[2])
        else:
            merged.append(rng)
    return merged


def fixed_text(ranges):
    """'fixed in 6.9.13.57 / 7.1.2.32' of the ends of the ranges of one CVE."""
    ends = [f"fixed in {e}" if e else f"up to {i}" for _, e, i in ranges]
    return " / ".join(ends[:1] + [x.removeprefix("fixed in ") for x in ends[1:]]) if all(x.startswith("fixed in ") for x in ends) else "; ".join(ends)


def range_text(ranges):
    texts = []
    for start, end_excl, end_incl in ranges:
        end = f"before {end_excl}" if end_excl else f"up to {end_incl}"
        texts.append(f"from {start} {end}" if start else end)
    return "; ".join(texts)


def fit(head, items, tail, limit=1000):
    """head + as many items as fit (+ 'and n more') + tail within `limit` characters."""
    shown = []
    for item in items:
        more = len(items) - len(shown) - 1
        text = head + ", ".join(shown + [item]) + (f" and {more} more" if more else "") + tail
        if len(text) > limit:
            break
        shown.append(item)
    more = len(items) - len(shown)
    return head + ", ".join(shown) + (f" and {more} more" if more else "") + tail


def build_rule(product, ranges, info, cves, fixes):
    """cves: [(cid, entry, its ranges)] of one group, `ranges` the ones all of them cover. Returns the rule."""
    cves = sorted(cves, key=lambda c: (-RANK[c[1]["severity"]], not c[1]["kev"], c[0]))
    cids = [c for c, _, _ in cves]
    top_cid, top, _ = cves[0]
    name = re.sub(r"[_\s]+", " ", product).strip()
    sig = json.dumps([product, info], sort_keys=True)
    key = re.sub(r"[^a-z0-9.-]+", "-", f"org.cve-{product}".lower()).strip("-")[:48].rstrip("-.")
    key += "-" + hashlib.sha1(sig.encode()).hexdigest()[:8]
    kev = [c for c, e, _ in cves if e["kev"]]
    # CVEs fixed in different versions are one finding (a package below the newest fix has at least one of them):
    # each is told with the version that fixed it, so a package between two fixes can see what applies.
    uniform = len({tuple(r) for _, _, r in cves}) == 1
    texts = [c if uniform else f"{c} ({fixed_text(r)})" for c, _, r in cves]
    if len(cves) == 1:
        title = f"{name} affected by {top_cid}"
        description = f"{top_cid}{' (CISA Known Exploited Vulnerabilities)' if top['kev'] else ''}: {top['desc']}"[:1000]
        message = f"{{Name}} {{Version}} is affected by {top_cid}"
    else:
        # Not the number: a server that judges the CVEs one by one reports the ones that apply to a package, fewer than the rule has.
        title = f"{name} has known vulnerabilities"
        exploited = f" Known exploited: {', '.join(kev[:10])}{' ...' if len(kev) > 10 else ''}." if kev else ""
        description = fit(f"{len(cves)} known vulnerabilities of {name} ({range_text(ranges)}), the most severe is "
                          f"{top_cid} ({top['severity']}).{exploited} CVEs: ", texts, "")
        message = fit("{Name} {Version} is affected by " + f"{len(cves)} CVEs: ", texts, "")
    links = [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cids[:3]]
    for _, e, _ in cves[:3]:
        links += e["refs"]
    urls = list(dict.fromkeys(links))[:10]
    return {
        "key": key,
        "name": title[:120],
        "description": description,
        "severity": max((e["severity"] for _, e, _ in cves), key=RANK.get),
        "platform": "any",
        "source": "software",
        # "when" is what a server that does not know "cves" evaluates (a package below the newest fix has at least one CVE);
        # one that does selects the packages with "select" and evaluates the CVEs one by one (installed < fixed, per CVE).
        "when": build_when(product, ranges, info, cids, fixes),
        "select": build_when(product, ranges, info, cids, fixes, select=True),
        "cves": cve_list(product, cves),
        "message": message[:1000],
        "remediation": "Update the software to a fixed version, see the vendor advisory.",
        "urls": urls,
    }


def before(version):
    """A version just under `version` (for the fixture)."""
    nums = [int(x) for x in re.findall(r"\d+", version)] or [1]
    for i in range(len(nums) - 1, -1, -1):
        if nums[i] > 0:
            nums[i] -= 1
            return ".".join(map(str, nums))
    return "0"


def make_fixture(rule, product, ranges, info, cids, fixes):
    """A fixture proven against the rule itself, or None when no version inside / outside the ranges is found."""
    name = re.sub(r"[_\s]+", " ", product).strip()
    inside, outside = [], ["99999.0"]
    for start, end_excl, end_incl in ranges:
        inside += [v for v in (start, before(end_excl) if end_excl else None, end_incl) if v]
        outside += [end_excl or f"{end_incl}.1", f"{end_excl or end_incl}.1"]

    def hit(item):
        return feed.test(rule["when"], item)

    # A product whose alias is `exact` is not called like its CPE ("office" of cybozu is not any office): prove it by what a device calls it.
    alias = alias_of(product)
    if alias.get("exact") and alias.get("examples") and not any(hit({"Name": name, "Version": v, "Source": "x"}) for v in inside):
        name = alias["examples"][0]["Name"]
    positive_version = next((v for v in inside if hit({"Name": name, "Version": v, "Source": "x"})), None)
    negative_version = next((v for v in outside if not hit({"Name": name, "Version": v, "Source": "x"})), None)
    if positive_version is None or negative_version is None:
        return None
    v = positive_version
    packages = [source for source, _ in info["names"]]
    dpkg_name = packages[0] if packages else name.replace(" ", "-")
    positive = [
        {"Name": name, "Version": v, "Source": "x"},
        {"Name": dpkg_name, "Version": v, "Source": "dpkg", "FixedCves": ",CVE-2000-0001,"},
    ]
    negative = [
        {"Name": name, "Version": negative_version, "Source": "x"},
        {"Name": "Unrelated tool", "Version": v, "Source": "x"},
        {"Name": f"lib{name.replace(' ', '')}x", "Version": v, "Source": "x"},
        {"Name": name, "Version": v, "Source": "rpm"},
    ]
    for example in alias_of(product).get("examples", []):
        # What the alias says a device calls the product: the rule must find it (one that does not is not shipped; a dpkg package may be left out).
        item = {"Name": example["Name"], "Version": v, "Source": example.get("Source", "x")}
        if hit(item):
            positive.append(item)
        elif item["Source"] != "dpkg":  # a package the tracker says is not affected is no finding, so a dpkg example may stay out
            return None
    if not packages:  # (what Ubuntu names as binary packages of the product is told apart by its own patterns)
        negative.append({"Name": f"{name.replace(' ', '-')}-enum", "Version": v, "Source": "dpkg"})
    if len(cids) <= MAX_FIXED_CVES:
        negative.append({"Name": dpkg_name, "Version": v, "Source": "dpkg", "FixedCves": "," + ",".join(cids) + ","})
    for source, _, version, _ in fixes[:1]:
        # Just before the fix is a finding, the fix itself and the later revisions are not; the source package
        # of a binary one with a name nobody could guess (SourcePackage, agents 1.24.0+) says the same.
        revision = fix_prefix(version) + "0"
        positive.append({"Name": source, "Version": revision, "Source": "dpkg"})
        positive.append({"Name": "libweird-binary0", "Version": revision, "Source": "dpkg", "SourcePackage": source})
        negative.append({"Name": source, "Version": version, "Source": "dpkg"})
        negative.append({"Name": source, "Version": version + ".1", "Source": "dpkg"})
        negative.append({"Name": "libweird-binary0", "Version": version, "Source": "dpkg", "SourcePackage": source})
        negative.append({"Name": source, "Version": revision, "Source": "dpkg", "SourcePackage": "some-other-source"})
    if info["unaffected"]:
        negative.append({"Name": info["unaffected"][0][0], "Version": v, "Source": "dpkg"})
    positive = [i for i in positive if hit(i)]
    for item in negative:
        if hit(item):
            return None  # the rule would report something it must not: leave it out rather than ship it
    return {"key": rule["key"], "positive": positive, "negative": negative}


def cve_clashes(definitions):
    """[(CVE id, key of the later rule)] of feed.cve_duplicates: the same CVE in two rules about the same package."""
    found = []
    for message in feed.cve_duplicates(definitions):
        m = re.match(r"^(CVE-[\d-]+) is in (\S+) and in (\S+), which", message)
        if m:
            found.append((m[1], m[3]))
    return found


def generate(state):
    """(rules, fixtures, skipped): everything the state says as {key: rule}, {key: fixture} and the reasons."""
    rows, skipped = [], []
    overrides = load_overrides()
    claimed = {}  # CVE -> the products and source packages a rule has it for: one CVE is one entry for a package
    for cid, entry in sorted(state["cves"].items()):
        for pkey, raw in entry["products"].items():
            product = pkey.split(":", 1)[1]
            if generic(product):
                skipped.append(f"{cid} {product}: the name is too generic to find")
                continue
            if other_program(pkey):
                skipped.append(f"{cid} {product}: {pkey} is another program with the same name")
                continue
            ranges = norm_ranges(raw)
            if not ranges:
                skipped.append(f"{cid} {product}: no version range that can be written")
                continue
            ranges = apply_override(overrides, cid, product, ranges)
            if not ranges:
                skipped.append(f"{cid} {product}: every vulnerable version is fixed (data/overrides.json)")
                continue
            info = dpkg_info(product, entry.get("ubuntu"))
            # The same CVE under two names of one product (the NVD lists a product by several CPE names) is one entry:
            # a package that is both would be reported twice.
            keys = {re.sub(r"[^a-z0-9]", "", product.lower())} | {source for source, _ in info["names"]}
            if claimed.get(cid, set()) & keys:
                skipped.append(f"{cid} {product}: already in the rule of {sorted(claimed[cid] & keys)[0]}")
                continue
            claimed.setdefault(cid, set()).update(keys)
            rows.append((cid, entry, product, ranges, info))
    # A CVE Ubuntu was not asked about (yet) has the source packages the others of its product have.
    sources = {}
    for _, entry, product, _, info in rows:
        if "ubuntu" in entry and info["names"]:
            sources.setdefault(product, info["names"])
    rows = [(c, e, p, r, i if "ubuntu" in e else {"names": sources.get(p, []), "fixes": [], "unaffected": []}) for c, e, p, r, i in rows]
    # A package below the newest fix has at least one CVE, and one Ubuntu has not fixed applies to it whatever the
    # others say: CVEs of a product and its source packages are one rule when one of them has no fix, else one per
    # set of fixes (the package is only fine when it has all of them).
    open_families = {(p, json.dumps(i["names"]), json.dumps(i["unaffected"])) for _, _, p, _, i in rows if not i["fixes"]}
    groups = {}
    for cid, entry, product, ranges, info in rows:
        family = (product, json.dumps(info["names"]), json.dumps(info["unaffected"]))
        if family in open_families:
            info = {"names": info["names"], "fixes": [], "unaffected": info["unaffected"]}
        groups.setdefault((product, json.dumps(info, sort_keys=True)), (product, info, {}))[2][cid] = (entry, ranges)
    rules, fixtures = {}, {}
    group_of = {}
    for _ in range(6):
        rules, fixtures, group_of = {}, {}, {}
        for gkey, (product, info, members) in groups.items():
            if not members:
                continue
            cves = [(cid, entry, ranges) for cid, (entry, ranges) in members.items()]
            ranges = union_ranges([r for _, _, r in cves])
            fixes = sorted(info["fixes"], key=lambda f: (RELEASES.index(f[3]) if f[3] in RELEASES else len(RELEASES), f[2]), reverse=True)
            shown = list(dict.fromkeys((f[1], f[2]) for f in fixes))
            fixes = [next(f for f in fixes if (f[1], f[2]) == s) for s in shown]
            # Too many conditions: drop the fixes of the oldest releases. A rule that still does not fit is not left out (its CVEs
            # would be in no rule at all): the same versions are written as fewer ranges and it is tried again.
            every_fix = fixes
            for ranges in (ranges, merge_ranges([r for _, _, r in cves])):
                fixes = every_fix
                while True:
                    rule = build_rule(product, ranges, info, cves, fixes)
                    if not feed.rule_errors(rule, False) or not fixes:
                        break
                    fixes = fixes[:-1]
                if not feed.rule_errors(rule, False):
                    break
            if feed.rule_errors(rule, False):
                skipped.append(f"{rule['key']}: {'; '.join(feed.rule_errors(rule, False))}")
                continue
            fixture = make_fixture(rule, product, ranges, info, [c for c, _, _ in cves], fixes)
            if fixture is None:
                skipped.append(f"{rule['key']}: no valid fixture could be built")
                continue
            rules[rule["key"]] = rule
            fixtures[rule["key"]] = fixture
            group_of[rule["key"]] = gkey
        # A CVE is one entry for a package: related products (libssh, libssh2, ssh; git, libgit2) that the NVD lists for the same CVE
        # can end in rules about the same source package, which feed.py check refuses. The later rule gives the CVE up.
        clashes = cve_clashes(list(rules.values()))
        if not clashes:
            break
        for cid, later in clashes:
            groups[group_of[later]][2].pop(cid, None)
            skipped.append(f"{cid} {later}: already in the rule of another product about the same package")
    return rules, fixtures, skipped


def write(rules, fixtures):
    """Replace the generated files by these; True when something changed."""
    changed = False
    rule_dir, fixture_dir = ROOT / "rules" / "any", ROOT / "tests" / "fixtures"
    # Compact: the server takes the whole feed up to a size limit, and the indentation was most of the size of these files.
    wanted = {rule_dir / f"{k}.json": json.dumps(r, separators=(",", ":")) + "\n" for k, r in rules.items()}
    wanted |= {fixture_dir / f"{k.removeprefix('org.')}.json": json.dumps(f, indent=2) + "\n" for k, f in fixtures.items()}
    for old in list(rule_dir.glob("org.cve-*.json")) + list(fixture_dir.glob("cve-*.json")):
        if old not in wanted:
            old.unlink()
            changed = True
    for path, text in wanted.items():
        if not path.exists() or path.read_text() != text:
            path.write_text(text)
            changed = True
    return changed


def bump(version):
    now = datetime.now(timezone.utc)
    prefix = f"{now.year}.{now.month}."
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", version)
    if m and f"{m[1]}.{m[2]}." == prefix:
        return prefix + str(int(m[3]) + 1)
    return prefix + "1"


def load_state():
    if STATE.exists():
        return json.loads(STATE.read_text())
    return {"cves": {}}


def save_state(state):
    STATE.parent.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")


def ingest(state, records, limit=None):
    """Take NVD records into the state; returns the number of CVEs that are new or changed."""
    changed = 0
    for record in records:
        cve = record["cve"] if "cve" in record else record
        entry = state_entry(cve)
        old = state["cves"].get(cve["id"])
        if entry is None:
            if old is not None:
                del state["cves"][cve["id"]]  # the NVD took its product away
                changed += 1
            continue
        if old and old.get("modified") == entry["modified"]:
            continue
        if old is None and limit is not None and changed >= limit:
            break
        if old and "ubuntu" in old and old["products"] == entry["products"]:
            entry["ubuntu"] = old["ubuntu"]
        state["cves"][cve["id"]] = entry
        changed += 1
    return changed


def refresh_ubuntu(state, limit, workers=8):
    """Ask the Ubuntu tracker about the CVEs it was not asked about for 2 days (14 when everything is settled).

    More are due than one run asks, so the most overdue for its interval goes first: by the date alone the settled ones asked
    five weeks ago went before an open one asked a few days ago, and "needs-triage" stayed for weeks after Ubuntu had said
    "not affected" (a finding of openexr, mbedtls and onnx that was not real).

    The tracker answers in under a second for what it knows and in 20 seconds or not at all for much of the rest,
    so several CVEs are asked at once; one it does not answer stays as it was (unknown) until the next run."""
    today = datetime.now(timezone.utc).date()
    due = []  # (how many intervals since it was asked, CVE); one never asked is before all
    for cid, entry in state["cves"].items():
        ubuntu = entry.get("ubuntu")
        if ubuntu and not ubuntu["sources"] and any(
                (ubuntu.get("relation", 1) < 2 and re.search(r"\d", p)) or (ubuntu.get("relation", 1) < UBUNTU_RELATION
                and alias_of(p.split(":", 1)[1]).get("sources")) for p in entry["products"]):
            ubuntu = None  # answered with no source of the product while names with a digit (grub2) or the "sources" of the aliases were not matched
        overdue = float("inf")
        if ubuntu:
            age = (today - datetime.strptime(ubuntu["checked"], "%Y-%m-%d").date()).days
            settled = all(status in ("released", "not-affected", "ignored") for rel in ubuntu["sources"].values()
                          for status, _ in rel.values())
            # An empty answer is not a settled one where Debian packages the product: the tracker had nothing that day (or not
            # yet), and for two weeks the fixed package of a device was judged by the versions of the project only
            # (apache2 2.4.52-1ubuntu4.29 "not yet assessed" for CVE-2024-24795, fixed by Ubuntu in ...4.9).
            if not ubuntu["sources"] and (entry.get("debian") or {}).get("sources"):
                settled = False
            interval = 14 if settled else 2
            if age < interval:
                continue
            overdue = age / interval
        due.append((-overdue, cid))
    due = [cid for _, cid in sorted(due)[:limit]]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for done, (cid, found) in enumerate(pool.map(lambda cid: (cid, ubuntu_lookup(cid, state["cves"][cid]["products"])), due), 1):
            if found is not None:
                state["cves"][cid]["ubuntu"] = {"checked": today.isoformat(), "sources": found, "relation": UBUNTU_RELATION}
            if done % 50 == 0:
                save_state(state)  # a long run keeps what it has
    return len(due)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=4, help="take the CVEs the NVD changed in the last N days")
    ap.add_argument("--limit", type=int, default=500, help="at most N new CVEs per run")
    ap.add_argument("--cve", nargs="*", default=[], help="take these CVEs too")
    ap.add_argument("--watch", type=int, default=0, metavar="N", help="take the whole history of up to N products of data/watchlist.json that were not taken yet")
    ap.add_argument("--import-nvd", help="take the NVD records of this JSON file ({id: record} or a list)")
    ap.add_argument("--offline", action="store_true", help="only regenerate from data/cves.json")
    ap.add_argument("--no-ubuntu", action="store_true", help="do not ask the Ubuntu security tracker")
    ap.add_argument("--no-debian", action="store_true", help="do not read the Debian Security Tracker")
    ap.add_argument("--import-debian", help="take the Debian tracker data of this JSON file instead of downloading it")
    ap.add_argument("--ubuntu-limit", type=int, default=1500)
    args = ap.parse_args()

    state = load_state()
    failure = None
    if not args.offline:
        try:
            if args.import_nvd:
                data = json.loads(Path(args.import_nvd).read_text())
                print(f"{ingest(state, data.values() if isinstance(data, dict) else data)} CVE(s) imported")
            if args.cve:
                print(f"{ingest(state, fetch_ids(args.cve))} of the named CVE(s) taken")
            if args.watch:
                print(f"{backfill(state, load_watchlist(), args.watch)} CVE(s) of the watched products")
            if args.days:
                print(f"{ingest(state, fetch(args.days, ''), args.limit)} new or changed CVE(s)")
        except NvdError as e:
            failure = e
        if not args.no_ubuntu:
            print(f"{refresh_ubuntu(state, args.ubuntu_limit)} CVE(s) asked at the Ubuntu security tracker")
        if not args.no_debian:
            try:
                data = json.loads(Path(args.import_debian).read_text()) if args.import_debian else request(DEBIAN_API, {"User-Agent": "detection-policy-cve2feed"}, timeout=300, attempts=3)
                print(f"{refresh_debian(state, data)} CVE(s) changed by the Debian Security Tracker")
            except (NvdError, OSError, ValueError) as e:
                # The Debian data stays as it was; the next night asks again.
                print(f"::warning::Debian Security Tracker: {e}", file=sys.stderr)
        save_state(state)

    rules, fixtures, skipped = generate(state)
    for reason in skipped:
        print(f"skipped {reason}", file=sys.stderr)
    changed = write(rules, fixtures)
    if changed and not args.offline:
        manifest = ROOT / "manifest.json"
        m = json.loads(manifest.read_text())
        manifest.write_text(json.dumps({"version": bump(m["version"]), "files": m["files"]}, indent=2) + "\n")
    print(f"{len(state['cves'])} CVE(s) -> {len(rules)} rule(s), {len(skipped)} skipped")
    if failure:
        # Keep what was fetched (the next night continues); fail only when nothing came out of the run.
        print(f"::warning::{failure}; the CVEs fetched before it were processed", file=sys.stderr)
        if not changed:
            sys.exit(f"{failure}")


if __name__ == "__main__":
    main()
