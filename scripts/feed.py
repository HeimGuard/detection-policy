#!/usr/bin/env python3
"""Validate the rule feed for Laravel-MDM-Server and (re)generate manifest.json.

  python scripts/feed.py check    # validate rules, parsers, policies, fixtures and manifest
  python scripts/feed.py build    # regenerate manifest.json (SHA-256 of every file)

Mirrors the server's checks (app/Support/SecurityRules.php, SecurityParsers.php, CompliancePolicies.php,
SecurityFeed.php).
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
FIELD = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$")
PATH = re.compile(r"^(rules|parsers|policies)/[\w.-]+(/[\w.-]+)*\.json$")
CHECK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
STATUSES = ["fail", "warn", "manual", "pass", "na"]  # worst first
FEED_DIRS = ("rules", "parsers", "policies")
SEVERITIES = {"critical", "high", "medium", "low", "info"}
PLATFORMS = {"any", "windows", "linux"}
SOURCES = {
    "software": ["Name", "Version", "Publisher", "Source", "FixedCves", "SourcePackage"],
    "processes": ["Name", "Path", "CommandLine", "User", "Count"],
    "listening": ["Protocol", "Address", "Port", "Process", "Path"],
    "startup": ["Name", "Command", "Location", "User"],
    "admins": ["Name", "Source", "Enabled"],
    "posture": ["FirewallEnabled", "AntivirusName", "AntivirusEnabled", "AntivirusUpToDate", "RealTimeProtection",
                "DiskEncrypted", "SecureBoot", "RdpEnabled", "RdpNla", "Smb1Enabled", "UacEnabled", "GuestEnabled",
                "AutoLogon", "SshRootLogin", "SshPasswordAuthentication", "AutomaticUpdates", "DaysSinceUpdate"],
    "sqlserver": ["Instance", "Version", "Edition", "Clustered", "Error",
                  "AdHocDistributedQueries", "ClrEnabled", "CrossDbOwnershipChaining", "DatabaseMailXps",
                  "OleAutomationProcedures", "RemoteAccess", "RemoteAdminConnections", "ScanForStartupProcs", "XpCmdshell",
                  "TrustworthyCount", "TrustworthyDatabases", "SaEnabled", "SaName", "WindowsAuthOnly",
                  "SysadminCount", "SysadminLogins", "WeakPolicyCount", "WeakPolicyLogins",
                  "NoFullBackupCount", "NoFullBackupDatabases", "NoLogBackupCount", "NoLogBackupDatabases",
                  "NoCheckDbCount", "NoCheckDbDatabases", "LinkedServerSaCount", "LinkedServersSa",
                  "OwnedBySaCount", "OwnedBySaDatabases", "ForceEncryption", "AllConnectionsEncrypted",
                  "NoTdeCount", "NoTdeDatabases", "ErrorLogCount", "LoginAuditLevel"],
    "events": ["Type", "Count", "User", "Source", "Message", "Last"],
    "os": ["Name", "Version", "Id", "Kernel"],
    "portscan": ["Ip", "Network", "Port", "Service", "Banner", "Server", "Title",
                 "Tls", "Http", "Hsts", "Csp", "XFrameOptions", "CertSelfSigned", "CertExpired", "TlsFailed"],
}
# What compliance checks may look at: the inventory, not the events.
POLICY_SOURCES = {k for k in SOURCES if k != "events"}
LOG_SOURCES = {"windows.security", "windows.system", "windows.defender", "linux.auth", "docker.logs", "web.log", "syslog"}
EVENT_FIELDS = {"type", "user", "source", "message", "count"}
UNARY = {"exists", "empty", "true", "false"}
OPS = {"eq", "ne", "contains", "not_contains", "starts_with", "ends_with", "matches", "not_matches",
       "in", "not_in", "gt", "gte", "lt", "lte", "version_lt", "version_lte", "version_gt", "version_gte",
       "dpkg_lt", "dpkg_lte", "dpkg_gt", "dpkg_gte", "exists", "empty", "true", "false"}
VERSION_OPS = {"version_lt", "version_lte", "version_gt", "version_gte"}
DPKG_OPS = {"dpkg_lt", "dpkg_lte", "dpkg_gt", "dpkg_gte"}


def rx(pattern):
    return re.compile(re.sub(r"\(\?<([A-Za-z_]\w*)>", r"(?P<\1>", pattern), re.I)


def cond_errors(c, path, depth, count, errs):
    count[0] += 1
    if count[0] > 64:
        errs.append("at most 64 conditions")
        return
    if depth > 6:
        errs.append(f"{path}: nested too deep")
        return
    if not isinstance(c, dict):
        errs.append(f"{path}: a condition is an object")
        return
    for g in ("all", "any"):
        if g in c:
            if len(c) != 1 or not isinstance(c[g], list) or not c[g]:
                errs.append(f"{path}: '{g}' is a non-empty list and nothing else")
                return
            for i, ch in enumerate(c[g]):
                cond_errors(ch, f"{path}.{g}.{i}", depth + 1, count, errs)
            return
    if "not" in c:
        if len(c) != 1:
            errs.append(f"{path}: 'not' is one condition and nothing else")
            return
        cond_errors(c["not"], f"{path}.not", depth + 1, count, errs)
        return
    if not isinstance(c.get("field"), str) or not FIELD.match(c["field"]):
        errs.append(f"{path}: bad field")
    op = c.get("op")
    if op not in OPS:
        errs.append(f"{path}: unsupported op {op!r}")
        return
    extra = set(c) - {"field", "op", "value"}
    if extra:
        errs.append(f"{path}: unknown keys {sorted(extra)}")
    if op in UNARY:
        return
    if "value" not in c:
        errs.append(f"{path}: value missing")
        return
    v = c["value"]
    if op in ("in", "not_in"):
        ok = isinstance(v, list) and v and all(not isinstance(x, (list, dict)) for x in v)
    elif op in ("gt", "gte", "lt", "lte"):
        ok = isinstance(v, (int, float)) and not isinstance(v, bool)
    else:
        ok = isinstance(v, (str, int, float, bool))
    if not ok:
        errs.append(f"{path}: unsuitable value for {op}")
    elif op in ("matches", "not_matches"):
        try:
            rx(str(v))
        except re.error as e:
            errs.append(f"{path}: bad regex ({e})")


# Words that make a version older than the release it is written before: 2.0-rc1 < 2.0 (the order of the words is the order of the ranks).
PRE_WORDS = ["dev", "snapshot", "nightly", "canary", "alpha", "beta", "preview", "pre", "rc"]
_PRE = re.compile(r"^(?:[-_.~+ ]?(dev|snapshot|nightly|canary|alpha|beta|preview|pre|rc)|([ab])(?=\d))[-_.]?(\d*)", re.I)
# Words that make it newer: 2.0-sp1, 2.0-patch2 (other words, 2.0 Update 3, are not read).
_POST = re.compile(r"^[-_.]?(sp|patch|hotfix|post)[-_.]?(\d+)", re.I)
# Letters right behind the number: 1.1.1w, 1.0.2zk, 9.8p1, 1.3.9b (at most two, so 1.2.3ubuntu1 is not one).
_LETTERS = re.compile(r"^([a-z]{1,2})(?![a-z])(\d*)", re.I)


def version_tuple(value):
    """The order key of a version as programs write them, None when it has no number: tuples compare as the versions do.

    '2:1.2-3ubuntu1' is 1.2 (the epoch and what a distribution adds after a dash are not the project's version), '2.0-rc1' is before
    2.0 (alpha, beta, pre, rc, ~), '1.1.1w', '9.8p1' and '2.0-sp1' are after what they follow, a missing part is 0 ('8.5' is '8.5.0').
    The same as App\\Services\\VersionService of the server, tests/version-vectors.json is checked by both."""
    text = re.sub(r"^\d+:", "", str(value))
    m = re.search(r"(\d+(?:\.\d+)*)", text)
    if not m:
        return None
    numbers = [int(x) for x in m.group(1).split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    rest = text[m.end():]
    if pre := _PRE.match(rest):
        word = (pre.group(1) or {"a": "alpha", "b": "beta"}[pre.group(2).lower()]).lower()
        tail = (-1, PRE_WORDS.index(word), int(pre.group(3) or 0))
    elif post := _POST.match(rest):
        tail = (1, post.group(1).lower(), int(post.group(2)))
    elif letters := _LETTERS.match(rest):
        tail = (1, letters.group(1).lower(), int(letters.group(2) or 0))
    else:
        tail = (0, "", 0)
    if rest.startswith("~") and not pre:
        tail = (-1, PRE_WORDS.index("pre"), 0)
    return (tuple(numbers), tail)


def version_compare(a, b):
    """-1 / 0 / 1 of two keys of version_tuple()."""
    return (a > b) - (a < b)


def dpkg_parts(version):
    """(epoch, upstream, revision) of '[epoch:]upstream[-revision]'."""
    version = str(version).strip()
    epoch = 0
    m = re.match(r"^(\d+):(.*)$", version, re.S)
    if m:
        epoch, version = int(m[1]), m[2]
    upstream, dash, revision = version.rpartition("-")
    return (epoch, upstream, revision) if dash else (epoch, version, "")


def _dpkg_order(ch):
    if not ch or ch.isdigit():
        return 0
    if ch.isalpha() and ch.isascii():
        return ord(ch)
    return -1 if ch == "~" else ord(ch) + 256


def dpkg_compare_string(a, b):
    """dpkg's verrevcmp: letters before other characters, "~" before everything, digit runs by number."""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            d = _dpkg_order(a[i] if i < len(a) else "") - _dpkg_order(b[j] if j < len(b) else "")
            if d:
                return (d > 0) - (d < 0)
            i += 1
            j += 1
        si, sj = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        x, y = int(a[si:i] or 0), int(b[sj:j] or 0)
        if x != y:
            return (x > y) - (x < y)
    return 0


def dpkg_compare(a, b):
    """-1 / 0 / 1 in the order of dpkg, like the server's dpkg_* operators."""
    (ea, ua, ra), (eb, ub, rb) = dpkg_parts(a), dpkg_parts(b)
    return (ea > eb) - (ea < eb) or dpkg_compare_string(ua, ub) or dpkg_compare_string(ra, rb)


def get(item, field):
    cur = item
    for part in field.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def test(c, item):
    if "all" in c:
        return all(test(x, item) for x in c["all"])
    if "any" in c:
        return any(test(x, item) for x in c["any"])
    if "not" in c:
        return not test(c["not"], item)
    op, val, got = c["op"], c.get("value"), get(item, c["field"])
    if op == "exists":
        return got is not None and got != ""
    if op == "empty":
        return got in (None, "", [])
    if op == "true":
        return got is True
    if op == "false":
        return got is False
    if got is None:
        return False
    s = str(got).lower()
    if op == "eq":
        return s == str(val).lower()
    if op == "ne":
        return s != str(val).lower()
    if op == "contains":
        return str(val).lower() in s
    if op == "not_contains":
        return str(val).lower() not in s
    if op == "starts_with":
        return s.startswith(str(val).lower())
    if op == "ends_with":
        return s.endswith(str(val).lower())
    if op == "matches":
        return bool(rx(str(val)).search(str(got)))
    if op == "not_matches":
        return not rx(str(val)).search(str(got))
    if op == "in":
        return s in [str(x).lower() for x in val]
    if op == "not_in":
        return s not in [str(x).lower() for x in val]
    if op in VERSION_OPS or op in DPKG_OPS:
        if op in DPKG_OPS:
            if not str(got).strip() or not str(val).strip():
                return False
            c = dpkg_compare(got, val)
        else:
            a, b = version_tuple(got), version_tuple(val)
            if a is None or b is None:
                return False
            c = version_compare(a, b)
        return {"lt": c < 0, "lte": c <= 0, "gt": c > 0, "gte": c >= 0}[op.split("_")[1]]
    try:
        n = float(got)
    except (TypeError, ValueError):
        return False
    return {"gt": n > val, "gte": n >= val, "lt": n < val, "lte": n <= val}[op]


_ATTACK = None


def attack_techniques():
    """The ids of data/attack.json (empty without the file: only the form of an id is checked then)."""
    global _ATTACK
    if _ATTACK is None:
        try:
            _ATTACK = set(json.load(open(ROOT / "data" / "attack.json", encoding="utf-8"))["techniques"])
        except (OSError, ValueError, KeyError):
            _ATTACK = set()
    return _ATTACK


def rule_errors(r, parser):
    errs = []
    if not isinstance(r, dict):
        return ["not a JSON object"]
    if not isinstance(r.get("key"), str) or not KEY.match(r["key"]):
        errs.append("bad key")
    if not isinstance(r.get("name"), str) or not r["name"].strip() or len(r["name"]) > 120:
        errs.append("bad name")
    if parser:
        if r.get("source") not in LOG_SOURCES:
            errs.append(f"source must be one of {sorted(LOG_SOURCES)}")
        if "when" not in r and "pattern" not in r:
            errs.append("parser needs when or pattern")
        if "pattern" in r:
            try:
                rx(r["pattern"])
            except re.error as e:
                errs.append(f"bad pattern ({e})")
            if len(r["pattern"]) > SERVER_MAX_PATTERN:
                errs.append(f"pattern of {len(r['pattern'])} characters, the server takes at most {SERVER_MAX_PATTERN}")
        ev = r.get("event")
        if not isinstance(ev, dict) or not re.match(r"^[a-z][a-z0-9_]{1,31}$", str(ev.get("type", ""))):
            errs.append("bad event.type")
        elif set(ev) - EVENT_FIELDS:
            errs.append(f"unknown event keys {sorted(set(ev) - EVENT_FIELDS)}")
    else:
        if r.get("severity") not in SEVERITIES:
            errs.append("bad severity")
        if r.get("platform", "any") not in PLATFORMS:
            errs.append("bad platform")
        if r.get("source") not in SOURCES:
            errs.append(f"source must be one of {sorted(SOURCES)}")
        t = r.get("threshold")
        if t is not None and (not isinstance(t, int) or not 1 <= t <= 10000):
            errs.append("bad threshold")
        # Links shown with the rule and its findings (server: SecurityRules::urlList).
        urls = r.get("urls")
        if urls is not None and (not isinstance(urls, list) or len(urls) > 10 or not all(
                isinstance(u, str) and len(u) <= 500 and re.match(r"^https?://[^/\s]+\S*$", u, re.I) for u in urls)):
            errs.append("urls: a list of up to 10 http(s) addresses")
        # MITRE ATT&CK techniques of the rule (server: SecurityRules::attackList); ids that are in data/attack.json (scripts/attack2feed.py).
        atk = r.get("attack")
        if atk is not None:
            known = attack_techniques()
            if not isinstance(atk, list) or len(atk) > 10 or len(set(atk)) != len(atk) or not all(
                    isinstance(a, str) and re.match(r"^T\d{4}(\.\d{3})?$", a) for a in atk):
                errs.append("attack: a list of up to 10 different technique ids (T1110, T1110.003)")
            elif known and [a for a in atk if a not in known]:
                errs.append(f"attack: not in the ATT&CK list (data/attack.json): {[a for a in atk if a not in known]}")
        # Only combinations no device had in the last N days (server: SecurityEvent::RETENTION_DAYS).
        u = r.get("unseen_days")
        if u is not None and (r.get("source") != "events" or not isinstance(u, int) or isinstance(u, bool) or not 1 <= u <= 30):
            errs.append("unseen_days: on events rules, a whole number from 1 to 30")
        by = r.get("unseen_by")
        if by is not None and (u is None or not isinstance(by, list) or not by or len(set(by)) != len(by) or set(by) - {"User", "Source"}):
            errs.append("unseen_by: a list of User and / or Source, with unseen_days")
        for f in ("description", "message", "remediation"):
            if f in r and (not isinstance(r[f], str) or len(r[f]) > 1000):
                errs.append(f"bad {f}")
        # A rule of a tracker names its packages in "select" and its CVEs in "cves" and has no "when": only servers that know
        # them read it (an older one skips it as invalid instead of reading a condition that would report everything).
        if "when" not in r and not (r.get("select") is not None and isinstance(r.get("cves"), list)):
            errs.append("when missing")
        # A rule whose CVEs a server evaluates one by one (server: SecurityRules::cvesValid): the packages it is about
        # in "select" (the "when" is for servers that do not know it) and the CVEs.
        cves = r.get("cves")
        if cves is not None and (not isinstance(cves, list) or not 1 <= len(cves) <= 3000 or not all(
                isinstance(c, dict) and re.match(r"^CVE-\d{4}-\d+$", str(c.get("id", "")))
                and c.get("severity", "medium") in SEVERITIES
                and (c.get("cvss") is None or (isinstance(c["cvss"], (int, float)) and not isinstance(c["cvss"], bool) and 0 <= c["cvss"] <= 10))
                and isinstance(c.get("kev", False), bool)
                and isinstance(c.get("ranges", []), list) and isinstance(c.get("ubuntu", {}), dict) for c in cves)):
            errs.append("cves: a list of 1 to 3000 CVEs (id, severity, cvss, kev, ranges, ubuntu)")
        if "select" in r and cves is None:
            errs.append("select needs cves")
        if "select" in r:
            cond_errors(r["select"], "select", 1, [0], errs)
    if "when" in r:
        cond_errors(r["when"], "when", 1, [0], errs)
    return errs


def selector_keys(condition, out=None):
    """What a `select` is about: the source packages and the name patterns in it."""
    out = set() if out is None else out
    if isinstance(condition, dict):
        if condition.get("field") == "SourcePackage" and condition.get("op") == "in":
            out.update(condition.get("value", []))
        elif condition.get("field") == "Name" and condition.get("op") == "matches":
            out.add(condition.get("value"))
        for child in ("all", "any"):
            for sub in condition.get(child, []):
                selector_keys(sub, out)
        if "not" in condition:
            selector_keys(condition["not"], out)
    return out


def cve_duplicates(definitions):
    """A CVE is one entry for a package (and release): the same CVE in two rules about the same source package or name is an error."""
    seen, errors = {}, []
    for d in sorted(definitions, key=lambda d: d.get("key", "")):
        if not isinstance(d.get("cves"), list):
            continue
        rule_keys = selector_keys(d.get("select"))
        for cve in d["cves"]:
            cid = cve.get("id")
            # What the CVE is about: the source packages its tracker data names, else what the rule selects.
            about = {f"{s.lower()}@{release}" for t in ("ubuntu", "debian") for names, lines in (cve.get(t) or {}).items()
                     for s in names.split(",") for release in lines} or rule_keys
            for other_key, other_about in seen.get(cid, []):
                if about & other_about:
                    errors.append(f"{cid} is in {other_key} and in {d['key']}, which are about the same package")
            seen.setdefault(cid, []).append((d["key"], about))
    return errors


def policy_errors(p):
    """CompliancePolicies::errors of the server."""
    if not isinstance(p, dict):
        return ["not a JSON object"]
    errs = []
    if not isinstance(p.get("key"), str) or not KEY.match(p["key"]):
        errs.append("bad key")
    if not isinstance(p.get("name"), str) or not p["name"].strip() or len(p["name"]) > 120:
        errs.append("bad name")
    if "description" in p and (not isinstance(p["description"], str) or len(p["description"]) > 1000):
        errs.append("bad description")
    if "version" in p and (not isinstance(p["version"], str) or len(p["version"]) > 32):
        errs.append("bad version")
    if p.get("platform", "any") not in PLATFORMS:
        errs.append("bad platform")
    if "source" in p and p["source"] not in POLICY_SOURCES:
        errs.append(f"source must be one of {sorted(POLICY_SOURCES)}")
    for f in ("applies", "manual"):
        if f in p:
            cond_errors(p[f], f, 1, [0], errs)
    checks = p.get("checks")
    if not isinstance(checks, list) or not checks:
        return errs + ["checks: a list of at least one check"]
    if len(checks) > 300:
        return errs + ["checks: at most 300"]
    ids = set()
    for i, c in enumerate(checks):
        path = f"checks.{i}"
        if not isinstance(c, dict):
            errs.append(f"{path}: not an object")
            continue
        cid = c.get("id")
        if not isinstance(cid, str) or not CHECK_ID.match(cid):
            errs.append(f"{path}: bad id")
        elif cid.lower() in ids:
            errs.append(f"{path}: duplicate id {cid}")
        else:
            ids.add(cid.lower())
            path = cid
        if not isinstance(c.get("name"), str) or not c["name"].strip() or len(c["name"]) > 200:
            errs.append(f"{path}: bad name")
        if c.get("severity") not in SEVERITIES:
            errs.append(f"{path}: bad severity")
        if c.get("source", p.get("source")) not in POLICY_SOURCES:
            errs.append(f"{path}: source must be one of {sorted(POLICY_SOURCES)} (or the policy's)")
        if "reference" in c and (not isinstance(c["reference"], str) or len(c["reference"]) > 120):
            errs.append(f"{path}: bad reference")
        for f in ("description", "message", "remediation"):
            if f in c and (not isinstance(c[f], str) or len(c[f]) > 1000):
                errs.append(f"{path}: bad {f}")
        if "fail" not in c and "warn" not in c:
            errs.append(f"{path}: 'fail' or 'warn' is needed")
        for f in ("applies", "manual", "fail", "warn"):
            if f in c:
                cond_errors(c[f], f"{path}.{f}", 1, [0], errs)
        if "requires" in c and (not isinstance(c["requires"], list) or not all(isinstance(x, str) and FIELD.match(x) for x in c["requires"])):
            errs.append(f"{path}: requires is a list of field names")
        source = c.get("source", p.get("source"))
        if source in SOURCES:
            for field in condition_fields(c) + list(c.get("requires", []) if isinstance(c.get("requires"), list) else []):
                if field.split(".")[0] not in SOURCES[source]:
                    errs.append(f"{path}: {source} has no field {field}")
    return errs


def condition_fields(c, all_ops=True):
    """The fields a check's conditions name (with all_ops False: the ones it cannot be told without)."""
    fields = []

    def walk(x):
        if not isinstance(x, dict):
            return
        for g in ("all", "any"):
            if g in x and isinstance(x[g], list):
                for ch in x[g]:
                    walk(ch)
                return
        if "not" in x:
            walk(x["not"])
            return
        if isinstance(x.get("field"), str) and (all_ops or x.get("op") not in ("exists", "empty")):
            fields.append(x["field"])

    for part in (("applies", "manual", "fail", "warn") if all_ops else ("fail", "warn")):
        walk(c.get(part))
    return list(dict.fromkeys(fields))


def item_status(p, c, item):
    """CompliancePolicies::itemStatus of the server."""
    for applies in (p.get("applies"), c.get("applies")):
        if applies is not None and not test(applies, item):
            return "na"
    for manual in (p.get("manual"), c.get("manual")):
        if manual is not None and test(manual, item):
            return "manual"
    for field in c["requires"] if "requires" in c else condition_fields(c, all_ops=False):
        if get(item, field) in (None, ""):
            return "manual"
    if "fail" in c and test(c["fail"], item):
        return "fail"
    if "warn" in c and test(c["warn"], item):
        return "warn"
    return "pass"


def check_status(p, c, items):
    """The worst status of the items; without items the check does not apply."""
    statuses = [item_status(p, c, i) for i in items if isinstance(i, dict) and i]
    return min(statuses, key=STATUSES.index) if statuses else "na"


def load_policies():
    out = []
    for f in sorted((ROOT / "policies").rglob("*.json")):
        rel = f.relative_to(ROOT).as_posix()
        data = json.loads(f.read_text())
        for d in ([data] if isinstance(data, dict) and "key" in data else data):
            out.append((rel, d))
    return out


def load_definitions():
    out = []
    for f in sorted(list((ROOT / "rules").rglob("*.json")) + list((ROOT / "parsers").rglob("*.json"))):
        rel = f.relative_to(ROOT).as_posix()
        data = json.loads(f.read_text())
        items = [data] if isinstance(data, dict) and "key" in data else data
        for d in items:
            out.append((rel, rel.startswith("parsers/"), d))
    return out


def manifest_files():
    files = {}
    for f in sorted(f for d in FEED_DIRS for f in (ROOT / d).rglob("*.json")):
        files[f.relative_to(ROOT).as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    return files


# What the server takes (SecurityFeed of Laravel-MDM-Server: MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES; change both). A feed over them
# is refused whole, so every correction of a rule stops arriving: it was so from 2048 files / 16 MiB in December 2026.
SERVER_MAX_FILES = 8192
SERVER_MAX_FILE_BYTES = 4 * 1024 * 1024
SERVER_MAX_TOTAL_BYTES = 64 * 1024 * 1024
# SecurityParsers::MAX_PATTERN of the server: a parser with a longer pattern is dropped by it (and only listed as skipped).
SERVER_MAX_PATTERN = 4000


def limit_errors(files):
    """Errors for a feed the server would refuse; `policies/` are not read by it."""
    sizes = {name: (ROOT / name).stat().st_size for name in files if not name.startswith("policies/")}
    errors = [f"{name}: larger than {SERVER_MAX_FILE_BYTES} bytes, the server refuses the feed" for name, size in sizes.items() if size > SERVER_MAX_FILE_BYTES]
    if len(sizes) > SERVER_MAX_FILES:
        errors.append(f"{len(sizes)} files, the server takes at most {SERVER_MAX_FILES}")
    if sum(sizes.values()) > SERVER_MAX_TOTAL_BYTES:
        errors.append(f"{sum(sizes.values())} bytes, the server takes at most {SERVER_MAX_TOTAL_BYTES}")
    return errors


def build():
    mf = ROOT / "manifest.json"
    version = json.loads(mf.read_text())["version"] if mf.exists() else "0.0.0"
    mf.write_text(json.dumps({"version": version, "files": manifest_files()}, indent=2) + "\n")
    print(f"manifest.json: version {version}, {len(manifest_files())} file(s)")


def check():
    errors = []
    defs = load_definitions()
    seen = set()
    for rel, parser, d in defs:
        for e in rule_errors(d, parser):
            errors.append(f"{rel}: {e}")
        key = d.get("key") if isinstance(d, dict) else None
        if key in seen:
            errors.append(f"{rel}: duplicate key {key}")
        seen.add(key)

    policies = load_policies()
    for rel, p in policies:
        for e in policy_errors(p):
            errors.append(f"{rel}: {e}")
        key = p.get("key") if isinstance(p, dict) else None
        if key in seen:
            errors.append(f"{rel}: duplicate key {key}")
        seen.add(key)

    errors += limit_errors(manifest_files())

    mf = ROOT / "manifest.json"
    if not mf.exists():
        errors.append("manifest.json missing (run: python scripts/feed.py build)")
    else:
        m = json.loads(mf.read_text())
        if not re.match(r"^[\w.+-]{1,32}$", str(m.get("version", ""))):
            errors.append("manifest.json: bad version")
        files = manifest_files()
        for p in files:
            if not PATH.match(p):
                errors.append(f"{p}: path not allowed by the server")
        if m.get("files") != files:
            errors.append("manifest.json is out of date (run: python scripts/feed.py build)")

    errors.extend(cve_duplicates(d for _, parser, d in defs if not parser and isinstance(d, dict)))

    by_key = {d["key"]: (rel, parser, d) for rel, parser, d in defs if isinstance(d, dict) and "key" in d}
    covered = set()
    errors += check_policy_fixtures(policies)
    for f in sorted((ROOT / "tests" / "fixtures").rglob("*.json")):
        fx = json.loads(f.read_text())
        if "policy" in fx:
            continue
        entry = by_key.get(fx.get("key"))
        name = f.relative_to(ROOT).as_posix()
        if not entry:
            errors.append(f"{name}: unknown key {fx.get('key')!r}")
            continue
        covered.add(fx["key"])
        _, parser, d = entry
        for kind, expect in (("positive", True), ("negative", False)):
            if not fx.get(kind):
                errors.append(f"{name}: needs at least one {kind} item")
            for i, item in enumerate(fx.get(kind, [])):
                if parser:
                    ok = matches_parser(d, item)
                elif "when" not in d:
                    # A rule of a tracker: the packages in "select", then the CVEs one by one (scripts/cves.py), for the
                    # release and the distribution the fixture says.
                    import cves
                    context = fx.get("context", {})
                    ok = test(d["select"], item) and bool(cves.affecting(d["cves"], item, context.get("release"), context.get("os")))
                else:
                    ok = test(d["when"], item)
                if ok != expect:
                    errors.append(f"{name}: {kind}[{i}] {'did not match' if expect else 'matched'}")
    for key in by_key:
        if key not in covered:
            errors.append(f"{key}: no fixture in tests/fixtures")

    for e in errors:
        print("ERROR", e)
    checks = sum(len(p.get("checks", [])) for _, p in policies if isinstance(p, dict))
    print(f"Checked {len(defs)} definition(s), {len(policies)} policy(ies) with {checks} check(s), {len(errors)} error(s)")
    return 1 if errors else 0


def check_policy_fixtures(policies):
    """tests/fixtures/policies/*.json: {"policy": key, "cases": [{"name", "items": [...], "expect": {check id: status}}]}.
    Every check of every policy needs a case where it does not pass (fail or warn) and one where it passes."""
    errors = []
    by_key = {p["key"]: p for _, p in policies if isinstance(p, dict) and "key" in p}
    seen = {key: {} for key in by_key}
    for f in sorted((ROOT / "tests" / "fixtures").rglob("*.json")):
        fx = json.loads(f.read_text())
        if "policy" not in fx:
            continue
        name = f.relative_to(ROOT).as_posix()
        p = by_key.get(fx["policy"])
        if p is None:
            errors.append(f"{name}: unknown policy {fx['policy']!r}")
            continue
        checks = {c["id"]: c for c in p["checks"] if isinstance(c, dict) and "id" in c}
        for i, case in enumerate(fx.get("cases", [])):
            label = f"{name}: case {i} ({case.get('name', '')})"
            for cid, expected in case.get("expect", {}).items():
                if cid not in checks:
                    errors.append(f"{label}: unknown check {cid}")
                    continue
                got = check_status(p, checks[cid], case.get("items", []))
                if got != expected:
                    errors.append(f"{label}: {cid} is {got}, expected {expected}")
                seen[fx["policy"]].setdefault(cid, set()).add(got)
    for key, p in by_key.items():
        for c in p.get("checks", []):
            got = seen[key].get(c.get("id"), set())
            if "pass" not in got or not got & {"fail", "warn"}:
                errors.append(f"{key}: {c.get('id')} needs a fixture case that passes and one that fails or warns")
    return errors


def matches_parser(p, record):
    if "when" in p and not test(p["when"], record):
        return False
    if "pattern" in p:
        text = get(record, p.get("field", "Message"))
        return text is not None and bool(rx(p["pattern"]).search(str(text)))
    return True


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "build":
        build()
    elif cmd == "check":
        sys.exit(check())
    else:
        sys.exit("usage: feed.py [check|build]")
