"""Unit tests of the CVE rule generator: python -m unittest discover -s tests -p 'test_*.py'"""
import json
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import cve2feed  # noqa: E402
import cves  # noqa: E402
import feed  # noqa: E402


def cve(severity="high", products=None, ubuntu=None, kev=False):
    entry = {"severity": severity, "kev": kev, "desc": "A flaw.", "refs": ["https://example.org/advisory"],
             "products": products or {}, "modified": "2026-10-01T00:00:00.000"}
    if ubuntu is not None:
        entry["ubuntu"] = {"checked": "2026-10-01", "sources": ubuntu}
    return entry


def findings(rules, item):
    return sorted(r["name"] for r in rules.values() if feed.test(r["when"], item))


class Aliases(unittest.TestCase):
    def test_a_product_is_found_by_the_names_a_device_gives_it(self):
        info = {"names": [], "fixes": [], "unaffected": []}
        when = cve2feed.build_when("node.js", [("14.0.0", "14.21.3", None)], info, ["CVE-2000-1"], [])
        self.assertTrue(feed.test(when, {"Name": "nodejs", "Version": "14.1.0", "Source": "dpkg"}))
        self.assertTrue(feed.test(when, {"Name": "Node.js", "Version": "14.1.0", "Source": "registry"}))
        # a library named after it is none of them
        self.assertFalse(feed.test(when, {"Name": "node-js-yaml", "Version": "14.1.0", "Source": "dpkg"}))
        self.assertFalse(feed.test(when, {"Name": "nodejs", "Version": "14.21.3", "Source": "dpkg"}))

    def test_an_exact_alias_is_not_found_by_the_cpe_name(self):
        # "docker" of the NVD is the engine: Docker Desktop 4.102.0 was "from 1.11 up to 18.03.1" of the engine (8 CVEs, "update available").
        self.assertTrue(cve2feed.alias_of("docker").get("exact"))
        info = {"names": [], "fixes": [], "unaffected": []}
        when = cve2feed.build_when("docker", [("1.11", None, "18.03.1")], info, ["CVE-2018-10892"], [])
        self.assertFalse(feed.test(when, {"Name": "Docker Desktop", "Version": "4.102.0", "Source": "registry"}))
        self.assertTrue(feed.test(when, {"Name": "docker-ce", "Version": "17.03.0", "Source": "dpkg"}))
        self.assertTrue(feed.test(when, {"Name": "docker.io", "Version": "17.03.0", "Source": "dpkg"}))
        # a product without `exact` keeps the name of its CPE
        self.assertTrue(feed.test(cve2feed.build_when("node.js", [("14.0.0", "14.21.3", None)], info, ["CVE-2000-1"], []),
                                  {"Name": "Node.js", "Version": "14.1.0", "Source": "registry"}))

    def test_a_source_package_with_another_name_is_the_product(self):
        # The tracker's apache2, python-pip and python-django were no source of http_server, pip and django: its verdict was dropped,
        # so a fix of Ubuntu Pro read "no fix available yet" and a backported one was judged by the versions of the NVD.
        for product, source in (("http_server", "apache2"), ("vlc_media_player", "vlc"), ("docker", "docker.io"), ("pip", "python-pip"),
                                ("django", "python-django"), ("urllib3", "python-urllib3")):
            self.assertTrue(cve2feed.related(product, source), f"{product} / {source}")
        self.assertFalse(cve2feed.related("redis", "python-redis"))
        cves = cve2feed.cve_list("pip", [("CVE-2000-1", {"severity": "medium", "ubuntu": {"sources": {
            "python-pip": {"resolute": ["released", "25.1.1+dfsg-1ubuntu2+esm5"]}}}}, [(None, "26.2", None)])])
        self.assertEqual({"python-pip": {"resolute": ["released", "25.1.1+dfsg-1ubuntu2+esm5"]}}, cves[0]["ubuntu"])

    def test_another_vendors_program_of_the_same_name_is_not_in_the_rule(self):
        # CVE-2023-44487 of akka:http_server (before 10.5.3) was a CVE of every Apache HTTP Server, on the CISA list of exploited ones.
        def cve(vendor):
            return {"severity": "high", "kev": False, "desc": "x", "refs": [], "products": {f"{vendor}:http_server": [[None, "10.5.3", None]]}}

        rules, _, skipped = cve2feed.generate({"cves": {"CVE-2023-44487": cve("akka"), "CVE-2000-2": cve("apache")}})
        self.assertEqual(["CVE-2000-2"], [c["id"] for r in rules.values() for c in r["cves"]])
        self.assertTrue(any("akka:http_server" in reason for reason in skipped))
        # a product whose name no alias claims for one vendor is unchanged
        self.assertFalse(cve2feed.other_program("oracle:mysql"))

    def test_the_desktop_runtime_of_windows_is_dotnet(self):
        # "Microsoft Windows Desktop Runtime - 8.0.14 (x86)" is .NET under a name without ".NET": it had none of the CVEs of .NET 8.
        info = {"names": [], "fixes": [], "unaffected": []}
        when = cve2feed.build_when(".net", [("8.0.0", "8.0.34", None)], info, ["CVE-2000-1"], [])
        runtime = {"Name": "Microsoft Windows Desktop Runtime - 8.0.14 (x86)", "Version": "8.0.14.34613", "Source": "registry"}
        self.assertTrue(feed.test(when, runtime))
        self.assertFalse(feed.test(when, {**runtime, "Name": "Microsoft Windows Desktop Runtime - 8.0.34 (x86)", "Version": "8.0.34.36622"}))
        self.assertFalse(feed.test(when, {**runtime, "Name": "Microsoft Windows Application Compatibility Fix Database"}))

    def test_the_aliases_are_valid(self):
        for key, entry in cve2feed.load_aliases().items():
            self.assertRegex(key, r"^[a-z0-9_.+~-]+:[a-z0-9_.+~-]+$")
            for pattern in entry.get("names", []) + entry.get("dpkg", []) + entry.get("exclude", []):
                re.compile(pattern)
            for example in entry.get("examples", []):
                self.assertIn("Name", example)


class Versions(unittest.TestCase):
    def test_a_bound_is_written_the_way_the_server_reads_it(self):
        self.assertEqual("7.1.2.31", cve2feed.norm_bound("7.1.2-31"))
        self.assertEqual("156.0.8078.47", cve2feed.norm_bound("156.0.8078.47"))
        self.assertIsNone(cve2feed.norm_bound(None))
        for readable in ("1.1.1w", "9.9p1", "1.0.2zk", "2.0.0-rc1", "1.3.9b"):
            self.assertEqual(readable, cve2feed.norm_bound(readable))
        for unreadable in ("b7653", "r81", "2023.q3.1", "6.x-1.4", "2022-07-24t01-54-52z"):
            self.assertIs(False, cve2feed.norm_bound(unreadable), unreadable)

    def test_the_ranges_keep_only_what_can_be_written(self):
        self.assertEqual([("7.0.0.0", "7.1.2.31", None)], cve2feed.norm_ranges([["7.0.0-0", "7.1.2-31", None], [None, "b7653", None]]))

    def test_dpkg_order(self):
        for older, newer in (("8.2512.0-1ubuntu4.1", "8.2512.0-1ubuntu4.2"), ("2.7.4-1ubuntu0.2", "2.7.4-1ubuntu0.10"),
                             ("1.0~rc1-1", "1.0-1"), ("2.0-1", "1:0.9-1"), ("1.0", "1.0-1"), ("1.2-4+deb12u2", "1.2-4+deb12u10")):
            self.assertEqual(-1, feed.dpkg_compare(older, newer), f"{older} < {newer}")
            self.assertEqual(1, feed.dpkg_compare(newer, older))
        self.assertEqual(0, feed.dpkg_compare("1.0-1", "1.0-1"))

    def test_a_missing_part_is_zero(self):
        self.assertTrue(feed.test({"field": "Version", "op": "version_gte", "value": "8.5.0"}, {"Version": "8.5"}))


class Names(unittest.TestCase):
    def matches(self, source, name):
        return bool(re.search(cve2feed.source_regex(source), name, re.I))

    def test_a_source_package_is_its_binary_packages_and_nothing_else(self):
        for source, yes, no in (
            ("glib2.0", ["libglib2.0-0t64", "libglib2.0-bin", "libglib2.0-data"],
             ["gir1.2-glib-2.0", "libaccounts-glib0", "glib-networking", "libjson-glib-1.0-0", "libdbus-glib-1-2"]),
            ("php8.5", ["php8.5-cli", "php8.5-common", "libphp8.5-embed"], ["php-cli", "php-enum", "php8.3-cli", "php-symfony-console"]),
            ("expat", ["libexpat1", "libexpat1-dev", "expat"], ["libexpatx", "python3-expat-foo2"]),
            ("libsoup3", ["libsoup-3.0-0", "libsoup-3.0-common", "libsoup3"], ["libsoup2.4-1"]),
        ):
            for name in yes:
                self.assertTrue(self.matches(source, name), f"{source}: {name}")
            for name in no:
                self.assertFalse(self.matches(source, name), f"{source}: {name}")

    def test_another_program_with_the_name_as_prefix_is_not_the_source_package(self):
        # Without a SourcePackage the rule finds a package by its name: `file` is not libfile-fcntllock-perl (a Perl module),
        # `git` is not git-butler or git-lfs (other programs), `vim` is not vim-airline-themes-like names of other projects.
        for source, no in (("file", ["libfile-fcntllock-perl", "libfile-basedir-perl", "libfile-mimeinfo-perl", "file-roller", "node-write-file-atomic"]),
                           ("git", ["git-butler", "git-lfs", "git-annex"]),
                           ("curl", ["curl-config-foo", "libcurl-gnutls-perl"])):
            for name in no:
                self.assertFalse(self.matches(source, name), f"{source}: {name}")
        for source, yes in (("file", ["file", "libfile1"]),
                            ("git", ["git", "git-man", "git-doc", "git-core"]),
                            ("curl", ["curl", "libcurl4", "libcurl4-openssl-dev", "libcurl4t64"])):
            for name in yes:
                self.assertTrue(self.matches(source, name), f"{source}: {name}")

    def test_which_source_packages_are_the_product(self):
        for product, source in (("php", "php8.5"), ("glib", "glib2.0"), ("libexpat", "expat"), ("libsoup", "libsoup3"), ("rsyslog", "rsyslog"), ("grub2", "grub2")):
            self.assertTrue(cve2feed.related(product, source), f"{product} / {source}")
        for product, source in (("chrome", "chromium-browser"), ("php", "phpmyadmin"), ("glib", "glibc"), ("tools", "open-vm-tools")):
            self.assertFalse(cve2feed.related(product, source), f"{product} / {source}")


class PerCve(unittest.TestCase):
    """A1, A2: a rule lists its CVEs with their own fixed versions and Ubuntu's word, for a server that judges them one by one."""

    def chrome_rule(self):
        state = {"cves": {
            "CVE-2026-1": cve("high", {"google:chrome": [[None, "156.0.8078.47", None]]}),
            "CVE-2026-2": cve("critical", {"google:chrome": [[None, "156.0.8087.47", None]]}),
        }}
        rules, _, skipped = cve2feed.generate(state)
        self.assertEqual([], skipped)
        self.assertEqual(1, len(rules))
        return next(iter(rules.values()))

    def test_every_cve_keeps_its_own_range(self):
        rule = self.chrome_rule()
        self.assertEqual([], feed.rule_errors(rule, False))
        by_id = {c["id"]: c for c in rule["cves"]}
        self.assertEqual([[None, "156.0.8078.47", None]], by_id["CVE-2026-1"]["ranges"])
        self.assertEqual([[None, "156.0.8087.47", None]], by_id["CVE-2026-2"]["ranges"])
        self.assertEqual("critical", by_id["CVE-2026-2"]["severity"])

    def test_the_message_no_longer_claims_it_may_be_wrong(self):
        rule = self.chrome_rule()
        self.assertNotIn("not all of them", rule["message"])
        self.assertNotIn("newer than a fix", rule["message"])
        self.assertNotIn("not all of them", rule["description"])

    def test_the_selection_has_no_version_so_the_server_can_judge_each_cve(self):
        rule = self.chrome_rule()
        item = {"Name": "google-chrome-stable", "Version": "156.0.8078.47-1", "Source": "dpkg"}
        self.assertTrue(feed.test(rule["select"], item), "the package is selected, its CVEs decide")
        self.assertTrue(feed.test(rule["when"], item), "the old condition (newest fix) is what an older server reads")
        self.assertFalse(feed.test(rule["select"], {"Name": "node-chrome-trace-event", "Version": "1.0.3-2", "Source": "dpkg"}))
        self.assertFalse(feed.test(rule["select"], {"Name": "google-chrome-stable", "Version": "1", "Source": "rpm"}))
        self.assertNotIn("Version", repr(rule["select"]).replace("SourcePackage", ""))

    def test_the_word_of_ubuntu_is_kept_per_release_for_the_source_packages_of_the_product(self):
        ubuntu = {"imagemagick": {"resolute": ["needed", ""], "noble": ["released", "8:6.9.12.98+dfsg1-5.2ubuntu0.1"], "upstream": ["needed", ""]},
                  "unrelated": {"noble": ["released", "1"]}}
        state = {"cves": {"CVE-2026-9": cve("medium", {"imagemagick:imagemagick": [[None, "7.1.2.30", None]]}, ubuntu)}}
        rules = cve2feed.generate(state)[0]
        cves = next(iter(rules.values()))["cves"]
        self.assertEqual({"imagemagick": {"noble": ["released", "8:6.9.12.98+dfsg1-5.2ubuntu0.1"], "resolute": ["needed", ""]}}, cves[0]["ubuntu"])

    def test_a_cve_list_with_a_bad_id_is_refused(self):
        rule = self.chrome_rule()
        rule["cves"][0]["id"] = "not-a-cve"
        self.assertTrue(feed.rule_errors(rule, False))
        rule = self.chrome_rule()
        del rule["cves"]
        self.assertIn("select needs cves", feed.rule_errors(rule, False))


class Debian(unittest.TestCase):
    """The Debian Security Tracker as a second word of a distribution next to Ubuntu's."""

    DATA = {
        "libfoo": {"CVE-2026-5": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "1.0-2+deb12u1", "urgency": "medium"},
            "trixie": {"status": "open", "urgency": "medium"},
            "forky": {"status": "undetermined"},
            "bullseye": {"status": "resolved", "fixed_version": "0"},
            "buster": {"status": "open", "urgency": "end-of-life"},
            "sid": {"status": "open"},
        }}},
        "unrelated": {"CVE-2026-5": {"releases": {"bookworm": {"status": "open"}}}},
        "libbar": {"CVE-2026-6": {"releases": {"bookworm": {"status": "open", "urgency": "unimportant"}}}},
    }

    def test_the_words_of_the_tracker_are_the_ones_of_the_ubuntu_tracker(self):
        rel = cve2feed.debian_sources("foo", [("libfoo", self.DATA["libfoo"]["CVE-2026-5"]["releases"])])
        self.assertEqual({"libfoo": {
            "bookworm": ["released", "1.0-2+deb12u1"], "trixie": ["needed", ""], "forky": ["needs-triage", ""],
            "bullseye": ["not-affected", ""], "buster": ["ignored", ""]}}, rel)
        self.assertEqual({}, cve2feed.debian_sources("foo", [("unrelated", {"bookworm": {"status": "open"}})]))

    def test_the_state_takes_it_and_changes_only_when_the_answer_does(self):
        state = {"cves": {"CVE-2026-5": cve("high", {"vendor:foo": [[None, "2.0", None]]}), "CVE-2026-6": cve("low", {"vendor:bar": [[None, "2.0", None]]})}}
        self.assertEqual(2, cve2feed.refresh_debian(state, self.DATA))
        self.assertEqual(["libfoo"], list(state["cves"]["CVE-2026-5"]["debian"]["sources"]))
        self.assertEqual("not-affected", state["cves"]["CVE-2026-6"]["debian"]["sources"]["libbar"]["bookworm"][0])
        self.assertEqual(0, cve2feed.refresh_debian(state, self.DATA), "the same answer is no change")
        self.assertEqual(1, cve2feed.refresh_debian(state, {}) - 1, "the answer is gone with the data")

    def test_the_rule_carries_it_per_cve(self):
        entry = cve("high", {"vendor:foo": [[None, "2.0", None]]})
        state = {"cves": {"CVE-2026-5": entry}}
        cve2feed.refresh_debian(state, self.DATA)
        rules = cve2feed.generate(state)[0]
        cves = next(iter(rules.values()))["cves"]
        self.assertEqual({"libfoo": {"bookworm": ["released", "1.0-2+deb12u1"], "bullseye": ["not-affected", ""], "buster": ["ignored", ""],
                                     "forky": ["needs-triage", ""], "trixie": ["needed", ""]}}, cves[0]["debian"])
        self.assertEqual([], feed.rule_errors(next(iter(rules.values())), False))


class UbuntuOrder(unittest.TestCase):
    def test_the_most_overdue_is_asked_first(self):
        def day(ago):
            return (datetime.now(timezone.utc).date() - timedelta(days=ago)).isoformat()

        def entry(ago, status):
            sources = {"foo": {"noble": [status, ""]}}
            return {"products": {"a:foo": []}, "ubuntu": {"checked": day(ago), "sources": sources, "relation": cve2feed.UBUNTU_RELATION}}
        state = {"cves": {"CVE-settled": entry(40, "not-affected"), "CVE-open": entry(10, "needs-triage"),
                          "CVE-fresh": entry(1, "needs-triage"), "CVE-new": {"products": {"a:foo": []}}}}
        asked = []
        original, cve2feed.ubuntu_lookup = cve2feed.ubuntu_lookup, lambda cid, found: asked.append(cid)
        try:
            cve2feed.refresh_ubuntu(state, 10, workers=1)
        finally:
            cve2feed.ubuntu_lookup = original
        self.assertEqual(["CVE-new", "CVE-open", "CVE-settled"], asked)


class UbuntuEmptyAnswer(unittest.TestCase):
    """An empty answer of the Ubuntu tracker for a product Debian packages is asked again after two days."""

    def test_empty_answer_of_a_packaged_product_is_not_settled(self):
        checked = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%d")
        empty = {"checked": checked, "sources": {}, "relation": cve2feed.UBUNTU_RELATION}
        packaged = cve("medium", {"apache:http_server": [["2.4.0", "2.4.59", None]]})
        packaged.update(ubuntu=dict(empty), debian={"sources": {"apache2": {"trixie": ["released", "2.4.59-1"]}}})
        unknown = cve("medium", {"vendor:widget": [["1.0", "2.0", None]]})
        unknown.update(ubuntu=dict(empty))
        asked = []
        original, cve2feed.ubuntu_lookup = cve2feed.ubuntu_lookup, lambda cid, found: asked.append(cid)
        try:
            cve2feed.refresh_ubuntu({"cves": {"CVE-packaged": packaged, "CVE-unknown": unknown}}, 10, workers=1)
        finally:
            cve2feed.ubuntu_lookup = original
        self.assertEqual(["CVE-packaged"], asked)


class Overrides(unittest.TestCase):
    """The NVD gives one range for what a vendor fixed per release series: data/overrides.json corrects it."""

    def test_a_series_fixed_earlier_is_cut_out_of_the_range(self):
        # NVD: 4.0.0 up to 5.21.4; the vendor fixed 5.0.5 and the 5.21 series at 5.21.4.
        ranges = [("4.0.0", "5.21.4", None)]
        cut = cve2feed.apply_override({"CVE-1": {"lxd": {"fixed_in": ["5.0.5"]}}}, "CVE-1", "lxd", ranges)
        self.assertEqual([("4.0.0", "5.0.5", None), ("5.1", "5.21.4", None)], cut)
        vulnerable = lambda v: any(feed.version_compare(feed.version_tuple(v), feed.version_tuple(a or "0")) >= 0
                                   and feed.version_compare(feed.version_tuple(v), feed.version_tuple(b)) < 0 for a, b, _ in cut)
        self.assertTrue(vulnerable("5.0.4"))
        self.assertFalse(vulnerable("5.0.10"), "a later release of the fixed series is fine")
        self.assertTrue(vulnerable("5.2.0"))
        self.assertFalse(vulnerable("5.21.4"))

    def test_explicit_ranges_that_are_not_affected(self):
        cut = cve2feed.apply_override({"CVE-1": {"x": {"not_affected": [["1.5", "1.8"]]}}}, "CVE-1", "x", [(None, "3.0", None)])
        self.assertEqual([("1.8", "3.0", None), (None, "1.5", None)], sorted(cut, key=lambda r: tuple(x or "" for x in r), reverse=True))
        self.assertEqual([(None, "3.0", None)], cve2feed.apply_override({}, "CVE-1", "x", [(None, "3.0", None)]))
        self.assertEqual([(None, "3.0", None)], cve2feed.apply_override({"CVE-2": {"x": {"fixed_in": ["1.0"]}}}, "CVE-1", "x", [(None, "3.0", None)]))

    def test_a_cve_fixed_everywhere_makes_no_rule(self):
        state = {"cves": {"CVE-2026-9": cve("high", {"vendor:widget": [["1.0.0", "1.0.5", None]]})}}
        original = cve2feed.load_overrides
        cve2feed.load_overrides = lambda: {"CVE-2026-9": {"widget": {"not_affected": [["1.0.0", "1.0.5"]]}}}
        try:
            rules, _, skipped = cve2feed.generate(state)
        finally:
            cve2feed.load_overrides = original
        self.assertEqual({}, rules)
        self.assertTrue(any("data/overrides.json" in reason for reason in skipped))


class OneEntryPerCve(unittest.TestCase):
    def test_a_cve_under_two_names_of_a_product_is_one_entry(self):
        state = {"cves": {"CVE-2026-7": cve("high", {"vendor:widget": [[None, "2.0", None]], "other:widget": [[None, "2.0", None]]})}}
        rules, _, skipped = cve2feed.generate(state)
        self.assertEqual(1, len(rules))
        self.assertEqual(1, len(next(iter(rules.values()))["cves"]))
        self.assertTrue(any("already in the rule" in reason for reason in skipped))

    def test_the_check_refuses_a_cve_in_two_rules_about_the_same_package(self):
        select = {"field": "Name", "op": "matches", "value": "widget"}
        rule = lambda key, cid: {"key": key, "select": select, "cves": [{"id": cid}]}
        self.assertEqual([], feed.cve_duplicates([rule("org.cve-a", "CVE-1"), rule("org.cve-b", "CVE-2")]))
        self.assertEqual(1, len(feed.cve_duplicates([rule("org.cve-a", "CVE-1"), rule("org.cve-b", "CVE-1")])))
        other = dict(rule("org.cve-c", "CVE-1"), select={"field": "Name", "op": "matches", "value": "gadget"})
        self.assertEqual([], feed.cve_duplicates([rule("org.cve-a", "CVE-1"), other]), "another package may have the same CVE")


class Rules(unittest.TestCase):
    def test_what_ubuntu_fixed_is_not_reported_and_what_it_did_not_is(self):
        state = {"cves": {"CVE-2026-19654": cve("high", {"rsyslog:rsyslog": [["8.36.0", "8.2608.0", None]]}, {"rsyslog": {
            "resolute": ["released", "8.2512.0-1ubuntu4.1"], "noble": ["released", "8.2312.0-3ubuntu9.3"], "jammy": ["needs-triage", ""]}})}}
        rules, fixtures, skipped = cve2feed.generate(state)
        self.assertEqual([], skipped)
        self.assertEqual(1, len(rules))
        item = lambda version, source="dpkg": {"Name": "rsyslog", "Version": version, "Source": source}
        self.assertEqual([], findings(rules, item("8.2512.0-1ubuntu4.2")))
        self.assertEqual([], findings(rules, item("8.2512.0-1ubuntu4.1")))
        self.assertEqual(1, len(findings(rules, item("8.2512.0-1ubuntu4.0"))))
        # A noble package below its own fix is reported, one above it is not (the resolute fix is not its fix).
        self.assertEqual(1, len(findings(rules, item("8.2312.0-3ubuntu9.2"))))
        self.assertEqual([], findings(rules, item("8.2312.0-3ubuntu9.4")))
        # A Debian revision is not comparable with an Ubuntu one.
        self.assertEqual(1, len(findings(rules, item("8.2312.0-3+deb13u1"))))
        # Software that is not a dpkg package is judged by the version range alone.
        self.assertEqual(1, len(findings(rules, item("8.2512.0", "snap"))))
        for fixture in fixtures.values():
            self.assertTrue(fixture["positive"] and fixture["negative"])

    def test_cves_of_a_product_with_the_same_ubuntu_data_are_one_rule_and_binary_packages_are_told_apart(self):
        php = {"php:php": [[None, "8.5.12", None]]}
        fixed = {"php8.5": {"resolute": ["released", "8.5.4-0ubuntu1.5"]}}
        state = {"cves": {"CVE-2026-109618": cve("critical", php, fixed), "CVE-2026-109619": cve("critical", php, fixed, kev=True),
                          "CVE-2026-1": cve("low", {"php:php": [[None, "8.5.13", None]]}, fixed)}}
        rules, _, skipped = cve2feed.generate(state)
        self.assertEqual([], skipped)
        self.assertEqual(1, len(rules))
        rule = next(iter(rules.values()))
        self.assertEqual("php has known vulnerabilities", rule["name"])
        self.assertEqual("critical", rule["severity"])
        self.assertIn("CVE-2026-109618 (fixed in 8.5.12)", rule["message"])
        self.assertIn("CVE-2026-1 (fixed in 8.5.13)", rule["message"])
        item = lambda name, version: {"Name": name, "Version": version, "Source": "dpkg", "Publisher": "Ubuntu Developers"}
        self.assertEqual(1, len(findings(rules, item("php8.5-cli", "8.5.4-0ubuntu1.4"))))
        self.assertEqual([], findings(rules, item("php8.5-cli", "8.5.4-0ubuntu1.5")))
        # The metapackage and the PHP libraries are not PHP.
        self.assertEqual([], findings(rules, item("php-cli", "2:8.5+99ubuntu1")))
        self.assertEqual([], findings(rules, item("php-symfony-console", "7.4.7+dfsg-1ubuntu1")))
        self.assertEqual([], findings(rules, item("php-enum", "4.7.2-1")))

    def test_cves_fixed_in_different_versions_are_one_finding_that_tells_which_applies(self):
        ranges = {30: [[None, "6.9.13-55", None], ["7.0.0-0", "7.1.2-30", None]], 31: [[None, "6.9.13-56", None], ["7.0.0-0", "7.1.2-31", None]],
                  32: [[None, "6.9.13-57", None], ["7.0.0-0", "7.1.2-32", None]]}
        state = {"cves": {f"CVE-2026-1{n}": cve("medium", {"imagemagick:imagemagick": r}) for n, r in ranges.items()}}
        rules, skipped, = cve2feed.generate(state)[::2]
        self.assertEqual([], skipped)
        self.assertEqual(1, len(rules))
        rule = next(iter(rules.values()))
        self.assertIn("CVE-2026-130 (fixed in 6.9.13.55 / 7.1.2.30)", rule["message"])
        self.assertIn("CVE-2026-132 (fixed in 6.9.13.57 / 7.1.2.32)", rule["message"])
        item = lambda version: {"Name": "imagemagick", "Version": version, "Source": "dpkg"}
        self.assertEqual(1, len(findings(rules, item("8:7.1.2.18+dfsg1-1"))))
        self.assertEqual(1, len(findings(rules, item("8:7.1.2.31+dfsg1-1"))), "below the newest fix: at least one CVE applies")
        self.assertEqual([], findings(rules, item("8:7.1.2.32+dfsg1-1")))
        self.assertEqual(1, len(findings(rules, item("6.9.13.40"))))

    def test_a_package_that_only_shares_a_word_is_not_the_product(self):
        state = {"cves": {"CVE-2026-58014": cve("high", {"gnome:glib": [[None, "2.88.1", None]]},
                                                {"glib2.0": {"resolute": ["released", "2.88.0-1ubuntu0.1"], "jammy": ["released", "2.72.4-0ubuntu2.10"]}})}}
        rules, _, _ = cve2feed.generate(state)
        item = lambda name, version, **more: {"Name": name, "Version": version, "Source": "dpkg", **more}
        self.assertEqual([], findings(rules, item("libaccounts-glib0", "1.27-3")))
        self.assertEqual([], findings(rules, item("glib-networking", "2.80.1-1build2")))
        self.assertEqual([], findings(rules, item("gir1.2-glib-2.0", "2.88.0-1ubuntu0.1")))
        # gir1.2-glib-2.0 is built from glib2.0 on one release and from gobject-introspection (1.72.0) on another:
        # an agent that sends the source package decides by it, one that does not is not guessed at.
        self.assertEqual([], findings(rules, item("gir1.2-glib-2.0", "1.72.0-1", SourcePackage="gobject-introspection")))
        self.assertEqual([], findings(rules, item("gir1.2-glib-2.0", "1.72.0-1")))
        self.assertEqual(1, len(findings(rules, item("libglib2.0-0", "2.72.4-0ubuntu2.9", SourcePackage="glib2.0"))))
        self.assertEqual([], findings(rules, item("libglib2.0-0", "2.72.4-0ubuntu2.10", SourcePackage="glib2.0")))
        self.assertEqual(1, len(findings(rules, item("libglib2.0-0t64", "2.88.0-1ubuntu0"))))

    def test_the_source_package_of_a_binary_package_says_what_its_name_cannot(self):
        state = {"cves": {"CVE-2026-3": cve("high", {"gnu:gnutls": [[None, "3.8.13", None]]},
                                            {"gnutls28": {"resolute": ["released", "3.8.12-2ubuntu1.1"], "noble": ["needed", ""]}})}}
        rules, skipped, = cve2feed.generate(state)[::2]
        self.assertEqual([], skipped)
        item = lambda version, **more: {"Name": "libgnutls30t64", "Version": version, "Source": "dpkg", **more}
        # Agents 1.24.0+ send the source package: libgnutls30t64 is gnutls28, below the fix it is a finding.
        self.assertEqual(1, len(findings(rules, item("3.8.12-2ubuntu1.0", SourcePackage="gnutls28"))))
        self.assertEqual([], findings(rules, item("3.8.12-2ubuntu1.1", SourcePackage="gnutls28")))
        self.assertEqual([], findings(rules, item("3.8.12-2ubuntu1.2", SourcePackage="gnutls28")))
        # A package of another source package is not gnutls, whatever its name.
        self.assertEqual([], findings(rules, item("3.8.12-2ubuntu1.0", SourcePackage="something-else")))

    def test_a_source_the_cve_does_not_touch_is_not_reported(self):
        state = {"cves": {"CVE-2026-2": cve("high", {"mozilla:firefox": [[None, "150.0", None]]},
                                            {"firefox": {"noble": ["not-affected", ""], "resolute": ["not-affected", ""]}})}}
        rules, _, _ = cve2feed.generate(state)
        self.assertEqual([], findings(rules, {"Name": "firefox", "Version": "149.0", "Source": "dpkg"}))
        self.assertEqual(1, len(findings(rules, {"Name": "Mozilla Firefox", "Version": "149.0", "Source": "x"})))

    def test_the_upstream_project_and_ended_releases_do_not_decide_whether_ubuntu_is_affected(self):
        state = {"cves": {"CVE-2025-1125": cve("high", {"gnu:grub2": [[None, "2.12", None]]},
                                               {"grub2": {"jammy": ["not-affected", ""], "noble": ["not-affected", ""], "trusty": ["ignored", ""],
                                                          "upstream": ["needs-triage", ""]}})}}
        rules, _, skipped = cve2feed.generate(state)
        self.assertEqual([], skipped)
        item = lambda **more: {"Name": "grub2-common", "Version": "2.06-2ubuntu7.2", "Source": "dpkg", **more}
        self.assertEqual([], findings(rules, item(SourcePackage="grub2")))
        self.assertEqual([], findings(rules, item()))

    def test_a_bound_such_as_7_1_2_31_finds_debian_numbering(self):
        state = {"cves": {"CVE-2026-106580": cve("medium", {"imagemagick:imagemagick": [[None, "6.9.13-56", None], ["7.0.0-0", "7.1.2-31", None]]})}}
        rules, _, _ = cve2feed.generate(state)
        self.assertEqual(1, len(findings(rules, {"Name": "imagemagick", "Version": "8:7.1.2.18+dfsg1-1", "Source": "dpkg"})))
        self.assertEqual([], findings(rules, {"Name": "imagemagick", "Version": "8:7.1.2.31+dfsg1-1", "Source": "dpkg"}))

    def test_many_cves_fixed_in_one_release_are_one_finding(self):
        chrome = {"google:chrome": [[None, "156.0.8078.47", None]]}
        state = {"cves": {f"CVE-2026-{113000 + i}": cve("high", chrome) for i in range(300)}}
        rules, _, skipped = cve2feed.generate(state)
        self.assertEqual([], skipped)
        self.assertEqual(1, len(rules))
        rule = next(iter(rules.values()))
        self.assertEqual([], feed.rule_errors(rule, False))
        self.assertEqual(1, len(findings(rules, {"Name": "google-chrome-stable", "Version": "156.0.8078.46-1", "Source": "dpkg"})))
        self.assertEqual([], findings(rules, {"Name": "google-chrome-stable", "Version": "156.0.8078.47-1", "Source": "dpkg"}))
        self.assertEqual([], findings(rules, {"Name": "node-chrome-trace-event", "Version": "1.0.3-2", "Source": "dpkg"}))

    def test_generic_products_and_bounds_that_cannot_be_written_are_left_out(self):
        state = {"cves": {"CVE-2025-41244": cve("high", {"vmware:tools": [[None, "12.5.4", None]]}),
                          "CVE-2026-43630": cve("high", {"ggml:llama.cpp": [[None, "b7653", None]]})}}
        rules, _, skipped = cve2feed.generate(state)
        self.assertEqual({}, rules)
        self.assertEqual(2, len(skipped))

class Watchlist(unittest.TestCase):
    def record(self, cid, product="f5:nginx"):
        vendor, name = product.split(":")
        return {"cve": {"id": cid, "descriptions": [{"lang": "en", "value": "A flaw."}], "references": [], "lastModified": "2026-10-01T00:00:00.000",
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "CRITICAL", "baseScore": 9.8}}]},
                        "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{vendor}:{name}:*:*:*:*:*:*:*:*",
                                                                     "versionEndExcluding": "1.25.4"}]}]}]}}

    def test_the_watchlist_file_is_valid(self):
        products = cve2feed.load_watchlist()
        self.assertGreater(len(products), 10)
        self.assertIn("f5:nginx", products)
        self.assertEqual(len(products), len(set(products)))

    def test_the_score_is_kept_in_the_state(self):
        entry = cve2feed.state_entry(self.record("CVE-2026-1")["cve"])
        self.assertEqual((9.8, "critical"), (entry["cvss"], entry["severity"]))

    def test_a_product_is_taken_once_and_only_as_many_as_the_limit(self):
        state = {"cves": {}}
        asked = []

        def fetcher(product):
            asked.append(product)
            return [self.record("CVE-2026-" + str(len(asked)), product)]

        self.assertEqual(2, cve2feed.backfill(state, ["f5:nginx", "apache:http_server", "redis:redis"], 2, fetcher))
        self.assertEqual(["f5:nginx", "apache:http_server"], asked)
        self.assertEqual(["apache:http_server", "f5:nginx"], state["watched"])
        self.assertEqual(1, cve2feed.backfill(state, ["f5:nginx", "apache:http_server", "redis:redis"], 2, fetcher))
        self.assertEqual(["f5:nginx", "apache:http_server", "redis:redis"], asked, "the ones taken are not asked again")

    def test_a_product_that_failed_is_not_marked(self):
        state = {"cves": {}}

        def fetcher(product):
            yield self.record("CVE-2026-7")
            raise cve2feed.NvdError("the NVD stopped answering")

        with self.assertRaises(cve2feed.NvdError):
            cve2feed.backfill(state, ["f5:nginx"], 5, fetcher)
        self.assertEqual([], state.get("watched", []))
        self.assertIn("CVE-2026-7", state["cves"], "what came before the failure is kept")


# What the changelog of the vim packages of server-git names as fixed (the agent sends it as ",CVE-1,CVE-2,").
FIXED_CVES = ",CVE-2026-28417,CVE-2026-33412,CVE-2026-34982,CVE-2026-35177,CVE-2026-39881,CVE-2026-41411,CVE-2026-42307,CVE-2026-43961,CVE-2026-44656,CVE-2026-45130,CVE-2026-46483,CVE-2026-47162,CVE-2026-47167,CVE-2026-52858,CVE-2026-52859,CVE-2026-52860,CVE-2026-55693,CVE-2026-55892,CVE-2026-55895,CVE-2026-57452,CVE-2026-57455,CVE-2026-57456,CVE-2026-59856,CVE-2026-59857,CVE-2026-59858,CVE-2026-73071,CVE-2026-73072,CVE-2026-73073,CVE-2026-73074,CVE-2026-73076,CVE-2026-73077,CVE-2026-73078,"


class MetaPackages(unittest.TestCase):
    """Packages that carry the name of a product and not its version: `python3` of python3-defaults (osmc, Debian 11:
    3.9.2-3, the interpreter is python3.9 3.9.2-1+deb11u7) and `mesa-utils` of mesa-demos (9.0.0 is not a Mesa release)."""

    def rule_of(self, product):
        rules, _, skipped = cve2feed.generate({"cves": {"CVE-2026-1": cve("high", {product: [[None, "99.0", None]]})}})
        self.assertEqual([], skipped)
        return next(iter(rules.values()))

    def reported(self, rule, name, **fields):
        return feed.test(rule["select"], {"Name": name, "Version": "3.9.2-3", "Source": "dpkg", **fields})

    def test_the_metapackages_of_python_are_no_cpython(self):
        rule = self.rule_of("python:python")
        for name in ("python3", "python3-minimal", "python"):
            self.assertFalse(self.reported(rule, name), name)
            self.assertFalse(self.reported(rule, name, SourcePackage="python3-defaults"), name)
        for name in ("python3.9", "python3.12-minimal"):
            self.assertTrue(self.reported(rule, name), name)

    def test_edge_is_found_by_the_name_a_device_gives_it(self):
        # The CPE is "edge_chromium", which no device says: the rule matched nothing. The appx stub keeps an old version of its own.
        rule = self.rule_of("microsoft:edge_chromium")
        for name, source in (("Microsoft Edge", "registry"), ("microsoft-edge-stable", "dpkg")):
            self.assertTrue(self.reported(rule, name, Source=source), name)
        for name in ("Microsoft.MicrosoftEdge.Stable", "Microsoft.Edge.GameAssist", "Microsoft Edge WebView2 Runtime"):
            self.assertFalse(self.reported(rule, name, Source="appx"), name)

    def test_mesa_utils_is_no_mesa(self):
        rule = self.rule_of("mesa3d:mesa")
        for name in ("mesa-utils", "mesa-utils-bin"):
            self.assertFalse(self.reported(rule, name), name)
        self.assertTrue(self.reported(rule, "mesa"))


class GitServerVim(unittest.TestCase):
    """server-git (Ubuntu 22.04.5 jammy, kernel 5.15.0-203-generic, x86_64): the vim packages were removed, `xxd` (a helper built
    from the vim source, source package vim) stayed, and the shipped rule of vim still reported it: "xxd 2:8.2.3995-1ubuntu2.36: 169 CVEs
    (not yet assessed by Ubuntu)", critical. The items are the rows of its software inventory (read-only API, /devices/23/inventory)."""

    CONTEXT = ("jammy", "ubuntu")

    @staticmethod
    def row(name, source_package="vim"):
        return {"Name": name, "Version": "2:8.2.3995-1ubuntu2.36", "Publisher": "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>",
                "Source": "dpkg", "SourcePackage": source_package, "Candidate": None, "Origin": "Ubuntu", "Channel": None,
                "UpdateAvailable": False, "NoUpdateSource": False,
                "FixedCves": FIXED_CVES}

    @classmethod
    def reported(cls, item):
        """The CVEs the shipped rule of vim finds for one package of the device (the rule selects it, a CVE affects it)."""
        import cves
        # The key ends with a hash of the condition: find the rule by the product.
        # The CVEs are grouped by their version ranges, so a growing feed has more rules of vim, not one bigger: all of them count.
        rules = [json.loads(p.read_text()) for p in (Path(__file__).resolve().parent.parent / "rules" / "any").glob("org.cve-vim-*.json")]
        found = set()
        for rule in rules:
            if feed.test(rule["select"], item):
                found.update(cves.affecting(rule["cves"], item, *cls.CONTEXT))
        return sorted(found)

    def test_xxd_alone_is_not_vim(self):
        self.assertEqual([], self.reported(self.row("xxd")), "no editor is installed, only its hexdump helper")

    def test_the_editor_packages_are_still_found(self):
        # What the device had before the removal: vim itself has no SourcePackage (it is its own source), the rest names vim.
        for name, source_package in (("vim", None), ("vim-tiny", "vim"), ("vim-common", "vim"), ("vim-runtime", "vim")):
            self.assertTrue(self.reported(self.row(name, source_package)), name)

    def test_what_ubuntu_fixed_or_does_not_touch_in_jammy_is_not_reported_for_the_installed_vim(self):
        # The words of the Ubuntu tracker for vim in jammy (ubuntu.com/security/cves/<CVE>.json, checked against server-git): the NVD says
        # "before 8.2.4009" and the installed 8.2.3995 is below that, but 2:8.2.3995-1ubuntu2.9 carries the fix, and in CVE-2022-1160 the code is
        # not present. Judged by the NVD range alone these were reported as "not yet assessed by Ubuntu" (148 of the 169 CVEs of the finding).
        vim = lambda *ubuntu: {"vim:vim": [[None, ubuntu[0], None]]}
        state = {"cves": {
            "CVE-2022-0128": cve("high", vim("8.2.4009"), {"vim": {"jammy": ["released", "2:8.2.3995-1ubuntu2.9"]}}),
            "CVE-2022-1160": cve("high", vim("8.2.4647"), {"vim": {"jammy": ["not-affected", ""]}}),
            "CVE-2026-1": cve("high", vim("9.2.0100"), {"vim": {"jammy": ["released", "2:8.2.3995-1ubuntu2.40"]}}),
        }}
        rules, _, skipped = cve2feed.generate(state)
        self.assertEqual([], skipped)
        # One rule per group of CVEs with the same Ubuntu words: the CVEs of all of them are what the server judges for the package.
        rule = {"cves": [c for r in rules.values() for c in r["cves"]]}
        import cves
        item = lambda version: {"Name": "vim-tiny", "Version": version, "Source": "dpkg", "SourcePackage": "vim", "Origin": "Ubuntu"}

        # server-git: 2:8.2.3995-1ubuntu2.36 is at or after the first fix and the other CVE does not apply: only the newer fix is left.
        found = cves.affecting(rule["cves"], item("2:8.2.3995-1ubuntu2.36"), "jammy", "ubuntu")
        self.assertEqual(["CVE-2026-1"], sorted(found))
        self.assertEqual("update_available", found["CVE-2026-1"]["status"])
        # Below the first fix (an old jammy package) CVE-2022-0128 is a finding, the CVE that does not apply still is not.
        found = cves.affecting(rule["cves"], item("2:8.2.3995-1ubuntu2.8"), "jammy", "ubuntu")
        self.assertEqual(["CVE-2022-0128", "CVE-2026-1"], sorted(found))
        # At the newest fix nothing is left.
        self.assertEqual({}, cves.affecting(rule["cves"], item("2:8.2.3995-1ubuntu2.40"), "jammy", "ubuntu"))


class TooManyConditions(unittest.TestCase):
    """28 CVEs of FreeRDP with 8 version ranges were more than 64 conditions, and the whole rule was left out: none of them was found."""

    def test_overlapping_ranges_are_one(self):
        self.assertEqual([(None, "3.33.1", None)], cve2feed.merge_ranges([[(None, "3.33.1", None)], [("2.0.0", "3.32.0", None)]]))
        self.assertEqual([("1.0", "3.0", None)], cve2feed.merge_ranges([[("2.0", "3.0", None)], [("1.0", "2.0", None)]]))
        self.assertEqual([("1.0", None, "2.0"), ("2.1", "2.2", None)], cve2feed.merge_ranges([[("2.1", "2.2", None)], [("1.0", None, "2.0")]]))

    def test_the_rule_is_made_with_every_cve(self):
        state = {"cves": {f"CVE-2026-{1000 + i}": cve(products={"freerdp:freerdp": [[f"{i % 8 + 1}.0", f"{i % 8 + 1}.5", None], [None, "10.0", None]]})
                          for i in range(28)}}
        rules, _, skipped = cve2feed.generate(state)
        self.assertEqual(28, sum(len(r["cves"]) for r in rules.values()), skipped)
        for rule in rules.values():
            self.assertEqual([], feed.rule_errors(rule, False))


class WindowsOnly(unittest.TestCase):
    """CVE-2026-17545 (PHP reserved device names, "On Windows, ...") was a high finding of php8.5-* on Ubuntu."""

    def test_the_words_of_the_nvd(self):
        for text in ("On Windows, PHP's filesystem and stream APIs do not reject reserved device names",
                     "On Windows systems, the logger run by the updater deletes a file",
                     "A crash. *This bug only affects Firefox on Windows. Other operating systems are unaffected.*",
                     "Note: this issue only affects Windows. Other operating systems are not affected.",
                     "A command inject vulnerability allows an attacker to perform command injection on Windows applications that "
                     "indirectly depend on the CreateProcess function when the specific conditions are satisfied."):
            self.assertTrue(cve2feed.windows_only(text), text)
        for text in ("This issue only affects Windows and macOS.", "On Windows and Linux, a heap overflow",
                     "A buffer overflow in the parser, also reproducible on Windows.", "", None):
            self.assertFalse(cve2feed.windows_only(text), text)

    def test_it_is_no_hole_of_a_linux_package(self):
        entry = {"severity": "high", "kev": False, "desc": "On Windows, PHP does not reject reserved device names."}
        listed = cve2feed.cve_list("php", [("CVE-2026-17545", entry, [("8.5.0", "8.5.11", None)])])
        self.assertEqual(["windows"], listed[0]["os"])
        ubuntu = {"Name": "php8.5-curl", "Version": "8.5.4-0ubuntu1.9", "Source": "dpkg", "Origin": "Ubuntu", "SourcePackage": "php8.5"}
        self.assertEqual({}, cves.affecting(listed, ubuntu, "resolute", "ubuntu"))
        self.assertEqual({}, cves.affecting(listed, {"Name": "php", "Version": "8.5.4", "Source": "docker"}, None, "ubuntu"))
        windows = {"Name": "PHP", "Version": "8.5.4", "Source": "registry"}
        self.assertEqual(["CVE-2026-17545"], list(cves.affecting(listed, windows, None, "windows")))


if __name__ == "__main__":
    unittest.main()
