"""Unit tests of the ATT&CK list and the rules that name techniques: python -m unittest discover -s tests -p 'test_*.py'"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import attack2feed  # noqa: E402
import feed  # noqa: E402
import sigma2feed  # noqa: E402

BUNDLE = {"type": "bundle", "objects": [
    {"type": "x-mitre-collection", "x_mitre_version": "99.0"},
    {"type": "attack-pattern", "name": "Brute Force", "external_references": [{"source_name": "mitre-attack", "external_id": "T1110"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]},
    {"type": "attack-pattern", "name": "Password Spraying", "external_references": [{"source_name": "mitre-attack", "external_id": "T1110.003"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]},
    {"type": "attack-pattern", "name": "Gone", "revoked": True, "external_references": [{"source_name": "mitre-attack", "external_id": "T1111"}]},
    {"type": "attack-pattern", "name": "Old", "x_mitre_deprecated": True, "external_references": [{"source_name": "mitre-attack", "external_id": "T1112"}]},
    {"type": "malware", "name": "Not a technique", "external_references": [{"source_name": "mitre-attack", "external_id": "S0001"}]},
]}


class AttackTest(unittest.TestCase):
    def test_only_current_techniques_are_listed(self):
        found = attack2feed.techniques(BUNDLE)
        self.assertEqual(["T1110", "T1110.003"], list(found))
        self.assertEqual({"name": "Brute Force", "tactics": ["credential-access"]}, found["T1110"])
        self.assertEqual("99.0", attack2feed.version(BUNDLE))

    def test_the_data_of_the_feed_is_the_list_of_attack(self):
        known = feed.attack_techniques()
        self.assertGreater(len(known), 500)
        self.assertIn("T1110", known)

    def test_a_rule_names_known_techniques_only(self):
        rule = {"key": "org.x", "name": "x", "severity": "high", "platform": "linux", "source": "software",
                "when": {"field": "Name", "op": "eq", "value": "x"}, "message": "x"}
        self.assertEqual([], feed.rule_errors({**rule, "attack": ["T1110", "T1110.003"]}, False))
        for bad in (["T9999"], ["t1110"], ["T1110", "T1110"], "T1110", [1110], [f"T{1000 + i}" for i in range(11)]):
            self.assertTrue([e for e in feed.rule_errors({**rule, "attack": bad}, False) if e.startswith("attack")], bad)

    def test_the_tags_of_a_sigma_rule_are_its_techniques(self):
        doc = {"tags": ["attack.execution", "attack.t1059.001", "attack.T1105", "attack.t9999", "attack.t1059.001"]}
        self.assertEqual(["T1059.001", "T1105"], sigma2feed.attack_ids(doc))
        self.assertEqual([], sigma2feed.attack_ids({}))


if __name__ == "__main__":
    unittest.main()
