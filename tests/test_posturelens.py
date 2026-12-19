"""Test suite: every analyzer, shadow-rule edge cases, IAM privilege escalation, the YAML
parser, scoring, roadmap bucketing, a clean environment and the CLI end to end."""

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from posturelens import engine, risk, scoring  # noqa: E402
from posturelens.analyzers import detection, firewall, identity, logsources  # noqa: E402
from posturelens.attack import TECHNIQUES, covered_techniques  # noqa: E402
from posturelens.frameworks import controls  # noqa: E402
from posturelens.model import AnalyzerResult, Context, Finding, rate  # noqa: E402
from posturelens.netsets import address_set, covers, merge, service_set  # noqa: E402
from posturelens.yamlish import YamlError, loads, loads_all  # noqa: E402

SAMPLE = ROOT / "samples" / "northwind"
CTX = Context("Test Co", datetime(2026, 11, 30, 12, 0), "ransomware", 90)


def fw_rule(rid, action="accept", src="any", dst="any", service="any", from_zone="lan", to_zone="wan",
            logging=True, hits=10, enabled=True, addrs=None, svcs=None):
    return firewall._rule({"id": rid, "name": f"r{rid}", "action": action, "src": src, "dst": dst,
                           "service": service, "from_zone": from_zone, "to_zone": to_zone,
                           "logging": logging, "hit_count": hits, "enabled": enabled},
                          addrs or {}, svcs or {}, "fw")


def titles(findings):
    return [f.title for f in findings]


class NetsetTests(unittest.TestCase):
    def test_merge_adjacent_and_overlapping(self):
        self.assertEqual(merge([(5, 10), (1, 3), (4, 4), (9, 20)]), [(1, 20)])

    def test_union_covers_split_ranges(self):
        # Two /25s together cover a /24 even though neither does alone.
        outer = address_set(["10.0.0.0/25", "10.0.0.128/25"])
        inner = address_set("10.0.0.0/24")
        self.assertTrue(outer.contains(inner))
        self.assertFalse(address_set("10.0.0.0/25").contains(inner))

    def test_ranges_groups_and_any(self):
        objs = {"grp": ["web", "10.1.0.0/16"], "web": ["10.2.0.1-10.2.0.9"]}
        s = address_set("grp", objs)
        self.assertTrue(s.contains(address_set("10.2.0.5")))
        self.assertFalse(s.contains(address_set("10.2.0.10")))
        self.assertTrue(address_set("any").is_any)

    def test_services(self):
        svc = service_set(["tcp/8000-8100", "udp/53"])
        self.assertTrue(svc.allows("tcp", 8080))
        self.assertFalse(svc.allows("udp", 8080))
        self.assertTrue(service_set("any").contains(svc))
        self.assertFalse(svc.contains(service_set("any")))
        self.assertTrue(service_set("WEB", {"WEB": ["tcp/80", "tcp/443"]}).contains(service_set("tcp/443")))
        with self.assertRaises(ValueError):
            service_set("tcp/70000")

    def test_covers_requires_every_point(self):
        self.assertFalse(covers([(0, 10)], [(5, 11)]))
        self.assertTrue(covers([(0, 4), (5, 10)], [(3, 7)]))


class FirewallTests(unittest.TestCase):
    def test_any_any_rule(self):
        out = firewall.analyze_rules([fw_rule(1)])
        self.assertIn("Permit-any rule (any source, any destination, any service)", titles(out))
        self.assertEqual(out[0].severity, "critical")

    def test_internet_rdp_and_source_restricted_ssh(self):
        rules = [fw_rule(1, from_zone="wan", to_zone="lan", dst="10.0.0.5", service="tcp/3389"),
                 fw_rule(2, from_zone="wan", to_zone="dmz", src="198.51.100.7", dst="172.16.0.5", service="tcp/22")]
        out = firewall.analyze_rules(rules)
        rdp = next(f for f in out if "RDP" in f.title)
        ssh = next(f for f in out if "SSH" in f.title)
        self.assertEqual(rdp.severity, "critical")
        self.assertEqual(ssh.likelihood, 1)  # source restricted lowers likelihood

    def test_port_range_exposes_database(self):
        out = firewall.analyze_rules([fw_rule(1, from_zone="wan", dst="172.16.0.9", service="tcp/1000-4000")])
        exposure = next(f for f in out if "reachable from the internet" in f.title)
        for svc in ("RDP (tcp/3389)", "MySQL (tcp/3306)", "Microsoft SQL Server (tcp/1433)", "Oracle DB (tcp/1521)"):
            self.assertIn(svc, exposure.evidence)
        self.assertNotIn("SSH", exposure.evidence)

    def test_shadowed_conflicting_rule(self):
        rules = [fw_rule(1, src="10.0.0.0/16", dst="10.50.0.10", service="tcp/1433"),
                 fw_rule(2, action="deny", src="10.0.200.5", dst="10.50.0.10", service="tcp/1433")]
        out = [f for f in firewall.analyze_rules(rules) if f.title.startswith("Shadowed")]
        self.assertEqual(len(out), 1)
        self.assertIn("rule 2", out[0].evidence)

    def test_partial_overlap_is_not_shadowed(self):
        rules = [fw_rule(1, src="10.0.0.0/25", dst="10.50.0.10", service="tcp/443"),
                 fw_rule(2, action="deny", src="10.0.0.0/24", dst="10.50.0.10", service="tcp/443")]
        self.assertFalse(any(t.startswith(("Shadowed", "Redundant")) for t in titles(firewall.analyze_rules(rules))))

    def test_shadow_respects_zones_and_disabled_rules(self):
        different_zone = [fw_rule(1, src="10.0.0.0/8", service="tcp/443", from_zone="lan"),
                          fw_rule(2, action="deny", src="10.1.0.0/16", service="tcp/443", from_zone="dmz")]
        self.assertFalse(any(t.startswith("Shadowed") for t in titles(firewall.analyze_rules(different_zone))))
        disabled_first = [fw_rule(1, src="10.0.0.0/8", service="tcp/443", enabled=False),
                          fw_rule(2, action="deny", src="10.1.0.0/16", service="tcp/443")]
        self.assertFalse(any(t.startswith("Shadowed") for t in titles(firewall.analyze_rules(disabled_first))))

    def test_redundant_same_action(self):
        rules = [fw_rule(1, dst="10.9.0.0/16", service="tcp/80,tcp/443"), fw_rule(2, dst="10.9.1.0/24", service="tcp/443")]
        out = [f for f in firewall.analyze_rules(rules) if f.title.startswith("Redundant")]
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].severity, "low")

    def test_logging_broad_cidr_and_unused(self):
        rules = [fw_rule(1, src="10.0.0.0/8", dst="10.9.9.9", service="tcp/443", logging=False, hits=0)]
        t = titles(firewall.analyze_rules(rules))
        self.assertIn("Permit rule with traffic logging disabled", t)
        self.assertIn("Overly broad source range in permit rule", t)
        self.assertIn("Enabled rule with zero hits", t)

    def test_clean_rule_base(self):
        rules = [fw_rule(1, src="10.10.0.0/24", dst="10.20.0.5", service="tcp/443"),
                 fw_rule(2, action="deny", from_zone="any", to_zone="any")]
        self.assertEqual(firewall.analyze_rules(rules), [])

    def test_sample_rule_base(self):
        res = firewall.analyze(SAMPLE, CTX)
        t = titles(res.findings)
        self.assertEqual(res.stats["rules"], 16)
        self.assertIn("High-risk services reachable from the internet: Telnet", t)
        self.assertIn("High-risk services reachable from the internet: MySQL", t)
        self.assertTrue(any("rule 12 (deny-all)" in f.evidence and f.title.startswith("Shadowed") for f in res.findings))


def user(name, **kw):
    row = {"username": name, "enabled": "true", "mfa_enabled": "true", "last_logon": "2026-11-29",
           "password_never_expires": "false", "account_type": "user", "groups": "", "interactive_logon": "true"}
    row.update(kw)
    return row


class IdentityTests(unittest.TestCase):
    def run_users(self, rows, policy=None):
        return identity.analyze_users(rows, CTX, policy or {}, identity._Ids("IAM"))

    def test_privileged_without_mfa_is_critical(self):
        out = self.run_users([user("admin1", mfa_enabled="false", groups="Domain Admins")])
        f = next(f for f in out if f.title == "Privileged accounts without MFA")
        self.assertEqual(f.severity, "critical")

    def test_stale_and_never_logged_on(self):
        out = self.run_users([user("old", last_logon="2026-06-01"), user("ghost", last_logon="")])
        f = next(f for f in out if f.title.startswith("Stale user accounts"))
        self.assertIn("ghost (never logged on)", f.evidence)
        self.assertIn("old (last logon 182 days ago)", f.evidence)

    def test_disabled_accounts_ignored(self):
        self.assertEqual(self.run_users([user("x", enabled="false", mfa_enabled="false", last_logon="")]), [])

    def test_service_account_checks(self):
        out = self.run_users([user("svc-a", account_type="service", mfa_enabled="false", interactive_logon="true",
                                   password_never_expires="true", groups="Backup Operators")])
        t = titles(out)
        self.assertIn("Service account allows interactive logon", t)
        self.assertIn("Service account is a member of a privileged group", t)
        self.assertIn("Service account password never expires", t)
        self.assertNotIn("User accounts without MFA", t)  # service accounts are not MFA candidates

    def test_sod_and_sprawl_with_policy_override(self):
        rows = [user(f"da{i}", groups="Domain Admins") for i in range(3)]
        rows.append(user("pay", groups="Payments-Initiate;Payments-Approve"))
        t = titles(self.run_users(rows, {"max_domain_admins": 2}))
        self.assertIn("Domain Admins group sprawl", t)
        self.assertIn("Separation-of-duties conflict: Payments-Initiate + Payments-Approve", t)
        self.assertNotIn("Domain Admins group sprawl", titles(self.run_users(rows)))

    def test_aws_privilege_escalation_paths(self):
        data = {"principals": [
            {"arn": "role/passrole", "policies": [{"name": "p", "document": {"Statement": [
                {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "arn:x"}]}}]},
            {"arn": "role/half", "policies": [{"name": "p", "document": {"Statement": [
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:x"}]}}]},
            {"arn": "role/wild", "policies": [{"name": "p", "document": {"Statement": {
                "Effect": "Allow", "Action": "IAM:Put*", "Resource": "arn:x"}}}]},
            {"arn": "role/denied", "policies": [{"name": "p", "document": {"Statement": [
                {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}]}}]},
        ]}
        out = identity.analyze_aws(data, identity._Ids("IAM"))
        flagged = {f.assets[0] for f in out if f.title == "AWS IAM privilege-escalation path"}
        self.assertEqual(flagged, {"role/passrole", "role/wild"})
        wild = next(f for f in out if "role/wild" in f.assets)
        self.assertIn("iam:PutUserPolicy", wild.evidence)

    def test_aws_admin_wildcard(self):
        data = {"principals": [{"arn": "user/admin", "policies": [{"name": "Admin", "document": {
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}]}
        out = identity.analyze_aws(data, identity._Ids("IAM"))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].severity, "critical")

    def test_sample_identity(self):
        res = identity.analyze(SAMPLE, CTX)
        self.assertEqual(res.stats, {"accounts": 23, "aws_principals": 5})
        priv = next(f for f in res.findings if f.title == "Privileged accounts without MFA")
        self.assertEqual(set(priv.assets), {"b.osei", "d.kowalski"})
        esc = {f.assets[0].split("/")[-1] for f in res.findings if f.title == "AWS IAM privilege-escalation path"}
        self.assertEqual(esc, {"ci-deploy", "lambda-ops", "devops"})


class YamlTests(unittest.TestCase):
    def test_nested_maps_lists_and_scalars(self):
        doc = loads("""
title: Test   # comment
level: high
count: 3
ratio: 0.5
on: true
nothing: null
detection:
  selection:
    Image|endswith:
      - '\\powershell.exe'
      - "x # not a comment"
    Ids: [1, 2, 'three']
  condition: selection and not filter
tags:
  - attack.t1059.001
items:
  - name: a
    value: 1
  - name: b
""")
        self.assertEqual(doc["title"], "Test")
        self.assertEqual((doc["count"], doc["ratio"], doc["on"], doc["nothing"]), (3, 0.5, True, None))
        self.assertEqual(doc["detection"]["selection"]["Image|endswith"], ["\\powershell.exe", "x # not a comment"])
        self.assertEqual(doc["detection"]["selection"]["Ids"], [1, 2, "three"])
        self.assertEqual(doc["items"], [{"name": "a", "value": 1}, {"name": "b"}])

    def test_block_scalars_and_multi_documents(self):
        docs = loads_all("a: |\n  line one\n  line two\nb: >\n  folded\n  text\n---\nc: 1\n")
        self.assertEqual(docs[0]["a"], "line one\nline two")
        self.assertEqual(docs[0]["b"], "folded text")
        self.assertEqual(docs[1], {"c": 1})

    def test_bad_input_raises(self):
        with self.assertRaises(YamlError):
            loads("key: value\n   weird: indent\n")
        with self.assertRaises(YamlError):
            loads("just a sentence without a key\nmore\n")

    def test_every_sample_sigma_rule_parses(self):
        for path in (SAMPLE / "detections" / "sigma").glob("*.yml"):
            for doc in loads_all(path.read_text()):
                self.assertIn("title", doc, path.name)


class DetectionTests(unittest.TestCase):
    def test_technique_coverage_rules(self):
        self.assertIn("T1059.001", covered_techniques({"T1059"}))  # parent covers sub
        self.assertIn("T1566", covered_techniques({"T1566.001"}))  # sub counts for parent
        self.assertNotIn("T1059.003", covered_techniques({"T1059.001"}))

    def test_savedsearches_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "savedsearches.conf")
            p.write_text("[default]\nx = 1\n[A]\nsearch = a \\\n| b\naction.correlationsearch.annotations = "
                         '{"mitre_attack": ["T1003.001"]}\ndisabled = 0\n[B]\nmitre_attack = T1490\ndisabled = 1\n')
            recs = {r["title"]: r for r in detection.parse_savedsearches(p)}
        self.assertEqual(set(recs), {"A", "B"})
        self.assertEqual(recs["A"]["techniques"], {"T1003.001"})
        self.assertFalse(recs["B"]["enabled"])

    def test_sample_blind_spots(self):
        res = detection.analyze(SAMPLE, CTX)
        blind = {f.assets[0].split()[0] for f in res.findings if f.title.startswith("Detection blind spot")}
        self.assertIn("T1486", blind)          # only a deprecated rule exists
        self.assertIn("T1490", blind)          # Splunk rule disabled
        self.assertNotIn("T1003.001", blind)   # covered by an enabled Sigma rule
        self.assertNotIn("T1566", blind)       # covered via sub-technique T1566.001
        self.assertIn("A matching rule exists but is disabled", next(
            f.evidence for f in res.findings if "T1490" in f.title))
        self.assertEqual(res.stats["rules"], 16)

    def test_profiles_change_blind_spots(self):
        cloud = detection.analyze(SAMPLE, Context("x", CTX.as_of, "cloud"))
        self.assertTrue(any("T1530" in f.title for f in cloud.findings))


class LogSourceTests(unittest.TestCase):
    def test_missing_and_stale(self):
        rows = [
            {"source": "fw", "type": "firewall", "host": "a", "last_seen": "2026-11-30T11:59:00", "expected_interval_minutes": "5"},
            {"source": "dc", "type": "identity", "host": "b", "last_seen": "2026-11-28T12:00:00", "expected_interval_minutes": "5"},
            {"source": "edr", "type": "edr", "host": "c", "last_seen": "2026-11-30T11:30:00", "expected_interval_minutes": "15"},
            {"source": "proxy", "type": "proxy", "host": "d", "last_seen": "", "expected_interval_minutes": "15"},
        ]
        out = logsources.analyze_inventory(rows, CTX)
        t = titles(out)
        self.assertIn("Critical log source not onboarded: DNS query logs", t)
        self.assertIn("Critical log source not onboarded: Cloud control-plane audit (CloudTrail / Azure Activity)", t)
        self.assertNotIn("Stale log feed: edr", t)  # 30 min silence is within 3 x 15 min
        self.assertEqual(next(f for f in out if f.title == "Stale log feed: dc").severity, "high")
        self.assertEqual(next(f for f in out if f.title == "Stale log feed: proxy").severity, "medium")


class ScoringAndRiskTests(unittest.TestCase):
    def f(self, fid, l, i, effort="medium", csf=("PR.AA",)):
        return Finding(fid, "identity", fid, l, i, "e", "r", controls(list(csf), ["8"], ["5"]), [], effort)

    def test_rate_matrix(self):
        self.assertEqual([rate(5, 4), rate(4, 3), rate(2, 3), rate(1, 5)], ["critical", "high", "medium", "low"])
        with self.assertRaises(ValueError):
            self.f("bad", 6, 1)

    def test_unknown_control_rejected(self):
        with self.assertRaises(KeyError):
            controls(["PR.XX"], [], [])

    def test_scoring_formula(self):
        assessed = {"NIST CSF": {"PR.AA", "DE.CM"}, "PCI DSS": {"8"}, "CIS": {"5"}}
        # Three criticals on PR.AA = 6 penalty points = one half-life.
        result = AnalyzerResult("x", [self.f(f"c{i}", 5, 4) for i in range(3)], assessed)
        s = scoring.score([result])
        self.assertAlmostEqual(s["categories"]["PR.AA"]["score"], 2.5)
        self.assertEqual(s["categories"]["DE.CM"]["score"], 5.0)
        self.assertFalse(s["categories"]["RS.MA"]["assessed"])
        self.assertAlmostEqual(s["functions"]["PR"]["score"], 2.5)
        self.assertAlmostEqual(s["overall"], (2.5 + 5.0) / 2 * 20)
        self.assertAlmostEqual(s["pci"]["8"]["score"], 50.0)
        self.assertIsNone(s["pci"]["3"]["score"])
        self.assertEqual(scoring.tier(2.5), "Defined")

    def test_roadmap_buckets_and_quick_wins(self):
        items = [self.f("a", 5, 4, "high"), self.f("b", 2, 4, "low"), self.f("c", 3, 3, "high"),
                 self.f("d", 1, 3, "low"), self.f("e", 1, 2, "medium")]
        waves = {r["finding_id"]: (r["wave"], r["quick_win"]) for r in risk.roadmap(items)}
        self.assertEqual(waves["a"], ("30 days", False))   # risk 20
        self.assertEqual(waves["b"], ("30 days", True))    # risk 8, low effort
        self.assertEqual(waves["c"], ("60 days", False))   # risk 9, high effort
        self.assertEqual(waves["d"], ("60 days", False))   # low effort but risk 3
        self.assertEqual(waves["e"], ("90 days", False))
        order = [r["finding_id"] for r in risk.register(items)]
        self.assertEqual(order[0], "a")


class EndToEndTests(unittest.TestCase):
    def test_sample_assessment(self):
        a = engine.assess(SAMPLE)
        self.assertEqual(a["client"], "Northwind Financial (synthetic)")
        self.assertEqual(a["not_assessed"], [])
        self.assertGreater(a["counts"]["critical"], 0)
        self.assertTrue(0 < a["scores"]["overall"] < 100)
        ids = [f.id for f in a["findings"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_clean_environment_has_no_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp)
            (ev / "engagement.json").write_text(json.dumps({"client": "Clean Co", "as_of": "2026-11-30T12:00:00"}))
            (ev / "firewall").mkdir()
            (ev / "firewall" / "fw.json").write_text(json.dumps({"rules": [
                {"id": 1, "name": "web", "from_zone": "lan", "to_zone": "dmz", "src": "10.1.0.0/24",
                 "dst": "172.16.0.5", "service": "tcp/443", "action": "accept", "logging": True, "hit_count": 9},
                {"id": 2, "name": "deny", "action": "deny", "logging": True, "hit_count": 9}]}))
            (ev / "identity").mkdir()
            with (ev / "identity" / "users.csv").open("w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(user("a")))
                w.writeheader()
                w.writerow(user("a", groups="Domain Admins"))
                w.writerow(user("b"))
            (ev / "detections").mkdir()
            tags = sorted(TECHNIQUES)
            (ev / "detections" / "all.yml").write_text(
                "title: Full coverage\nstatus: stable\ntags:\n" + "".join(f"  - attack.{t.lower()}\n" for t in tags))
            with (ev / "logsources.csv").open("w", newline="") as fh:
                fh.write("source,type,host,last_seen,expected_interval_minutes\n")
                for t in ("firewall", "edr", "dns", "identity", "cloud_audit"):
                    fh.write(f"{t},{t},h,2026-11-30T11:55:00,5\n")
            a = engine.assess(ev)
        self.assertEqual(a["findings"], [], [f.title for f in a["findings"]])
        self.assertEqual(a["scores"]["overall"], 100.0)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, "-m", "posturelens", "assess", "--evidence", str(SAMPLE),
                                "--out", tmp, "--fail-on", "critical", "--format", "full"],
                               cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("posture", r.stdout)
            for name in ("report.html", "report.md", "findings.json", "risk_register.csv", "roadmap.csv"):
                self.assertTrue(Path(tmp, name).stat().st_size > 0, name)
            html = Path(tmp, "report.html").read_text()
            self.assertIn("<svg", html)
            self.assertNotIn("http://", html.replace("http://www.w3.org", ""))  # self-contained
            data = json.loads(Path(tmp, "findings.json").read_text())
            self.assertEqual(len(data["findings"]), sum(data["counts"].values()))
            bad = subprocess.run([sys.executable, "-m", "posturelens", "assess", "--evidence", "/nope", "--out", tmp],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
