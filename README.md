# PostureLens

**Automated security posture assessment: evidence in, consultant-grade gap assessment out.**

A typical security posture assessment takes a consulting team about two weeks. They review firewall rule bases, pull identity exports, check what the SIEM can actually detect and whether the logs are even arriving, map every gap to NIST CSF, PCI DSS and CIS, then build a risk register and a remediation roadmap for the readout. PostureLens automates the analysis part. Point it at an evidence folder and in seconds it produces:

- an executive HTML report with charts
- framework-mapped findings with the evidence behind each one
- a 5x5 risk register
- a 30/60/90-day roadmap

It is pure Python standard library, with no dependencies and no network calls, so it runs on a locked-down client laptop.

```
$ python -m posturelens assess --evidence samples/northwind --out out/northwind
Northwind Financial (synthetic): posture 44.2/100 (Defined), 6 critical, 26 high, 14 medium, 8 low
  GV Govern     3.97  Managed
  ID Identify   2.99  Defined
  PR Protect    1.18  Developing
  DE Detect     0.70  Initial
  RS Respond     n/a  Not assessed
  RC Recover     n/a  Not assessed
Top risks:
  [CRITICAL] 25  FW-002   High-risk services reachable from the internet: RDP
  [CRITICAL] 25  FW-006   Permit-any rule (any source, any destination, any service)
  [CRITICAL] 25  FW-008   High-risk services reachable from the internet: MySQL
  [CRITICAL] 20  FW-001   High-risk services reachable from the internet: Telnet
  [CRITICAL] 20  IAM-008  Privileged accounts without MFA
  [CRITICAL] 20  IAM-013  AWS principal with full administrator wildcard (Action * on Resource *)
  [HIGH    ] 16  LOG-001  Critical log source not onboarded: DNS query logs
  [HIGH    ] 15  IAM-004  Service account is a member of a privileged group
  ...
```

Download [`docs/sample-report/report.html`](docs/sample-report/report.html) and open it in a browser to see the full executive report, or read [`report.md`](docs/sample-report/report.md) on GitHub.

## What it analyzes

| Analyzer | Evidence | Checks | Frameworks |
|---|---|---|---|
| **Firewall rule base** | FortiGate-style JSON (address/service objects and groups) or generic CSV | Permit-any rules; RDP, SMB, Telnet, database and other high-risk services exposed to the internet (with likelihood lowered when the source is restricted); **shadowed and redundant rules**; logging disabled; sources/destinations wider than a /16; rules with zero hits | NIST CSF PR.IR, PR.PS, ID.RA, DE.CM · PCI DSS 1, 10 · CIS 4, 12, 13 |
| **Identity: directory** | AD / Entra ID user export (CSV) | Privileged and standard accounts without MFA; stale accounts; Domain Admins sprawl; service accounts with interactive logon, privileged group membership or non-expiring passwords; separation-of-duties conflicts (e.g. Payments-Initiate + Payments-Approve) | PR.AA, GV.RR, ID.AM · PCI DSS 7, 8 · CIS 5, 6 |
| **Identity: AWS IAM** | Principals and policy documents (JSON) | Full-admin wildcards; service-wide wildcards; **18 known IAM privilege-escalation paths** evaluated per principal across all of its policies (iam:PassRole + ec2:RunInstances, iam:CreatePolicyVersion, lambda:UpdateFunctionCode, …) | PR.AA · PCI DSS 7 · CIS 6 |
| **Detection coverage** | Sigma YAML rules and Splunk `savedsearches.conf` | ATT&CK coverage per tactic over 67 techniques; **blind spots for a threat profile** (ransomware, cloud takeover or business email compromise); disabled, untagged or unparseable rules | DE.CM, DE.AE · PCI DSS 10, 11 · CIS 8, 13 |
| **Log source health** | SIEM log source inventory (CSV) | Critical telemetry not onboarded (firewall, EDR, DNS, identity, cloud audit); stale feeds, with 24+ hours of silence on a critical source rated high | DE.CM, ID.AM · PCI DSS 10 · CIS 8 |

That is 27 checks across 4 analyzers. Every finding carries:

- likelihood and impact
- the exact evidence that triggered it
- the affected assets
- remediation
- an effort estimate
- validated control mappings (a typo in a control id fails the test suite)

### How shadow analysis works

Rule A shadows a later rule B when every packet B could match is also matched by A. PostureLens checks this exactly, without comparing strings. It turns zones, source and destination addresses, and protocol/port services into merged integer intervals, then checks containment dimension by dimension. That makes it correct for:

- CIDRs inside larger CIDRs
- address ranges (`10.0.0.1-10.0.0.50`)
- nested address and service groups
- port ranges
- unions, such as two /25 objects that together cover a /24

If A and B have different actions, B is **shadowed**: it never takes effect, which usually means a block rule nobody realizes is dead. If they have the same action, B is **redundant**.

### How the detection gap analysis works

Sigma `tags` (`attack.t1003.001`) and Splunk Enterprise Security annotations (`{"mitre_attack": ["T1558.003"]}`) are mapped onto a bundled 67-technique ATT&CK Enterprise matrix. A parent-technique rule covers its sub-techniques, and a sub-technique rule counts toward its parent. Rules that are disabled or deprecated don't count. The selected threat profile then lists the techniques that adversary relies on, and each uncovered one becomes a finding. The report renders the result as an ATT&CK heatmap: covered, blind spot, disabled-only, or not covered.

Sigma is parsed with a small, tested YAML-subset parser (`posturelens/yamlish.py`) so there are no third-party dependencies.

## Deliverables

`posturelens assess` writes five files:

| File | Contents |
|---|---|
| `report.html` | One self-contained executive report with inline SVG charts and no external assets: posture score gauge, NIST CSF function radar, severity chart, 5x5 risk matrix, top 10 risks, 30/60/90 roadmap lanes, ATT&CK coverage heatmap, PCI DSS requirement bars, CSF category table, and a per-finding appendix with evidence |
| `report.md` | The same content as Markdown, for wikis and tickets |
| `findings.json` | Machine-readable findings, scores, stats, register and roadmap, for GRC tools or a SIEM |
| `risk_register.csv` | Risk ID, likelihood, impact, inherent risk, rating, owner, treatment, remediation, control mappings |
| `roadmap.csv` | Wave, action, risk, effort, quick-win flag, owner |

## Methodology

**Assessed vs not assessed.** A control is only scored if an analyzer reviewed evidence for it. Controls with no evidence are reported as *not assessed*, never as passing. That's why Respond and Recover show `n/a` in the sample.

**Risk.** Each finding has a likelihood and impact from 1-5. Risk = likelihood x impact:
- 20-25 critical
- 12-19 high
- 6-11 medium
- 1-5 low

**Penalties.** Every finding adds a penalty to each control it maps to: critical 2, high 1, medium 0.5, low 0.25.

**Scores** decay with a half-life, so the score still separates "bad" from "very bad" instead of clamping to zero:

```
NIST CSF category score  = 5   x 0.5 ^ (penalty / 6)     # 0-5; three criticals halve it
NIST CSF function score  = mean of assessed categories in the function
PCI DSS / CIS score      = 100 x 0.5 ^ (penalty / 6)     # percent
Overall posture (0-100)  = mean of assessed function scores x 20
```

**Maturity bands:**
- 0-1 Initial
- 1-2 Developing
- 2-3 Defined
- 3-4 Managed
- 4-5 Optimized

These are PostureLens bands, not the official CSF Implementation Tiers.

**Roadmap.**
- **30 days:** risk ≥ 15, or risk ≥ 8 with low effort
- **60 days:** risk ≥ 8, or low effort
- **90 days:** everything else

A finding is a quick win when its effort is low and its risk is 6 or more.

## How a consultant uses this

1. **Scoping.** Agree on in-scope environments, the threat profile that matches the client (a bank gets `ransomware` or `bec`, a SaaS company gets `cloud`), and the as-of date. Record them in `engagement.json`.
2. **Evidence collection.** Request exports from the client teams:
   - Network: firewall policy exports
   - IAM: user exports with group membership, MFA and last-logon fields
   - Cloud: IAM policies (for example from `aws iam get-account-authorization-details`)
   - SOC: Sigma or SIEM correlation rules and the log source health inventory

   Drop them into the folder layout below.
3. **Assessment.** Run `posturelens assess`. Validate the top findings with the client owners, since the tool says what to look at but the consultant confirms it. Re-run as evidence is corrected.
4. **Readout.** Present `report.html` to leadership: the score, the radar and the top 10 risks. Hand `risk_register.csv` and `roadmap.csv` to the program team, and track the 30/60/90 waves to closure.

```
evidence/
├── engagement.json            client, as_of, scope, threat_profile, stale_account_days
├── firewall/*.json | *.csv    one file per device rule base
├── identity/users.csv
├── identity/aws_iam.json
├── identity/policy.json       optional: privileged groups, SoD pairs, Domain Admins threshold
├── detections/**/*.yml        Sigma rules
├── detections/*.conf          Splunk savedsearches.conf
└── logsources.csv
```

Any analyzer whose evidence is missing is skipped and listed as not assessed.

## Usage

Requires Python 3.10+ and nothing else.

```bash
git clone https://github.com/farez998/posturelens && cd posturelens
python -m posturelens assess --evidence samples/northwind --out out/northwind
python -m posturelens assess --evidence samples/northwind --out out/cloud --profile cloud --format full
# CI / continuous assurance: exit code 1 if anything is high or worse
python -m posturelens assess --evidence path/to/evidence --out out --fail-on high
```

## Sample engagement

`samples/northwind/` is a **synthetic** client, Northwind Financial, built from fabricated data with private and RFC 5737 documentation IPs. Its evidence includes:

- a FortiGate edge rule base with a temporary any-any rule that silently kills the deny-all, vendor RDP open to the internet, and a MySQL reporting database exposed
- a branch ASA allowing Telnet from outside
- 23 directory accounts, including Domain Admins without MFA, a service account in Domain Admins, and a payments separation-of-duties conflict
- five AWS principals with wildcard admin and three privilege-escalation paths
- 16 Sigma and Splunk detections with a disabled shadow-copy rule
- a log inventory missing DNS, with a branch firewall that went silent

## Tests

```bash
python -m unittest discover -s tests -v
```

There are 39 tests. They cover:
- every analyzer
- shadow analysis edge cases: partial overlaps, unions of objects, zones, disabled rules
- the IAM escalation paths, including wildcard actions and Deny statements
- the YAML parser, including block scalars, multi-document files and malformed input
- the scoring formula and roadmap bucketing
- a **clean environment that must produce zero findings and a score of 100**
- an end-to-end CLI run that checks every deliverable and that the HTML is self-contained

GitHub Actions runs them on Python 3.10 and 3.12.

## Roadmap

- [ ] Palo Alto and Cisco ASA native config parsers
- [ ] Microsoft Sentinel analytics rule and QRadar rule import for detection coverage
- [ ] Azure RBAC and GCP IAM analyzers
- [ ] Vulnerability scan import (Qualys / Nessus CSV) mapped to PCI DSS 6 and 11
- [ ] Trend view comparing two assessments

## Disclaimer

PostureLens supports, and does not replace, a qualified assessor. Findings are generated from the evidence provided and should be validated with the system owners. Compliance scores are indicative and are not a PCI DSS Report on Compliance.

## License

MIT
