# Security Posture Assessment: Northwind Financial (synthetic)

As of 2026-11-30 · PostureLens 0.1.0 · threat profile: Human-operated ransomware

**Scope:** Edge and branch firewalls, Active Directory, AWS production account, SIEM detections and log sources

## Executive summary

Northwind Financial (synthetic) scores 44.2 out of 100 (Defined) across the assessed NIST CSF 2.0 functions. The review produced 54 findings: 6 critical, 26 high, 14 medium and 8 low.

The weakest function is Detect (0.7/5, Initial); the strongest is Govern (4.0/5).

Critical exposures that need action this month: High-risk services reachable from the internet: RDP; Permit-any rule (any source, any destination, any service); High-risk services reachable from the internet: MySQL; High-risk services reachable from the internet: Telnet; Privileged accounts without MFA.

Enabled SIEM detections cover 22% of the bundled ATT&CK techniques; 14 techniques used by human-operated ransomware actors have no detection.

The 30-day wave holds 21 actions, 14 of them quick wins, retiring 319 of 602 total risk points.

## NIST CSF 2.0 maturity

| Function | Score (0-5) | Maturity |
|---|---|---|
| GV Govern | 3.97 | Managed |
| ID Identify | 2.99 | Defined |
| PR Protect | 1.18 | Developing |
| DE Detect | 0.70 | Initial |
| RS Respond | n/a | Not assessed |
| RC Recover | n/a | Not assessed |

| Category | Score | Maturity |
|---|---|---|
| GV.RR Roles, Responsibilities, and Authorities | 3.97 | Managed |
| ID.AM Asset Management | 3.54 | Managed |
| ID.RA Risk Assessment | 2.43 | Defined |
| PR.AA Identity Management, Authentication, and Access Control | 0.72 | Initial |
| PR.PS Platform Security | 1.32 | Developing |
| PR.IR Technology Infrastructure Resilience | 1.49 | Developing |
| DE.CM Continuous Monitoring | 0.54 | Initial |
| DE.AE Adverse Event Analysis | 0.86 | Initial |

## PCI DSS v4.0 requirements

| Requirement | Score |
|---|---|
| 1. Install and Maintain Network Security Controls | 28% |
| 2. Apply Secure Configurations to All System Components | 100% |
| 3. Protect Stored Account Data | not assessed |
| 4. Protect Cardholder Data with Strong Cryptography During Transmission Over Open, Public Networks | not assessed |
| 5. Protect All Systems and Networks from Malicious Software | not assessed |
| 6. Develop and Maintain Secure Systems and Software | not assessed |
| 7. Restrict Access to System Components and Cardholder Data by Business Need to Know | 32% |
| 8. Identify Users and Authenticate Access to System Components | 36% |
| 9. Restrict Physical Access to Cardholder Data | not assessed |
| 10. Log and Monitor All Access to System Components and Cardholder Data | 11% |
| 11. Test Security of Systems and Networks Regularly | 17% |
| 12. Support Information Security with Organizational Policies and Programs | not assessed |

## Top 10 risks

| Risk | Finding | Rating | L x I | Owner |
|---|---|---|---|---|
| R-FW-002 | High-risk services reachable from the internet: RDP | CRITICAL | 5 x 5 = 25 | Network Security |
| R-FW-006 | Permit-any rule (any source, any destination, any service) | CRITICAL | 5 x 5 = 25 | Network Security |
| R-FW-008 | High-risk services reachable from the internet: MySQL | CRITICAL | 5 x 5 = 25 | Network Security |
| R-FW-001 | High-risk services reachable from the internet: Telnet | CRITICAL | 5 x 4 = 20 | Network Security |
| R-IAM-008 | Privileged accounts without MFA | CRITICAL | 4 x 5 = 20 | Identity & Access Management |
| R-IAM-013 | AWS principal with full administrator wildcard (Action * on Resource *) | CRITICAL | 4 x 5 = 20 | Identity & Access Management |
| R-LOG-001 | Critical log source not onboarded: DNS query logs | HIGH | 4 x 4 = 16 | Security Operations (SIEM Engineering) |
| R-IAM-004 | Service account is a member of a privileged group | HIGH | 3 x 5 = 15 | Identity & Access Management |
| R-IAM-007 | Service account is a member of a privileged group | HIGH | 3 x 5 = 15 | Identity & Access Management |
| R-IAM-015 | AWS IAM privilege-escalation path | HIGH | 3 x 5 = 15 | Identity & Access Management |

## Remediation roadmap

### 30 days (21 actions)

- [ ] **FW-002** High-risk services reachable from the internet: RDP (risk 25, effort low, quick win)
- [ ] **FW-006** Permit-any rule (any source, any destination, any service) (risk 25, effort low, quick win)
- [ ] **FW-008** High-risk services reachable from the internet: MySQL (risk 25, effort low, quick win)
- [ ] **FW-001** High-risk services reachable from the internet: Telnet (risk 20, effort low, quick win)
- [ ] **IAM-008** Privileged accounts without MFA (risk 20, effort low, quick win)
- [ ] **IAM-013** AWS principal with full administrator wildcard (Action * on Resource *) (risk 20, effort medium)
- [ ] **LOG-001** Critical log source not onboarded: DNS query logs (risk 16, effort medium)
- [ ] **IAM-004** Service account is a member of a privileged group (risk 15, effort medium)
- [ ] **IAM-007** Service account is a member of a privileged group (risk 15, effort medium)
- [ ] **IAM-015** AWS IAM privilege-escalation path (risk 15, effort medium)
- [ ] **IAM-016** AWS IAM privilege-escalation path (risk 15, effort medium)
- [ ] **IAM-018** AWS IAM privilege-escalation path (risk 15, effort medium)
- [ ] **IAM-001** Separation-of-duties conflict: Payments-Initiate + Payments-Approve (risk 12, effort low, quick win)
- [ ] **IAM-003** Service account allows interactive logon (risk 12, effort low, quick win)
- [ ] **IAM-010** Stale privileged accounts (no logon in 90+ days) (risk 12, effort low, quick win)
- [ ] **LOG-002** Stale log feed: ASA branch (risk 12, effort low, quick win)
- [ ] **FW-003** Permit rule with traffic logging disabled (risk 9, effort low, quick win)
- [ ] **FW-007** Permit rule with traffic logging disabled (risk 9, effort low, quick win)
- [ ] **FW-010** Shadowed rule: never matches and its action conflicts with the rule above it (risk 9, effort low, quick win)
- [ ] **FW-013** Shadowed rule: never matches and its action conflicts with the rule above it (risk 9, effort low, quick win)
- [ ] **LOG-003** Stale log feed: Domain controller 2 (risk 9, effort low, quick win)

### 60 days (31 actions)

- [ ] **DET-001** Detection blind spot: T1133 External Remote Services (risk 12, effort medium)
- [ ] **DET-002** Detection blind spot: T1047 Windows Management Instrumentation (risk 12, effort medium)
- [ ] **DET-003** Detection blind spot: T1569.002 Service Execution (risk 12, effort medium)
- [ ] **DET-004** Detection blind spot: T1562.001 Disable or Modify Tools (risk 12, effort medium)
- [ ] **DET-005** Detection blind spot: T1070.001 Clear Windows Event Logs (risk 12, effort medium)
- [ ] **DET-006** Detection blind spot: T1087.002 Domain Account Discovery (risk 12, effort medium)
- [ ] **DET-007** Detection blind spot: T1482 Domain Trust Discovery (risk 12, effort medium)
- [ ] **DET-008** Detection blind spot: T1021.002 SMB/Windows Admin Shares (risk 12, effort medium)
- [ ] **DET-009** Detection blind spot: T1570 Lateral Tool Transfer (risk 12, effort medium)
- [ ] **DET-010** Detection blind spot: T1219 Remote Access Software (risk 12, effort medium)
- [ ] **DET-011** Detection blind spot: T1567.002 Exfiltration to Cloud Storage (risk 12, effort medium)
- [ ] **DET-012** Detection blind spot: T1486 Data Encrypted for Impact (risk 12, effort medium)
- [ ] **DET-013** Detection blind spot: T1490 Inhibit System Recovery (risk 12, effort medium)
- [ ] **DET-014** Detection blind spot: T1489 Service Stop (risk 12, effort medium)
- [ ] **IAM-009** User accounts without MFA (risk 12, effort medium)
- [ ] **IAM-012** Domain Admins group sprawl (risk 12, effort medium)
- [ ] **FW-004** Overly broad source range in permit rule (risk 9, effort medium)
- [ ] **IAM-014** AWS service-wide wildcard permissions (risk 9, effort medium)
- [ ] **IAM-017** AWS service-wide wildcard permissions (risk 9, effort medium)
- [ ] **DET-015** Low detection coverage in 8 of 12 ATT&CK tactics (risk 9, effort high)
- [ ] **DET-016** Detection rules deployed but disabled (risk 6, effort low, quick win)
- [ ] **IAM-011** Stale user accounts (no logon in 90+ days) (risk 6, effort low, quick win)
- [ ] **LOG-004** Stale log feed: Web proxy (risk 6, effort low, quick win)
- [ ] **DET-017** Detections without ATT&CK mapping (risk 4, effort low)
- [ ] **FW-014** Enabled rule with zero hits (risk 4, effort low)
- [ ] **FW-015** Enabled rule with zero hits (risk 4, effort low)
- [ ] **IAM-002** User password set to never expire (risk 4, effort low)
- [ ] **FW-005** High-risk services reachable from the internet: SSH (risk 3, effort low)
- [ ] **FW-009** Redundant rule: fully covered by an earlier rule with the same action (risk 2, effort low)
- [ ] **FW-011** Redundant rule: fully covered by an earlier rule with the same action (risk 2, effort low)
- [ ] **FW-012** Redundant rule: fully covered by an earlier rule with the same action (risk 2, effort low)

### 90 days (2 actions)

- [ ] **IAM-005** Service account password never expires (risk 6, effort medium)
- [ ] **IAM-006** Service account password never expires (risk 6, effort medium)

## ATT&CK detection coverage

| Tactic | Covered |
|---|---|
| Initial Access | 4/7 (57%) |
| Execution | 2/6 (33%) |
| Persistence | 1/6 (17%) |
| Privilege Escalation | 0/4 (0%) |
| Defense Evasion | 1/7 (14%) |
| Credential Access | 3/6 (50%) |
| Discovery | 1/6 (17%) |
| Lateral Movement | 1/5 (20%) |
| Collection | 0/5 (0%) |
| Command and Control | 2/5 (40%) |
| Exfiltration | 0/4 (0%) |
| Impact | 0/6 (0%) |

## Findings

### FW-002: High-risk services reachable from the internet: RDP

**CRITICAL** · likelihood 5 x impact 5 = 25 · effort low

**Evidence:** fgt-edge-01 rule 3 (vendor-rdp-support): wan1 -> lan, src=all, dst=jump-hosts, service=RDP exposes RDP (tcp/3389)

**Remediation:** Remove direct internet exposure. Publish remote access through VPN or a zero-trust access broker with MFA, and restrict database and file-sharing ports to internal application tiers.

**Controls:** NIST CSF PR.IR, PR.PS, ID.RA; PCI DSS 1; CIS 4, 12, 13

### FW-006: Permit-any rule (any source, any destination, any service)

**CRITICAL** · likelihood 5 x impact 5 = 25 · effort low

**Evidence:** fgt-edge-01 rule 8 (temp-allow-migration): any -> any, src=any, dst=any, service=any, action=accept

**Remediation:** Replace with explicit allow rules for required flows and end the policy with an explicit deny-all with logging.

**Controls:** NIST CSF PR.IR, PR.PS; PCI DSS 1; CIS 4, 12

### FW-008: High-risk services reachable from the internet: MySQL

**CRITICAL** · likelihood 5 x impact 5 = 25 · effort low

**Evidence:** fgt-edge-01 rule 9 (reporting-db-external): wan1 -> dmz, src=all, dst=dmz-mysql, service=MYSQL exposes MySQL (tcp/3306)

**Remediation:** Remove direct internet exposure. Publish remote access through VPN or a zero-trust access broker with MFA, and restrict database and file-sharing ports to internal application tiers.

**Controls:** NIST CSF PR.IR, PR.PS, ID.RA; PCI DSS 1; CIS 4, 12, 13

### FW-001: High-risk services reachable from the internet: Telnet

**CRITICAL** · likelihood 5 x impact 4 = 20 · effort low

**Evidence:** branch-asa rule 20 (atm-mgmt-telnet): outside -> inside, src=any, dst=10.20.1.1, service=tcp/23 exposes Telnet (tcp/23)

**Remediation:** Remove direct internet exposure. Publish remote access through VPN or a zero-trust access broker with MFA, and restrict database and file-sharing ports to internal application tiers.

**Controls:** NIST CSF PR.IR, PR.PS, ID.RA; PCI DSS 1; CIS 4, 12, 13

### IAM-008: Privileged accounts without MFA

**CRITICAL** · likelihood 4 x impact 5 = 20 · effort low

**Evidence:** 2 privileged account(s) without MFA: b.osei, d.kowalski

**Remediation:** Enforce phishing-resistant MFA (FIDO2 or certificate-based) for every privileged account through Conditional Access.

**Controls:** NIST CSF PR.AA; PCI DSS 8; CIS 6

### IAM-013: AWS principal with full administrator wildcard (Action * on Resource *)

**CRITICAL** · likelihood 4 x impact 5 = 20 · effort medium

**Evidence:** aws:111122223333 (synthetic) arn:aws:iam::111122223333:user/legacy-deployer: policy AdministratorAccess allows * on *

**Remediation:** Replace with least-privilege policies generated from CloudTrail activity (IAM Access Analyzer) and reserve admin for a break-glass role with MFA.

**Controls:** NIST CSF PR.AA; PCI DSS 7; CIS 6

### LOG-001: Critical log source not onboarded: DNS query logs

**HIGH** · likelihood 4 x impact 4 = 16 · effort medium

**Evidence:** No 'dns' source in the SIEM inventory of 10 sources.

**Remediation:** Onboard dns query logs to the SIEM, set retention to at least 12 months (PCI DSS 10.5.1) and add a feed-health alert.

**Controls:** NIST CSF DE.CM, ID.AM; PCI DSS 10; CIS 8

### IAM-004: Service account is a member of a privileged group

**HIGH** · likelihood 3 x impact 5 = 15 · effort medium

**Evidence:** svc-backup is in Backup Operators

**Remediation:** Remove the service account from privileged groups and grant only the specific rights it needs.

**Controls:** NIST CSF PR.AA; PCI DSS 7, 8; CIS 5, 6

### IAM-007: Service account is a member of a privileged group

**HIGH** · likelihood 3 x impact 5 = 15 · effort medium

**Evidence:** svc-scan is in Domain Admins

**Remediation:** Remove the service account from privileged groups and grant only the specific rights it needs.

**Controls:** NIST CSF PR.AA; PCI DSS 7, 8; CIS 5, 6

### IAM-015: AWS IAM privilege-escalation path

**HIGH** · likelihood 3 x impact 5 = 15 · effort medium

**Evidence:** aws:111122223333 (synthetic) arn:aws:iam::111122223333:role/ci-deploy can escalate to administrator via: iam:PassRole + ec2:RunInstances (Launch an EC2 instance with a privileged instance profile). Conditions and permission boundaries are not evaluated; confirm in the console.

**Remediation:** Remove the escalation permissions, restrict iam:PassRole to specific role ARNs, and apply a permission boundary.

**Controls:** NIST CSF PR.AA; PCI DSS 7; CIS 6

### IAM-016: AWS IAM privilege-escalation path

**HIGH** · likelihood 3 x impact 5 = 15 · effort medium

**Evidence:** aws:111122223333 (synthetic) arn:aws:iam::111122223333:role/lambda-ops can escalate to administrator via: lambda:UpdateFunctionCode (Replace the code of a Lambda that runs with a privileged role). Conditions and permission boundaries are not evaluated; confirm in the console.

**Remediation:** Remove the escalation permissions, restrict iam:PassRole to specific role ARNs, and apply a permission boundary.

**Controls:** NIST CSF PR.AA; PCI DSS 7; CIS 6

### IAM-018: AWS IAM privilege-escalation path

**HIGH** · likelihood 3 x impact 5 = 15 · effort medium

**Evidence:** aws:111122223333 (synthetic) arn:aws:iam::111122223333:group/devops can escalate to administrator via: iam:CreatePolicyVersion (Create a new default version of a managed policy with admin rights); iam:SetDefaultPolicyVersion (Switch a managed policy to an older, more permissive version); iam:AttachUserPolicy (Attach AdministratorAccess to a user); iam:AttachRolePolicy (Attach AdministratorAccess to an assumable role); iam:AttachGroupPolicy (Attach AdministratorAccess to a group the principal belongs to); iam:PutUserPolicy (Write an inline admin policy on a user); iam:PutRolePolicy (Write an inline admin policy on a role); iam:PutGroupPolicy (Write an inline admin policy on a group); iam:AddUserToGroup (Add a user to an administrative group); iam:CreateAccessKey (Create access keys for a more privileged user); iam:CreateLoginProfile (Set a console password on a privileged user); iam:UpdateLoginProfile (Reset a privileged user's console password). Conditions and permission boundaries are not evaluated; confirm in the console.

**Remediation:** Remove the escalation permissions, restrict iam:PassRole to specific role ARNs, and apply a permission boundary.

**Controls:** NIST CSF PR.AA; PCI DSS 7; CIS 6

### DET-001: Detection blind spot: T1133 External Remote Services

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1133 (External Remote Services, Initial Access), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1133: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-002: Detection blind spot: T1047 Windows Management Instrumentation

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1047 (Windows Management Instrumentation, Execution), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1047: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-003: Detection blind spot: T1569.002 Service Execution

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1569.002 (Service Execution, Execution), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1569.002: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-004: Detection blind spot: T1562.001 Disable or Modify Tools

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1562.001 (Disable or Modify Tools, Defense Evasion), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1562.001: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-005: Detection blind spot: T1070.001 Clear Windows Event Logs

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1070.001 (Clear Windows Event Logs, Defense Evasion), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1070.001: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-006: Detection blind spot: T1087.002 Domain Account Discovery

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1087.002 (Domain Account Discovery, Discovery), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1087.002: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-007: Detection blind spot: T1482 Domain Trust Discovery

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1482 (Domain Trust Discovery, Discovery), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1482: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-008: Detection blind spot: T1021.002 SMB/Windows Admin Shares

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1021.002 (SMB/Windows Admin Shares, Lateral Movement), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1021.002: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-009: Detection blind spot: T1570 Lateral Tool Transfer

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1570 (Lateral Tool Transfer, Lateral Movement), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1570: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-010: Detection blind spot: T1219 Remote Access Software

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1219 (Remote Access Software, Command and Control), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1219: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-011: Detection blind spot: T1567.002 Exfiltration to Cloud Storage

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1567.002 (Exfiltration to Cloud Storage, Exfiltration), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1567.002: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-012: Detection blind spot: T1486 Data Encrypted for Impact

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1486 (Data Encrypted for Impact, Impact), a core technique in the 'Human-operated ransomware' threat profile. A matching rule exists but is disabled.

**Remediation:** Build and test a detection for T1486: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-013: Detection blind spot: T1490 Inhibit System Recovery

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1490 (Inhibit System Recovery, Impact), a core technique in the 'Human-operated ransomware' threat profile. A matching rule exists but is disabled.

**Remediation:** Build and test a detection for T1490: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### DET-014: Detection blind spot: T1489 Service Stop

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** No enabled detection maps to T1489 (Service Stop, Impact), a core technique in the 'Human-operated ransomware' threat profile.

**Remediation:** Build and test a detection for T1489: deploy a Sigma or SIEM rule, validate it with an atomic test, and add it to the detection backlog with an owner.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### IAM-001: Separation-of-duties conflict: Payments-Initiate + Payments-Approve

**HIGH** · likelihood 3 x impact 4 = 12 · effort low

**Evidence:** j.martin holds both Payments-Initiate and Payments-Approve

**Remediation:** Remove one of the conflicting roles or add a compensating approval control owned by a different person.

**Controls:** NIST CSF PR.AA, GV.RR; PCI DSS 7; CIS 6

### IAM-003: Service account allows interactive logon

**HIGH** · likelihood 3 x impact 4 = 12 · effort low

**Evidence:** svc-backup: account_type=service, interactive_logon=true

**Remediation:** Deny interactive and RDP logon for service accounts by policy, or migrate to group Managed Service Accounts.

**Controls:** NIST CSF PR.AA; PCI DSS 8; CIS 5

### IAM-009: User accounts without MFA

**HIGH** · likelihood 4 x impact 3 = 12 · effort medium

**Evidence:** 3 of 22 enabled accounts (14%) have no MFA: h.patel, k.okafor, n.tanaka

**Remediation:** Require MFA for all users, starting with remote access, email and cardholder-data-environment access.

**Controls:** NIST CSF PR.AA; PCI DSS 8; CIS 6

### IAM-010: Stale privileged accounts (no logon in 90+ days)

**HIGH** · likelihood 3 x impact 4 = 12 · effort low

**Evidence:** d.kowalski (last logon 181 days ago)

**Remediation:** Disable stale privileged accounts immediately and add them to the quarterly access review.

**Controls:** NIST CSF PR.AA, ID.AM; PCI DSS 8; CIS 5

### IAM-012: Domain Admins group sprawl

**HIGH** · likelihood 3 x impact 4 = 12 · effort medium

**Evidence:** 7 enabled Domain Admins (threshold 5): a.chen, b.osei, c.ramirez, d.kowalski, e.nguyen, f.haddad, svc-scan; 8 of 22 enabled accounts hold a privileged group

**Remediation:** Reduce Domain Admins to break-glass and tier-0 operators, use just-in-time elevation (PIM/PAM) for everyone else.

**Controls:** NIST CSF PR.AA, GV.RR; PCI DSS 7; CIS 5, 6

### LOG-002: Stale log feed: ASA branch

**HIGH** · likelihood 3 x impact 4 = 12 · effort low

**Evidence:** ASA branch (branch-asa) [firewall] silent for 29.8 hours; expected every 5 min (stale after 60 min).

**Remediation:** Restore the forwarder or connector, backfill if possible, and add a SIEM health alert for silent sources.

**Controls:** NIST CSF DE.CM; PCI DSS 10; CIS 8

### DET-015: Low detection coverage in 8 of 12 ATT&CK tactics

**MEDIUM** · likelihood 3 x impact 3 = 9 · effort high

**Evidence:** Tactics below one-third coverage: Persistence 1/6 (17%); Privilege Escalation 0/4 (0%); Defense Evasion 1/7 (14%); Discovery 1/6 (17%); Lateral Movement 1/5 (20%); Collection 0/5 (0%); Exfiltration 0/4 (0%); Impact 0/6 (0%)

**Remediation:** Build a detection engineering roadmap that raises every tactic above one-third coverage, starting with the tactics used by the threat profile.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### FW-003: Permit rule with traffic logging disabled

**MEDIUM** · likelihood 3 x impact 3 = 9 · effort low

**Evidence:** fgt-edge-01 rule 3 (vendor-rdp-support): action=accept with logging disabled

**Remediation:** Enable traffic logging on all permit rules and forward logs to the SIEM.

**Controls:** NIST CSF DE.CM, PR.PS; PCI DSS 10; CIS 8, 13

### FW-004: Overly broad source range in permit rule

**MEDIUM** · likelihood 3 x impact 3 = 9 · effort medium

**Evidence:** fgt-edge-01 rule 6 (legacy-outbound): source legacy-range spans a /8 or larger

**Remediation:** Narrow the source to the specific hosts or subnets that need this flow.

**Controls:** NIST CSF PR.IR; PCI DSS 1; CIS 12

### FW-007: Permit rule with traffic logging disabled

**MEDIUM** · likelihood 3 x impact 3 = 9 · effort low

**Evidence:** fgt-edge-01 rule 8 (temp-allow-migration): action=accept with logging disabled

**Remediation:** Enable traffic logging on all permit rules and forward logs to the SIEM.

**Controls:** NIST CSF DE.CM, PR.PS; PCI DSS 10; CIS 8, 13

### FW-010: Shadowed rule: never matches and its action conflicts with the rule above it

**MEDIUM** · likelihood 3 x impact 3 = 9 · effort low

**Evidence:** fgt-edge-01 rule 5 (block-jump-to-cde) (deny) is fully covered by fgt-edge-01 rule 4 (app-to-cde-db) (accept) on zones, source, destination and service

**Remediation:** Reorder or remove the rule after confirming the intended behaviour with the rule owner.

**Controls:** NIST CSF PR.IR, PR.PS; PCI DSS 1; CIS 4, 12

### FW-013: Shadowed rule: never matches and its action conflicts with the rule above it

**MEDIUM** · likelihood 3 x impact 3 = 9 · effort low

**Evidence:** fgt-edge-01 rule 12 (deny-all) (deny) is fully covered by fgt-edge-01 rule 8 (temp-allow-migration) (accept) on zones, source, destination and service

**Remediation:** Reorder or remove the rule after confirming the intended behaviour with the rule owner.

**Controls:** NIST CSF PR.IR, PR.PS; PCI DSS 1; CIS 4, 12

### IAM-014: AWS service-wide wildcard permissions

**MEDIUM** · likelihood 3 x impact 3 = 9 · effort medium

**Evidence:** aws:111122223333 (synthetic) arn:aws:iam::111122223333:role/ci-deploy: ec2:Describe*, s3:* on Resource *

**Remediation:** Scope actions and resources to what the workload uses.

**Controls:** NIST CSF PR.AA; PCI DSS 7; CIS 6

### IAM-017: AWS service-wide wildcard permissions

**MEDIUM** · likelihood 3 x impact 3 = 9 · effort medium

**Evidence:** aws:111122223333 (synthetic) arn:aws:iam::111122223333:group/devops: iam:* on Resource *

**Remediation:** Scope actions and resources to what the workload uses.

**Controls:** NIST CSF PR.AA; PCI DSS 7; CIS 6

### LOG-003: Stale log feed: Domain controller 2

**MEDIUM** · likelihood 3 x impact 3 = 9 · effort low

**Evidence:** Domain controller 2 (DC02) [identity] silent for 6.0 hours; expected every 5 min (stale after 60 min).

**Remediation:** Restore the forwarder or connector, backfill if possible, and add a SIEM health alert for silent sources.

**Controls:** NIST CSF DE.CM; PCI DSS 10; CIS 8

### DET-016: Detection rules deployed but disabled

**MEDIUM** · likelihood 2 x impact 3 = 6 · effort low

**Evidence:** 2 disabled rule(s): Ransom Note File Creation (sigma:ransom_note_creation.yml); Endpoint - Shadow Copy Deletion - Rule (splunk:savedsearches.conf)

**Remediation:** Review each disabled rule: tune and re-enable it or formally retire it with a documented reason.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### IAM-005: Service account password never expires

**MEDIUM** · likelihood 2 x impact 3 = 6 · effort medium

**Evidence:** svc-backup: password_never_expires=true

**Remediation:** Rotate the credential and move to gMSA or a vaulted credential with automatic rotation.

**Controls:** NIST CSF PR.AA; PCI DSS 8; CIS 5

### IAM-006: Service account password never expires

**MEDIUM** · likelihood 2 x impact 3 = 6 · effort medium

**Evidence:** svc-sql: password_never_expires=true

**Remediation:** Rotate the credential and move to gMSA or a vaulted credential with automatic rotation.

**Controls:** NIST CSF PR.AA; PCI DSS 8; CIS 5

### IAM-011: Stale user accounts (no logon in 90+ days)

**MEDIUM** · likelihood 3 x impact 2 = 6 · effort low

**Evidence:** l.svensson (last logon 139 days ago); o.brien (never logged on)

**Remediation:** Automate disabling of accounts inactive for 90 days through the joiner-mover-leaver process.

**Controls:** NIST CSF PR.AA, ID.AM; PCI DSS 8; CIS 5

### LOG-004: Stale log feed: Web proxy

**MEDIUM** · likelihood 2 x impact 3 = 6 · effort low

**Evidence:** Web proxy (proxy-01) [proxy] has never sent events; expected every 15 min (stale after 60 min).

**Remediation:** Restore the forwarder or connector, backfill if possible, and add a SIEM health alert for silent sources.

**Controls:** NIST CSF DE.CM; PCI DSS 10; CIS 8

### DET-017: Detections without ATT&CK mapping

**LOW** · likelihood 2 x impact 2 = 4 · effort low

**Evidence:** 1 enabled rule(s) have no ATT&CK technique tag: Rare Domain Contacted By Server

**Remediation:** Tag every detection with ATT&CK technique ids so coverage can be measured and reported.

**Controls:** NIST CSF DE.CM, DE.AE; PCI DSS 10, 11; CIS 8, 13

### FW-014: Enabled rule with zero hits

**LOW** · likelihood 2 x impact 2 = 4 · effort low

**Evidence:** fgt-edge-01 rule 2 (inbound-https-old): hit_count=0 over the review period

**Remediation:** Confirm with the rule owner and disable or remove unused rules during the next change window.

**Controls:** NIST CSF ID.AM, PR.PS; PCI DSS 1; CIS 4

### FW-015: Enabled rule with zero hits

**LOW** · likelihood 2 x impact 2 = 4 · effort low

**Evidence:** fgt-edge-01 rule 5 (block-jump-to-cde): hit_count=0 over the review period

**Remediation:** Confirm with the rule owner and disable or remove unused rules during the next change window.

**Controls:** NIST CSF ID.AM, PR.PS; PCI DSS 1; CIS 4

### IAM-002: User password set to never expire

**LOW** · likelihood 2 x impact 2 = 4 · effort low

**Evidence:** k.okafor: password_never_expires=true

**Remediation:** Clear the flag and rely on MFA plus breached-password screening.

**Controls:** NIST CSF PR.AA; PCI DSS 8; CIS 5

### FW-005: High-risk services reachable from the internet: SSH

**LOW** · likelihood 1 x impact 3 = 3 · effort low

**Evidence:** fgt-edge-01 rule 7 (partner-sftp): wan1 -> dmz, src=partner-acme, dst=sftp-gw, service=SSH exposes SSH (tcp/22) (source-restricted, likelihood reduced)

**Remediation:** Remove direct internet exposure. Publish remote access through VPN or a zero-trust access broker with MFA, and restrict database and file-sharing ports to internal application tiers.

**Controls:** NIST CSF PR.IR, PR.PS, ID.RA; PCI DSS 1; CIS 4, 12, 13

### FW-009: Redundant rule: fully covered by an earlier rule with the same action

**LOW** · likelihood 1 x impact 2 = 2 · effort low

**Evidence:** fgt-edge-01 rule 2 (inbound-https-old) (accept) is fully covered by fgt-edge-01 rule 1 (inbound-web) (accept) on zones, source, destination and service

**Remediation:** Remove the redundant rule to simplify the rule base.

**Controls:** NIST CSF PR.IR, PR.PS; PCI DSS 1; CIS 4, 12

### FW-011: Redundant rule: fully covered by an earlier rule with the same action

**LOW** · likelihood 1 x impact 2 = 2 · effort low

**Evidence:** fgt-edge-01 rule 9 (reporting-db-external) (accept) is fully covered by fgt-edge-01 rule 8 (temp-allow-migration) (accept) on zones, source, destination and service

**Remediation:** Remove the redundant rule to simplify the rule base.

**Controls:** NIST CSF PR.IR, PR.PS; PCI DSS 1; CIS 4, 12

### FW-012: Redundant rule: fully covered by an earlier rule with the same action

**LOW** · likelihood 1 x impact 2 = 2 · effort low

**Evidence:** fgt-edge-01 rule 10 (dns-outbound) (accept) is fully covered by fgt-edge-01 rule 6 (legacy-outbound) (accept) on zones, source, destination and service

**Remediation:** Remove the redundant rule to simplify the rule base.

**Controls:** NIST CSF PR.IR, PR.PS; PCI DSS 1; CIS 4, 12
