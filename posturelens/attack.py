"""Bundled MITRE ATT&CK Enterprise subset and adversary threat profiles.

The matrix is a curated subset of commonly-detected techniques, each listed
under its primary tactic so the coverage heatmap has one cell per technique.
Reconnaissance and Resource Development are excluded: they happen outside
the client environment and SIEM rules rarely see them.
"""

from __future__ import annotations

import re

TACTICS = [
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]

TECHNIQUES: dict[str, tuple[str, str]] = {
    # id: (name, primary tactic id)
    "T1566": ("Phishing", "TA0001"),
    "T1190": ("Exploit Public-Facing Application", "TA0001"),
    "T1133": ("External Remote Services", "TA0001"),
    "T1078": ("Valid Accounts", "TA0001"),
    "T1078.004": ("Cloud Accounts", "TA0001"),
    "T1195": ("Supply Chain Compromise", "TA0001"),
    "T1189": ("Drive-by Compromise", "TA0001"),
    "T1059.001": ("PowerShell", "TA0002"),
    "T1059.003": ("Windows Command Shell", "TA0002"),
    "T1047": ("Windows Management Instrumentation", "TA0002"),
    "T1204.002": ("Malicious File", "TA0002"),
    "T1053.005": ("Scheduled Task", "TA0002"),
    "T1569.002": ("Service Execution", "TA0002"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "TA0003"),
    "T1543.003": ("Windows Service", "TA0003"),
    "T1136": ("Create Account", "TA0003"),
    "T1098": ("Account Manipulation", "TA0003"),
    "T1098.001": ("Additional Cloud Credentials", "TA0003"),
    "T1505.003": ("Web Shell", "TA0003"),
    "T1068": ("Exploitation for Privilege Escalation", "TA0004"),
    "T1548.002": ("Bypass User Account Control", "TA0004"),
    "T1134": ("Access Token Manipulation", "TA0004"),
    "T1484.001": ("Group Policy Modification", "TA0004"),
    "T1562.001": ("Disable or Modify Tools", "TA0005"),
    "T1562.008": ("Disable or Modify Cloud Logs", "TA0005"),
    "T1070.001": ("Clear Windows Event Logs", "TA0005"),
    "T1027": ("Obfuscated Files or Information", "TA0005"),
    "T1218.011": ("Rundll32", "TA0005"),
    "T1036": ("Masquerading", "TA0005"),
    "T1055": ("Process Injection", "TA0005"),
    "T1003.001": ("LSASS Memory", "TA0006"),
    "T1003.006": ("DCSync", "TA0006"),
    "T1558.003": ("Kerberoasting", "TA0006"),
    "T1110": ("Brute Force", "TA0006"),
    "T1555": ("Credentials from Password Stores", "TA0006"),
    "T1552.001": ("Credentials In Files", "TA0006"),
    "T1087.002": ("Domain Account Discovery", "TA0007"),
    "T1482": ("Domain Trust Discovery", "TA0007"),
    "T1018": ("Remote System Discovery", "TA0007"),
    "T1046": ("Network Service Discovery", "TA0007"),
    "T1069.002": ("Domain Groups", "TA0007"),
    "T1580": ("Cloud Infrastructure Discovery", "TA0007"),
    "T1021.001": ("Remote Desktop Protocol", "TA0008"),
    "T1021.002": ("SMB/Windows Admin Shares", "TA0008"),
    "T1021.006": ("Windows Remote Management", "TA0008"),
    "T1570": ("Lateral Tool Transfer", "TA0008"),
    "T1550.002": ("Pass the Hash", "TA0008"),
    "T1560": ("Archive Collected Data", "TA0009"),
    "T1005": ("Data from Local System", "TA0009"),
    "T1039": ("Data from Network Shared Drive", "TA0009"),
    "T1114": ("Email Collection", "TA0009"),
    "T1530": ("Data from Cloud Storage", "TA0009"),
    "T1071.001": ("Web Protocols", "TA0011"),
    "T1071.004": ("DNS", "TA0011"),
    "T1105": ("Ingress Tool Transfer", "TA0011"),
    "T1572": ("Protocol Tunneling", "TA0011"),
    "T1219": ("Remote Access Software", "TA0011"),
    "T1567.002": ("Exfiltration to Cloud Storage", "TA0010"),
    "T1048": ("Exfiltration Over Alternative Protocol", "TA0010"),
    "T1041": ("Exfiltration Over C2 Channel", "TA0010"),
    "T1537": ("Transfer Data to Cloud Account", "TA0010"),
    "T1486": ("Data Encrypted for Impact", "TA0040"),
    "T1490": ("Inhibit System Recovery", "TA0040"),
    "T1489": ("Service Stop", "TA0040"),
    "T1485": ("Data Destruction", "TA0040"),
    "T1496": ("Resource Hijacking", "TA0040"),
    "T1657": ("Financial Theft", "TA0040"),
}

PROFILES: dict[str, dict] = {
    "ransomware": {
        "name": "Human-operated ransomware",
        "techniques": [
            "T1566", "T1190", "T1133", "T1078", "T1059.001", "T1047", "T1053.005", "T1569.002",
            "T1547.001", "T1562.001", "T1070.001", "T1003.001", "T1558.003", "T1087.002", "T1482",
            "T1021.001", "T1021.002", "T1570", "T1219", "T1105", "T1567.002", "T1486", "T1490", "T1489",
        ],
    },
    "cloud": {
        "name": "Cloud account takeover and data theft",
        "techniques": [
            "T1078.004", "T1190", "T1110", "T1098.001", "T1562.008", "T1580", "T1552.001",
            "T1530", "T1537", "T1496",
        ],
    },
    "bec": {
        "name": "Business email compromise and payment fraud",
        "techniques": ["T1566", "T1078", "T1110", "T1098", "T1114", "T1657", "T1071.001"],
    },
}

TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)


def tactic_name(tactic_id: str) -> str:
    return dict(TACTICS)[tactic_id]


def covered_techniques(tags: set[str]) -> set[str]:
    """Which bundled techniques a set of rule tags covers.

    A tag covers a technique when it is the same id, when it is the parent of a
    bundled sub-technique (a T1059 rule covers T1059.001), or when it is a
    sub-technique of a bundled parent (a T1566.001 rule counts for T1566).
    """
    tags = {t.upper() for t in tags}
    out = set()
    for tid in TECHNIQUES:
        parent = tid.split(".")[0]
        if tid in tags or parent in tags or any(t.split(".")[0] == tid for t in tags):
            out.add(tid)
    return out
