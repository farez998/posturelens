"""Core data model shared by every analyzer, the scoring engine and the reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime

SEVERITIES = ("critical", "high", "medium", "low")
EFFORTS = ("low", "medium", "high")


def rate(likelihood: int, impact: int) -> str:
    """Severity from a 5x5 likelihood x impact matrix.

    20-25 critical, 12-19 high, 6-11 medium, 1-5 low.
    """
    score = likelihood * impact
    if score >= 20:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    return "low"


@dataclass
class Finding:
    """One assessment finding.

    ``controls`` maps a framework name ("NIST CSF", "PCI DSS", "CIS") to the
    control identifiers the finding is evidence against.
    """

    id: str
    analyzer: str
    title: str
    likelihood: int
    impact: int
    evidence: str
    remediation: str
    controls: dict[str, list[str]]
    assets: list[str] = field(default_factory=list)
    effort: str = "medium"

    def __post_init__(self) -> None:
        if not (1 <= self.likelihood <= 5 and 1 <= self.impact <= 5):
            raise ValueError(f"{self.id}: likelihood and impact must be 1-5")
        if self.effort not in EFFORTS:
            raise ValueError(f"{self.id}: effort must be one of {EFFORTS}")

    @property
    def risk(self) -> int:
        return self.likelihood * self.impact

    @property
    def severity(self) -> str:
        return rate(self.likelihood, self.impact)

    def to_dict(self) -> dict:
        data = asdict(self)
        data.update(risk=self.risk, severity=self.severity)
        return data


@dataclass
class AnalyzerResult:
    """What one analyzer produced: findings plus the controls it actually tested.

    ``assessed`` matters for scoring: a control with no findings only counts
    as healthy if an analyzer looked at evidence for it.
    """

    name: str
    findings: list[Finding]
    assessed: dict[str, set[str]]
    stats: dict = field(default_factory=dict)


@dataclass
class Context:
    """Engagement-wide settings every analyzer can read."""

    client: str
    as_of: datetime
    profile: str = "ransomware"
    stale_days: int = 90

