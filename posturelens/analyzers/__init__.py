"""Evidence analyzers. Each exposes ``analyze(evidence_dir, context) -> AnalyzerResult | None``
and returns None when its evidence is not present, so it is reported as 'not assessed'."""

from . import detection, firewall, identity, logsources

ANALYZERS = [firewall, identity, detection, logsources]
