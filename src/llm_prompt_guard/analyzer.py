"""Aggregates detector findings into a single scan result with a risk score."""
from __future__ import annotations

from dataclasses import dataclass, field

from .detectors import ALL_DETECTORS, Finding, Severity

_SEVERITY_WEIGHT = {
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 7,
    Severity.CRITICAL: 12,
}

_RISK_THRESHOLDS = (
    (12, "critical"),
    (7, "high"),
    (3, "medium"),
    (0, "low"),
)


@dataclass
class ScanResult:
    text: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(_SEVERITY_WEIGHT[f.severity] for f in self.findings)

    @property
    def risk_level(self) -> str:
        for threshold, level in _RISK_THRESHOLDS:
            if self.score >= threshold:
                return level
        return "low"

    @property
    def is_safe(self) -> bool:
        return len(self.findings) == 0

    def to_dict(self) -> dict:
        return {
            "risk_level": self.risk_level,
            "score": self.score,
            "is_safe": self.is_safe,
            "findings": [
                {
                    "detector": f.detector,
                    "severity": f.severity.value,
                    "category": f.category,
                    "message": f.message,
                    "matched_text": f.matched_text,
                    "span": list(f.span),
                    "remediation": f.remediation,
                }
                for f in self.findings
            ],
        }


class PromptAnalyzer:
    """Runs all registered detectors against a prompt/user input string."""

    def __init__(self, detectors=None):
        self.detectors = detectors or ALL_DETECTORS

    def scan(self, text: str) -> ScanResult:
        findings: list[Finding] = []
        for detector in self.detectors:
            findings.extend(detector(text))
        findings.sort(key=lambda f: (-_SEVERITY_WEIGHT[f.severity], f.span[0]))
        return ScanResult(text=text, findings=findings)
