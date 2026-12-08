"""Modelos de dados do bluekit."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_PT = {
    "critical": "Crítico",
    "high": "Alto",
    "medium": "Médio",
    "low": "Baixo",
    "info": "Informativo",
}
SEVERITY_ORDER = {name: index for index, name in enumerate(SEVERITIES)}


@dataclass
class Finding:
    """Um achado defensivo. Nunca contém credencial nem dado explorável."""

    id: str
    title: str
    severity: str
    category: str
    target: str
    evidence: str
    recommendation: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"severidade inválida: {self.severity!r}")

    @property
    def key(self) -> str:
        """Chave estável para baseline/diff entre execuções."""
        return f"{self.id}@{self.target}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    started_at: str
    finished_at: str
    targets: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    inventory: Dict[str, Any] = field(default_factory=dict)
    risk_score: int = 0
    grade: str = "A"

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER[f.severity], f.category, f.target, f.id),
        )

    def counts(self) -> Dict[str, int]:
        result = {name: 0 for name in SEVERITIES}
        for finding in self.findings:
            result[finding.severity] += 1
        return result

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "bluekit",
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "targets": list(self.targets),
            "risk_score": self.risk_score,
            "grade": self.grade,
            "counts": self.counts(),
            "inventory": self.inventory,
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
