"""Nota de risco 0–100 (maior = pior) com saturação suave.

Achados repetidos da mesma severidade pesam cada vez menos, para que
mil ocorrências iguais não estourem a nota nem escondam o que é grave.
"""

from __future__ import annotations

from typing import Iterable, Tuple

from .models import Finding

WEIGHTS = {"critical": 25.0, "high": 15.0, "medium": 8.0, "low": 3.0, "info": 0.0}
DECAY = 0.7


def risk_score(findings: Iterable[Finding]) -> int:
    by_severity = {}
    for finding in findings:
        by_severity.setdefault(finding.severity, []).append(finding)
    total = 0.0
    for severity, items in by_severity.items():
        weight = WEIGHTS[severity]
        for index in range(len(items)):
            total += weight * (DECAY ** index)
    return max(0, min(100, round(total)))


def grade(score: int) -> Tuple[str, str]:
    """Letra e leitura executiva da nota."""
    if score <= 10:
        return "A", "Postura defensiva sólida para o escopo avaliado."
    if score <= 25:
        return "B", "Boa postura, com pontos de melhoria pontuais."
    if score <= 45:
        return "C", "Exposição moderada: corrigir os itens altos primeiro."
    if score <= 65:
        return "D", "Exposição relevante: risco real para a operação."
    if score <= 85:
        return "E", "Exposição alta: tratar como prioridade da gestão."
    return "F", "Aberto demais: ação imediata recomendada."
