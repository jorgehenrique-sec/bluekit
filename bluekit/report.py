"""Relatório Markdown em pt-BR e diff de baseline."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .models import SEVERITY_PT, Finding, ScanResult
from .scoring import grade

_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
_HORIZON = {
    "critical": "Imediato (24–72h)",
    "high": "Imediato (24–72h)",
    "medium": "Curto prazo (até 30 dias)",
    "low": "Médio prazo (até 90 dias)",
    "info": "Registro",
}


def diff_baseline(old: Dict[str, Any], result: ScanResult) -> Dict[str, List[Finding]]:
    old_keys = {f"{f.get('id')}@{f.get('target')}" for f in old.get("findings", [])}
    current = {f.key: f for f in result.findings}
    new = [f for key, f in current.items() if key not in old_keys]
    persistent = [f for key, f in current.items() if key in old_keys]
    resolved_keys = sorted(old_keys - set(current))
    resolved = [Finding(id=k.split("@", 1)[0], title="Achado anterior resolvido",
                        severity="info", category="Baseline",
                        target=k.split("@", 1)[1] if "@" in k else "",
                        evidence="não aparece mais nesta execução",
                        recommendation="Manter a correção e monitorar.")
                for k in resolved_keys]
    return {"new": new, "persistent": persistent, "resolved": resolved}


def to_markdown(result: ScanResult,
                baseline: Optional[Dict[str, Any]] = None) -> str:
    letter, reading = grade(result.risk_score)
    counts = result.counts()
    lines: List[str] = []
    lines.append("# bluekit — Varredura defensiva (blue team portátil)")
    lines.append("")
    lines.append(f"- **Execução:** {result.started_at} → {result.finished_at}")
    lines.append(f"- **Alvos:** {', '.join(result.targets) or 'host local'}")
    lines.append("- **Método:** somente leitura, sem login, sem exploração, "
                 "sem força bruta. Uso apenas com autorização.")
    lines.append("")
    lines.append("## Nota de risco")
    lines.append("")
    lines.append(f"**{result.risk_score}/100 — nota {letter}.** {reading}")
    lines.append("")
    lines.append("| Severidade | Achados |")
    lines.append("|---|---:|")
    for severity in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {_EMOJI[severity]} {SEVERITY_PT[severity]} | {counts[severity]} |")
    lines.append("")

    actionable = [f for f in result.sorted_findings() if f.severity != "info"]
    lines.append("## O que dói primeiro")
    lines.append("")
    if not actionable:
        lines.append("Nenhum achado acionável neste escopo. Mantenha a varredura "
                     "periódica e compare com a baseline para detectar regressão.")
        lines.append("")
    for finding in actionable[:10]:
        lines.append(f"### {_EMOJI[finding.severity]} {finding.title}")
        lines.append(f"- **Onde:** `{finding.target}` · {finding.category}")
        lines.append(f"- **Evidência:** {finding.evidence}")
        lines.append(f"- **Correção:** {finding.recommendation}")
        lines.append("")

    if actionable:
        lines.append("## Plano de correção")
        lines.append("")
        lines.append("| Prazo | Ação | Alvo |")
        lines.append("|---|---|---|")
        for finding in actionable:
            action = finding.recommendation.replace("|", "/")
            lines.append(f"| {_HORIZON[finding.severity]} | {action} | `{finding.target}` |")
        lines.append("")

    if baseline is not None:
        diff = diff_baseline(baseline, result)
        old_score = baseline.get("risk_score", "?")
        lines.append("## Comparação com a baseline")
        lines.append("")
        lines.append(f"- Nota anterior: **{old_score}/100** → atual: "
                     f"**{result.risk_score}/100**")
        lines.append(f"- Novos: **{len(diff['new'])}** · Persistentes: "
                     f"**{len(diff['persistent'])}** · Resolvidos: "
                     f"**{len(diff['resolved'])}**")
        for label, items in (("Novos", diff["new"]), ("Resolvidos", diff["resolved"])):
            if items:
                lines.append(f"- **{label}:** " + "; ".join(
                    f"`{f.key}`" for f in items[:20]))
        lines.append("")

    if result.inventory:
        lines.append("## Inventário observado")
        lines.append("")
        for key, value in result.inventory.items():
            lines.append(f"- **{key}:** {value}")
        lines.append("")

    lines.append("## Limitações")
    lines.append("")
    lines.append("- Varredura de postura, não pentest: não valida exploração nem "
                 "testa credenciais.")
    lines.append("- Só enxerga o que é alcançável do ponto onde roda; rode de "
                 "dentro e de fora da rede para comparar.")
    lines.append("- Achado ausente não é garantia de segurança; combine com "
                 "logs, EDR/SIEM e revisão periódica.")
    lines.append("")
    lines.append("---")
    lines.append("*bluekit — ferramenta defensiva. Rode apenas em ativos próprios "
                 "ou com autorização expressa. Relatório confidencial.*")
    lines.append("")
    return "\n".join(lines)


def console_summary(result: ScanResult) -> str:
    letter, reading = grade(result.risk_score)
    counts = result.counts()
    return (f"bluekit: risco {result.risk_score}/100 (nota {letter}) — {reading}\n"
            f"Achados: {counts['critical']} críticos, {counts['high']} altos, "
            f"{counts['medium']} médios, {counts['low']} baixos, "
            f"{counts['info']} informativos.")
