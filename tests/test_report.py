import unittest

from bluekit.models import Finding, ScanResult
from bluekit.report import diff_baseline, to_markdown


def make_result():
    result = ScanResult(started_at="2026-12-08T00:00:00+00:00",
                        finished_at="2026-12-08T00:01:00+00:00",
                        targets=["servidor.exemplo"])
    result.findings.append(Finding(
        id="porta.gerencia.23", title="Telnet exposto (porta 23)",
        severity="critical", category="Exposição de gerência",
        target="servidor.exemplo", evidence="TCP 23 aceitou conexão",
        recommendation="Desativar Telnet; usar SSH."))
    result.risk_score = 25
    result.grade = "B"
    return result


class ReportTest(unittest.TestCase):
    def test_relatorio_tem_secoes_essenciais(self):
        text = to_markdown(make_result())
        for section in ("Nota de risco", "O que dói primeiro",
                        "Plano de correção", "Limitações"):
            self.assertIn(section, text)
        self.assertIn("Telnet exposto", text)

    def test_diff_baseline(self):
        result = make_result()
        baseline = {"risk_score": 40, "findings": [
            {"id": "porta.gerencia.23", "target": "servidor.exemplo"},
            {"id": "porta.gerencia.21", "target": "servidor.exemplo"},
        ]}
        diff = diff_baseline(baseline, result)
        self.assertEqual(len(diff["persistent"]), 1)
        self.assertEqual(len(diff["resolved"]), 1)
        self.assertEqual(len(diff["new"]), 0)

    def test_relatorio_com_baseline(self):
        text = to_markdown(make_result(),
                           baseline={"risk_score": 40, "findings": []})
        self.assertIn("Comparação com a baseline", text)
        self.assertIn("Novos: **1**", text)


if __name__ == "__main__":
    unittest.main()
