import unittest

from bluekit.models import Finding
from bluekit.scoring import grade, risk_score


def finding(severity, n=0):
    return Finding(id=f"x.{n}", title="t", severity=severity, category="c",
                   target="alvo", evidence="e", recommendation="r")


class ScoringTest(unittest.TestCase):
    def test_sem_achados_risco_zero(self):
        self.assertEqual(risk_score([]), 0)
        self.assertEqual(grade(0)[0], "A")

    def test_critico_pesa_mais_que_baixo(self):
        self.assertGreater(risk_score([finding("critical")]),
                           risk_score([finding("low")]))

    def test_saturacao_suave(self):
        muitos = [finding("low", i) for i in range(100)]
        self.assertLessEqual(risk_score(muitos), 100)
        # 100 baixos não podem equivaler a nota máxima sozinhos
        self.assertLess(risk_score(muitos), 50)

    def test_info_nao_pesa(self):
        self.assertEqual(risk_score([finding("info")]), 0)

    def test_faixas_de_nota(self):
        self.assertEqual(grade(10)[0], "A")
        self.assertEqual(grade(45)[0], "C")
        self.assertEqual(grade(100)[0], "F")


if __name__ == "__main__":
    unittest.main()
