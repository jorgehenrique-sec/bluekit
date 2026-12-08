import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from bluekit.cli import main
from bluekit.hostcheck import _listening_ports, _uid_zero_accounts
from bluekit.netcheck import check_url


class CliTest(unittest.TestCase):
    def test_sem_authorized_recusa(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--local"]), 2)

    def test_sem_alvo_recusa(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--authorized"]), 2)

    def test_local_gera_json_e_relatorio(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "relatorio.md"
            data = Path(tmp) / "scan.json"
            with redirect_stdout(io.StringIO()):
                code = main(["--local", "--authorized", "--quiet",
                             "-o", str(report), "--json", str(data)])
            self.assertEqual(code, 0)
            payload = json.loads(data.read_text(encoding="utf-8"))
            self.assertEqual(payload["tool"], "bluekit")
            self.assertIn("risk_score", payload)
            self.assertIn("bluekit", report.read_text(encoding="utf-8"))

    def test_url_invalida_vira_achado_info(self):
        findings = check_url("ftp://exemplo")
        self.assertEqual(findings[0].severity, "info")


class HostcheckTest(unittest.TestCase):
    def test_parse_proc_net_tcp(self):
        with tempfile.TemporaryDirectory() as tmp:
            net = Path(tmp) / "net"
            net.mkdir()
            # 0016 = 22 decimal, 0A = LISTEN, endereço zerado = todas interfaces
            (net / "tcp").write_text(
                "  sl  local_address rem_address   st\n"
                "   0: 00000000:0016 00000000:0000 0A\n"
                "   1: 0100007F:1F90 00000000:0000 0A\n",
                encoding="utf-8")
            ports = _listening_ports(Path(tmp))
            self.assertTrue(ports[22])
            self.assertFalse(ports[8080])

    def test_contas_uid0(self):
        with tempfile.TemporaryDirectory() as tmp:
            passwd = Path(tmp) / "passwd"
            passwd.write_text("root:x:0:0:root:/root:/bin/bash\n"
                              "jorge:x:1000:1000::/home/jorge:/bin/bash\n",
                              encoding="utf-8")
            self.assertEqual(_uid_zero_accounts(passwd), ["root"])


if __name__ == "__main__":
    unittest.main()
