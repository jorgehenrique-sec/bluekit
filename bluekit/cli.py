"""Linha de comando do bluekit."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from . import __version__
from .hostcheck import check_local_host
from .models import ScanResult
from .netcheck import check_host_ports, check_url
from .report import console_summary, to_markdown
from .scoring import grade, risk_score

MAX_TARGETS = 50
MAX_WORKERS = 32


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bluekit",
        description="Blue team portátil: varredura defensiva somente leitura "
                    "com nota de risco e relatório em português.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""exemplos:
  bluekit --local --authorized
  bluekit --host servidor.empresa.com.br --authorized -o relatorio.md
  bluekit --url https://portal.empresa.com.br --authorized --json scan.json
  bluekit --host 192.168.0.10 --url https://portal.empresa.com.br \\
      --baseline scan-anterior.json --authorized -o relatorio.md
""")
    parser.add_argument("--host", action="append", default=[],
                        help="host/IP para checar portas de gerência (repetível)")
    parser.add_argument("--url", action="append", default=[],
                        help="URL para checar HTTP/headers/TLS (repetível)")
    parser.add_argument("--local", action="store_true",
                        help="checa a postura do host onde o bluekit roda")
    parser.add_argument("--targets-file",
                        help="arquivo com um alvo por linha (host ou URL; # comenta)")
    parser.add_argument("-o", "--output", help="escreve o relatório Markdown neste arquivo")
    parser.add_argument("--json", dest="json_out", metavar="ARQ",
                        help="escreve o resultado JSON (serve de baseline depois)")
    parser.add_argument("--baseline", help="JSON de execução anterior para diff")
    parser.add_argument("--timeout", type=float, default=3.0,
                        help="timeout por conexão em segundos (padrão 3)")
    parser.add_argument("--workers", type=int, default=16,
                        help="concorrência máxima (padrão 16, teto 32)")
    parser.add_argument("--pause", type=float, default=0.2,
                        help="pausa entre alvos em segundos (padrão 0.2)")
    parser.add_argument("--fail-over", type=int, metavar="NOTA",
                        help="saída 1 se o risco passar dessa nota (CI)")
    parser.add_argument("--quiet", action="store_true", help="sem resumo no terminal")
    parser.add_argument("--authorized", action="store_true",
                        help="obrigatório: confirma que os alvos são seus ou "
                             "que você tem autorização expressa para auditá-los")
    parser.add_argument("-V", "--version", action="version",
                        version=f"bluekit {__version__}")
    return parser


def _load_targets_file(path: str, hosts: List[str], urls: List[str]) -> None:
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("http://", "https://")):
            urls.append(line)
        else:
            hosts.append(line)


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if not args.authorized:
        print("Uso responsável: o bluekit audita postura defensiva de alvos. "
              "Rode apenas em ativos próprios ou com autorização expressa "
              "do proprietário e confirme com --authorized.", file=sys.stderr)
        return 2

    hosts = list(args.host)
    urls = list(args.url)
    if args.targets_file:
        try:
            _load_targets_file(args.targets_file, hosts, urls)
        except OSError as exc:
            print(f"arquivo de alvos ilegível: {exc}", file=sys.stderr)
            return 2
    if len(hosts) + len(urls) > MAX_TARGETS:
        print(f"limite de {MAX_TARGETS} alvos por execução (proteção do alvo).",
              file=sys.stderr)
        return 2
    if not hosts and not urls and not args.local:
        print("informe --local, --host, --url ou --targets-file.", file=sys.stderr)
        return 2

    workers = max(1, min(args.workers, MAX_WORKERS))
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = ScanResult(started_at=started, finished_at=started)

    if args.local:
        findings, inventory = check_local_host()
        result.findings.extend(findings)
        result.inventory.update(inventory)
        result.targets.append("host-local")
    for host in hosts:
        findings, open_ports = check_host_ports(host, timeout=args.timeout,
                                                workers=workers)
        result.findings.extend(findings)
        result.inventory[f"portas_abertas:{host}"] = open_ports
        result.targets.append(host)
        time.sleep(max(0.0, args.pause))
    for url in urls:
        result.findings.extend(check_url(url, timeout=max(args.timeout, 5.0)))
        result.targets.append(url)
        time.sleep(max(0.0, args.pause))

    result.finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result.risk_score = risk_score(result.findings)
    result.grade = grade(result.risk_score)[0]

    baseline = None
    if args.baseline:
        try:
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[aviso] baseline ilegível: {exc}", file=sys.stderr)

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(result.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8")
    markdown = to_markdown(result, baseline=baseline)
    if args.output:
        Path(args.output).write_text(markdown, encoding="utf-8")
    elif not args.quiet:
        print(markdown)
    if not args.quiet:
        print(console_summary(result))
        if args.output:
            print(f"relatório salvo em {args.output}")

    if args.fail_over is not None and result.risk_score > args.fail_over:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
