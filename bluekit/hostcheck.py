"""Checagens locais seguras do host onde o bluekit roda.

Somente leitura de arquivos públicos do sistema e da tabela de sockets
do kernel. Sem privilégio, sem alterar nada, sem ler segredo.
"""

from __future__ import annotations

import os
import platform
from pathlib import Path
from typing import Dict, List, Tuple

from .models import Finding
from .netcheck import MANAGEMENT_PORTS

# estados TCP do kernel (/proc/net/tcp): 0A = LISTEN
_LISTEN = "0A"


def _listening_ports(proc_root: Path = Path("/proc")) -> Dict[int, bool]:
    """porta -> escutando em todas as interfaces (0.0.0.0 / ::)?"""
    result: Dict[int, bool] = {}
    for name in ("tcp", "tcp6"):
        path = proc_root / "net" / name
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3] != _LISTEN:
                continue
            local = parts[1]
            try:
                addr_hex, port_hex = local.rsplit(":", 1)
                port = int(port_hex, 16)
            except ValueError:
                continue
            wildcard = set(addr_hex) <= {"0"}
            result[port] = result.get(port, False) or wildcard
    return result


def _uid_zero_accounts(passwd: Path = Path("/etc/passwd")) -> List[str]:
    accounts = []
    try:
        for line in passwd.read_text(encoding="utf-8", errors="ignore").splitlines():
            fields = line.split(":")
            if len(fields) >= 3 and fields[2] == "0":
                accounts.append(fields[0])
    except OSError:
        pass
    return accounts


def _sshd_settings(config: Path = Path("/etc/ssh/sshd_config")) -> Dict[str, str]:
    settings: Dict[str, str] = {}
    try:
        lines = config.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return settings
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            settings[parts[0].lower()] = parts[1].strip().lower()
    return settings


def check_local_host() -> Tuple[List[Finding], Dict[str, object]]:
    findings: List[Finding] = []
    inventory: Dict[str, object] = {
        "sistema": f"{platform.system()} {platform.release()}",
        "hostname": platform.node(),
        "python": platform.python_version(),
        "usuario_execucao": os.environ.get("USER", "desconhecido"),
        "privilegio_root": hasattr(os, "geteuid") and os.geteuid() == 0,
    }

    listening = _listening_ports()
    inventory["portas_escutando"] = sorted(listening)
    for port, wildcard in sorted(listening.items()):
        if port in MANAGEMENT_PORTS and wildcard:
            service, severity, why, fix = MANAGEMENT_PORTS[port]
            # Localmente, SSH em todas as interfaces é comum: não inflar.
            local_severity = "low" if port == 22 else severity
            findings.append(Finding(
                id=f"local.gerencia.{port}",
                title=f"{service} escutando em todas as interfaces (porta {port})",
                severity=local_severity, category="Host local",
                target=platform.node() or "localhost",
                evidence=f"socket LISTEN 0.0.0.0:{port} no kernel",
                recommendation=f"{why} Correção: {fix}",
            ))

    uid_zero = _uid_zero_accounts()
    inventory["contas_uid0"] = uid_zero
    extras = [name for name in uid_zero if name != "root"]
    if extras:
        findings.append(Finding(
            id="local.uid0_extra", title="Conta extra com UID 0 (root)",
            severity="critical", category="Host local",
            target=platform.node() or "localhost",
            evidence=f"contas UID 0 além de root: {', '.join(extras)}",
            recommendation="Remover UID 0 de contas comuns; administração via sudo auditado.",
        ))

    sshd = _sshd_settings()
    if sshd:
        inventory["sshd"] = sshd
        if sshd.get("permitrootlogin") == "yes":
            findings.append(Finding(
                id="local.ssh_root", title="SSH permite login direto de root",
                severity="high", category="Host local",
                target=platform.node() or "localhost",
                evidence="PermitRootLogin yes em sshd_config",
                recommendation="PermitRootLogin no/prohibit-password e acesso via sudo.",
            ))
        if sshd.get("passwordauthentication") == "yes":
            findings.append(Finding(
                id="local.ssh_senha", title="SSH aceita autenticação por senha",
                severity="medium", category="Host local",
                target=platform.node() or "localhost",
                evidence="PasswordAuthentication yes em sshd_config",
                recommendation="Preferir chave pública; se senha for necessária, MFA + fail2ban.",
            ))
    return findings, inventory
