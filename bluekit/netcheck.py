"""Checagens de rede somente leitura: portas de gerência, HTTP e TLS.

Nada aqui tenta login, explora falha ou extrai dado: apenas conecta
(TCP), faz um GET normal na URL informada e lê o certificado TLS
apresentado pelo servidor.
"""

from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .models import Finding

USER_AGENT = "bluekit (+https://github.com/jorgehenrique-sec/bluekit)"

# porta -> (serviço, severidade, por que dói, correção)
MANAGEMENT_PORTS: Dict[int, Tuple[str, str, str, str]] = {
    21: ("FTP", "high", "Protocolo legado, credenciais e arquivos em texto claro.",
         "Desativar FTP; migrar para SFTP/FTPS e restringir por IP/VPN."),
    23: ("Telnet", "critical", "Gerência em texto claro, sem criptografia.",
         "Desativar Telnet imediatamente; usar SSH com chave e allowlist."),
    22: ("SSH", "low", "Gerência legítima, mas exposta a força bruta se pública.",
         "Restringir por VPN/allowlist, chave pública e fail2ban ou equivalente."),
    53: ("DNS (TCP)", "medium", "DNS aberto pode virar amplificador/refletor de ataque.",
         "Responder recursão só para clientes; rate-limit e BCP do NIC.br."),
    161: ("SNMP", "high", "SNMP antigo vaza inventário e pode aceitar escrita.",
         "SNMPv3 com autenticação, somente leitura e allowlist."),
    445: ("SMB", "high", "Compartilhamento Windows exposto é vetor clássico de ransomware.",
         "Bloquear na borda; SMB só na LAN/VPN."),
    2375: ("Docker API", "critical", "API do Docker sem TLS equivale a root no host.",
         "Fechar a porta; usar socket local ou TLS mútuo com allowlist."),
    3306: ("MySQL/MariaDB", "high", "Banco de dados acessível de fora da rede da aplicação.",
         "Banco só na rede interna; acesso via VPN/bastion."),
    3389: ("RDP", "high", "Área de trabalho remota exposta sofre força bruta constante.",
         "RDP só via VPN/gateway com MFA; nunca direto na internet."),
    5432: ("PostgreSQL", "high", "Banco de dados acessível de fora da rede da aplicação.",
         "Banco só na rede interna; acesso via VPN/bastion."),
    5900: ("VNC", "high", "Controle remoto frequentemente com senha fraca/única.",
         "VNC só via VPN/SSH tunnel, com autenticação forte."),
    6379: ("Redis", "critical", "Redis sem senha é execução quase livre no servidor.",
         "Bind interno, requirepass/ACL e firewall."),
    7547: ("TR-069/CWMP", "high", "Gerência de CPE exposta permite manipular o equipamento do assinante.",
         "ACS só na rede de gerência; autenticação e allowlist."),
    8291: ("WinBox (MikroTik)", "high", "Gerência RouterOS exposta é alvo permanente de exploração.",
         "WinBox só via VPN/allowlist; RouterOS atualizado."),
    8728: ("API MikroTik", "high", "API de gerência RouterOS exposta amplia a superfície.",
         "Desativar se não usa; senão, allowlist e usuário dedicado."),
    9200: ("Elasticsearch", "high", "Índices frequentemente acessíveis sem autenticação.",
         "Autenticação/TLS e rede interna apenas."),
    10250: ("Kubelet", "critical", "Kubelet exposto pode permitir execução em pods.",
         "Fechar na borda; acesso só ao control plane."),
    27017: ("MongoDB", "high", "Banco frequentemente acessível sem autenticação.",
         "Autenticação, bind interno e firewall."),
}

SECURITY_HEADERS = {
    "strict-transport-security": ("medium", "Sem HSTS, o navegador pode ser rebaixado para HTTP.",
                                  "Adicionar Strict-Transport-Security com max-age longo."),
    "content-security-policy": ("medium", "Sem CSP, XSS tem impacto muito maior.",
                                "Definir Content-Security-Policy restritiva, sem unsafe-inline."),
    "x-content-type-options": ("low", "Sem nosniff, o navegador pode farejar tipo de conteúdo.",
                               "Adicionar X-Content-Type-Options: nosniff."),
    "referrer-policy": ("low", "Sem política, URLs internas vazam para terceiros.",
                        "Adicionar Referrer-Policy: strict-origin-when-cross-origin."),
    "permissions-policy": ("low", "Sem política, APIs do navegador ficam liberadas por padrão.",
                           "Adicionar Permissions-Policy negando o que não usa."),
}


def resolve_host(host: str) -> Optional[str]:
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def _port_open(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_host_ports(host: str, timeout: float = 2.0,
                     workers: int = 16) -> Tuple[List[Finding], List[int]]:
    """Conecta nas portas de gerência conhecidas. Sem banner, sem login."""
    ip = resolve_host(host)
    if ip is None:
        return [Finding(
            id="dns.nao_resolve", title="Host não resolve no DNS",
            severity="info", category="Inventário", target=host,
            evidence="gethostbyname falhou",
            recommendation="Conferir o nome/IP informado e o DNS do ativo.",
        )], []
    ports = sorted(MANAGEMENT_PORTS)
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 32))) as pool:
        results = list(pool.map(lambda p: _port_open(ip, p, timeout), ports))
    findings: List[Finding] = []
    open_ports = [p for p, is_open in zip(ports, results) if is_open]
    for port in open_ports:
        service, severity, why, fix = MANAGEMENT_PORTS[port]
        findings.append(Finding(
            id=f"porta.gerencia.{port}",
            title=f"{service} exposto (porta {port})",
            severity=severity, category="Exposição de gerência",
            target=host, evidence=f"TCP {port} aceitou conexão em {ip}",
            recommendation=f"{why} Correção: {fix}",
        ))
    return findings, open_ports


def _fetch(url: str, timeout: float):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT},
                                     method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.geturl()
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, headers, url
    except (urllib.error.URLError, OSError, ValueError):
        return None, {}, url


def check_tls(host: str, port: int = 443, timeout: float = 5.0,
              https_ok: bool = False) -> List[Finding]:
    findings: List[Finding] = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                protocol = tls.version() or ""
    except ssl.SSLCertVerificationError as exc:
        return [Finding(
            id="tls.certificado_invalido", title="Certificado TLS inválido",
            severity="high", category="TLS", target=f"{host}:{port}",
            evidence=f"verificação falhou: {exc.verify_message or 'erro de certificado'}",
            recommendation="Publicar certificado válido para o hostname; cliente não deve ver aviso.",
        )]
    except (OSError, ssl.SSLError):
        if https_ok:
            # O GET HTTPS funcionou; falha isolada de handshake aqui é
            # inconclusiva (proxy/MITM corporativo, rede instável).
            return []
        return [Finding(
            id="tls.sem_tls", title="Sem TLS utilizável na porta 443",
            severity="medium", category="TLS", target=f"{host}:{port}",
            evidence="handshake TLS não completou",
            recommendation="Habilitar HTTPS com certificado válido e redirecionar HTTP.",
        )]
    if protocol in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(Finding(
            id="tls.protocolo_legado", title=f"Protocolo TLS legado ({protocol})",
            severity="medium", category="TLS", target=f"{host}:{port}",
            evidence=f"negociado {protocol}",
            recommendation="Desativar TLS < 1.2; preferir TLS 1.2+.",
        ))
    not_after = cert.get("notAfter") if cert else None
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append(Finding(
                    id="tls.certificado_vencido", title="Certificado TLS vencido",
                    severity="critical", category="TLS", target=f"{host}:{port}",
                    evidence=f"venceu há {-days} dia(s)",
                    recommendation="Renovar imediatamente e automatizar a renovação.",
                ))
            elif days <= 30:
                findings.append(Finding(
                    id="tls.certificado_vencendo", title="Certificado TLS vencendo",
                    severity="medium", category="TLS", target=f"{host}:{port}",
                    evidence=f"vence em {days} dia(s)",
                    recommendation="Renovar agora e automatizar (ACME) com alerta.",
                ))
        except ValueError:
            pass
    return findings


def check_url(url: str, timeout: float = 8.0) -> List[Finding]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return [Finding(
            id="url.invalida", title="URL inválida informada", severity="info",
            category="Inventário", target=url, evidence="esquema/host não reconhecido",
            recommendation="Informar URL completa, ex.: https://portal.exemplo.com.br",
        )]
    findings: List[Finding] = []
    status, headers, final_url = _fetch(url, timeout)
    if status is None:
        return [Finding(
            id="http.sem_resposta", title="URL não respondeu", severity="info",
            category="Inventário", target=url, evidence="GET sem resposta",
            recommendation="Conferir se o serviço está no ar e acessível do ponto de teste.",
        )]
    if parsed.scheme == "http" and not final_url.startswith("https://"):
        findings.append(Finding(
            id="http.sem_https", title="Serviço em HTTP sem redirecionar para HTTPS",
            severity="high", category="Transporte", target=url,
            evidence=f"HTTP {status} sem upgrade para HTTPS",
            recommendation="Forçar HTTPS com certificado válido e HSTS.",
        ))
    for header, (severity, why, fix) in SECURITY_HEADERS.items():
        if header not in headers:
            findings.append(Finding(
                id=f"header.ausente.{header}",
                title=f"Header de segurança ausente: {header}",
                severity=severity, category="Endurecimento HTTP", target=url,
                evidence=f"resposta HTTP {status} sem o header",
                recommendation=f"{why} Correção: {fix}",
            ))
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get(
            "content-security-policy", ""):
        findings.append(Finding(
            id="header.ausente.clickjacking",
            title="Sem proteção anti-clickjacking",
            severity="low", category="Endurecimento HTTP", target=url,
            evidence="sem X-Frame-Options nem CSP frame-ancestors",
            recommendation="Adicionar X-Frame-Options: DENY/SAMEORIGIN ou frame-ancestors no CSP.",
        ))
    server = headers.get("server", "")
    if server and any(ch.isdigit() for ch in server):
        findings.append(Finding(
            id="http.divulga_versao", title="Servidor divulga versão no header Server",
            severity="low", category="Vazamento de informação", target=url,
            evidence=f"Server: {server[:80]}",
            recommendation="Ocultar versão (server_tokens off / equivalente).",
        ))
    cookie = headers.get("set-cookie", "")
    if cookie:
        lowered = cookie.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite")
                   if flag not in lowered]
        if missing:
            findings.append(Finding(
                id="cookie.flags", title="Cookie sem flags de segurança",
                severity="medium", category="Sessão", target=url,
                evidence=f"flags ausentes: {', '.join(missing)}",
                recommendation="Cookies de sessão com Secure, HttpOnly e SameSite.",
            ))
    if parsed.scheme == "https":
        findings.extend(check_tls(parsed.hostname, parsed.port or 443,
                                  timeout=min(timeout, 5.0), https_ok=True))
    return findings
