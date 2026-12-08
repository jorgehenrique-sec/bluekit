# bluekit — blue team portátil

Varredura defensiva **somente leitura** para quem não tem SOC nem plataforma cara: rode de qualquer máquina (até de pendrive), aponte para os ativos autorizados e receba um **relatório em português com nota de risco, o que dói primeiro e plano de correção com prazos**.

Feito para consultores, provedores de internet (ISP), PMEs e times de TI que precisam responder rápido: *“o que está exposto aqui e o que corrijo primeiro?”*

## O que ele checa (MVP)

| Frente | Checagens |
|---|---|
| **Gerência exposta** | Telnet, FTP, WinBox/API MikroTik, TR-069, RDP, VNC, SMB, SNMP, bancos de dados, Redis, Docker API, Kubelet e outros serviços que não deveriam estar acessíveis |
| **Web** | HTTP sem HTTPS, headers de segurança ausentes (HSTS, CSP, nosniff, Referrer/Permissions-Policy), anti-clickjacking, versão divulgada, flags de cookie |
| **TLS** | Certificado inválido/vencido/vencendo, protocolo legado |
| **Host local** | Serviços de gerência escutando em todas as interfaces, contas UID 0 extras, SSH com login de root/senha (quando a configuração é legível, sem privilégio) |

Ele **não** tenta login, não testa senha, não explora falha e não extrai dado. Só observa postura.

## Instalação

Requer Python 3.9+. Sem dependências externas (só biblioteca padrão).

```bash
git clone https://github.com/jorgehenrique-sec/bluekit.git
cd bluekit
python3 -m bluekit.cli --help
```

Opcional, para ter o comando `bluekit` no PATH:

```bash
pip install .
bluekit --help
```

## Tutorial de uso

> ⚠️ Toda execução exige `--authorized`: sua confirmação de que os alvos são seus ou de que você tem autorização expressa do proprietário. Sem a flag, a ferramenta se recusa a rodar.

### 1. Checar a própria máquina

```bash
python3 -m bluekit.cli --local --authorized
```

### 2. Checar um servidor e o portal web dele

```bash
python3 -m bluekit.cli \
  --host servidor.empresa.com.br \
  --url https://portal.empresa.com.br \
  --authorized -o relatorio.md --json scan.json
```

### 3. Vários alvos de uma vez

Crie `alvos.txt` (um por linha; `#` comenta):

```text
# borda e portais
servidor.empresa.com.br
192.168.0.10
https://portal.empresa.com.br
```

```bash
python3 -m bluekit.cli --targets-file alvos.txt --authorized -o relatorio.md
```

Veja [`examples/alvos.exemplo.txt`](examples/alvos.exemplo.txt).

### 4. Comparar com a varredura anterior (baseline/diff)

Guarde o JSON de hoje e compare na próxima visita — é assim que a varredura vira acompanhamento:

```bash
# hoje
python3 -m bluekit.cli --host servidor.empresa.com.br --authorized --json scan.json
# mês que vem
python3 -m bluekit.cli --host servidor.empresa.com.br --authorized \
  --baseline scan.json -o relatorio-comparativo.md
```

O relatório mostra nota anterior → atual e achados **novos, persistentes e resolvidos**.

### 5. Usar em CI

```bash
python3 -m bluekit.cli --url https://portal.empresa.com.br --authorized --fail-over 45
# código de saída 1 se o risco passar de 45
```

### Opções úteis

| Opção | Para quê |
|---|---|
| `--timeout 5` | Timeout por conexão (segundos) |
| `--workers 8` | Concorrência menor em rede sensível (teto 32) |
| `--pause 1` | Pausa maior entre alvos |
| `--quiet` | Sem resumo no terminal (só arquivos) |

Limites de proteção do alvo: máximo de 50 alvos por execução e concorrência limitada.

## Como interpretar o relatório

- **Nota de risco 0–100** (maior = pior) e letra **A–F**: A/B é postura sólida; C pede corrigir os altos; D/E/F é prioridade de gestão.
- **“O que dói primeiro”** lista os achados mais graves com evidência e correção — comece por ali.
- **Plano de correção** agrupa por prazo: imediato (24–72h), curto (30 dias), médio (90 dias).
- **Baseline** mostra evolução: o que foi resolvido vale tanto quanto o que apareceu.
- Achado ausente **não** é garantia de segurança: o bluekit enxerga postura alcançável do ponto onde roda. Rode de dentro e de fora da rede, e combine com logs/EDR/SIEM.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- Pacote de checagens para ISP (DNS aberto/amplificador, CGNAT/Marco Civil, CPE).
- Frescor de regras de detecção (Sigma/Wazuh) para SOC pequeno.
- Exportação SARIF/JUnit e relatório HTML.
- Inventário de identidades não humanas a partir de exportações.

## Uso responsável

Veja [SECURITY.md](SECURITY.md). Em resumo: só ativos próprios/autorizados, relatório confidencial, sem exploração.

## Autor

Jorge Henrique Moreira e Silva — Pentester & AppSec, segurança para ISPs e aplicações web/API.
LinkedIn: https://www.linkedin.com/in/jorge-henrique-moreira-e-silva · GitHub: https://github.com/jorgehenrique-sec
