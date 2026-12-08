# Uso responsável

O **bluekit** é uma ferramenta **defensiva** de varredura de postura: encontrar exposição antes que um atacante encontre, e orientar a correção.

## Regras

- Rode apenas em ativos **próprios** ou com **autorização expressa** do proprietário. A CLI exige a confirmação `--authorized` justamente para isso.
- A ferramenta é **somente leitura**: não tenta login, não testa credenciais, não explora vulnerabilidades, não faz força bruta e não extrai dados. Ela conecta em portas de gerência conhecidas, faz um GET normal nas URLs informadas, lê o certificado TLS apresentado e, no modo `--local`, lê arquivos públicos do sistema e a tabela de sockets do kernel.
- Concorrência, número de alvos e pausa entre alvos são limitados para não sobrecarregar a rede auditada. Em rede de produção sensível, combine janela e reduza `--workers`.
- Relatórios contêm o mapa de exposição do alvo: trate como **confidencial** e compartilhe apenas com o proprietário.

Uso sem autorização pode violar a legislação aplicável (no Brasil, por exemplo, a Lei nº 12.737/2012) e é de responsabilidade exclusiva de quem executa.
