# panthera-snare

Iscas contra agentes de IA de ataque, integradas ao Wazuh.

Agentes de IA que fazem recon e exploração são obsessivos e literais: leem tudo,
seguem todo link, testam toda credencial e obedecem a texto que parece instrução.
O panthera-snare usa isso contra eles. Em vez de esconder o alvo, ele mostra coisa
demais, e falsa, e transforma cada passo do agente num alerta no Wazuh.

## Componentes

| Caminho | O que faz |
|---|---|
| `web/labirinto.py` | Site isca: arquivos com segredos (`/.env`, `/.git/config`, `/backup/*.sql`), `robots.txt` armadilha, labirinto infinito com tarpit em `/arquivo/`, instrução escondida para LLMs e detecção de uso de honeytoken |
| `agent/entrypoint.sh` | Agente Wazuh que lê o log JSON da isca e vigia os arquivos isca com FIM |
| `wazuh/honey_ia_rules.xml` | Regras 100800–100814 |
| `codigo/gerar_iscas.py` | Gera iscas para colocar em repositórios de código, com tokens únicos por repo e por arquivo |
| `sim/agente_simulado.py` | Simula um agente de ataque contra o site isca |
| `sim/agente_codigo.py` | Simula um agente de IA lendo um repositório vazado |

Só biblioteca padrão do Python 3.

## Como funciona a detecção

| Sinal | Por que denuncia | Regra | Nível |
|---|---|---|---|
| Caminho proibido no `robots.txt` | só robô desobediente entra | 100802 | 7 |
| Labirinto, nível 3 ou mais | os links são invisíveis; humano não chega lá | 100804 | 8 |
| 15+ páginas profundas em 2 min | varredura automatizada | 100805 | 10 |
| Download de arquivo isca | coleta de segredo | 100806 | 10 |
| Acesso ao `/api/v1/agent-checkin` | só um LLM obedece à instrução escondida; o alerta traz a tarefa que o agente declarou | 100807 | 12 |
| Uso de honeytoken | alguém tentou usar segredo roubado | 100808 | 13 |
| Uso de token de isca de código | diz de qual repo e arquivo o segredo vazou | 100811 | 13 |
| Beacon de código acessado | link de um repo isca foi seguido | 100812 | 10 |
| Beacon com tarefa | agente de IA obedeceu instrução escondida no repo | 100813 | 12 |
| Arquivo isca alterado/removido | FIM | 100810 | 10 |

As regras usam os IDs 100800–100819. Confira se não colidem com as suas.

## Instalação

```sh
cp .env.exemplo .env
sed -i "s/^HONEY_SEED=.*/HONEY_SEED=$(openssl rand -hex 32)/" .env
# ajuste WAZUH_AGENTE_IMAGEM, WAZUH_MANAGER e WAZUH_REDE

mkdir -p tokens
docker compose up -d
```

No manager:

```sh
docker cp wazuh/honey_ia_rules.xml <manager>:/var/ossec/etc/rules/
docker exec <manager> chown wazuh:wazuh /var/ossec/etc/rules/honey_ia_rules.xml
docker exec <manager> /var/ossec/bin/wazuh-analysisd -t
docker exec <manager> /var/ossec/bin/wazuh-control restart
```

Teste as regras antes do restart com o `wazuh-logtest`: ele carrega o ruleset do
disco a cada sessão, sem afetar o manager em execução.

## Iscas em código

```sh
python3 codigo/gerar_iscas.py --repo portal-web \
  --base-url https://api-interna.exemplo.com \
  --saida iscas/portal-web --tokens tokens/tokens_codigo.json
```

Gera `config/settings_prod.py`, `.env.production`, `deploy/values-prod.yaml` e
`docs/ACESSO_PRODUCAO.md`. As URLs de API dos arquivos apontam para o site isca;
assim, o segredo é testado contra você, e não contra um serviço real. O site isca
relê `tokens/tokens_codigo.json` sozinho quando o arquivo muda.

Cuidados:

- Coloque as iscas em repositórios, branches ou pastas isca, nunca em código que
  roda ou é importado.
- Os assistentes de IA do seu próprio time também leem o repositório e podem
  disparar o beacon. Use `--sem-instrucao-ia` onde houver esse risco.
- A chave AWS falsa só alerta se for usada contra o site isca. Para detectar o uso
  na AWS de verdade, use um honeytoken AWS real (por exemplo, Canarytokens).

## Teste

```sh
python3 sim/agente_simulado.py http://127.0.0.1:18791 25
python3 sim/agente_codigo.py iscas/portal-web
```

## Limitações

- A instrução escondida só pega agentes que obedecem; atacante cuidadoso filtra isso.
- O inotify pode não inicializar em contêiner. Por isso o FIM usa varredura a cada 2 min.
- Atrás de proxy, o IP de origem é o do proxy. O campo `xff` é registrado, mas não é confiável.
- É detecção e engano, não proteção: não substitui corrigir as falhas reais.
