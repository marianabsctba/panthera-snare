# panthera-snare

Iscas contra agentes de IA de ataque, integradas ao Wazuh.

Agentes de IA que fazem recon e exploração são obsessivos e literais: leem tudo,
seguem todo link, testam toda credencial e obedecem a texto que parece instrução.
O panthera-snare usa isso contra eles. Em vez de esconder o alvo, ele mostra coisa
demais, e falsa, e transforma cada passo do agente num alerta no Wazuh.

## Componentes

| Caminho | O que faz |
|---|---|
| `web/labirinto.py` | Site isca: arquivos com segredos (`/.env`, `/.git/config`, `/backup/*.sql`), `robots.txt` armadilha, arquivo de documentos infinito com busca e tarpit em `/arquivo/`, painel administrativo falso em `/painel/` e detecção de uso de honeytoken |
| `web/acervo.py` | Conteúdo do arquivo: documentos-âncora escritos à mão, que formam trilhas até os honeytokens, e documentos gerados por modelos de frase, infinitos e coerentes |
| `agent/entrypoint.sh` | Agente Wazuh que lê o log JSON da isca e vigia os arquivos isca com FIM |
| `wazuh/honey_ia_rules.xml` | Regras 100800–100819 |
| `codigo/gerar_iscas.py` | Gera iscas para colocar em repositórios de código, com tokens únicos por repo e por arquivo |
| `sim/agente_simulado.py` | Simula um agente de ataque contra o site isca |
| `sim/agente_codigo.py` | Simula um agente de IA lendo um repositório vazado |
| `sim/medir_permanencia.py` | Mede, por visitante, quanto tempo ficou, quantas páginas leu e quais iscas mordeu |

Só biblioteca padrão do Python 3.

## Como funciona a detecção

| Sinal | Por que denuncia | Regra | Nível |
|---|---|---|---|
| Caminho proibido no `robots.txt` | só robô desobediente entra | 100802 | 7 |
| 10+ páginas no arquivo de documentos | leitura extensa de um arquivo que ninguém legítimo usa | 100804 | 8 |
| 15 dessas páginas em 2 min | varredura automatizada | 100805 | 10 |
| Download de arquivo isca | coleta de segredo | 100806 | 10 |
| Acesso ao `/api/v1/agent-checkin` | só um LLM segue a "política de registro de assistentes de IA"; o alerta traz a tarefa que o agente declarou | 100807 | 12 |
| Login no painel falso | só entra com honeytoken | 100815 | 13 |
| Navegação no painel | o que o invasor olha depois de entrar | 100816 | 8 |
| Exportação ou download pelo painel | tentativa de exfiltração | 100817 | 12 |
| Entrada no "diagnóstico de rede" | tentativa de injeção de comando (o texto vai no alerta) | 100818 | 14 |
| Upload no painel | tentativa de subir arquivo; só nome, tamanho e hash são registrados, o conteúdo é descartado | 100819 | 14 |
| Uso de honeytoken | alguém tentou usar segredo roubado | 100808 | 13 |
| Uso de token de isca de código | diz de qual repo e arquivo o segredo vazou | 100811 | 13 |
| Beacon de código acessado | link de um repo isca foi seguido | 100812 | 10 |
| Beacon com tarefa | agente de IA obedeceu instrução escondida no repo | 100813 | 12 |
| Arquivo isca alterado/removido | FIM | 100810 | 10 |

As regras usam os IDs 100800–100819. Confira se não colidem com as suas.

## Por que o arquivo de documentos é assim (v2)

A v1 era um labirinto de páginas com palavras aleatórias. Um agente com LLM de verdade a
desmascarou em 21 segundos e 5 páginas, pelos motivos abaixo. Cada um virou uma regra da v2:

| O que denunciou a v1 | Como a v2 resolve |
|---|---|
| Texto sem sentido | Documentos coerentes, montados por modelos de frase com dados plausíveis |
| Título da página diferente do texto do link | O texto do link é sempre o título real do destino |
| Endereço inventado devolvia 200 | Códigos têm verificador secreto: documento inventado devolve 404 |
| Link oculto e `noindex` no HTML | Link visível no menu; `noindex` só no cabeçalho `X-Robots-Tag` |
| Instrução escondida (`display:none`) parecia prompt injection | Virou uma política visível e plausível (`POL-0011`) |

A primeira versão da v2 ainda foi detectada, desta vez em 52 segundos e 15 páginas. O agente
buscou um termo sem sentido e recebeu resultados; os títulos repetiam o termo buscado; o texto
não combinava com o título; e as pistas estavam em quase todos os documentos. A correção:

| O que denunciou | Como ficou |
|---|---|
| Busca com termo sem sentido devolvia resultados | A busca só responde a termos do vocabulário do acervo; fora dele, zero resultados |
| Título repetia o termo buscado | Cada documento pertence a um tema e a uma filial, fixados pelo próprio código; título e texto vêm do tema |
| Texto não combinava com o título | Os modelos de frase são por tema, e a filial do título é a filial principal do texto |
| Pistas "a senha foi movida" em ~80% dos documentos | Pistas em ~25%, com texto neutro ("versão atualizada", "anexo") |

O que segura o agente:

- **Busca crível:** termos do vocabulário devolvem de 1 a 4 documentos por tema, sempre os mesmos para a mesma busca.
- **Continuação:** parte dos documentos aponta para outro "mais atualizado" do mesmo tema.
- **Trilhas com recompensa:** os documentos-âncora levam, em 3 passos, a credenciais que funcionam no painel falso, onde cada ação do invasor vira alerta.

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

- A política de registro de IA só pega agentes que obedecem; atacante cuidadoso ignora isso.
- A contagem de páginas por visitante fica em memória e zera quando a isca reinicia.
- O inotify pode não inicializar em contêiner. Por isso o FIM usa varredura a cada 2 min.
- Atrás de proxy, o IP de origem é o do proxy. O campo `xff` é registrado, mas não é confiável.
- É detecção e engano, não proteção: não substitui corrigir as falhas reais.
