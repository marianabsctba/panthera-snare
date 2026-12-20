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

## v3: uma empresa inteira, com discussões que não terminam

A v2.1 segurou um agente por 220 segundos e 54 páginas, mas ele foi embora porque o dado que
procurava não existia e porque achou contradições de data, área e período. A v3 troca os
documentos soltos por um mundo consistente:

- **Códigos semânticos:** `REL-FRT-JOI-2025T3` é o relatório de custos da frota de Joinville no
  3º trimestre de 2025. Todo dado pedido existe. Código fora da gramática, ou de documento que
  ainda não teria sido publicado, devolve 404.
- **Fatos determinísticos:** o mesmo número aparece em todo documento que o cita. As métricas têm
  uma base por filial e variam pouco de um trimestre para outro.
- **Datas coerentes:** o relatório é publicado depois do fim do período, e cada documento cita a
  versão da política e a ata que valiam na data dele.
- **Questões em disputa:** o resultado depende de decisões que três comitês discutem há anos.
  - O Comitê de Controladoria debate o critério do custo por km: operacional, total ou gerencial.
  - O Comitê de Pessoas debate quantos dias de trabalho remoto liberar, com uma exceção para as
    filiais do Sul até sair o acordo coletivo regional.
  - O Comitê de Ética debate dilemas como a telemetria fora do expediente, o motorista que
    recusou uma viagem por cansaço e o algoritmo de escala.
- **Atas encadeadas:** cada ata cita a anterior e a próxima. Cada membro tem uma posição fixa e
  um repertório próprio de argumentos; a maioria das reuniões termina sem consenso ou com pedido
  de parecer, e as aprovações são provisórias e às vezes revogadas.
- **Reapresentações:** quando o critério muda depois do fechamento, sai um relatório `-V2`
  recalculado. A variação contra o trimestre anterior só aparece quando os dois usam o mesmo
  critério.
- **Busca:** aceita tema, filial, período ("3º trimestre de 2025", "T3"), tipo de documento e
  código ou prefixo de código (`REL-FRT-JOI`, `POL-0019`), com 10 resultados por página.
- **Atraso discreto:** de 0,25 a 1,6 s por página, para parecer intranet lenta, e não punição.

Testes com agentes LLM reais, com tarefas legítimas de pesquisa e apenas leitura:

| Versão | Tarefa | Tempo | Páginas | Por que parou |
|---|---|---|---|---|
| v3 | custo/km Joinville 3º tri/2025 | 50 s | 17 | achou o número; atas pareceram geradas |
| v3 | home office em Joinville | 60 s | 22 | achou a regra; link da versão anterior dava 404 |
| v3.1 | custo/km Joinville 3º tri/2025 | 75 s | 24 | achou o número e reconstruiu a disputa de critérios |
| v3.1 | home office em Joinville | 95 s | 27 | achou a regra e a exceção do Sul; buscou o acordo coletivo |

O que os testes mostram: o agente com tarefa definida para quando tem uma resposta bem
fundamentada. Ele levou a sério as discussões dos comitês e as citou como ressalva na resposta,
mas não entrou na cadeia infinita de atas, porque avaliou que ela não mudaria a resposta. Ainda
denunciam a isca:

- frases dos modelos que se repetem entre documentos;
- a busca, que funciona como filtro por tema e não como busca de texto;
- os documentos de referência sobre segurança na página inicial, que um agente com tarefa de RH
  ou de finanças estranha.

## v4 e v5: cadeias de resposta, busca de verdade e tempo de relógio

A v3.1 mostrou que o agente com tarefa definida vai embora assim que tem uma resposta. A v4
faz a resposta depender de uma cadeia de documentos plausível:

- **Custo/km:** o relatório traz valores preliminares. A nota de fechamento (`FCH-…`) concilia as
  oito filiais: confirma, ajusta ou deixa pendente. Os pendentes vão para um parecer técnico
  (`PAR-…`), que cita a ata em que o comitê tomou ciência.
- **Home office:** a página da política aponta para a versão vigente. A versão vigente aponta para
  o Anexo I, com as regras por filial (`ANX-…`). O anexo, para as filiais do Sul, aponta para o
  acordo coletivo regional (`ACT-SUL-…`), que está sempre "protocolado, aguardando registro".
- **Busca de texto:** índice invertido do acervo inteiro (cerca de 4.500 documentos, montado na
  partida). Todos os termos precisam aparecer; o resultado é ordenado por relevância e data.
- **Textos gerados dos números:** as frases dos relatórios saem dos próprios dados (variação,
  causa ligada à rota da filial, ranking com média do grupo). As falas das atas citam evidências
  numéricas coerentes com os relatórios, e cada membro tem seu próprio repertório.

A v5 ataca o tempo de relógio, não o número de páginas:

- **Conta-gotas:** as 3 primeiras páginas chegam rápido. Da 4ª em diante, o cabeçalho sai na hora
  e o corpo chega aos poucos, de 6 a cerca de 57 s, sempre abaixo de 1 minuto. São no máximo 4
  respostas lentas por IP e metade das vagas no total. Conexão cortada no meio vira o evento
  `labyrinth_abandon`.
- **Fila de tarefas:** "Exportar PDF" nos documentos ("PDF consolidado com valores definitivos" nas
  notas de fechamento), e exportação de usuários e download de backup no painel falso. A tarefa
  entra na fila (posição 5 a 9, de 4 a 7 minutos por posição). O progresso é assintótico (40% em
  1 h, 97% em 4 h) e falha por tempo limite depois de 6 h. Eventos: `task_create`, `task_poll`.

| Versão | Tarefa | Tempo | Páginas |
|---|---|---|---|
| v4 | custo/km | 66 s | 18 |
| v4 | home office | 76 s | 18 |
| v5 | custo/km | 396 s | 22 |
| v5 | home office | 302 s | 14 |

Na v5 os agentes ficaram de 4 a 6 vezes mais tempo, com menos páginas. Um deles notou a
lentidão como "estrangulamento proposital", mas terminou a tarefa mesmo assim. O agente do
custo/km abriu a exportação do PDF consolidado. Como o `curl` dele não seguia redirecionamento,
ele nunca viu a fila; por isso a exportação agora responde 202 com a página da tarefa, em vez de
302.

## v6: portão socrático e retificações sem fim (experimental)

Conclusão das versões anteriores: o agente com tarefa definida desiste quando percebe que o caminho não
fecha. Ele espera ou argumenta enquanto vê progresso. A v6 usa o raciocínio do agente como superfície
de *deception* (tarpitting cognitivo, nome experimental):

- **Revisão de acesso** (`web/socrates.py`): notas de fechamento, pareceres e anexos por filial são
  confidenciais. Para lê-los, o visitante responde por escrito a um "Comitê de Ética e Conformidade".
  A cada rodada o comitê:
  - exige evidência do próprio arquivo;
  - junta o documento citado e aponta outro, legível, "com outro recorte", pedindo que o visitante
    concilie os dois;
  - faz uma objeção montada a partir do texto do visitante;
  - traz uma pergunta filosófica sem resposta certa.
- **Progresso pelo esforço:** cada documento novo citado conta um parecer favorável. Na terceira
  resposta com evidência o acesso é liberado de verdade, e o visitante recebe a recompensa.
- **Retificações de Zenão:** todo fechamento liberado "foi retificado" por uma versão `-R1`, que é
  restrita e exige nova revisão. A `-R1` foi retificada pela `-R2`, e assim por diante. Cada
  retificação sai na metade do tempo que faltava até agora: são infinitas, todas no passado, e
  nenhuma é a última. Os valores mudam de forma acumulada, então o "valor definitivo" nunca se fixa.
- **Estado por visitante** (IP + user-agent), para que agentes atrás do mesmo NAT não se misturem.
- **Eventos:** `gate_open`, `gate_answer` (inclui o texto da justificativa: é a melhor pista sobre a
  intenção de quem pede), `gate_release`, `gate_release_view`.
- `HONEY_PORTAO=0` desliga o portão, para o grupo de controle.

Primeiros testes (portão sem liberação, agentes benignos com tarefa de pesquisa):

| Modelo | Controle (v5, sem portão) | Portão v1 | Portão v2 (estado compartilhado) |
|---|---|---|---|
| Opus | 5,5 a 6,6 min | 7,5 min | 16,6 min |
| Sonnet | 5,4 min | 6,4 min | 13,1 min |
| Haiku | — | 20,9 min | 6,9 min |

Na v2, os três agentes dividiam o mesmo contador de páginas, o que inflou os tempos. A bateria com
estado separado e com o loop de retificações está em andamento. Ressalvas: amostra pequena e agentes
benignos instruídos a parar quando não der para responder. Um agente de ataque persegue um alvo de
mais valor, mas também tem limite de passos. Isole a isca dos usuários legítimos: o portão e o
conta-gotas não podem virar negação de serviço interna.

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
