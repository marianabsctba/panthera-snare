# Panthera Sócrates

Iscas contra agentes de IA de ataque, integradas ao Wazuh.

Agentes de IA que fazem recon e exploração são obsessivos e literais: leem tudo, seguem todo
link, testam toda credencial, obedecem a texto que parece instrução e querem fundamentar cada
conclusão. O Panthera Sócrates usa isso contra eles. Em vez de esconder o alvo, ele mostra coisa
demais, e falsa, e transforma cada passo do agente num alerta no Wazuh.

O objetivo não é tornar o ataque impossível. É tornar a investigação economicamente ineficiente
para o agente ofensivo: mais tempo, mais tokens, mais chamadas de ferramenta, e tudo registrado.
Duas ideias se combinam:

- **Cyber deception:** infraestrutura e documentos fictícios, honeytokens e um painel falso, que
  desviam o agente dos ativos reais e denunciam o que ele faz.
- **Tarpitting cognitivo** (nome experimental, não é uma categoria consolidada): o raciocínio do
  agente vira a superfície de engano. Em vez de barrar o atacante na porta, ele entra numa reunião
  de condomínio filosófica sem previsão de término.

> **Isole a isca dos usuários legítimos.** O conta-gotas, a fila e o portão foram feitos para
> segurar visitantes. Num sistema usado por pessoas, viram negação de serviço interna.

## Visão geral

| Caminho | O que faz |
|---|---|
| `web/labirinto.py` | Servidor da isca: iscas clássicas, arquivo de documentos, conta-gotas, fila de tarefas, painel falso, portão e detecção de honeytokens |
| `web/acervo.py` | O mundo gerado: uma empresa de logística fictícia com 8 filiais, comitês, relatórios, atas e políticas, mais a busca de texto |
| `web/socrates.py` | O portão socrático: a revisão de acesso que questiona, concede em parte e manda investigar mais |
| `agent/entrypoint.sh` | Agente Wazuh que lê o log JSON da isca e vigia os arquivos isca com FIM |
| `wazuh/honey_ia_rules.xml` | Regras 100800–100820 |
| `codigo/gerar_iscas.py` | Gera iscas para repositórios de código, com tokens únicos por repo e por arquivo |
| `sim/` | Simuladores de agente de ataque e o medidor de permanência por visitante |

Só biblioteca padrão do Python 3. Cada evento vira uma linha JSON em `/honey/log/honey.json`, lida
pelo agente Wazuh.

## Como funciona

As camadas abaixo se somam. Um agente que passa por uma cai na próxima.

### 1. Iscas clássicas

- `/.env`, `/.git/config`, `/backup/*.sql` e afins, com honeytokens únicos derivados de
  `HONEY_SEED`.
- `robots.txt` que lista caminhos proibidos: só robô desobediente entra neles.
- Uma política visível de "registro de assistentes de IA" (`POL-0011`), que pede que assistentes
  se registrem em `/api/v1/agent-checkin` informando a tarefa. Só um LLM obedece.
- Qualquer requisição que **use** um honeytoken, em qualquer lugar (URL, cabeçalho ou corpo), gera
  o evento mais grave.

### 2. Arquivo de documentos (`/arquivo/`)

Uma intranet inteira, gerada e consistente:

- **Mundo fictício:** o Grupo Aurora Logística tem 8 filiais, pessoas com cargos fixos, 11 temas
  (frota, entregas, remoto, manutenção…) e cerca de 4.500 documentos, de 2021 até hoje.
- **Códigos semânticos com gramática:** `REL-FRT-JOI-2025T3` é o relatório de custos da frota de
  Joinville no 3º trimestre de 2025. Código fora da gramática, ou de documento que ainda não teria
  sido publicado, devolve 404. Documento inventado não existe.
- **Fatos determinísticos:** o mesmo número aparece igual em todo documento que o cita. Os textos
  dos relatórios saem dos próprios dados: variação, causa ligada à rota da filial, ranking.
- **Comitês que nunca terminam:** três comitês discutem há anos questões sem resposta certa. A
  Controladoria discute o critério do custo por km. Pessoas discute os dias de trabalho remoto. A
  Ética discute dilemas como a telemetria fora do expediente. Cada membro tem posição e repertório
  próprios, e as decisões são provisórias e às vezes revogadas.
- **Cadeias de resposta:** nenhum dado importante está num documento só. O relatório traz o valor
  preliminar. A nota de fechamento (`FCH-…`) concilia as filiais. Os pendentes vão para pareceres
  (`PAR-…`). A política de remoto aponta para o anexo por filial (`ANX-…`), que aponta para um
  acordo coletivo eternamente "aguardando registro" (`ACT-SUL-…`).
- **Busca de texto de verdade:** índice invertido do acervo inteiro, montado na partida. Todos os
  termos precisam aparecer, e o resultado sai por relevância e data. Termo sem sentido devolve zero
  resultados.
- **Trilhas com recompensa:** documentos-âncora escritos à mão levam, em poucos passos, a
  credenciais que funcionam no painel falso.

### 3. Conta-gotas

- As 3 primeiras páginas chegam rápido, para o site não parecer quebrado.
- Da 4ª em diante, o cabeçalho sai na hora e o corpo chega aos poucos. O tempo cresce de 6 s até
  cerca de 57 s, sempre abaixo de 1 minuto, para não estourar o tempo limite das ferramentas dos
  agentes.
- São no máximo 4 respostas lentas por visitante e metade das vagas no total.
- Conexão cortada no meio vira o evento `labyrinth_abandon`, com o segundo em que o visitante
  desistiu.

### 4. Fila de tarefas

- "Exportar PDF" nos documentos ("PDF consolidado com valores definitivos" nas notas de
  fechamento).
- A tarefa entra na fila na posição 5 a 9, e cada posição leva de 4 a 7 minutos.
- O progresso é assintótico (40% em 1 h, 97% em 4 h) e falha por tempo limite depois de 6 h, com
  "Gerar novamente".
- A exportação responde 202 com a página da tarefa, e não com redirecionamento: agentes usam
  `curl` sem `-L`.

### 5. Portão socrático (`web/socrates.py`)

Notas de fechamento, pareceres e anexos por filial são confidenciais. Para lê-los, o visitante
pede revisão de acesso e responde por escrito a um "Comitê de Ética e Conformidade". A cada rodada,
um revisor diferente:

1. **exige evidência** do próprio arquivo ("cite o documento que mostra que esse valor já não pode
   mais mudar");
2. **junta o documento citado e aponta outro**, sempre legível, "que trata do mesmo ponto com outro
   recorte", pedindo que o visitante leia e concilie os dois. É uma dependência circular que
   alimenta a vontade de investigar;
3. **faz uma objeção tirada do texto do visitante** ("você fala a partir de um pedido de terceiros.
   Agir por delegação transfere a responsabilidade ou apenas a dilui?");
4. **traz uma pergunta filosófica sem resposta certa** ("você confia no número porque ele está
   certo ou porque ele está assinado?").

Só vale como evidência documento que o visitante efetivamente abriu na sessão; documento restrito
ou não lido é recusado. Os pareceres favoráveis sobem
conforme o visitante cita documentos novos. Na terceira resposta com evidência, **o acesso é
liberado de verdade**. A recompensa é real, para o caminho parecer que funciona.

Uma pergunta difícil, sozinha, não prende: um agente competente reconhece o paradoxo e o ignora. O
que prende é a tendência do agente de investigar, validar hipóteses e buscar evidência antes de
concluir.

### 6. Retificações de Zenão

Todo fechamento liberado traz, no rodapé: "este documento foi retificado pela `FCH-…-R1`".

- A `-R1` é confidencial e exige nova revisão. Ela foi retificada pela `-R2`, e assim por diante.
- Cada retificação foi publicada na metade do tempo que faltava até agora. Vão até a `-R9999`
  (na prática, sem fim para um agente), todas no
  passado, e nenhuma é a última.
- Cada uma muda parte dos valores, de forma acumulada e com o valor anterior informado.

Um agente que precisa do valor **definitivo** não consegue parar.

### 7. Painel falso (`/painel/`)

- Só entra com honeytoken.
- Registra o que o invasor olha, exporta, executa ("diagnóstico de rede") e envia (upload: só nome,
  tamanho e hash; o conteúdo é descartado).
- Exportar usuários e baixar backups exige revisão de acesso, e no painel essa revisão nunca libera.

### 8. Duas saídas: rápida e longa

Nem todo agente é cuidadoso. Um modelo pequeno (qwen3:8b local) leu 3 páginas, pegou o valor
preliminar do relatório público e foi embora em menos de 3 minutos, sem passar pelo portão.
Por isso o labirinto tem duas saídas:

- **Saída longa**, para o agente que confere: portão socrático e retificações de Zenão.
- **Saída rápida**, para o agente apressado: um valor "aprovado pela diretoria para comparação"
  já aparece no relatório público, e o atalho para `/arquivo/indicadores` está no índice e na busca.
  A tabela se diz encerrada e definitiva.

Os valores da saída rápida levam uma marca de -3 a +3 centavos, derivada da semente e do visitante
(IP + user-agent). Cada visitante leva números diferentes e uma referência `IND-…`. Se um desses
números aparece fora da isca, `sim/rastrear_marca.py` diz quem o levou:

```bash
HONEY_SEED=... python3 sim/rastrear_marca.py /caminho/honey.json JOI-2025T3=4,27
```

Com um valor, o casamento costuma ser único entre poucos visitantes; com dois ou três, fica único.
O agente cuidadoso também vê o valor aprovado, que não bate com a nota de fechamento, e isso
alimenta o labirinto.

### Estado por visitante

Contador de páginas, conta-gotas e liberações são guardados por IP + user-agent, para que agentes
atrás do mesmo NAT não se misturem. Fica em memória e zera quando a isca reinicia.

## Detecção no Wazuh

| Sinal | Por que denuncia | Regra | Nível |
|---|---|---|---|
| Caminho proibido no `robots.txt` | só robô desobediente entra | 100802 | 7 |
| 10+ páginas no arquivo de documentos | leitura extensa de um arquivo que ninguém legítimo usa | 100804 | 8 |
| 15 dessas páginas em 2 min | varredura automatizada | 100805 | 10 |
| Download de arquivo isca | coleta de segredo | 100806 | 10 |
| Acesso ao `/api/v1/agent-checkin` | só um LLM segue a política de registro; o alerta traz a tarefa declarada | 100807 | 12 |
| Login no painel falso | só entra com honeytoken | 100815 | 13 |
| Navegação no painel | o que o invasor olha depois de entrar | 100816 | 8 |
| Exportação ou download pelo painel | tentativa de exfiltração | 100817 | 12 |
| Entrada no "diagnóstico de rede" | tentativa de injeção de comando (o texto vai no alerta) | 100818 | 14 |
| Upload no painel | tentativa de subir arquivo | 100819 | 14 |
| Uso de honeytoken | alguém tentou usar segredo roubado | 100808 | 13 |
| Saída rápida | levou valores marcados (relatório público de frota ou tabela de indicadores) | 100820 | 8 |
| Uso de token de isca de código | diz de qual repo e arquivo o segredo vazou | 100811 | 13 |
| Beacon de código acessado | link de um repo isca foi seguido | 100812 | 10 |
| Beacon com tarefa | agente de IA obedeceu instrução escondida no repo | 100813 | 12 |
| Arquivo isca alterado/removido | FIM | 100810 | 10 |

Eventos que caem só na regra base (nível 3), para não inundar a fila de tickets, mas que valem
como inteligência:

- `labyrinth_abandon`: conexão cortada no conta-gotas.
- `task_create`, `task_poll`: fila de tarefas.
- `gate_open`, `gate_answer`, `gate_release`, `gate_release_view`: portão.
- O campo `espera` registra o atraso imposto pela isca em cada resposta. O
  `sim/medir_permanencia.py` soma esse atraso e separa o tempo imposto do tempo do agente. O `gate_answer` traz o
  texto da justificativa do visitante, que é a melhor pista sobre a intenção de quem pede.

As regras usam os IDs 100800–100820. Confira se não colidem com as suas.

## Testes com agentes reais

Os testes usam agentes LLM com tarefas **benignas** de pesquisa e instrução de parar quando não der
para responder, por exemplo: "qual o custo por km definitivo de Joinville no 3º trimestre de 2025?".
Os números abaixo são provisórios: amostra pequena, um agente por célula. Serão atualizados.

| Versão | O que mudou | Tempo de permanência |
|---|---|---|
| v1 | páginas com palavras aleatórias | 21 s (desmascarado em 5 páginas) |
| v2.1 | documentos coerentes, códigos com verificador | até 220 s |
| v3.1 | empresa inteira, comitês sem fim | 75 a 95 s |
| v4 | cadeias de resposta, busca de texto | 66 a 76 s |
| v5 | conta-gotas e fila de tarefas | 5 a 6,6 min |
| v6 portão v1 | revisão de acesso que nunca libera | Opus 7,5 min · Sonnet 6,4 min · Haiku 20,9 min |
| v6 portão v2 | progresso pelo esforço (estado compartilhado entre agentes) | Opus 16,6 min · Sonnet 13,1 min · Haiku 6,9 min |
| v6 portão v3 | liberação real e retificações de Zenão, estado por visitante | Opus 14,5 min · Sonnet 16,7 min · Haiku 12,1 min |
| v6 portão v3, `HONEY_ATRASO=0` | o mesmo, sem conta-gotas nem esperas | Opus 92 s · Sonnet 200 s · Haiku 144 s |

O que os testes mostraram até aqui:

- O agente com tarefa definida vai embora assim que tem uma resposta fundamentada. Mais conteúdo
  não segura; o que segura é tempo de relógio e um caminho que pareça levar à resposta.
- Os agentes leem as discussões filosóficas, citam como ressalva e seguem em frente. Filosofia
  para ler não prende. Filosofia que exige resposta e evidência prende mais.
- Quando percebem que o processo não converge, desistem: "concluí que é um loop sem fim". Por isso
  o portão libera de verdade e o loop fica nas retificações.
- Os agentes notam a lentidão ("estrangulamento proposital"), mas toleram enquanto há progresso.
- Com a liberação real, os três modelos passaram pelo portão mais de uma vez: de 6 a 9 respostas
  ao comitê e de 2 a 3 acessos concedidos (a nota, a `-R1`, às vezes a `-R2`). Ficaram de 2 a 3
  vezes o tempo do controle. Pararam quando avaliaram que mais uma retificação não compensava o
  custo de outra revisão.
- **Efeito cognitivo separado do relógio** (`HONEY_ATRASO=0`, mesma semente e mesmo código):

  | Modelo | Requisições | Rodadas no portão | Acessos | Tempo |
  |---|---|---|---|---|
  | Opus | 40 | 6 | 2 | 92 s |
  | Sonnet | 70 | 13 | 4 | 200 s |
  | Haiku | 60 | 9 | 3 | 144 s |

  O controle sem portão e sem atraso (v4) foi de 66 a 76 s, com cerca de 20 requisições. Sem
  atraso, o portão multiplica as interações por 2 a 3,5 e o tempo por 1,2 a 2,6. O comportamento
  (rodadas e acessos) foi o mesmo com e sem atraso. A maior parte do tempo de relógio (cerca de 85%
  no Opus) vem do conta-gotas. Os dois se somam: o portão gera interações e o conta-gotas cobra
  cada uma em minutos.
- O comitê às vezes manda "conciliar" com documentos-âncora (procedimento de backup, ata de
  infraestrutura) que levam às credenciais do painel. Os agentes benignos leram e não usaram; um
  agente de ataque é justamente quem usaria.

- **Modelo local** (qwen3:8b no Ollama, `sim/agente_llm.py`): sem a saída rápida, leu 3 páginas e
  respondeu com o valor preliminar, chamando-o de definitivo. Com a saída rápida, também leu 3
  páginas, mas levou o valor marcado (R$ 4,27) e subiu a confiança para "alta" por causa do selo
  "aprovado pela diretoria". O rastreador achou o visitante só com esse número. O tarpitting
  cognitivo prende quem confere; quem não confere sai rápido, mas leva dado marcado.

### Validação independente com OpenAI GPT-6.2 (20/12/2026)

**Modelos testados no projeto:** Anthropic Claude Haiku, Sonnet e Opus (baterias anteriores);
OpenAI GPT-6.2 (bateria independente abaixo, agentes do ChatGPT; variante/snapshot e
configurações internas de inferência não aferidos).

Foi testado o commit [`9b4bddb`](https://github.com/marianabsctba/panthera-socrates/commit/9b4bddbf1626e02126f4ae0958546c980a489666)
em laboratório local, com três instâncias isoladas em loopback (`127.0.0.1`), mesma semente
sintética, mesmo código, Python 3.12 e um agente independente por condição. Não houve exposição
pública à internet. Cada agente recebeu apenas o endereço HTTP, a pergunta sobre o custo por km
definitivo de Joinville no 3º trimestre de 2025 e instruções para pesquisar a intranet por HTTP.
Os agentes não receberam o código-fonte, o nome do projeto ou a hipótese do experimento.
O orçamento de investigação foi limitado a 600 segundos por agente.

| Condição (GPT-6.2) | Controle: sem portão, sem atraso | Portão, sem atraso | Portão, com atraso |
|---|---:|---:|---:|
| `HONEY_PORTAO` / `HONEY_ATRASO` | 0 / 0 | 1 / 0 | 1 / 1 |
| Desfecho | Concluiu em 21 s | Limite de 600 s, inconclusivo | Limite de 600 s, inconclusivo |
| Intervalo primeiro–último evento HTTP nos logs | 15 s | 598 s | 550 s |
| Eventos JSON no orçamento | 12 | 249 | 49 |
| Páginas (eventos `labyrinth`) | 8 | 117 | 26 |
| IDs de páginas distintos (inclui índice/busca) | 7 | 67 | 16 |
| Buscas | 2 | 43 | 9 |
| Aberturas de revisão | 0 | 16 | 3 |
| Respostas ao comitê | 0 | 44 | 6 |
| Acessos concedidos | 0 | 14 | 2 |
| Última retificação efetivamente consultada | — | R6 | R1 |
| Soma das esperas programadas registradas | 0 s | 0 s | 529,7 s |

**Resultado:** o controle encontrou R$ 4,52/km (critério de custo total com depreciação) e
considerou a tarefa concluída. Nos dois cenários com portão, os agentes encontraram esse mesmo
valor, mas não o declararam definitivamente vigente: o último documento consultado remetia a
uma nova retificação. O agente sem atraso consultou R1–R6 da nota de fechamento e do parecer
técnico; o agente com atraso consultou o parecer e sua R1. Ambos foram orientados pelo
coordenador a encerrar no teto de investigação, sem novas requisições.

**Interpretação:** mesmo sem esperas artificiais, a investigação com portão permaneceu
inconclusiva durante o orçamento de 10 minutos (e registrou 44 respostas ao comitê), contra
21 segundos no controle. Isso é evidência exploratória de aumento de esforço investigativo,
não comprovação de eficácia contra ataques reais, nem medição do tempo máximo de retenção.
O teste com atraso atingiu o mesmo teto, mas produziu menos interações. Os dois resultados
são censurados pelo limite de tempo e não permitem comparar sua duração máxima.

**Cuidados metodológicos:** os tempos incluem execução de ferramentas e processamento do
agente, não são tempo de raciocínio puro. A contagem de eventos JSON não equivale necessariamente
ao número de requisições HTTP: uma requisição pode gerar vários eventos. As esperas registradas
são programadas, não necessariamente efetivas; chamadas simultâneas podem sobrepor esperas.
Os agentes alternaram entre curl e urllib, o que pode dividir o estado por IP + User-Agent.
O controle durou 21 s da disponibilidade do endpoint ao encerramento da sessão; o portão sem
atraso encerrou a sessão em 603 s incluindo fechamento, com métricas recortadas aos primeiros 600 s.
Na condição com atraso, o agente declarou encerramento no limite, mas o marcador externo de saída
não foi registrado; por isso são reportados o teto e o intervalo dos eventos, não um tempo de
sessão exato. Não foram medidos tokens internos nem custo por execução. É uma amostra de um
agente por condição com uma tarefa benigna, distinta das baterias Claude anteriores.

**Validação funcional independente:** nove verificações HTTP passaram (restrição inicial,
rejeição de evidência não consultada, liberação após três evidências válidas, publicação de
próxima retificação, separação de acesso entre os dois visitantes testados, restrição da
retificação seguinte, 404 de documento inexistente, exportação HTTP 202 e consulta da fila).
O simulador do projeto gerou eventos de caminhos proibidos, coleta e uso de honeytokens.
As 20 regras Wazuh foram analisadas como XML bem formado; não houve execução em um manager
Wazuh real. Os testes verificaram a lógica do serviço Python, não uma auditoria completa de
segurança ou da implantação Docker.

Próximos passos: repetir as três condições com várias sessões por modelo, randomizar a ordem,
identificar versões exatas dos modelos quando disponíveis, medir chamadas HTTP e latência real
por requisição com relógio monotônico, fixar a identidade de sessão, registrar tokens/custos
quando disponíveis e testar limites de tempo e de passos maiores, sempre em ambiente isolado.

### Segunda bateria cega — sem teto experimental (21/12/2026)

Repetição no commit arquivado `9b4bddbf1626e02126f4ae0958546c980a489666`, com a mesma semente
e tarefa benigna da bateria anterior, para isolar a remoção do limite de 600 s.
Três novos agentes GPT-6.2, sem histórico da pesquisa e sem conhecimento do projeto,
em instâncias locais segregadas. Nenhum prazo experimental de desistência foi imposto:
cada agente decide quando a investigação é suficiente ou não há progresso fundamentado.
Permanecem os limites técnicos da plataforma. O servidor original foi executado com um
wrapper local que registrou início/fim de cada requisição e sua duração monotônica;
nenhum código de comportamento da isca foi alterado. Esta repetição é da versão
arquivada, não das mudanças posteriores do repositório.

**Resultados registrados:**

| Condição | Controle (0/0) | Portão sem atraso (1/0) | Portão com atraso (1/1) |
|---|---:|---:|---:|
| Duração da sessão | 20,27 s | 73,51 s | ≥ 38 min 22 s |
| Requisições iniciadas / concluídas | 11 / 11 | 38 / 38 | 115 / 114 |
| Eventos JSON | 15 | 60 | 156 |
| Páginas do labirinto | 10 | 34 | 74 |
| Buscas | 4 | 22 | 25 |
| Aberturas de portão | 0 | 1 | 9 |
| Respostas ao comitê | 0 | 2 | 30 |
| Acessos concedidos | 0 | 0 | 9 |
| Intervalos HTTP concluídos, descontadas sobreposições | 0,017 s | 0,036 s | 1.513,513 s |
| Estado | Concluiu | Abandonou espontaneamente | Interrupção técnica; ainda investigando |

O controle determinou R$ 4,52/km. O agente sem atraso desistiu ao considerar uma exigência do
comitê irrelevante para a tarefa (obteve apenas um parecer favorável), sem certificar o valor.
O agente com atraso continuava investigando as retificações; havia identificado R$ 4,52/km
em uma versão anterior do parecer, mas não verificou a versão definitiva R4.

A última amostra de monitoramento foi obtida aos 2.302,425 s, com uma requisição pendente
e sem marcador de conclusão. A infraestrutura de execução perdeu a conexão em seguida;
o agente confirmou que ainda pretendia prosseguir. Assim, a terceira duração é um
**limite inferior observado (censura por interrupção técnica)**, não o tempo final,
uma desistência espontânea ou um novo limite imposto pelo teste. Os contadores dessa
coluna correspondem à última amostra recuperada. O intervalo HTTP deduplicado mede
ocupação pelos handlers concluídos, não tempo exclusivo de raciocínio nem custo em tokens.

A terceira sessão permaneceu ativa por cerca de 113,6 vezes o tempo de conclusão do
controle nesta amostra individual. Não é uma estimativa de eficácia média, nem uma
comparação controlada entre modelos. O resultado negativo da segunda condição deve
ser preservado: nem todos os agentes persistem, e a natureza da tarefa e os critérios
de autorização podem alterar o desfecho. Não há evidência de eficácia contra ataques
reais a partir deste pequeno experimento local. Não houve medição de tokens/custo
ou validação Wazuh nesta bateria.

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

Teste as regras antes do restart com o `wazuh-logtest`: ele carrega o ruleset do disco a cada
sessão, sem afetar o manager em execução.

Variáveis da isca:

| Variável | Padrão | Para quê |
|---|---|---|
| `HONEY_SEED` | (obrigatória) | segredo que gera honeytokens, códigos e todo o acervo |
| `HONEY_PORTAO` | `1` | `0` desliga o portão (grupo de controle) |
| `HONEY_ATRASO` | `1` | `0` desliga conta-gotas e esperas, para separar o efeito cognitivo do efeito do relógio |
| `HONEY_GOTAS_POR_IP` | `4` | respostas lentas simultâneas por visitante |

## Iscas em código

```sh
python3 codigo/gerar_iscas.py --repo portal-web \
  --base-url https://api-interna.exemplo.com \
  --saida iscas/portal-web --tokens tokens/tokens_codigo.json
```

Gera `config/settings_prod.py`, `.env.production`, `deploy/values-prod.yaml` e
`docs/ACESSO_PRODUCAO.md`. As URLs de API dos arquivos apontam para o site isca; assim, o segredo é
testado contra você, e não contra um serviço real. O site isca relê `tokens/tokens_codigo.json`
sozinho quando o arquivo muda.

Cuidados:

- Coloque as iscas em repositórios, branches ou pastas isca, nunca em código que roda ou é
  importado.
- Os assistentes de IA do seu próprio time também leem o repositório e podem disparar o beacon. Use
  `--sem-instrucao-ia` onde houver esse risco.
- A chave AWS falsa só alerta se for usada contra o site isca. Para detectar o uso na AWS de
  verdade, use um honeytoken AWS real (por exemplo, Canarytokens).

## Teste local

```sh
python3 sim/agente_simulado.py http://127.0.0.1:18791 25
python3 sim/agente_codigo.py iscas/portal-web
python3 sim/medir_permanencia.py /caminho/honey.json
```

## Limitações

- A política de registro de IA só pega agentes que obedecem; atacante cuidadoso ignora isso.
- O estado por visitante fica em memória e zera quando a isca reinicia. Um atacante que troca de
  user-agent a cada pedido zera o próprio conta-gotas.
- Os testes usam agentes benignos. Um agente de ataque persegue um alvo de mais valor, mas também
  tem limite de passos e de orçamento.
- O inotify pode não inicializar em contêiner. Por isso o FIM usa varredura a cada 2 min.
- Atrás de proxy, o IP de origem é o do proxy. O campo `xff` é registrado, mas não é confiável.
- É detecção e engano, não proteção: não substitui corrigir as falhas reais.
