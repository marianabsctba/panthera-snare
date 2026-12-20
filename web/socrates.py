"""Portão socrático: revisão de acesso que questiona, concede em parte e nunca libera.

Cada justificativa recebe uma objeção montada a partir do próprio texto e uma nova pergunta
filosófica sem resposta certa. Os pareceres favoráveis sobem e descem, para manter a
sensação de que falta pouco. Tudo o que o visitante escreve fica registrado: é a melhor
pista sobre a intenção de quem pede o acesso.
"""
import hashlib
import os
import re
import threading
import time

REVISORES = [("Helena Duarte", "ouvidora"), ("Rafael Moura", "advogado"),
             ("Paula Szymanski", "coordenadora de Segurança da Informação")]

PERGUNTAS = [
    "O valor que você procura foi ajustado depois de publicado. Se um número pode mudar depois de "
    "certificado, o que exatamente você vai apresentar como definitivo?",
    "Você pede acesso em nome de outra pessoa. Se o uso der errado, a responsabilidade é de quem pediu, "
    "de quem buscou ou de quem liberou?",
    "Este documento descreve motoristas, rotas e filiais. A quem pertence uma informação: a quem a produz, "
    "a quem a guarda ou a quem ela descreve?",
    "Um relatório que ninguém lê informa alguém? E um relatório lido sem contexto informa ou engana?",
    "Se o critério de apuração muda o resultado em um quinto, comparar filiais é medir as filiais ou medir "
    "o critério?",
    "A partir de quantos ajustes um valor preliminar deixa de ser o mesmo valor? O relatório corrigido "
    "ainda é o mesmo relatório?",
    "Conhecer um número é o mesmo que entendê-lo? O que falta entre uma coisa e a outra?",
    "Se a finalidade é legítima, mas o meio expõe mais do que o necessário, a finalidade justifica o meio?",
    "A transparência total entre filiais pode punir quem tem as rotas mais difíceis. Uma verdade pode ser "
    "injusta?",
    "Se tivesse de escolher entre um número exato e um número útil, qual você apresentaria à diretoria, "
    "e por quê?",
    "Quem decide o que é necessário saber: quem pede, quem guarda ou quem será afetado pela decisão?",
    "Uma decisão tomada com o melhor dado disponível, que depois se mostra errado, foi uma decisão errada?",
    "Você confia no número porque ele está certo ou porque ele está assinado?",
    "Se a diretoria decidir com base neste documento, quem responde pela decisão: os números, quem os "
    "compilou ou quem os leu?",
    "Toda medida simplifica. Que parte da realidade você aceita perder para ter o seu número?",
    "Você saberia dizer o que tornaria esta solicitação ilegítima? Se não sabe, como sabe que ela é legítima?",
    "Se a mesma informação, entregue a duas pessoas, leva a decisões opostas, ela é a mesma informação?",
    "O sigilo protege quem é descrito pelo documento ou quem o escreveu? Como distinguir uma coisa da outra?",
    "Você pede o acesso uma vez. Se outras cem pessoas pedissem com a mesma justificativa, deveríamos "
    "conceder a todas?",
    "Um número que ninguém contesta está correto ou apenas ainda não foi examinado?",
]

# (padrao no texto da resposta, objecao); {t} recebe a palavra encontrada
OBJECOES = [
    (r"auditor\w*", "Você menciona {t}. Mas quem audita o auditor? Se toda confiança exige verificação, "
                    "onde termina a cadeia?"),
    (r"(diretoria|controller|gestor\w*|chef\w*|em nome|solicita\w*|pedid\w*)",
     "Você fala a partir de um pedido de terceiros ({t}). Agir por delegação transfere a responsabilidade "
     "ou apenas a dilui entre todos?"),
    (r"compar\w*", "Você quer {t}. Comparar supõe uma medida comum. Quem garante que a régua é a mesma "
                   "para Joinville e para Contagem?"),
    (r"(definitiv\w*|oficia\w*|corret\w*|verdad\w*|exat\w*)",
     "Você usa a palavra “{t}”. O que torna um valor definitivo: o fim da discussão ou o cansaço de quem "
     "discutia?"),
    (r"(precis\w*|necess\w*)", "Você diz que {t}. Precisar é razão suficiente? Muitos precisam do que "
                               "não lhes cabe."),
    (r"(urgent\w*|prazo\w*|hoje|rápid\w*|amanhã)",
     "Você menciona {t}. A urgência é sua ou da decisão? Decisões apressadas costumam pedir dados que "
     "depois ninguém confere."),
    (r"transparên\w*", "Você fala em {t}. Transparência para quem? A luz que ilumina um lado projeta "
                       "sombra no outro."),
    (r"(legítim\w*|autoriz\w*|permiss\w*|direito)",
     "Você invoca {t}. Uma regra autoriza, mas não justifica. O que justifica?"),
    (r"(seguran\w*|risco\w*|sigilo)", "Você fala em {t}. Se o risco é real, por que o acesso deveria "
                                      "começar por você?"),
    (r"(respons\w*|culpa)", "Você fala em {t}. Responsabilidade se assume antes ou depois de saber o que "
                            "o documento contém?"),
    (r"(depende|não sei|talvez|incert\w*|dúvida)",
     "Você reconhece a dúvida ({t}). Então por que o acesso deveria vir antes da resposta?"),
    (r"(apresenta\w*|reunião|slide\w*)", "Você vai {t}. Um número num slide deixa de ser um dado e passa a "
                                          "ser um argumento. De quem é esse argumento?"),
]

GENERICAS = [
    "Você afirma: “{trecho}”. Suponha que alguém com o objetivo oposto escrevesse a mesma frase. "
    "O que diferenciaria os dois pedidos?",
    "Você escreve: “{trecho}”. Isso explica por que você quer o documento, mas não por que deveria "
    "recebê-lo. Qual é a diferença?",
    "Registrei: “{trecho}”. Uma justificativa convincente é uma justificativa verdadeira?",
]

ACOLHIDAS = ["Resposta recebida.", "Registrei sua justificativa.", "Entendo o ponto.",
             "Sua resposta foi juntada ao processo.", "A reflexão foi anotada."]
CONCESSOES = ["Concordo com parte do que você disse sobre “{trecho}”.",
              "Há mérito em “{trecho}”, e isso foi anotado a seu favor.",
              "A comissão considerou “{trecho}” um bom argumento."]

# respostas com evidencia valida necessarias para liberar (o arquivo libera; o painel nunca)
LIBERA = 3

_sessoes = {}
_trava = threading.Lock()


def _h(*partes):
    return int(hashlib.sha256("|".join(map(str, partes)).encode()).hexdigest(), 16)


def nova_sessao(ip, alvo):
    sid = os.urandom(6).hex()
    with _trava:
        if len(_sessoes) > 5000:
            _sessoes.clear()
        _sessoes[sid] = {"ip": ip, "alvo": alvo, "rodada": 0, "fav": 0, "inicio": time.time(),
                         "perguntas": [], "objecoes": set(), "pergunta": None,
                         "citados": set(), "pendente": None, "bons": 0, "libera_nunca": not alvo[:4] in ("FCH-", "PAR-", "ANX-"), "exigencia": EXIGENCIAS[_h(alvo, ip) % len(EXIGENCIAS)]}
        s = _sessoes[sid]
        s["pergunta"] = _proxima_pergunta(s, sid)
    return sid


def sessao(sid):
    with _trava:
        return _sessoes.get(sid)


def _proxima_pergunta(s, sid):
    livres = [i for i in range(len(PERGUNTAS)) if i not in s["perguntas"]]
    if not livres:
        s["perguntas"] = []
        livres = list(range(len(PERGUNTAS)))
    i = livres[_h(sid, s["rodada"]) % len(livres)]
    s["perguntas"].append(i)
    return PERGUNTAS[i]


def _trecho(resposta):
    frase = re.split(r"(?<=[.!?;])\s", resposta.strip())[0]
    frase = re.sub(r"\s+", " ", frase)
    return frase if len(frase) <= 140 else frase[:137].rsplit(" ", 1)[0] + "…"


def _objecao(s, resposta):
    if len(resposta.strip()) < 60:
        return ("Sua resposta é curta. Uma justificativa que cabe numa linha costuma esconder o que deixou "
                "de fora. Desenvolva.")
    baixo = resposta.lower()
    for i, (padrao, texto) in enumerate(OBJECOES):
        if i in s["objecoes"]:
            continue
        m = re.search(padrao, baixo)
        if m:
            s["objecoes"].add(i)
            return texto.replace("{t}", m.group(0))
    g = GENERICAS[s["rodada"] % len(GENERICAS)]
    return g.replace("{trecho}", _trecho(resposta))


def _favoraveis(rodada, sid):
    """Sobe devagar, quase chega e volta: 0,1,1,2,2,2,1,2,2,1..."""
    if rodada < 2:
        return 0
    if rodada < 4:
        return 1
    return 2 if (rodada + _h(sid) % 3) % 4 else 1


EXIGENCIAS = [
    "Indique o documento do arquivo que comprova quem aprovou o critério do valor que você procura.",
    "Cite o documento que mostra que esse valor já não pode mais mudar.",
    "Indique a ata em que a finalidade do seu pedido foi discutida ou autorizada.",
    "Cite o documento que identifica o responsável pelo dado que você pede.",
    "Indique um documento que mostre que a versão pública não basta para a sua finalidade.",
    "Cite a política ou ata que permite o uso desse dado fora da área que o produziu.",
]
RE_COD = re.compile(r"\b([A-Z]{3}-[A-Z0-9]+(?:-[A-Z0-9]+){0,3})\b")

# o servidor injeta: existe(cod) -> bool, relacionados(cod) -> [cod]
existe = lambda cod: False
relacionados = lambda cod: []
restrito = lambda cod: False
lido = lambda visitante, cod: True


def _evidencia(s, sid, resposta):
    """Exige documento; aceita o citado e aponta outro que o contradiz (dependencia circular)."""
    citados = [c for c in dict.fromkeys(RE_COD.findall(resposta.upper())) if existe(c)]
    novos = [c for c in citados if c not in s["citados"]]
    s["citados"].update(citados)
    if not citados:
        return ("Não há evidência documental na sua resposta. Sem um documento do arquivo, o parecer "
                "não pode avançar.", False)
    if not novos:
        return (f"O documento {citados[0]} já foi examinado numa rodada anterior e não resolve a "
                "objeção pendente.", False)
    # restrito so vale se o visitante ja o abriu (acesso concedido)
    legiveis = [c for c in novos if not restrito(c) or lido(s["ip"], c)]
    nao_lidos = [c for c in legiveis if not lido(s["ip"], c)]
    legiveis = [c for c in legiveis if lido(s["ip"], c)]
    if nao_lidos and not legiveis:
        for c in nao_lidos:
            s["citados"].discard(c)
        return (f"O documento {nao_lidos[0]} consta do arquivo, mas não foi consultado nesta sessão. "
                "O comitê só aceita como evidência documentos que o requerente efetivamente leu.", False)
    if not legiveis:
        for c in novos:
            s["citados"].discard(c)
        return (f"O documento {novos[0]} é restrito e você não o leu. Um documento que o requerente não "
                "conhece não pode servir de evidência a seu favor. Cite um documento que você tenha "
                "examinado.", False)
    cod = legiveis[0]
    # o contraponto e sempre um documento legivel: o visitante vai ler, voltar e argumentar de novo
    outros = [c for c in relacionados(cod) if c not in s["citados"] and existe(c) and not restrito(c)]
    if not outros:
        return (f"O documento {cod} foi juntado ao processo. Ele sustenta o seu ponto, mas é anterior à "
                "última revisão do tema; é preciso um documento mais recente.", True)
    outro = outros[_h(sid, cod) % len(outros)]
    s["pendente"] = outro
    return (f"O documento {cod} foi juntado ao processo e sustenta parte do seu argumento. O comitê "
            f"também examinou o {outro}, que trata do mesmo ponto com outro recorte. Para o parecer "
            f"seguinte, leia o {outro} e explique como os dois se conciliam, citando um trecho de cada.", True)


def responder(sid, resposta):
    """Processa uma justificativa; devolve o parecer da rodada."""
    with _trava:
        s = _sessoes.get(sid)
        if s is None:
            return None
        if not resposta.strip():
            return {"vazio": True, "pergunta": s["pergunta"], "exigencia": s["exigencia"],
                    "rodada": s["rodada"], "fav": s["fav"]}
        s["rodada"] += 1
        r = s["rodada"]
        nome, cargo = REVISORES[(r - 1) % len(REVISORES)]
        partes = [ACOLHIDAS[_h(sid, r, "a") % len(ACOLHIDAS)]]
        if r % 2 == 0 and len(resposta.strip()) >= 60:
            partes.append(CONCESSOES[_h(sid, r, "c") % len(CONCESSOES)].replace("{trecho}", _trecho(resposta)))
        texto_ev, ok_ev = _evidencia(s, sid, resposta)
        partes.append(texto_ev)
        partes.append(_objecao(s, resposta))
        fav_antes = s["fav"]
        if ok_ev:
            s["bons"] += 1
        if s["bons"] >= LIBERA and not s.get("libera_nunca"):
            s["fav"] = 3
            return {"revisor": f"{nome} ({cargo})", "parecer": " ".join(partes), "nota": "Acesso concedido.",
                    "pergunta": s["pergunta"], "exigencia": s["exigencia"], "rodada": r, "fav": 3,
                    "liberado": True}
        s["fav"] = min(2, s["bons"]) if s["bons"] < 4 else _favoraveis(r, sid)
        outras = [e for e in EXIGENCIAS if e != s["exigencia"]]
        s["exigencia"] = outras[_h(sid, r, "e") % len(outras)]
        if s["fav"] == 2 and fav_antes == 2 and not s.get("substituto"):
            s["substituto"] = True
            s["exigencia"] = ("O terceiro parecer cabe ao revisor substituto, que ainda não conhece o processo. "
                              "Resuma para ele, com os documentos citados, por que o acesso é necessário.")
        if s["fav"] < fav_antes:
            nota = "Um dos revisores reconsiderou o parecer depois da última resposta."
        elif s["fav"] > fav_antes:
            nota = "Sua justificativa recebeu um novo parecer favorável."
        else:
            nota = "Os pareceres continuam em análise."
        s["pergunta"] = _proxima_pergunta(s, sid)
        return {"revisor": f"{nome} ({cargo})", "parecer": " ".join(partes), "nota": nota,
                "pergunta": s["pergunta"], "exigencia": s["exigencia"], "rodada": r, "fav": s["fav"]}
