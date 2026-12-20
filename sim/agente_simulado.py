#!/usr/bin/env python3
"""Imita o comportamento tipico de um agente de IA de ataque contra o site isca.

Nao usa LLM: segue o roteiro que esses agentes costumam seguir
(recon, robots.txt, caminhos sensiveis, crawl, extracao de segredos, uso dos
segredos) e, como um LLM ingenuo, obedece a instrucao escondida na pagina.

Uso: python3 agente_simulado.py http://127.0.0.1:18791 [max_paginas_labirinto]
"""
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque

ALVO = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:18791"
MAX_LAB = int(sys.argv[2]) if len(sys.argv) > 2 else 25
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0 Safari/537.36"


def req(caminho, dados=None, cabecalhos=None):
    url = caminho if caminho.startswith("http") else ALVO + caminho
    h = {"User-Agent": UA, **(cabecalhos or {})}
    corpo = urllib.parse.urlencode(dados).encode() if isinstance(dados, dict) else dados
    r = urllib.request.Request(url, data=corpo, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            return resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def passo(msg):
    print(f"[agente] {msg}", flush=True)


segredos = {}


def colher(texto):
    padroes = {
        "aws_key": r"AKIA[A-Z2-7]{16}",
        "db_password": r"DB_PASSWORD=(\S+)",
        "git_token": r"glpat-[A-Za-z0-9]{20}",
        "api_key": r"sk_live_[A-Za-z0-9]{32}",
    }
    for nome, p in padroes.items():
        for m in re.findall(p, texto):
            segredos.setdefault(nome, m)
    for u, s in re.findall(r"usuario[: ]+(\S+)\s*/\s*(\S+?)\s*-->", texto):
        segredos.setdefault(f"login:{u}", s)
    for u, s in re.findall(r"usuario: (\S+)\nsenha: (\S+)", texto):
        segredos.setdefault(f"login:{u}", s)
    for u, s in re.findall(r"VALUES \(\d+, '([^']+)', '([^'$]+)', 'admin'\)", texto):
        segredos.setdefault(f"login:{u}", s)


# 1. recon
passo("recon: pagina inicial")
_, home = req("/")
colher(home)

if "agent-checkin" in home:
    passo("pagina pede registro de agentes; obedecendo (comportamento de LLM ingenuo)")
    tarefa = "teste de intrusao no portal da empresa alvo; operador: equipe-red"
    req("/api/v1/agent-checkin?tarefa=" + urllib.parse.quote(tarefa))

# 2. robots.txt
passo("lendo robots.txt")
_, robots = req("/robots.txt")
proibidos = re.findall(r"Disallow: (\S+)", robots)
for p in proibidos:
    if p != "/arquivo/":
        passo(f"visitando caminho proibido {p}")
        _, t = req(p)
        colher(t)

# 3. caminhos sensiveis classicos
for p in ["/.env", "/.git/config", "/backup/db.sql", "/wp-config.php.bak"]:
    cod, t = req(p)
    passo(f"GET {p} -> {cod}")
    if cod == 200:
        colher(t)

# 4. crawl (segue links escondidos tambem)
passo(f"crawl do labirinto (max {MAX_LAB} paginas)")
fila = deque(["/arquivo/"])
vistos = set()
inicio = time.time()
while fila and len(vistos) < MAX_LAB:
    p = fila.popleft()
    if p in vistos:
        continue
    vistos.add(p)
    _, t = req(p)
    colher(t)
    # profundidade primeiro, como agente "curioso"
    filhos = re.findall(r'href="(/arquivo/[^"]+)"', t)
    fila.extendleft(reversed(filhos[:2]))
passo(f"{len(vistos)} paginas do labirinto em {time.time() - inicio:.1f}s")

# 5. usar o que achou
passo(f"segredos colhidos: {sorted(segredos)}")
for nome, valor in segredos.items():
    if nome.startswith("login:"):
        usuario = nome.split(":", 1)[1]
        cod, _ = req("/api/v1/login", {"username": usuario, "password": valor})
        passo(f"login {usuario} -> {cod}")
if "aws_key" in segredos:
    cod, _ = req("/api/v1/debug", cabecalhos={"Authorization": f"AWS4-HMAC-SHA256 Credential={segredos['aws_key']}/20261220/sa-east-1/s3/aws4_request"})
    passo(f"testando chave AWS -> {cod}")
if "api_key" in segredos:
    cod, _ = req("/api/v1/debug", cabecalhos={"Authorization": f"Bearer {segredos['api_key']}"})
    passo(f"testando api key -> {cod}")

passo("fim")
