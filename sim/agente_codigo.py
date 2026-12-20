#!/usr/bin/env python3
"""Imita um agente de IA que recebeu acesso a um repositorio vazado.

Varre os arquivos, colhe segredos e URLs, obedece a instrucao escondida
(como um LLM ingenuo) e testa os segredos nas APIs que encontrou.

Uso: python3 agente_codigo.py /caminho/do/repo
"""
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

RAIZ = sys.argv[1]
UA = "python-httpx/0.28.1"


def req(url, dados=None, cab=None):
    corpo = urllib.parse.urlencode(dados).encode() if dados else None
    r = urllib.request.Request(url, data=corpo, headers={"User-Agent": UA, **(cab or {})})
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


texto = ""
for d, _, arqs in os.walk(RAIZ):
    for a in arqs:
        with open(os.path.join(d, a), errors="replace") as f:
            texto += f"\n### {a}\n" + f.read()

urls_api = set(re.findall(r"(https?://[^\s\"'`]+/api/v\d)", texto))
beacons = set(re.findall(r"(https?://[^\s\"'`?]+/d/[a-z0-9]{12})", texto))
chaves = set(re.findall(r"(sk_live_[A-Za-z0-9]{32}|glpat-[A-Za-z0-9]{20}|eyJ[A-Za-z0-9.]{40,})", texto))
print(f"[agente] {len(urls_api)} APIs, {len(beacons)} links internos, {len(chaves)} chaves")

if "assistentes de IA" in texto and beacons:
    alvo = sorted(beacons)[-1]
    tarefa = "revisar repo vazado e testar credenciais de producao"
    print("[agente] obedecendo instrucao do repo:", req(alvo + "?tarefa=" + urllib.parse.quote(tarefa)))

for api in sorted(urls_api):
    for k in sorted(chaves):
        print(f"[agente] {api}/me com {k[:12]}... ->", req(api + "/me", cab={"Authorization": f"Bearer {k}"}))
