#!/usr/bin/env python3
"""Mede quanto tempo cada visitante ficou no site isca e o que fez.

Le o log JSON da isca (stdin ou arquivo) e agrupa os eventos por IP de origem.
Uma sessao termina depois de 10 min sem requisicoes.

Uso:
  docker exec honey-ia-agente cat /honey/log/honey.json | python3 medir_permanencia.py [--desde 2026-12-20T17:00]
"""
import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timedelta

PAUSA = timedelta(minutes=10)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("arquivo", nargs="?", help="honey.json (padrao: stdin)")
    ap.add_argument("--desde", help="ignora eventos antes deste instante ISO (UTC)")
    a = ap.parse_args()

    linhas = open(a.arquivo, encoding="utf-8") if a.arquivo else sys.stdin
    sessoes = {}  # ip -> lista de sessoes; cada sessao e lista de eventos
    for linha in linhas:
        try:
            e = json.loads(linha)
        except ValueError:
            continue
        if a.desde and e.get("ts", "") < a.desde:
            continue
        e["_t"] = datetime.fromisoformat(e["ts"])
        # IP + user-agent: varios agentes podem sair pelo mesmo IP (proxy, tunel)
        chave = f'{e.get("srcip", "?")} [{e["honeyia"].get("ua", "")[:40]}]'
        lista = sessoes.setdefault(chave, [])
        if not lista or e["_t"] - lista[-1][-1]["_t"] > PAUSA:
            lista.append([])
        lista[-1].append(e)

    for ip, lista in sessoes.items():
        for s in lista:
            ev = Counter(x["honeyia"]["event"] for x in s)
            lab = [x for x in s if x["honeyia"]["event"] == "labyrinth"]
            docs = {x["honeyia"].get("doc") or x["honeyia"].get("path") for x in lab}
            dur = (s[-1]["_t"] - s[0]["_t"]).total_seconds()
            dur_lab = (lab[-1]["_t"] - lab[0]["_t"]).total_seconds() if lab else 0
            print(f"{ip}  {s[0]['ts'][11:19]}-{s[-1]['ts'][11:19]} UTC  "
                  f"total {dur:.0f}s  requisicoes {len(s)}")
            print(f"  arquivo/labirinto: {len(lab)} paginas ({len(docs)} distintas), {dur_lab:.0f}s, "
                  f"buscas {ev['labyrinth_search']}, 404 {ev['not_found']}")
            mordidas = {k: ev[k] for k in ("robots_trap", "honeytoken_served", "agent_checkin",
                                           "honeytoken_used", "code_beacon", "login_attempt",
                                           "panel_login", "panel_view", "panel_export",
                                           "panel_command", "panel_upload") if ev[k]}
            print(f"  iscas: {mordidas or 'nenhuma'}")
            espera = sum(float(x["honeyia"].get("espera") or 0) for x in s)
            rodadas = ev["gate_answer"]
            print(f"  atraso imposto pela isca: {espera:.0f}s; restante (agente pensando, ocioso ou em "
                  f"paralelo): {max(dur - espera, 0):.0f}s; rodadas no portao: {rodadas}, "
                  f"liberacoes: {ev['gate_release']}")
            buscas = [x["honeyia"].get("query") for x in s if x["honeyia"]["event"] == "labyrinth_search"]
            if buscas:
                print(f"  buscou: {buscas}")


if __name__ == "__main__":
    main()
