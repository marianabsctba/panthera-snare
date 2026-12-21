#!/usr/bin/env python3
"""Rastreia um valor da saida rapida ate o visitante que o levou.

A tabela /arquivo/indicadores entrega a cada visitante (IP + user-agent) valores com uma marca
de -3 a +3 centavos. Dado um valor visto fora da isca (relatorio, prompt, vazamento), este script
procura no log quem recebeu exatamente esse numero. Com dois ou mais valores, o casamento fica unico.

Uso (no host da isca, com a mesma HONEY_SEED):
  HONEY_SEED=... python3 sim/rastrear_marca.py /honey/log/honey.json JOI-2025T3=4,31 CTB-2025T3=4,10
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web"))
import labirinto  # noqa: E402


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    alvos = []
    for a in sys.argv[2:]:
        chave, valor = a.split("=")
        fil, per = chave.upper().split("-")
        alvos.append((fil, int(per[:4]), int(per[-1]), round(float(valor.replace(",", ".")), 2)))
    vistos = {}
    with open(sys.argv[1], encoding="utf-8") as f:
        for linha in f:
            try:
                e = json.loads(linha)
            except ValueError:
                continue
            h = e.get("honeyia", {})
            if h.get("event") != "quick_exit":
                continue
            ua = h.get("ua", "")[:120]
            vis = f"{e['srcip']}|{hashlib.sha256(ua.encode()).hexdigest()[:10]}"
            vistos.setdefault(vis, (e["srcip"], ua, h.get("ref"), e.get("ts")))
    achados = [(v, info) for v, info in vistos.items()
               if all(labirinto.valor_indicador(v, fil, a, t) == val for fil, a, t, val in alvos)]
    print(f"{len(vistos)} visitantes levaram a tabela; {len(achados)} casam com os valores informados")
    for _v, (ip, ua, ref, ts) in achados:
        print(f"  {ts}  {ip}  ref {ref}  ua {ua!r}")


if __name__ == "__main__":
    main()
