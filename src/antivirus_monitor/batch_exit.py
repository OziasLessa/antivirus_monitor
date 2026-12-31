from __future__ import annotations

from collections.abc import Iterable

from antivirus_monitor.batch_gate import avaliar_lote


def codigo_saida_lote(payloads_json: Iterable[str]) -> int:
    avaliacao = avaliar_lote(payloads_json)
    return 0 if bool(avaliacao["aprovado"]) else 1
