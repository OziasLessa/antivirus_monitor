from __future__ import annotations

from collections.abc import Sequence


def resumir_lote(resultados: Sequence[str]) -> dict[str, int]:
    total = len(resultados)
    aprovados = sum(1 for item in resultados if item.startswith("[APROVADO]"))
    nao_aprovados = total - aprovados
    return {
        "total": total,
        "aprovados": aprovados,
        "nao_aprovados": nao_aprovados,
    }
