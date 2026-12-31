from __future__ import annotations

from collections.abc import Sequence

from antivirus_monitor.batch_summary import resumir_lote


def formatar_resumo_lote(resultados: Sequence[str]) -> str:
    resumo = resumir_lote(resultados)
    return (
        f"lote total={resumo['total']} "
        f"aprovados={resumo['aprovados']} "
        f"nao_aprovados={resumo['nao_aprovados']}"
    )
