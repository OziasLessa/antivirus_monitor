from __future__ import annotations

from collections.abc import Iterable

from antivirus_monitor.batch import executar_lote_json
from antivirus_monitor.batch_report import formatar_resumo_lote


def executar_lote_com_relatorio(
    payloads_json: Iterable[str],
) -> dict[str, object]:
    resultados = executar_lote_json(payloads_json, formato="resumo")
    relatorio = formatar_resumo_lote(resultados)
    return {
        "resultados": resultados,
        "relatorio": relatorio,
    }
