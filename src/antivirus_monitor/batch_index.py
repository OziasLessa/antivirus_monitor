from __future__ import annotations

from collections.abc import Iterable

from antivirus_monitor.batch_pipeline import executar_lote_com_relatorio
from antivirus_monitor.batch_summary import resumir_lote


def indexar_lote(payloads_json: Iterable[str]) -> dict[str, object]:
    pacote = executar_lote_com_relatorio(payloads_json)
    resultados = pacote["resultados"]
    relatorio = pacote["relatorio"]
    assert isinstance(resultados, list)
    assert isinstance(relatorio, str)
    resumo = resumir_lote(resultados)
    return {
        "resumo": resumo,
        "relatorio": relatorio,
        "quantidade_linhas": len(resultados),
    }
