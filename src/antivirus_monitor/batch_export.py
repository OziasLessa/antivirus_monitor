from __future__ import annotations

from collections.abc import Iterable

from antivirus_monitor.batch_pipeline import executar_lote_com_relatorio


def exportar_lote_texto(payloads_json: Iterable[str]) -> str:
    pacote = executar_lote_com_relatorio(payloads_json)
    relatorio = pacote["relatorio"]
    resultados = pacote["resultados"]
    assert isinstance(relatorio, str)
    assert isinstance(resultados, list)
    linhas = [relatorio, *resultados]
    return "\n".join(linhas)
