from __future__ import annotations

from collections.abc import Iterable

from antivirus_monitor.batch_index import indexar_lote


def avaliar_lote(payloads_json: Iterable[str]) -> dict[str, object]:
    indice = indexar_lote(payloads_json)
    resumo = indice["resumo"]
    relatorio = indice["relatorio"]
    assert isinstance(resumo, dict)
    assert isinstance(relatorio, str)
    total = int(resumo["total"])
    nao_aprovados = int(resumo["nao_aprovados"])
    aprovado = total > 0 and nao_aprovados == 0
    return {
        "aprovado": aprovado,
        "resumo": resumo,
        "relatorio": relatorio,
    }
