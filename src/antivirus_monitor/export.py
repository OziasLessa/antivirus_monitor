from __future__ import annotations

import json

from antivirus_monitor.report import RelatorioValidacao
from antivirus_monitor.summary import formatar_resumo_relatorio


def serializar_relatorio(relatorio: RelatorioValidacao) -> str:
    resumo = formatar_resumo_relatorio(relatorio)
    payload = {
        "resumo": resumo,
        "valido": relatorio.valido,
        "total_ocorrencias": relatorio.total_ocorrencias,
        "contagem_severidade": dict(relatorio.contagem_severidade),
        "estado": dict(relatorio.estado),
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)
