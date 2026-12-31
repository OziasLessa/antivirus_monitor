from __future__ import annotations

from collections.abc import Iterable

from antivirus_monitor.pipeline import executar_pipeline_json


def executar_lote_json(
    payloads_json: Iterable[str],
    formato: str = "resumo",
) -> list[str]:
    return [
        executar_pipeline_json(payload, formato=formato)
        for payload in payloads_json
    ]
