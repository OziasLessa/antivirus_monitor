from __future__ import annotations

from antivirus_monitor.cli import executar_cli
from antivirus_monitor.loader import carregar_payload_json


def executar_pipeline_json(conteudo_json: str, formato: str = "resumo") -> str:
    estado, ocorrencias = carregar_payload_json(conteudo_json)
    return executar_cli(estado, ocorrencias, formato=formato)
