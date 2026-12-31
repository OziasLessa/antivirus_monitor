from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_json_batch import (
    resumir_lote_json_relatorio_cli_arquivo_lote,
)
from antivirus_monitor.batch_file_cli_report_json_parse import (
    carregar_saida_json_relatorio_cli_arquivo_lote,
)


def avaliar_lote_json_relatorio_cli_arquivo_lote(
    caminhos_json: list[str | Path],
) -> tuple[int, list[str]]:
    resumos = resumir_lote_json_relatorio_cli_arquivo_lote(caminhos_json)
    codigos = [
        int(carregar_saida_json_relatorio_cli_arquivo_lote(caminho_json)["codigo"])
        for caminho_json in caminhos_json
    ]
    codigo_lote = 0 if all(codigo == 0 for codigo in codigos) else 1
    return codigo_lote, resumos
