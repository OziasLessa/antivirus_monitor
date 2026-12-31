from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_json_emit import (
    emitir_saida_json_relatorio_cli_arquivo_lote,
)


def resumir_lote_json_relatorio_cli_arquivo_lote(
    caminhos_json: list[str | Path],
) -> list[str]:
    return [
        emitir_saida_json_relatorio_cli_arquivo_lote(caminho_json)
        for caminho_json in caminhos_json
    ]
