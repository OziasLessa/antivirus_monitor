from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_json_emit import (
    emitir_saida_json_relatorio_cli_arquivo_lote,
)
from antivirus_monitor.batch_file_cli_report_json_parse import (
    carregar_saida_json_relatorio_cli_arquivo_lote,
)


def executar_e_emitir_saida_json_relatorio_cli_arquivo_lote(
    caminho_json: str | Path,
    destino: str | Path | None = None,
) -> tuple[int, str]:
    dados = carregar_saida_json_relatorio_cli_arquivo_lote(caminho_json)
    codigo = int(dados["codigo"])
    resumo = emitir_saida_json_relatorio_cli_arquivo_lote(
        caminho_json,
        destino=destino,
    )
    return codigo, resumo
