from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_json_parse import (
    carregar_saida_json_relatorio_cli_arquivo_lote,
)


def resumir_saida_json_relatorio_cli_arquivo_lote(
    caminho_json: str | Path,
) -> str:
    dados = carregar_saida_json_relatorio_cli_arquivo_lote(caminho_json)
    return f"ok={dados['ok']} codigo={dados['codigo']} {dados['linha']}"
