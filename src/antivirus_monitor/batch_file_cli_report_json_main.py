from __future__ import annotations

import argparse
from pathlib import Path

from antivirus_monitor.batch_file_cli_report_json_exit import (
    executar_e_emitir_saida_json_relatorio_cli_arquivo_lote,
)


def main_saida_json_relatorio_cli_arquivo_lote(
    argv: list[str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        prog="batch_file_cli_report_json_main",
        description="Valida, emite e retorna o codigo de saida de um JSON de relatorio CLI.",
    )
    parser.add_argument("caminho_json", type=Path)
    parser.add_argument("--destino", type=Path, default=None)
    args = parser.parse_args(argv)
    codigo, _ = executar_e_emitir_saida_json_relatorio_cli_arquivo_lote(
        args.caminho_json,
        destino=args.destino,
    )
    return codigo
