from __future__ import annotations

import sys

from antivirus_monitor.batch_file_cli_report_json_main import (
    main_saida_json_relatorio_cli_arquivo_lote,
)


def executar_script_saida_json_relatorio_cli_arquivo_lote(
    argv: list[str] | None = None,
) -> int:
    return main_saida_json_relatorio_cli_arquivo_lote(argv)


if __name__ == "__main__":
    raise SystemExit(executar_script_saida_json_relatorio_cli_arquivo_lote(sys.argv[1:]))
