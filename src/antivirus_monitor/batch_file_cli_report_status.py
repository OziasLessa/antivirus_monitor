from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_verify import (
    verificar_relatorio_cli_arquivo_lote,
)


def obter_status_relatorio_cli_arquivo_lote(
    caminho_relatorio: str | Path,
) -> int:
    diagnostico = verificar_relatorio_cli_arquivo_lote(caminho_relatorio)
    return 0 if bool(diagnostico["valido"]) else 1
