from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_emit import (
    emitir_diagnostico_relatorio_cli_arquivo_lote,
)
from antivirus_monitor.batch_file_cli_report_status import (
    obter_status_relatorio_cli_arquivo_lote,
)


def executar_diagnostico_relatorio_cli_arquivo_lote(
    caminho_relatorio: str | Path,
    destino: str | Path | None = None,
) -> tuple[int, str]:
    linha = emitir_diagnostico_relatorio_cli_arquivo_lote(
        caminho_relatorio,
        destino=destino,
    )
    codigo = obter_status_relatorio_cli_arquivo_lote(caminho_relatorio)
    return codigo, linha
