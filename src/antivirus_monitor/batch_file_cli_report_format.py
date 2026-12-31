from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_exit import (
    executar_e_formar_saida_relatorio_cli_arquivo_lote,
)


def formatar_saida_relatorio_cli_arquivo_lote(
    caminho_relatorio: str | Path,
    destino: str | Path | None = None,
) -> str:
    resultado = executar_e_formar_saida_relatorio_cli_arquivo_lote(
        caminho_relatorio,
        destino=destino,
    )
    return f"ok={resultado['ok']} codigo={resultado['codigo']} {resultado['linha']}"
