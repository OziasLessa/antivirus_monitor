from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_run import (
    executar_diagnostico_relatorio_cli_arquivo_lote,
)


def executar_e_formar_saida_relatorio_cli_arquivo_lote(
    caminho_relatorio: str | Path,
    destino: str | Path | None = None,
) -> dict[str, object]:
    codigo, linha = executar_diagnostico_relatorio_cli_arquivo_lote(
        caminho_relatorio,
        destino=destino,
    )
    return {
        "codigo": codigo,
        "linha": linha,
        "ok": codigo == 0,
    }
