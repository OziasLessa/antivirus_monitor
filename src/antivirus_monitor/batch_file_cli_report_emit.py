from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_diag import (
    formatar_diagnostico_relatorio_cli_arquivo_lote,
)


def emitir_diagnostico_relatorio_cli_arquivo_lote(
    caminho_relatorio: str | Path,
    destino: str | Path | None = None,
) -> str:
    linha = formatar_diagnostico_relatorio_cli_arquivo_lote(caminho_relatorio)
    if destino is not None:
        caminho_destino = Path(destino)
        caminho_destino.parent.mkdir(parents=True, exist_ok=True)
        caminho_destino.write_text(f"{linha}\n", encoding="utf-8")
    return linha
