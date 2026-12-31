from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_json_status import (
    resumir_saida_json_relatorio_cli_arquivo_lote,
)


def emitir_saida_json_relatorio_cli_arquivo_lote(
    caminho_json: str | Path,
    destino: str | Path | None = None,
) -> str:
    resumo = resumir_saida_json_relatorio_cli_arquivo_lote(caminho_json)
    if destino is not None:
        caminho_destino = Path(destino)
        caminho_destino.parent.mkdir(parents=True, exist_ok=True)
        caminho_destino.write_text(f"{resumo}\n", encoding="utf-8")
    return resumo
