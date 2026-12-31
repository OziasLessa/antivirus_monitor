from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_frame import formatar_quadro_cli_arquivo_lote


def escrever_quadro_cli_arquivo_lote(
    destino: str | Path,
    argv: list[str] | None = None,
) -> Path:
    quadro = formatar_quadro_cli_arquivo_lote(argv=argv)
    caminho = Path(destino)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(f"{quadro}\n", encoding="utf-8")
    return caminho
