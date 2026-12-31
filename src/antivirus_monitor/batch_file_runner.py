from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_cli import executar_cli_lote
from antivirus_monitor.batch_file import ler_lote_de_arquivo


def executar_lote_de_arquivo(caminho_arquivo: str | Path) -> dict[str, object]:
    payloads = ler_lote_de_arquivo(caminho_arquivo)
    return executar_cli_lote(payloads)
