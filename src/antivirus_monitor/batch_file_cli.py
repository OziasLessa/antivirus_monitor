from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_runner import executar_lote_de_arquivo


def executar_cli_arquivo_lote(caminho_arquivo: str | Path) -> dict[str, object]:
    caminho = Path(caminho_arquivo)
    resultado = executar_lote_de_arquivo(caminho)
    return {
        "origem": str(caminho),
        "saida_texto": resultado["saida_texto"],
        "codigo_saida": resultado["codigo_saida"],
    }
