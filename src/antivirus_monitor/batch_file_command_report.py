from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_command import executar_comando_arquivo_lote


def formatar_comando_arquivo_lote_texto(
    caminho_arquivo: str | Path,
    caminho_saida: str | Path | None = None,
) -> str:
    resultado = executar_comando_arquivo_lote(caminho_arquivo, caminho_saida)
    destino = resultado["destino_json"] if resultado["destino_json"] is not None else "nenhum"
    return (
        f"arquivo={resultado['origem']} "
        f"codigo={resultado['codigo_saida']} "
        f"aprovado={resultado['aprovado']} "
        f"destino_json={destino} "
        f"resumo=({resultado['saida_texto']})"
    )
