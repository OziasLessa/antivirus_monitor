from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_export import formatar_resultado_arquivo_lote
from antivirus_monitor.batch_file_writer import gravar_resultado_arquivo_lote


def executar_comando_arquivo_lote(
    caminho_arquivo: str | Path,
    caminho_saida: str | Path | None = None,
) -> dict[str, object]:
    resultado = formatar_resultado_arquivo_lote(caminho_arquivo)
    destino_json: str | None = None
    if caminho_saida is not None:
        destino_json = gravar_resultado_arquivo_lote(caminho_arquivo, caminho_saida)
    return {
        "origem": resultado["origem"],
        "codigo_saida": resultado["codigo_saida"],
        "aprovado": resultado["aprovado"],
        "saida_texto": resultado["saida_texto"],
        "destino_json": destino_json,
    }
