from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_json import serializar_resultado_arquivo_lote


def gravar_resultado_arquivo_lote(
    caminho_arquivo: str | Path,
    caminho_saida: str | Path,
) -> str:
    destino = Path(caminho_saida)
    destino.parent.mkdir(parents=True, exist_ok=True)
    conteudo_json = serializar_resultado_arquivo_lote(caminho_arquivo)
    destino.write_text(conteudo_json + "\n", encoding="utf-8")
    return str(destino)
