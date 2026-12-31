from __future__ import annotations

from pathlib import Path


def ler_lote_de_arquivo(caminho_arquivo: str | Path) -> list[str]:
    caminho = Path(caminho_arquivo)
    conteudo = caminho.read_text(encoding="utf-8")
    return [linha.strip() for linha in conteudo.splitlines() if linha.strip()]
