from __future__ import annotations

from pathlib import Path


def formatar_resumo_relatorio_cli_arquivo_lote(
    caminho_relatorio: str | Path,
) -> str:
    caminho = Path(caminho_relatorio)
    conteudo = caminho.read_text(encoding="utf-8")
    total_linhas = len(conteudo.splitlines())
    return f"relatorio={caminho} linhas={total_linhas}"
