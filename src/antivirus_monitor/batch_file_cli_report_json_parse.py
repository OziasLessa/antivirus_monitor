from __future__ import annotations

import json
from pathlib import Path


def carregar_saida_json_relatorio_cli_arquivo_lote(
    caminho_json: str | Path,
) -> dict[str, object]:
    arquivo = Path(caminho_json)
    if not arquivo.is_file():
        raise FileNotFoundError(f"JSON nao encontrado: {arquivo}")
    dados = json.loads(arquivo.read_text(encoding="utf-8"))
    if not isinstance(dados, dict):
        raise ValueError("Conteudo JSON invalido: esperava um objeto.")
    obrigatorias = ("ok", "codigo", "linha")
    faltando = [chave for chave in obrigatorias if chave not in dados]
    if faltando:
        raise KeyError(f"Chaves obrigatorias ausentes no JSON: {', '.join(faltando)}")
    if not isinstance(dados["ok"], bool):
        raise ValueError("Campo 'ok' deve ser booleano.")
    if isinstance(dados["codigo"], bool) or not isinstance(dados["codigo"], int):
        raise ValueError("Campo 'codigo' deve ser inteiro.")
    if not isinstance(dados["linha"], str):
        raise ValueError("Campo 'linha' deve ser string.")
    return {
        "ok": dados["ok"],
        "codigo": dados["codigo"],
        "linha": dados["linha"],
    }
