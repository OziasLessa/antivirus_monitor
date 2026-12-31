from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_summary import (
    formatar_resumo_relatorio_cli_arquivo_lote,
)


def verificar_relatorio_cli_arquivo_lote(
    caminho_relatorio: str | Path,
) -> dict[str, object]:
    caminho = Path(caminho_relatorio)
    resumo = formatar_resumo_relatorio_cli_arquivo_lote(caminho)
    linhas = caminho.read_text(encoding="utf-8").splitlines()
    tem_cabecalho = bool(linhas) and linhas[0].startswith("alvo=")
    tem_rodape = bool(linhas) and linhas[-1].startswith("fim_execucao codigo=")
    valido = len(linhas) >= 3 and tem_cabecalho and tem_rodape
    return {
        "caminho": str(caminho),
        "linhas": len(linhas),
        "tem_cabecalho": tem_cabecalho,
        "tem_rodape": tem_rodape,
        "valido": valido,
        "resumo": resumo,
    }
