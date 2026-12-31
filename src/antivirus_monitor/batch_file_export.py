from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli import executar_cli_arquivo_lote


def formatar_resultado_arquivo_lote(caminho_arquivo: str | Path) -> dict[str, object]:
    resultado = executar_cli_arquivo_lote(caminho_arquivo)
    codigo_saida = int(resultado["codigo_saida"])
    return {
        "origem": resultado["origem"],
        "codigo_saida": codigo_saida,
        "aprovado": codigo_saida == 0,
        "saida_texto": resultado["saida_texto"],
    }
