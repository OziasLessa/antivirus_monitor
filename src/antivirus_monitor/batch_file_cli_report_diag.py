from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_cli_report_verify import (
    verificar_relatorio_cli_arquivo_lote,
)


def formatar_diagnostico_relatorio_cli_arquivo_lote(
    caminho_relatorio: str | Path,
) -> str:
    diagnostico = verificar_relatorio_cli_arquivo_lote(caminho_relatorio)
    return (
        f"relatorio={diagnostico['caminho']} "
        f"linhas={diagnostico['linhas']} "
        f"cabecalho={diagnostico['tem_cabecalho']} "
        f"rodape={diagnostico['tem_rodape']} "
        f"valido={diagnostico['valido']}"
    )
