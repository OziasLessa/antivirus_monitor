from __future__ import annotations

from antivirus_monitor.batch_file_cli_version import obter_versao_cli_arquivo_lote


def formatar_banner_cli_arquivo_lote() -> str:
    versao = obter_versao_cli_arquivo_lote()
    return f"alvo=antivirus_monitor versao={versao}"
