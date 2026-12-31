from __future__ import annotations

from antivirus_monitor.batch_file_cli_banner import formatar_banner_cli_arquivo_lote
from antivirus_monitor.batch_file_cli_summary import formatar_resumo_cli_arquivo_lote


def formatar_cabecalho_cli_arquivo_lote(argv: list[str] | None = None) -> str:
    banner = formatar_banner_cli_arquivo_lote()
    resumo = formatar_resumo_cli_arquivo_lote(argv=argv)
    return f"{banner}\n{resumo}"
