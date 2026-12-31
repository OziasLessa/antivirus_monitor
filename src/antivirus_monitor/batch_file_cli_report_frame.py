from __future__ import annotations

from antivirus_monitor.batch_file_cli_footer import formatar_rodape_cli_arquivo_lote
from antivirus_monitor.batch_file_cli_header import formatar_cabecalho_cli_arquivo_lote


def formatar_quadro_cli_arquivo_lote(argv: list[str] | None = None) -> str:
    cabecalho = formatar_cabecalho_cli_arquivo_lote(argv=argv)
    linhas = cabecalho.splitlines()
    linha_status = linhas[1] if len(linhas) > 1 else ""
    codigo_saida = 1
    if linha_status.startswith("status="):
        parte_status = linha_status.split(" | ", 1)[0]
        codigo_saida = int(parte_status.removeprefix("status="))
    rodape = formatar_rodape_cli_arquivo_lote(codigo_saida)
    return f"{cabecalho}\n{rodape}"
