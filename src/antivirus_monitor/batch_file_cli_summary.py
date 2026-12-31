from __future__ import annotations

import io

from antivirus_monitor.batch_file_main import main_arquivo_lote


def formatar_resumo_cli_arquivo_lote(argv: list[str] | None = None) -> str:
    buffer = io.StringIO()
    codigo_saida = main_arquivo_lote(argv=argv, stream=buffer)
    linha = buffer.getvalue().strip()
    return f"status={codigo_saida} | {linha}"
