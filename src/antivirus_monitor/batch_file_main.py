from __future__ import annotations

import sys
from typing import TextIO

from antivirus_monitor.batch_file_cli_entry import executar_cli_arquivo_lote


def main_arquivo_lote(
    argv: list[str] | None = None,
    stream: TextIO | None = None,
) -> int:
    destino = stream if stream is not None else sys.stdout
    codigo_saida, linha_texto = executar_cli_arquivo_lote(argv)
    destino.write(linha_texto + "\n")
    return codigo_saida
