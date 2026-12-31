from __future__ import annotations

from typing import TextIO

from antivirus_monitor.batch_file_main import main_arquivo_lote


def executar_modulo_principal(
    argv: list[str] | None = None,
    stream: TextIO | None = None,
) -> int:
    return main_arquivo_lote(argv=argv, stream=stream)
