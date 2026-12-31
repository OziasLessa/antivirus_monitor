from __future__ import annotations

import json
from pathlib import Path

from antivirus_monitor.batch_file_cli_report_exit import (
    executar_e_formar_saida_relatorio_cli_arquivo_lote,
)


def serializar_saida_relatorio_cli_arquivo_lote(
    caminho_relatorio: str | Path,
    destino: str | Path | None = None,
) -> str:
    resultado = executar_e_formar_saida_relatorio_cli_arquivo_lote(
        caminho_relatorio,
        destino=destino,
    )
    payload = json.dumps(resultado, ensure_ascii=False)
    if destino is not None:
        caminho_destino = Path(destino)
        caminho_destino.parent.mkdir(parents=True, exist_ok=True)
        caminho_destino.write_text(f"{payload}\n", encoding="utf-8")
    return payload
