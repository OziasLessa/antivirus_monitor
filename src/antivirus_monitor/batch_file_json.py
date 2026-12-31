from __future__ import annotations

import json
from pathlib import Path

from antivirus_monitor.batch_file_export import formatar_resultado_arquivo_lote


def serializar_resultado_arquivo_lote(caminho_arquivo: str | Path) -> str:
    resultado = formatar_resultado_arquivo_lote(caminho_arquivo)
    return json.dumps(resultado, ensure_ascii=False)
