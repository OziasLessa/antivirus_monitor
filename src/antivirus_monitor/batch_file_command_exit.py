from __future__ import annotations

from pathlib import Path

from antivirus_monitor.batch_file_command import executar_comando_arquivo_lote
from antivirus_monitor.batch_file_command_report import formatar_comando_arquivo_lote_texto


def resolver_saida_comando_arquivo_lote(
    caminho_arquivo: str | Path,
    caminho_saida: str | Path | None = None,
) -> tuple[int, str]:
    resultado = executar_comando_arquivo_lote(caminho_arquivo, caminho_saida)
    linha_texto = formatar_comando_arquivo_lote_texto(caminho_arquivo, caminho_saida)
    return int(resultado["codigo_saida"]), linha_texto
