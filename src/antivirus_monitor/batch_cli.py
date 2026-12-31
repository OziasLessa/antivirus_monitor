from __future__ import annotations

from collections.abc import Iterable

from antivirus_monitor.batch_exit import codigo_saida_lote
from antivirus_monitor.batch_export import exportar_lote_texto


def executar_cli_lote(payloads_json: Iterable[str]) -> dict[str, object]:
    itens = list(payloads_json)
    saida_texto = exportar_lote_texto(itens)
    codigo_saida = codigo_saida_lote(itens)
    return {
        "saida_texto": saida_texto,
        "codigo_saida": codigo_saida,
    }
