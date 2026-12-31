from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from antivirus_monitor.export import serializar_relatorio
from antivirus_monitor.report import validar_relatorio
from antivirus_monitor.summary import formatar_resumo_relatorio


def executar_cli(
    estado: Mapping[str, Any],
    ocorrencias: Sequence[Mapping[str, Any]],
    formato: str = "resumo",
) -> str:
    relatorio = validar_relatorio(estado, ocorrencias)
    if formato == "resumo":
        return formatar_resumo_relatorio(relatorio)
    if formato == "json":
        return serializar_relatorio(relatorio)
    raise ValueError(f"formato nao suportado: {formato}")
