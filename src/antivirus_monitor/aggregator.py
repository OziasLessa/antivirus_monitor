from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from antivirus_monitor.report import RelatorioValidacao


@dataclass(frozen=True)
class ResumoAgregado:
    valido: bool
    total_relatorios: int
    total_ocorrencias: int
    contagem_severidade: dict[str, int]


def agregar_relatorios(relatorios: Iterable[RelatorioValidacao]) -> ResumoAgregado:
    lista = list(relatorios)
    contagem = {"info": 0, "aviso": 0, "critico": 0}
    total_ocorrencias = 0
    valido = True

    for rel in lista:
        total_ocorrencias += rel.total_ocorrencias
        if not rel.valido:
            valido = False
        for chave in contagem:
            contagem[chave] += int(rel.contagem_severidade.get(chave, 0))

    return ResumoAgregado(
        valido=valido,
        total_relatorios=len(lista),
        total_ocorrencias=total_ocorrencias,
        contagem_severidade=contagem,
    )
