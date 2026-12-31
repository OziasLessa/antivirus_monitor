from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from antivirus_monitor.status import resumir_estado

SEVERIDADES_VALIDAS = frozenset({"info", "aviso", "critico"})


@dataclass(frozen=True)
class RelatorioValidacao:
    valido: bool
    total_ocorrencias: int
    contagem_severidade: dict[str, int]
    estado: dict[str, object]


def validar_relatorio(
    estado: Mapping[str, object],
    ocorrencias: Sequence[Mapping[str, object]] = (),
) -> RelatorioValidacao:
    if "alvo" not in estado or not isinstance(estado["alvo"], str):
        raise ValueError("estado deve conter 'alvo' como string")

    estado_normalizado = resumir_estado(
        alvo=estado["alvo"],
        guarda_ativa=bool(estado.get("guarda_ativa", True)),
        caminho_auditoria=estado.get("caminho_auditoria"),  # type: ignore[arg-type]
    )

    contagem = {"info": 0, "aviso": 0, "critico": 0}
    for item in ocorrencias:
        severidade = str(item.get("severidade", "")).strip().lower()
        mensagem = str(item.get("mensagem", "")).strip()
        if severidade not in SEVERIDADES_VALIDAS:
            raise ValueError(f"severidade invalida: {severidade!r}")
        if not mensagem:
            raise ValueError("ocorrencia deve conter mensagem nao vazia")
        contagem[severidade] += 1

    valido = contagem["critico"] == 0
    return RelatorioValidacao(
        valido=valido,
        total_ocorrencias=len(ocorrencias),
        contagem_severidade=contagem,
        estado=estado_normalizado,
    )
