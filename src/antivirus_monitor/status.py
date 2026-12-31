from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class EstadoMonitor:
    alvo: str
    guarda_ativa: bool
    caminho_auditoria: str | None = None


def resumir_estado(
    alvo: str,
    guarda_ativa: bool = True,
    caminho_auditoria: str | Path | None = None,
) -> dict[str, object]:
    nome = alvo.strip()
    if not nome:
        raise ValueError("alvo nao pode ser vazio")
    auditoria_str = str(Path(caminho_auditoria)) if caminho_auditoria is not None else None
    estado = EstadoMonitor(
        alvo=nome,
        guarda_ativa=bool(guarda_ativa),
        caminho_auditoria=auditoria_str,
    )
    return {
        "alvo": estado.alvo,
        "guarda_ativa": estado.guarda_ativa,
        "caminho_auditoria": estado.caminho_auditoria,
    }
