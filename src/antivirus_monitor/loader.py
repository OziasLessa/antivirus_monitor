from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any


def carregar_payload_json(conteudo_json: str) -> tuple[Mapping[str, Any], Sequence[Mapping[str, Any]]]:
    dados = json.loads(conteudo_json)
    if not isinstance(dados, dict):
        raise ValueError("payload JSON deve ser um objeto")

    estado = dados.get("estado")
    ocorrencias = dados.get("ocorrencias")

    if not isinstance(estado, dict):
        raise ValueError("campo 'estado' deve ser um objeto")
    if not isinstance(ocorrencias, list) or not all(isinstance(item, dict) for item in ocorrencias):
        raise ValueError("campo 'ocorrencias' deve ser uma lista de objetos")

    return estado, ocorrencias
