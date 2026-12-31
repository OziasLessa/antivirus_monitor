from __future__ import annotations

from antivirus_monitor.report import RelatorioValidacao


def formatar_resumo_relatorio(relatorio: RelatorioValidacao) -> str:
    alvo = str(relatorio.estado.get("alvo", "")).strip()
    if not alvo:
        raise ValueError("estado do relatorio deve conter 'alvo' valido")
    estado_texto = "APROVADO" if relatorio.valido else "REPROVADO"
    contagem = relatorio.contagem_severidade
    return (
        f"[{estado_texto}] alvo={alvo} | total={relatorio.total_ocorrencias} | "
        f"info={contagem.get('info', 0)} aviso={contagem.get('aviso', 0)} critico={contagem.get('critico', 0)}"
    )
