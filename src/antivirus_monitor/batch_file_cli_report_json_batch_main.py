from __future__ import annotations

import argparse
from pathlib import Path

from antivirus_monitor.batch_file_cli_report_json_batch_exit import (
    avaliar_lote_json_relatorio_cli_arquivo_lote,
)


def main_lote_json_relatorio_cli_arquivo_lote(
    argv: list[str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Avalia um lote de saidas JSON de relatorio CLI de arquivo de lote."
    )
    parser.add_argument("caminhos_json", nargs="+", help="Caminhos dos arquivos JSON.")
    parser.add_argument(
        "--destino",
        default=None,
        help="Caminho opcional para salvar os resumos consolidados em UTF-8.",
    )
    args = parser.parse_args(argv)

    codigo_lote, resumos = avaliar_lote_json_relatorio_cli_arquivo_lote(
        args.caminhos_json
    )
    conteudo = "\n".join(resumos)
    if conteudo:
        conteudo = f"{conteudo}\n"

    if args.destino is not None:
        destino = Path(args.destino)
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_text(conteudo, encoding="utf-8")
    elif conteudo:
        print(conteudo, end="")

    return codigo_lote
