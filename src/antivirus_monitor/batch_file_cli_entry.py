from __future__ import annotations

import argparse

from antivirus_monitor.batch_file_command_exit import resolver_saida_comando_arquivo_lote


def construir_parser_cli_arquivo_lote() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="antivirus-batch-file",
        description="Processa um lote JSONL de auditoria com saida opcional em JSON.",
    )
    parser.add_argument("caminho_arquivo", help="Caminho do ficheiro JSONL de entrada.")
    parser.add_argument(
        "--saida-json",
        default=None,
        help="Caminho opcional para gravar o resultado JSON em disco.",
    )
    return parser


def executar_cli_arquivo_lote(argv: list[str] | None = None) -> tuple[int, str]:
    parser = construir_parser_cli_arquivo_lote()
    args = parser.parse_args(argv)
    return resolver_saida_comando_arquivo_lote(
        caminho_arquivo=args.caminho_arquivo,
        caminho_saida=args.saida_json,
    )
