from __future__ import annotations

import argparse
from collections.abc import Sequence

from antivirus_monitor.batch_cli import executar_cli_lote


def construir_parser_lote() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="antivirus-monitor-batch", add_help=True)
    parser.add_argument("payloads", nargs="*", help="Payloads JSON de auditoria")
    return parser


def executar_argumentos_lote(argv: Sequence[str] | None = None) -> dict[str, object]:
    parser = construir_parser_lote()
    args = parser.parse_args(list(argv) if argv is not None else [])
    return executar_cli_lote(args.payloads)
