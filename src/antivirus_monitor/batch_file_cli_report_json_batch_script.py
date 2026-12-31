from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from antivirus_monitor.batch_file_cli_report_json_batch_main import (
    main_lote_json_relatorio_cli_arquivo_lote,
)


def executar_script_lote_json_relatorio_cli_arquivo_lote(
    argv: list[str],
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    raiz = Path(__file__).resolve().parents[2]
    src_dir = str(raiz / "src")
    env = os.environ.copy()
    pythonpath_atual = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{src_dir}{os.pathsep}{pythonpath_atual}" if pythonpath_atual else src_dir
    )
    comando = [
        sys.executable,
        "-m",
        "antivirus_monitor.batch_file_cli_report_json_batch_script",
        *argv,
    ]
    return subprocess.run(
        comando,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


if __name__ == "__main__":
    raise SystemExit(main_lote_json_relatorio_cli_arquivo_lote())
