# antivirus_monitor

Monitoramento e guardas de testes/auditoria para o ciclo `antivirus-monitor-guard-v1`.

## Release e Auditoria
- Tag: `antivirus-monitor-guard-v1`
- Release: https://github.com/OziasLessa/antivirus_monitor/releases/tag/antivirus-monitor-guard-v1
- Pacote e sidecar: `auditoria-antivirus-monitor-guard-v1.tar.gz` e `auditoria-antivirus-monitor-guard-v1.tar.gz.sha256`

## Execucao Local
- `PYTHONPATH=. python -m pytest tests/test_antivirus_monitor.py -ra --strict-markers --strict-config`
- `PYTHONPATH=. python -m pytest tests -k "not antivirus_monitor" -ra --strict-markers --strict-config`
