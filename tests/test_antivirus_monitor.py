from pathlib import Path
import tomllib
import pytest

ROOT = Path(__file__).resolve().parent.parent

@pytest.mark.sem_warnings_inesperados
def test_pyproject_sem_bom_e_com_marcador():
    pyproject = ROOT / "pyproject.toml"
    raw = pyproject.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    data = tomllib.loads(raw.decode("utf-8"))
    markers = data["tool"]["pytest"]["ini_options"]["markers"]
    assert any("sem_warnings_inesperados" in m for m in markers)

@pytest.mark.sem_warnings_inesperados
def test_conftest_existe():
    assert (ROOT / "tests" / "conftest.py").is_file()

@pytest.mark.sem_warnings_inesperados
def test_conftest_define_fixture_isolar_warnings_e_gc():
    conteudo = (ROOT / "tests" / "conftest.py").read_text(encoding="utf-8")
    assert "def _isolar_warnings_e_gc" in conteudo
    assert "autouse=True" in conteudo

@pytest.mark.sem_warnings_inesperados
def test_conftest_compila_sem_warnings():
    import py_compile
    import warnings
    conftest_path = ROOT / "tests" / "conftest.py"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        py_compile.compile(str(conftest_path), doraise=True)
    assert not caught

@pytest.mark.sem_warnings_inesperados
def test_pyproject_define_marcador_sem_warnings_inesperados():
    import tomllib
    dados = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    marcadores = dados["tool"]["pytest"]["ini_options"]["markers"]
    assert any("sem_warnings_inesperados" in m for m in marcadores)

@pytest.mark.sem_warnings_inesperados
def test_pyproject_define_addopts_estrito():
    import tomllib
    dados = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    addopts = dados["tool"]["pytest"]["ini_options"]["addopts"]
    texto = " ".join(addopts) if isinstance(addopts, list) else str(addopts)
    assert "--strict-markers" in texto
    assert "--strict-config" in texto

@pytest.mark.sem_warnings_inesperados
def test_resumir_estado_normaliza_e_valida():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.status import resumir_estado
    res = resumir_estado("  antivirus_monitor  ", guarda_ativa=True, caminho_auditoria=r"C:\Users\ozias\auditorias\antivirus_monitor")
    assert res["alvo"] == "antivirus_monitor"
    assert res["guarda_ativa"] is True
    assert res["caminho_auditoria"].endswith(r"auditorias\antivirus_monitor")
    try:
        resumir_estado("   ")
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para alvo vazio")

@pytest.mark.sem_warnings_inesperados
def test_validar_relatorio_normaliza_e_rejeita_invalidos():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.report import validar_relatorio
    estado = {"alvo": " antivirus_monitor ", "guarda_ativa": True, "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor"}
    rel = validar_relatorio(estado, [{"severidade": "info", "mensagem": "ok"}, {"severidade": "aviso", "mensagem": "atencao"}])
    assert rel.valido is True
    assert rel.total_ocorrencias == 2
    assert rel.contagem_severidade == {"info": 1, "aviso": 1, "critico": 0}
    assert rel.estado["alvo"] == "antivirus_monitor"
    rel_crit = validar_relatorio(estado, [{"severidade": "critico", "mensagem": "falha"}])
    assert rel_crit.valido is False
    try:
        validar_relatorio(estado, [{"severidade": "alta", "mensagem": "x"}])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para severidade invalida")

@pytest.mark.sem_warnings_inesperados
def test_formatar_resumo_relatorio_e_rejeita_alvo_vazio():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.report import validar_relatorio
    from antivirus_monitor.summary import formatar_resumo_relatorio
    estado = {"alvo": "antivirus_monitor", "guarda_ativa": True, "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor"}
    rel = validar_relatorio(estado, [{"severidade": "info", "mensagem": "ok"}])
    texto = formatar_resumo_relatorio(rel)
    assert texto == "[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0"
    rel_vazio = validar_relatorio({"alvo": "monitor"}, [])
    rel_vazio = type(rel_vazio)(
        valido=rel_vazio.valido,
        total_ocorrencias=rel_vazio.total_ocorrencias,
        contagem_severidade=rel_vazio.contagem_severidade,
        estado={"alvo": "   "},
    )
    try:
        formatar_resumo_relatorio(rel_vazio)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para alvo vazio no resumo")

@pytest.mark.sem_warnings_inesperados
def test_serializar_relatorio_gera_json_e_valida_alvo():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.export import serializar_relatorio
    from antivirus_monitor.report import validar_relatorio
    estado = {"alvo": "antivirus_monitor", "guarda_ativa": True, "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor"}
    rel = validar_relatorio(estado, [{"severidade": "aviso", "mensagem": "atencao"}])
    payload = json.loads(serializar_relatorio(rel))
    assert payload["valido"] is True
    assert payload["total_ocorrencias"] == 1
    assert payload["contagem_severidade"] == {"info": 0, "aviso": 1, "critico": 0}
    assert payload["resumo"] == "[APROVADO] alvo=antivirus_monitor | total=1 | info=0 aviso=1 critico=0"
    rel_invalido = type(rel)(
        valido=rel.valido,
        total_ocorrencias=rel.total_ocorrencias,
        contagem_severidade=rel.contagem_severidade,
        estado={"alvo": ""},
    )
    try:
        serializar_relatorio(rel_invalido)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para alvo vazio na serializacao")

@pytest.mark.sem_warnings_inesperados
def test_agregar_relatorios_consolida_e_detecta_falha():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.aggregator import agregar_relatorios
    from antivirus_monitor.report import validar_relatorio
    estado = {"alvo": "antivirus_monitor", "guarda_ativa": True, "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor"}
    r1 = validar_relatorio(estado, [{"severidade": "info", "mensagem": "ok"}])
    r2 = validar_relatorio(estado, [{"severidade": "aviso", "mensagem": "atencao"}])
    res_ok = agregar_relatorios([r1, r2])
    assert res_ok.valido is True
    assert res_ok.total_relatorios == 2
    assert res_ok.total_ocorrencias == 2
    assert res_ok.contagem_severidade == {"info": 1, "aviso": 1, "critico": 0}
    r3 = validar_relatorio(estado, [{"severidade": "critico", "mensagem": "falha"}])
    res_falha = agregar_relatorios([r1, r3])
    assert res_falha.valido is False
    assert res_falha.contagem_severidade["critico"] == 1
    res_vazio = agregar_relatorios([])
    assert res_vazio.valido is True
    assert res_vazio.total_relatorios == 0

@pytest.mark.sem_warnings_inesperados
def test_executar_cli_resumo_json_e_formato_invalido():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.cli import executar_cli
    estado = {"alvo": "antivirus_monitor", "guarda_ativa": True, "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor"}
    ocorrencias = [{"severidade": "info", "mensagem": "ok"}]
    resumo = executar_cli(estado, ocorrencias, formato="resumo")
    assert resumo == "[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0"
    payload = json.loads(executar_cli(estado, ocorrencias, formato="json"))
    assert payload["valido"] is True
    assert payload["total_ocorrencias"] == 1
    try:
        executar_cli(estado, ocorrencias, formato="xml")
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para formato invalido na CLI")

@pytest.mark.sem_warnings_inesperados
def test_carregar_payload_json_valida_e_rejeita_payloads():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.loader import carregar_payload_json
    payload_ok = "{\"estado\": {\"alvo\": \"antivirus_monitor\"}, \"ocorrencias\": [{\"severidade\": \"info\"}]}"
    estado, ocorrencias = carregar_payload_json(payload_ok)
    assert estado["alvo"] == "antivirus_monitor"
    assert len(ocorrencias) == 1
    for invalido in ["[]", "{\"estado\": \"x\", \"ocorrencias\": []}", "{\"estado\": {}, \"ocorrencias\": [\"x\"]}"] :
        try:
            carregar_payload_json(invalido)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Esperava ValueError para payload invalido: {invalido}")

@pytest.mark.sem_warnings_inesperados
def test_executar_pipeline_json_resumo_json_e_erro():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.pipeline import executar_pipeline_json
    payload = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    resumo = executar_pipeline_json(payload, formato="resumo")
    assert resumo == "[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0"
    parsed = json.loads(executar_pipeline_json(payload, formato="json"))
    assert parsed["valido"] is True
    assert parsed["total_ocorrencias"] == 1
    try:
        executar_pipeline_json("[]", formato="resumo")
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para payload invalido no pipeline")

@pytest.mark.sem_warnings_inesperados
def test_executar_lote_json_resumo_json_vazio_e_erro():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch import executar_lote_json
    payload_a = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    payload_b = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "aviso", "mensagem": "atencao"}],
    })
    resumos = executar_lote_json([payload_a, payload_b], formato="resumo")
    assert len(resumos) == 2
    assert resumos[0] == "[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0"
    assert resumos[1] == "[APROVADO] alvo=antivirus_monitor | total=1 | info=0 aviso=1 critico=0"
    jsons = executar_lote_json([payload_a], formato="json")
    assert json.loads(jsons[0])["valido"] is True
    assert executar_lote_json([], formato="resumo") == []
    try:
        executar_lote_json([payload_a, "[]"], formato="resumo")
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para payload invalido no lote")

@pytest.mark.sem_warnings_inesperados
def test_resumir_lote_misto_e_vazio():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_summary import resumir_lote
    assert resumir_lote([]) == {"total": 0, "aprovados": 0, "nao_aprovados": 0}
    resultados = [
        "[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0",
        "[REPROVADO] alvo=antivirus_monitor | total=1 | info=0 aviso=0 critico=1",
        "[APROVADO] alvo=antivirus_monitor | total=2 | info=2 aviso=0 critico=0",
    ]
    assert resumir_lote(resultados) == {"total": 3, "aprovados": 2, "nao_aprovados": 1}

@pytest.mark.sem_warnings_inesperados
def test_formatar_resumo_lote_misto_e_vazio():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_report import formatar_resumo_lote
    assert formatar_resumo_lote([]) == "lote total=0 aprovados=0 nao_aprovados=0"
    resultados = [
        "[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0",
        "[REPROVADO] alvo=antivirus_monitor | total=1 | info=0 aviso=0 critico=1",
        "[APROVADO] alvo=antivirus_monitor | total=2 | info=2 aviso=0 critico=0",
    ]
    assert formatar_resumo_lote(resultados) == "lote total=3 aprovados=2 nao_aprovados=1"

@pytest.mark.sem_warnings_inesperados
def test_executar_lote_com_relatorio_vazio_valido_e_erro():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_pipeline import executar_lote_com_relatorio
    vazio = executar_lote_com_relatorio([])
    assert vazio == {
        "resultados": [],
        "relatorio": "lote total=0 aprovados=0 nao_aprovados=0",
    }
    payload = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    saida = executar_lote_com_relatorio([payload])
    assert saida["resultados"] == ["[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0"]
    assert saida["relatorio"] == "lote total=1 aprovados=1 nao_aprovados=0"
    try:
        executar_lote_com_relatorio([payload, "[]"])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para payload invalido no batch_pipeline")

@pytest.mark.sem_warnings_inesperados
def test_exportar_lote_texto_vazio_valido_e_erro():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_export import exportar_lote_texto
    assert exportar_lote_texto([]) == "lote total=0 aprovados=0 nao_aprovados=0"
    payload = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    esperado = (
        "lote total=1 aprovados=1 nao_aprovados=0\n"
        "[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0"
    )
    assert exportar_lote_texto([payload]) == esperado
    try:
        exportar_lote_texto([payload, "[]"])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para payload invalido no batch_export")

@pytest.mark.sem_warnings_inesperados
def test_indexar_lote_vazio_valido_e_erro():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_index import indexar_lote
    vazio = indexar_lote([])
    assert vazio == {
        "resumo": {"total": 0, "aprovados": 0, "nao_aprovados": 0},
        "relatorio": "lote total=0 aprovados=0 nao_aprovados=0",
        "quantidade_linhas": 0,
    }
    payload = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    saida = indexar_lote([payload])
    assert saida == {
        "resumo": {"total": 1, "aprovados": 1, "nao_aprovados": 0},
        "relatorio": "lote total=1 aprovados=1 nao_aprovados=0",
        "quantidade_linhas": 1,
    }
    try:
        indexar_lote([payload, "[]"])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para payload invalido no batch_index")

@pytest.mark.sem_warnings_inesperados
def test_avaliar_lote_vazio_aprovado_reprovado_e_erro():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_gate import avaliar_lote
    vazio = avaliar_lote([])
    assert vazio["aprovado"] is False
    assert vazio["resumo"] == {"total": 0, "aprovados": 0, "nao_aprovados": 0}
    assert vazio["relatorio"] == "lote total=0 aprovados=0 nao_aprovados=0"
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    aprovado = avaliar_lote([payload_ok])
    assert aprovado["aprovado"] is True
    assert aprovado["resumo"] == {"total": 1, "aprovados": 1, "nao_aprovados": 0}
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    reprovado = avaliar_lote([payload_ok, payload_critico])
    assert reprovado["aprovado"] is False
    assert reprovado["resumo"] == {"total": 2, "aprovados": 1, "nao_aprovados": 1}
    try:
        avaliar_lote([payload_ok, "[]"])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para payload invalido no batch_gate")

@pytest.mark.sem_warnings_inesperados
def test_codigo_saida_lote_vazio_aprovado_reprovado_e_erro():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_exit import codigo_saida_lote
    assert codigo_saida_lote([]) == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    assert codigo_saida_lote([payload_ok]) == 0
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    assert codigo_saida_lote([payload_ok, payload_critico]) == 1
    try:
        codigo_saida_lote([payload_ok, "[]"])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para payload invalido no batch_exit")

@pytest.mark.sem_warnings_inesperados
def test_executar_cli_lote_vazio_aprovado_reprovado_e_erro():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_cli import executar_cli_lote
    vazio = executar_cli_lote([])
    assert vazio == {
        "saida_texto": "lote total=0 aprovados=0 nao_aprovados=0",
        "codigo_saida": 1,
    }
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    aprovado = executar_cli_lote([payload_ok])
    assert aprovado["codigo_saida"] == 0
    assert aprovado["saida_texto"] == (
        "lote total=1 aprovados=1 nao_aprovados=0\n"
        "[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0"
    )
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    reprovado = executar_cli_lote([payload_ok, payload_critico])
    assert reprovado["codigo_saida"] == 1
    try:
        executar_cli_lote([payload_ok, "[]"])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para payload invalido no batch_cli")

@pytest.mark.sem_warnings_inesperados
def test_executar_argumentos_lote_vazio_aprovado_reprovado_e_erro():
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_entrypoint import executar_argumentos_lote
    vazio = executar_argumentos_lote([])
    assert vazio == {
        "saida_texto": "lote total=0 aprovados=0 nao_aprovados=0",
        "codigo_saida": 1,
    }
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    aprovado = executar_argumentos_lote([payload_ok])
    assert aprovado["codigo_saida"] == 0
    assert aprovado["saida_texto"] == (
        "lote total=1 aprovados=1 nao_aprovados=0\n"
        "[APROVADO] alvo=antivirus_monitor | total=1 | info=1 aviso=0 critico=0"
    )
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    reprovado = executar_argumentos_lote([payload_ok, payload_critico])
    assert reprovado["codigo_saida"] == 1
    try:
        executar_argumentos_lote([payload_ok, "[]"])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para payload invalido no batch_entrypoint")

@pytest.mark.sem_warnings_inesperados
def test_ler_lote_de_arquivo_vazio_linhas_e_erro(tmp_path):
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file import ler_lote_de_arquivo
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n  \n", encoding="utf-8")
    assert ler_lote_de_arquivo(vazio) == []
    lote = tmp_path / "lote.jsonl"
    lote.write_text("{\"a\": 1}\n\n  {\"b\": 2}  \n", encoding="utf-8")
    assert ler_lote_de_arquivo(lote) == ["{\"a\": 1}", "{\"b\": 2}"]
    inexistente = tmp_path / "nao_existe.jsonl"
    try:
        ler_lote_de_arquivo(inexistente)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError para ficheiro inexistente")

@pytest.mark.sem_warnings_inesperados
def test_executar_lote_de_arquivo_vazio_aprovado_reprovado_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_runner import executar_lote_de_arquivo
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    assert executar_lote_de_arquivo(vazio) == {
        "saida_texto": "lote total=0 aprovados=0 nao_aprovados=0",
        "codigo_saida": 1,
    }
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    res_ok = executar_lote_de_arquivo(arq_ok)
    assert res_ok["codigo_saida"] == 0
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    assert executar_lote_de_arquivo(arq_critico)["codigo_saida"] == 1
    try:
        executar_lote_de_arquivo(tmp_path / "nao_existe.jsonl")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_runner")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        executar_lote_de_arquivo(arq_invalido)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_runner")

@pytest.mark.sem_warnings_inesperados
def test_executar_cli_arquivo_lote_vazio_aprovado_reprovado_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli import executar_cli_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    res_vazio = executar_cli_arquivo_lote(vazio)
    assert res_vazio == {
        "origem": str(vazio),
        "saida_texto": "lote total=0 aprovados=0 nao_aprovados=0",
        "codigo_saida": 1,
    }
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    res_ok = executar_cli_arquivo_lote(arq_ok)
    assert res_ok["origem"] == str(arq_ok)
    assert res_ok["codigo_saida"] == 0
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    res_critico = executar_cli_arquivo_lote(arq_critico)
    assert res_critico["origem"] == str(arq_critico)
    assert res_critico["codigo_saida"] == 1
    try:
        executar_cli_arquivo_lote(tmp_path / "nao_existe.jsonl")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        executar_cli_arquivo_lote(arq_invalido)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_cli")

@pytest.mark.sem_warnings_inesperados
def test_executar_cli_arquivo_lote_vazio_aprovado_reprovado_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli import executar_cli_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    res_vazio = executar_cli_arquivo_lote(vazio)
    assert res_vazio == {
        "origem": str(vazio),
        "saida_texto": "lote total=0 aprovados=0 nao_aprovados=0",
        "codigo_saida": 1,
    }
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    res_ok = executar_cli_arquivo_lote(arq_ok)
    assert res_ok["origem"] == str(arq_ok)
    assert res_ok["codigo_saida"] == 0
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    res_critico = executar_cli_arquivo_lote(arq_critico)
    assert res_critico["origem"] == str(arq_critico)
    assert res_critico["codigo_saida"] == 1
    try:
        executar_cli_arquivo_lote(tmp_path / "nao_existe.jsonl")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        executar_cli_arquivo_lote(arq_invalido)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_cli")

@pytest.mark.sem_warnings_inesperados
def test_formatar_resultado_arquivo_lote_vazio_aprovado_reprovado_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_export import formatar_resultado_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    res_vazio = formatar_resultado_arquivo_lote(vazio)
    assert res_vazio == {
        "origem": str(vazio),
        "codigo_saida": 1,
        "aprovado": False,
        "saida_texto": "lote total=0 aprovados=0 nao_aprovados=0",
    }
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    res_ok = formatar_resultado_arquivo_lote(arq_ok)
    assert res_ok["origem"] == str(arq_ok)
    assert res_ok["codigo_saida"] == 0
    assert res_ok["aprovado"] is True
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    res_critico = formatar_resultado_arquivo_lote(arq_critico)
    assert res_critico["origem"] == str(arq_critico)
    assert res_critico["codigo_saida"] == 1
    assert res_critico["aprovado"] is False
    try:
        formatar_resultado_arquivo_lote(tmp_path / "nao_existe.jsonl")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_export")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        formatar_resultado_arquivo_lote(arq_invalido)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_export")

@pytest.mark.sem_warnings_inesperados
def test_serializar_resultado_arquivo_lote_vazio_aprovado_reprovado_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_json import serializar_resultado_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    dados_vazio = json.loads(serializar_resultado_arquivo_lote(vazio))
    assert dados_vazio == {
        "origem": str(vazio),
        "codigo_saida": 1,
        "aprovado": False,
        "saida_texto": "lote total=0 aprovados=0 nao_aprovados=0",
    }
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    dados_ok = json.loads(serializar_resultado_arquivo_lote(arq_ok))
    assert dados_ok["origem"] == str(arq_ok)
    assert dados_ok["codigo_saida"] == 0
    assert dados_ok["aprovado"] is True
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    dados_critico = json.loads(serializar_resultado_arquivo_lote(arq_critico))
    assert dados_critico["origem"] == str(arq_critico)
    assert dados_critico["codigo_saida"] == 1
    assert dados_critico["aprovado"] is False
    try:
        serializar_resultado_arquivo_lote(tmp_path / "nao_existe.jsonl")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_json")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        serializar_resultado_arquivo_lote(arq_invalido)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_json")

@pytest.mark.sem_warnings_inesperados
def test_gravar_resultado_arquivo_lote_vazio_aprovado_reprovado_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_writer import gravar_resultado_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    destino_vazio = tmp_path / "saida" / "vazio.json"
    gravado_vazio = gravar_resultado_arquivo_lote(vazio, destino_vazio)
    assert gravado_vazio == str(destino_vazio)
    assert json.loads(destino_vazio.read_text(encoding="utf-8")) == {
        "origem": str(vazio),
        "codigo_saida": 1,
        "aprovado": False,
        "saida_texto": "lote total=0 aprovados=0 nao_aprovados=0",
    }
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    destino_ok = tmp_path / "saida" / "ok.json"
    gravar_resultado_arquivo_lote(arq_ok, destino_ok)
    dados_ok = json.loads(destino_ok.read_text(encoding="utf-8"))
    assert dados_ok["origem"] == str(arq_ok)
    assert dados_ok["codigo_saida"] == 0
    assert dados_ok["aprovado"] is True
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "saida" / "critico.json"
    gravar_resultado_arquivo_lote(arq_critico, destino_critico)
    dados_critico = json.loads(destino_critico.read_text(encoding="utf-8"))
    assert dados_critico["origem"] == str(arq_critico)
    assert dados_critico["codigo_saida"] == 1
    assert dados_critico["aprovado"] is False
    try:
        gravar_resultado_arquivo_lote(tmp_path / "nao_existe.jsonl", tmp_path / "saida" / "err.json")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_writer")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        gravar_resultado_arquivo_lote(arq_invalido, tmp_path / "saida" / "inv.json")
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_writer")

@pytest.mark.sem_warnings_inesperados
def test_executar_comando_arquivo_lote_sem_e_com_saida_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_command import executar_comando_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    res_sem_saida = executar_comando_arquivo_lote(vazio)
    assert res_sem_saida == {
        "origem": str(vazio),
        "codigo_saida": 1,
        "aprovado": False,
        "saida_texto": "lote total=0 aprovados=0 nao_aprovados=0",
        "destino_json": None,
    }
    destino_vazio = tmp_path / "cmd" / "vazio.json"
    res_com_saida = executar_comando_arquivo_lote(vazio, destino_vazio)
    assert res_com_saida["destino_json"] == str(destino_vazio)
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    res_ok = executar_comando_arquivo_lote(arq_ok)
    assert res_ok["codigo_saida"] == 0
    assert res_ok["aprovado"] is True
    assert res_ok["destino_json"] is None
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "cmd" / "critico.json"
    res_critico = executar_comando_arquivo_lote(arq_critico, destino_critico)
    assert res_critico["codigo_saida"] == 1
    assert res_critico["aprovado"] is False
    assert res_critico["destino_json"] == str(destino_critico)
    try:
        executar_comando_arquivo_lote(tmp_path / "nao_existe.jsonl")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_command")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        executar_comando_arquivo_lote(arq_invalido)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_command")

@pytest.mark.sem_warnings_inesperados
def test_formatar_comando_arquivo_lote_texto_sem_e_com_saida_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_command_report import formatar_comando_arquivo_lote_texto
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    texto_sem_saida = formatar_comando_arquivo_lote_texto(vazio)
    assert texto_sem_saida == (
        f"arquivo={vazio} codigo=1 aprovado=False destino_json=nenhum "
        "resumo=(lote total=0 aprovados=0 nao_aprovados=0)"
    )
    destino_vazio = tmp_path / "rel" / "vazio.json"
    texto_com_saida = formatar_comando_arquivo_lote_texto(vazio, destino_vazio)
    assert f"destino_json={destino_vazio}" in texto_com_saida
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    texto_ok = formatar_comando_arquivo_lote_texto(arq_ok)
    assert "codigo=0 aprovado=True destino_json=nenhum" in texto_ok
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "rel" / "critico.json"
    texto_critico = formatar_comando_arquivo_lote_texto(arq_critico, destino_critico)
    assert "codigo=1 aprovado=False" in texto_critico
    assert f"destino_json={destino_critico}" in texto_critico
    try:
        formatar_comando_arquivo_lote_texto(tmp_path / "nao_existe.jsonl")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_command_report")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        formatar_comando_arquivo_lote_texto(arq_invalido)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_command_report")

@pytest.mark.sem_warnings_inesperados
def test_resolver_saida_comando_arquivo_lote_sem_e_com_saida_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_command_exit import resolver_saida_comando_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    codigo_vazio, texto_vazio = resolver_saida_comando_arquivo_lote(vazio)
    assert codigo_vazio == 1
    assert texto_vazio == (
        f"arquivo={vazio} codigo=1 aprovado=False destino_json=nenhum "
        "resumo=(lote total=0 aprovados=0 nao_aprovados=0)"
    )
    destino_vazio = tmp_path / "exit" / "vazio.json"
    codigo_gravado, texto_gravado = resolver_saida_comando_arquivo_lote(vazio, destino_vazio)
    assert codigo_gravado == 1
    assert f"destino_json={destino_vazio}" in texto_gravado
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    codigo_ok, texto_ok = resolver_saida_comando_arquivo_lote(arq_ok)
    assert codigo_ok == 0
    assert "codigo=0 aprovado=True destino_json=nenhum" in texto_ok
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "exit" / "critico.json"
    codigo_critico, texto_critico = resolver_saida_comando_arquivo_lote(arq_critico, destino_critico)
    assert codigo_critico == 1
    assert "codigo=1 aprovado=False" in texto_critico
    assert f"destino_json={destino_critico}" in texto_critico
    try:
        resolver_saida_comando_arquivo_lote(tmp_path / "nao_existe.jsonl")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_command_exit")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        resolver_saida_comando_arquivo_lote(arq_invalido)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_command_exit")

@pytest.mark.sem_warnings_inesperados
def test_executar_cli_arquivo_lote_sem_e_com_saida_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_entry import executar_cli_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    codigo_vazio, texto_vazio = executar_cli_arquivo_lote([str(vazio)])
    assert codigo_vazio == 1
    assert texto_vazio == (
        f"arquivo={vazio} codigo=1 aprovado=False destino_json=nenhum "
        "resumo=(lote total=0 aprovados=0 nao_aprovados=0)"
    )
    destino_vazio = tmp_path / "cli" / "vazio.json"
    codigo_gravado, texto_gravado = executar_cli_arquivo_lote(
        [str(vazio), "--saida-json", str(destino_vazio)]
    )
    assert codigo_gravado == 1
    assert f"destino_json={destino_vazio}" in texto_gravado
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    codigo_ok, texto_ok = executar_cli_arquivo_lote([str(arq_ok)])
    assert codigo_ok == 0
    assert "codigo=0 aprovado=True destino_json=nenhum" in texto_ok
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "cli" / "critico.json"
    codigo_critico, texto_critico = executar_cli_arquivo_lote(
        [str(arq_critico), "--saida-json", str(destino_critico)]
    )
    assert codigo_critico == 1
    assert "codigo=1 aprovado=False" in texto_critico
    assert f"destino_json={destino_critico}" in texto_critico
    try:
        executar_cli_arquivo_lote([str(tmp_path / "nao_existe.jsonl")])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_entry")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        executar_cli_arquivo_lote([str(arq_invalido)])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_cli_entry")

@pytest.mark.sem_warnings_inesperados
def test_main_arquivo_lote_stream_saida_json_e_erros(tmp_path):
    import io
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_main import main_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    buf_vazio = io.StringIO()
    codigo_vazio = main_arquivo_lote([str(vazio)], stream=buf_vazio)
    assert codigo_vazio == 1
    assert buf_vazio.getvalue().strip() == (
        f"arquivo={vazio} codigo=1 aprovado=False destino_json=nenhum "
        "resumo=(lote total=0 aprovados=0 nao_aprovados=0)"
    )
    destino_vazio = tmp_path / "main" / "vazio.json"
    buf_gravado = io.StringIO()
    codigo_gravado = main_arquivo_lote(
        [str(vazio), "--saida-json", str(destino_vazio)],
        stream=buf_gravado,
    )
    assert codigo_gravado == 1
    assert f"destino_json={destino_vazio}" in buf_gravado.getvalue()
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    buf_ok = io.StringIO()
    codigo_ok = main_arquivo_lote([str(arq_ok)], stream=buf_ok)
    assert codigo_ok == 0
    assert "codigo=0 aprovado=True destino_json=nenhum" in buf_ok.getvalue()
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "main" / "critico.json"
    buf_critico = io.StringIO()
    codigo_critico = main_arquivo_lote(
        [str(arq_critico), "--saida-json", str(destino_critico)],
        stream=buf_critico,
    )
    assert codigo_critico == 1
    assert "codigo=1 aprovado=False" in buf_critico.getvalue()
    assert f"destino_json={destino_critico}" in buf_critico.getvalue()
    try:
        main_arquivo_lote([str(tmp_path / "nao_existe.jsonl")], stream=io.StringIO())
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_main")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        main_arquivo_lote([str(arq_invalido)], stream=io.StringIO())
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_main")

@pytest.mark.sem_warnings_inesperados
def test_executar_modulo_principal_stream_saida_json_e_erros(tmp_path):
    import io
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.__main__ import executar_modulo_principal
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    buf_vazio = io.StringIO()
    codigo_vazio = executar_modulo_principal([str(vazio)], stream=buf_vazio)
    assert codigo_vazio == 1
    assert buf_vazio.getvalue().strip() == (
        f"arquivo={vazio} codigo=1 aprovado=False destino_json=nenhum "
        "resumo=(lote total=0 aprovados=0 nao_aprovados=0)"
    )
    destino_vazio = tmp_path / "dunder_main" / "vazio.json"
    buf_gravado = io.StringIO()
    codigo_gravado = executar_modulo_principal(
        [str(vazio), "--saida-json", str(destino_vazio)],
        stream=buf_gravado,
    )
    assert codigo_gravado == 1
    assert f"destino_json={destino_vazio}" in buf_gravado.getvalue()
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    buf_ok = io.StringIO()
    codigo_ok = executar_modulo_principal([str(arq_ok)], stream=buf_ok)
    assert codigo_ok == 0
    assert "codigo=0 aprovado=True destino_json=nenhum" in buf_ok.getvalue()
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "dunder_main" / "critico.json"
    buf_critico = io.StringIO()
    codigo_critico = executar_modulo_principal(
        [str(arq_critico), "--saida-json", str(destino_critico)],
        stream=buf_critico,
    )
    assert codigo_critico == 1
    assert "codigo=1 aprovado=False" in buf_critico.getvalue()
    assert f"destino_json={destino_critico}" in buf_critico.getvalue()
    try:
        executar_modulo_principal([str(tmp_path / "nao_existe.jsonl")], stream=io.StringIO())
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no __main__")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        executar_modulo_principal([str(arq_invalido)], stream=io.StringIO())
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no __main__")

@pytest.mark.sem_warnings_inesperados
def test_formatar_resumo_cli_arquivo_lote_saida_json_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_summary import formatar_resumo_cli_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    resumo_vazio = formatar_resumo_cli_arquivo_lote([str(vazio)])
    assert resumo_vazio == (
        f"status=1 | arquivo={vazio} codigo=1 aprovado=False destino_json=nenhum "
        "resumo=(lote total=0 aprovados=0 nao_aprovados=0)"
    )
    destino_vazio = tmp_path / "summary" / "vazio.json"
    resumo_gravado = formatar_resumo_cli_arquivo_lote(
        [str(vazio), "--saida-json", str(destino_vazio)]
    )
    assert resumo_gravado.startswith("status=1 | ")
    assert f"destino_json={destino_vazio}" in resumo_gravado
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    resumo_ok = formatar_resumo_cli_arquivo_lote([str(arq_ok)])
    assert resumo_ok.startswith("status=0 | ")
    assert "codigo=0 aprovado=True destino_json=nenhum" in resumo_ok
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "summary" / "critico.json"
    resumo_critico = formatar_resumo_cli_arquivo_lote(
        [str(arq_critico), "--saida-json", str(destino_critico)]
    )
    assert resumo_critico.startswith("status=1 | ")
    assert "codigo=1 aprovado=False" in resumo_critico
    assert f"destino_json={destino_critico}" in resumo_critico
    try:
        formatar_resumo_cli_arquivo_lote([str(tmp_path / "nao_existe.jsonl")])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_summary")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        formatar_resumo_cli_arquivo_lote([str(arq_invalido)])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_cli_summary")

@pytest.mark.sem_warnings_inesperados
def test_formatar_resumo_cli_arquivo_lote_saida_json_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_summary import formatar_resumo_cli_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    resumo_vazio = formatar_resumo_cli_arquivo_lote([str(vazio)])
    assert resumo_vazio == (
        f"status=1 | arquivo={vazio} codigo=1 aprovado=False destino_json=nenhum "
        "resumo=(lote total=0 aprovados=0 nao_aprovados=0)"
    )
    destino_vazio = tmp_path / "summary" / "vazio.json"
    resumo_gravado = formatar_resumo_cli_arquivo_lote(
        [str(vazio), "--saida-json", str(destino_vazio)]
    )
    assert resumo_gravado.startswith("status=1 | ")
    assert f"destino_json={destino_vazio}" in resumo_gravado
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    resumo_ok = formatar_resumo_cli_arquivo_lote([str(arq_ok)])
    assert resumo_ok.startswith("status=0 | ")
    assert "codigo=0 aprovado=True destino_json=nenhum" in resumo_ok
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "summary" / "critico.json"
    resumo_critico = formatar_resumo_cli_arquivo_lote(
        [str(arq_critico), "--saida-json", str(destino_critico)]
    )
    assert resumo_critico.startswith("status=1 | ")
    assert "codigo=1 aprovado=False" in resumo_critico
    assert f"destino_json={destino_critico}" in resumo_critico
    try:
        formatar_resumo_cli_arquivo_lote([str(tmp_path / "nao_existe.jsonl")])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_summary")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        formatar_resumo_cli_arquivo_lote([str(arq_invalido)])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_cli_summary")

@pytest.mark.sem_warnings_inesperados
def test_obter_versao_cli_arquivo_lote():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_version import (
        VERSAO_CLI_ARQUIVO_LOTE,
        obter_versao_cli_arquivo_lote,
    )
    assert VERSAO_CLI_ARQUIVO_LOTE == "antivirus-batch-file/0.1.0"
    assert obter_versao_cli_arquivo_lote() == VERSAO_CLI_ARQUIVO_LOTE
    assert isinstance(obter_versao_cli_arquivo_lote(), str)

@pytest.mark.sem_warnings_inesperados
def test_formatar_banner_cli_arquivo_lote():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_banner import formatar_banner_cli_arquivo_lote
    banner = formatar_banner_cli_arquivo_lote()
    assert banner == "alvo=antivirus_monitor versao=antivirus-batch-file/0.1.0"
    assert isinstance(banner, str)

@pytest.mark.sem_warnings_inesperados
def test_formatar_cabecalho_cli_arquivo_lote_saida_json_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_header import formatar_cabecalho_cli_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    cab_vazio = formatar_cabecalho_cli_arquivo_lote([str(vazio)])
    linhas_vazio = cab_vazio.splitlines()
    assert linhas_vazio[0] == "alvo=antivirus_monitor versao=antivirus-batch-file/0.1.0"
    assert linhas_vazio[1] == (
        f"status=1 | arquivo={vazio} codigo=1 aprovado=False destino_json=nenhum "
        "resumo=(lote total=0 aprovados=0 nao_aprovados=0)"
    )
    destino_vazio = tmp_path / "header" / "vazio.json"
    cab_gravado = formatar_cabecalho_cli_arquivo_lote(
        [str(vazio), "--saida-json", str(destino_vazio)]
    )
    assert cab_gravado.startswith("alvo=antivirus_monitor versao=antivirus-batch-file/0.1.0\nstatus=1 | ")
    assert f"destino_json={destino_vazio}" in cab_gravado
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    cab_ok = formatar_cabecalho_cli_arquivo_lote([str(arq_ok)])
    assert "\nstatus=0 | " in cab_ok
    assert "codigo=0 aprovado=True destino_json=nenhum" in cab_ok
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "header" / "critico.json"
    cab_critico = formatar_cabecalho_cli_arquivo_lote(
        [str(arq_critico), "--saida-json", str(destino_critico)]
    )
    assert "\nstatus=1 | " in cab_critico
    assert "codigo=1 aprovado=False" in cab_critico
    assert f"destino_json={destino_critico}" in cab_critico
    try:
        formatar_cabecalho_cli_arquivo_lote([str(tmp_path / "nao_existe.jsonl")])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_header")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        formatar_cabecalho_cli_arquivo_lote([str(arq_invalido)])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_cli_header")

@pytest.mark.sem_warnings_inesperados
def test_formatar_rodape_cli_arquivo_lote():
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_footer import formatar_rodape_cli_arquivo_lote
    assert formatar_rodape_cli_arquivo_lote(0) == "fim_execucao codigo=0"
    assert formatar_rodape_cli_arquivo_lote(1) == "fim_execucao codigo=1"
    assert formatar_rodape_cli_arquivo_lote(True) == "fim_execucao codigo=1"
    assert isinstance(formatar_rodape_cli_arquivo_lote(0), str)

@pytest.mark.sem_warnings_inesperados
def test_formatar_quadro_cli_arquivo_lote_saida_json_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_frame import formatar_quadro_cli_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    quadro_vazio = formatar_quadro_cli_arquivo_lote([str(vazio)])
    linhas_vazio = quadro_vazio.splitlines()
    assert linhas_vazio[0] == "alvo=antivirus_monitor versao=antivirus-batch-file/0.1.0"
    assert linhas_vazio[1] == (
        f"status=1 | arquivo={vazio} codigo=1 aprovado=False destino_json=nenhum "
        "resumo=(lote total=0 aprovados=0 nao_aprovados=0)"
    )
    assert linhas_vazio[2] == "fim_execucao codigo=1"
    destino_vazio = tmp_path / "frame" / "vazio.json"
    quadro_gravado = formatar_quadro_cli_arquivo_lote(
        [str(vazio), "--saida-json", str(destino_vazio)]
    )
    assert f"destino_json={destino_vazio}" in quadro_gravado
    assert quadro_gravado.endswith("\nfim_execucao codigo=1")
    assert json.loads(destino_vazio.read_text(encoding="utf-8"))["codigo_saida"] == 1
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    quadro_ok = formatar_quadro_cli_arquivo_lote([str(arq_ok)])
    assert "codigo=0 aprovado=True destino_json=nenhum" in quadro_ok
    assert quadro_ok.endswith("\nfim_execucao codigo=0")
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    destino_critico = tmp_path / "frame" / "critico.json"
    quadro_critico = formatar_quadro_cli_arquivo_lote(
        [str(arq_critico), "--saida-json", str(destino_critico)]
    )
    assert "codigo=1 aprovado=False" in quadro_critico
    assert f"destino_json={destino_critico}" in quadro_critico
    assert quadro_critico.endswith("\nfim_execucao codigo=1")
    try:
        formatar_quadro_cli_arquivo_lote([str(tmp_path / "nao_existe.jsonl")])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_frame")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        formatar_quadro_cli_arquivo_lote([str(arq_invalido)])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_cli_report_frame")

@pytest.mark.sem_warnings_inesperados
def test_escrever_quadro_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    saida_vazio = tmp_path / "relatorios" / "vazio.txt"
    caminho_vazio = escrever_quadro_cli_arquivo_lote(saida_vazio, [str(vazio)])
    assert caminho_vazio == saida_vazio
    conteudo_vazio = saida_vazio.read_text(encoding="utf-8")
    assert conteudo_vazio.startswith("alvo=antivirus_monitor versao=antivirus-batch-file/0.1.0\n")
    assert conteudo_vazio.endswith("\nfim_execucao codigo=1\n")
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    conteudo_ok = saida_ok.read_text(encoding="utf-8")
    assert "codigo=0 aprovado=True destino_json=nenhum" in conteudo_ok
    assert conteudo_ok.endswith("\nfim_execucao codigo=0\n")
    payload_critico = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "critico", "mensagem": "falha"}],
    })
    arq_critico = tmp_path / "critico.jsonl"
    arq_critico.write_text(payload_ok + "\n" + payload_critico + "\n", encoding="utf-8")
    saida_critico = tmp_path / "relatorios" / "critico.txt"
    escrever_quadro_cli_arquivo_lote(saida_critico, [str(arq_critico)])
    conteudo_critico = saida_critico.read_text(encoding="utf-8")
    assert "codigo=1 aprovado=False" in conteudo_critico
    assert conteudo_critico.endswith("\nfim_execucao codigo=1\n")
    try:
        escrever_quadro_cli_arquivo_lote(
            tmp_path / "relatorios" / "inexistente.txt",
            [str(tmp_path / "nao_existe.jsonl")],
        )
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_writer")
    arq_invalido = tmp_path / "invalido.jsonl"
    arq_invalido.write_text("[]\n", encoding="utf-8")
    try:
        escrever_quadro_cli_arquivo_lote(
            tmp_path / "relatorios" / "invalido.txt",
            [str(arq_invalido)],
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError no batch_file_cli_report_writer")

@pytest.mark.sem_warnings_inesperados
def test_formatar_resumo_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_summary import formatar_resumo_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    rel_vazio = tmp_path / "rel_vazio.txt"
    rel_vazio.write_text("", encoding="utf-8")
    assert formatar_resumo_relatorio_cli_arquivo_lote(rel_vazio) == f"relatorio={rel_vazio} linhas=0"
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    saida_vazio = tmp_path / "relatorios" / "vazio.txt"
    escrever_quadro_cli_arquivo_lote(saida_vazio, [str(vazio)])
    assert formatar_resumo_relatorio_cli_arquivo_lote(saida_vazio) == f"relatorio={saida_vazio} linhas=3"
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    assert formatar_resumo_relatorio_cli_arquivo_lote(saida_ok) == f"relatorio={saida_ok} linhas=4"
    try:
        formatar_resumo_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.txt")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_summary")


@pytest.mark.sem_warnings_inesperados
def test_verificar_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_verify import verificar_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    rel_vazio = tmp_path / "rel_vazio.txt"
    rel_vazio.write_text("", encoding="utf-8")
    res_vazio = verificar_relatorio_cli_arquivo_lote(rel_vazio)
    assert res_vazio["linhas"] == 0
    assert res_vazio["tem_cabecalho"] is False
    assert res_vazio["tem_rodape"] is False
    assert res_vazio["valido"] is False
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    saida_vazio = tmp_path / "relatorios" / "vazio.txt"
    escrever_quadro_cli_arquivo_lote(saida_vazio, [str(vazio)])
    res_lote_vazio = verificar_relatorio_cli_arquivo_lote(saida_vazio)
    assert res_lote_vazio["linhas"] == 3
    assert res_lote_vazio["tem_cabecalho"] is True
    assert res_lote_vazio["tem_rodape"] is True
    assert res_lote_vazio["valido"] is True
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    res_ok = verificar_relatorio_cli_arquivo_lote(saida_ok)
    assert res_ok["linhas"] == 4
    assert res_ok["valido"] is True
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    res_truncado = verificar_relatorio_cli_arquivo_lote(rel_truncado)
    assert res_truncado["tem_cabecalho"] is True
    assert res_truncado["tem_rodape"] is False
    assert res_truncado["valido"] is False
    try:
        verificar_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.txt")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_verify")

@pytest.mark.sem_warnings_inesperados
def test_formatar_diagnostico_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_diag import formatar_diagnostico_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    rel_vazio = tmp_path / "rel_vazio.txt"
    rel_vazio.write_text("", encoding="utf-8")
    assert formatar_diagnostico_relatorio_cli_arquivo_lote(rel_vazio) == (
        f"relatorio={rel_vazio} linhas=0 cabecalho=False rodape=False valido=False"
    )
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("\n", encoding="utf-8")
    saida_vazio = tmp_path / "relatorios" / "vazio.txt"
    escrever_quadro_cli_arquivo_lote(saida_vazio, [str(vazio)])
    assert formatar_diagnostico_relatorio_cli_arquivo_lote(saida_vazio) == (
        f"relatorio={saida_vazio} linhas=3 cabecalho=True rodape=True valido=True"
    )
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    assert formatar_diagnostico_relatorio_cli_arquivo_lote(saida_ok) == (
        f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    )
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    assert formatar_diagnostico_relatorio_cli_arquivo_lote(rel_truncado) == (
        f"relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False"
    )
    try:
        formatar_diagnostico_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.txt")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_diag")

@pytest.mark.sem_warnings_inesperados
def test_emitir_diagnostico_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_emit import emitir_diagnostico_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    esperado = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    assert emitir_diagnostico_relatorio_cli_arquivo_lote(saida_ok) == esperado
    destino = tmp_path / "diagnosticos" / "sub" / "ok.diag"
    assert emitir_diagnostico_relatorio_cli_arquivo_lote(saida_ok, destino) == esperado
    assert destino.read_text(encoding="utf-8") == esperado + "\n"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    assert emitir_diagnostico_relatorio_cli_arquivo_lote(rel_truncado) == (
        f"relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False"
    )
    try:
        emitir_diagnostico_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.txt")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_emit")

@pytest.mark.sem_warnings_inesperados
def test_executar_diagnostico_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_run import executar_diagnostico_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    esperado = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    assert executar_diagnostico_relatorio_cli_arquivo_lote(saida_ok) == (0, esperado)
    destino = tmp_path / "diagnosticos" / "sub" / "ok.run"
    assert executar_diagnostico_relatorio_cli_arquivo_lote(saida_ok, destino) == (0, esperado)
    assert destino.read_text(encoding="utf-8") == esperado + "\n"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    assert executar_diagnostico_relatorio_cli_arquivo_lote(rel_truncado) == (
        1,
        f"relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False",
    )
    try:
        executar_diagnostico_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.txt")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_run")

@pytest.mark.sem_warnings_inesperados
def test_executar_e_formar_saida_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_exit import executar_e_formar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    esperado = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    assert executar_e_formar_saida_relatorio_cli_arquivo_lote(saida_ok) == {
        "codigo": 0,
        "linha": esperado,
        "ok": True,
    }
    destino = tmp_path / "diagnosticos" / "sub" / "ok.exit"
    assert executar_e_formar_saida_relatorio_cli_arquivo_lote(saida_ok, destino) == {
        "codigo": 0,
        "linha": esperado,
        "ok": True,
    }
    assert destino.read_text(encoding="utf-8") == esperado + "\n"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    assert executar_e_formar_saida_relatorio_cli_arquivo_lote(rel_truncado) == {
        "codigo": 1,
        "linha": f"relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False",
        "ok": False,
    }
    try:
        executar_e_formar_saida_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.txt")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_exit")

@pytest.mark.sem_warnings_inesperados
def test_formatar_saida_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_format import formatar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    esperado = f"ok=True codigo=0 {linha}"
    assert formatar_saida_relatorio_cli_arquivo_lote(saida_ok) == esperado
    destino = tmp_path / "diagnosticos" / "sub" / "ok.fmt"
    assert formatar_saida_relatorio_cli_arquivo_lote(saida_ok, destino) == esperado
    assert destino.read_text(encoding="utf-8") == linha + "\n"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    assert formatar_saida_relatorio_cli_arquivo_lote(rel_truncado) == (
        f"ok=False codigo=1 relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False"
    )
    try:
        formatar_saida_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.txt")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_format")


@pytest.mark.sem_warnings_inesperados
def test_serializar_saida_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    esperado_obj = {"codigo": 0, "linha": linha, "ok": True}
    raw_ok = serializar_saida_relatorio_cli_arquivo_lote(saida_ok)
    assert json.loads(raw_ok) == esperado_obj
    destino = tmp_path / "diagnosticos" / "sub" / "ok.json"
    raw_dest = serializar_saida_relatorio_cli_arquivo_lote(saida_ok, destino)
    assert json.loads(raw_dest) == esperado_obj
    assert json.loads(destino.read_text(encoding="utf-8")) == esperado_obj
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    raw_trunc = serializar_saida_relatorio_cli_arquivo_lote(rel_truncado)
    assert json.loads(raw_trunc) == {
        "codigo": 1,
        "linha": f"relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False",
        "ok": False,
    }
    try:
        serializar_saida_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.txt")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError no batch_file_cli_report_json")

@pytest.mark.sem_warnings_inesperados
def test_carregar_saida_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_parse import carregar_saida_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    destino_json = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, destino_json)
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    assert carregar_saida_json_relatorio_cli_arquivo_lote(destino_json) == {
        "ok": True,
        "codigo": 0,
        "linha": linha,
    }
    try:
        carregar_saida_json_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.json")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_lista = tmp_path / "lista.json"
    arq_lista.write_text("[1, 2, 3]", encoding="utf-8")
    try:
        carregar_saida_json_relatorio_cli_arquivo_lote(arq_lista)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para JSON nao objeto")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        carregar_saida_json_relatorio_cli_arquivo_lote(arq_sem_chave)
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError para chave ausente")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        carregar_saida_json_relatorio_cli_arquivo_lote(arq_tipo_errado)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para codigo booleano")

@pytest.mark.sem_warnings_inesperados
def test_carregar_saida_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_parse import carregar_saida_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    destino_json = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, destino_json)
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    assert carregar_saida_json_relatorio_cli_arquivo_lote(destino_json) == {
        "ok": True,
        "codigo": 0,
        "linha": linha,
    }
    try:
        carregar_saida_json_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.json")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_lista = tmp_path / "lista.json"
    arq_lista.write_text("[1, 2, 3]", encoding="utf-8")
    try:
        carregar_saida_json_relatorio_cli_arquivo_lote(arq_lista)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para JSON nao objeto")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        carregar_saida_json_relatorio_cli_arquivo_lote(arq_sem_chave)
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError para chave ausente")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        carregar_saida_json_relatorio_cli_arquivo_lote(arq_tipo_errado)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError para codigo booleano")

@pytest.mark.sem_warnings_inesperados
def test_resumir_saida_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_status import resumir_saida_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    destino_json = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, destino_json)
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    assert resumir_saida_json_relatorio_cli_arquivo_lote(destino_json) == f"ok=True codigo=0 {linha}"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    assert resumir_saida_json_relatorio_cli_arquivo_lote(json_truncado) == (
        f"ok=False codigo=1 relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False"
    )
    try:
        resumir_saida_json_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.json")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        resumir_saida_json_relatorio_cli_arquivo_lote(arq_sem_chave)
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        resumir_saida_json_relatorio_cli_arquivo_lote(arq_tipo_errado)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError")

@pytest.mark.sem_warnings_inesperados
def test_resumir_saida_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_status import resumir_saida_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    destino_json = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, destino_json)
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    assert resumir_saida_json_relatorio_cli_arquivo_lote(destino_json) == f"ok=True codigo=0 {linha}"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    assert resumir_saida_json_relatorio_cli_arquivo_lote(json_truncado) == (
        f"ok=False codigo=1 relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False"
    )
    try:
        resumir_saida_json_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.json")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        resumir_saida_json_relatorio_cli_arquivo_lote(arq_sem_chave)
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        resumir_saida_json_relatorio_cli_arquivo_lote(arq_tipo_errado)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError")

@pytest.mark.sem_warnings_inesperados
def test_emitir_saida_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_emit import emitir_saida_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    destino_json = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, destino_json)
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    esperado = f"ok=True codigo=0 {linha}"
    assert emitir_saida_json_relatorio_cli_arquivo_lote(destino_json) == esperado
    destino_txt = tmp_path / "emissoes" / "sub" / "ok.txt"
    assert emitir_saida_json_relatorio_cli_arquivo_lote(destino_json, destino_txt) == esperado
    assert destino_txt.read_text(encoding="utf-8") == esperado + "\n"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    assert emitir_saida_json_relatorio_cli_arquivo_lote(json_truncado) == (
        f"ok=False codigo=1 relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False"
    )
    try:
        emitir_saida_json_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.json")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        emitir_saida_json_relatorio_cli_arquivo_lote(arq_sem_chave)
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        emitir_saida_json_relatorio_cli_arquivo_lote(arq_tipo_errado)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError")

@pytest.mark.sem_warnings_inesperados
def test_executar_e_emitir_saida_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_exit import executar_e_emitir_saida_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    destino_json = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, destino_json)
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    esperado = f"ok=True codigo=0 {linha}"
    assert executar_e_emitir_saida_json_relatorio_cli_arquivo_lote(destino_json) == (0, esperado)
    destino_txt = tmp_path / "emissoes" / "sub" / "ok.txt"
    assert executar_e_emitir_saida_json_relatorio_cli_arquivo_lote(destino_json, destino_txt) == (0, esperado)
    assert destino_txt.read_text(encoding="utf-8") == esperado + "\n"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    assert executar_e_emitir_saida_json_relatorio_cli_arquivo_lote(json_truncado) == (
        1,
        f"ok=False codigo=1 relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False",
    )
    try:
        executar_e_emitir_saida_json_relatorio_cli_arquivo_lote(tmp_path / "nao_existe.json")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        executar_e_emitir_saida_json_relatorio_cli_arquivo_lote(arq_sem_chave)
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        executar_e_emitir_saida_json_relatorio_cli_arquivo_lote(arq_tipo_errado)
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError")

@pytest.mark.sem_warnings_inesperados
def test_main_saida_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_main import main_saida_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    destino_json = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, destino_json)
    assert main_saida_json_relatorio_cli_arquivo_lote([str(destino_json)]) == 0
    destino_txt = tmp_path / "emissoes" / "sub" / "ok.txt"
    assert main_saida_json_relatorio_cli_arquivo_lote([str(destino_json), "--destino", str(destino_txt)]) == 0
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    assert destino_txt.read_text(encoding="utf-8") == f"ok=True codigo=0 {linha}\n"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    assert main_saida_json_relatorio_cli_arquivo_lote([str(json_truncado)]) == 1
    try:
        main_saida_json_relatorio_cli_arquivo_lote([str(tmp_path / "nao_existe.json")])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        main_saida_json_relatorio_cli_arquivo_lote([str(arq_sem_chave)])
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        main_saida_json_relatorio_cli_arquivo_lote([str(arq_tipo_errado)])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError")

@pytest.mark.sem_warnings_inesperados
def test_executar_script_saida_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import os
    import subprocess
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_script import executar_script_saida_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    destino_json = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, destino_json)
    assert executar_script_saida_json_relatorio_cli_arquivo_lote([str(destino_json)]) == 0
    destino_txt = tmp_path / "emissoes" / "sub" / "ok.txt"
    env = os.environ.copy()
    env["PYTHONPATH"] = src_dir
    proc = subprocess.run(
        [sys.executable, "-m", "antivirus_monitor.batch_file_cli_report_json_script", str(destino_json), "--destino", str(destino_txt)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    linha = f"relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True"
    assert destino_txt.read_text(encoding="utf-8") == f"ok=True codigo=0 {linha}\n"
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    assert executar_script_saida_json_relatorio_cli_arquivo_lote([str(json_truncado)]) == 1
    try:
        executar_script_saida_json_relatorio_cli_arquivo_lote([str(tmp_path / "nao_existe.json")])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        executar_script_saida_json_relatorio_cli_arquivo_lote([str(arq_sem_chave)])
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        executar_script_saida_json_relatorio_cli_arquivo_lote([str(arq_tipo_errado)])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError")

@pytest.mark.sem_warnings_inesperados
def test_resumir_lote_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_batch import resumir_lote_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    assert resumir_lote_json_relatorio_cli_arquivo_lote([]) == []
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    json_ok = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, json_ok)
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    resumos = resumir_lote_json_relatorio_cli_arquivo_lote([json_ok, json_truncado])
    assert resumos == [
        f"ok=True codigo=0 relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True",
        f"ok=False codigo=1 relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False",
    ]
    try:
        resumir_lote_json_relatorio_cli_arquivo_lote([json_ok, tmp_path / "nao_existe.json"])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        resumir_lote_json_relatorio_cli_arquivo_lote([arq_sem_chave])
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        resumir_lote_json_relatorio_cli_arquivo_lote([arq_tipo_errado])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError")

@pytest.mark.sem_warnings_inesperados
def test_avaliar_lote_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_batch_exit import avaliar_lote_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    assert avaliar_lote_json_relatorio_cli_arquivo_lote([]) == (0, [])
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    json_ok = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, json_ok)
    codigo_ok, resumos_ok = avaliar_lote_json_relatorio_cli_arquivo_lote([json_ok])
    assert codigo_ok == 0
    assert resumos_ok == [
        f"ok=True codigo=0 relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True",
    ]
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    codigo_misto, resumos_misto = avaliar_lote_json_relatorio_cli_arquivo_lote([json_ok, json_truncado])
    assert codigo_misto == 1
    assert resumos_misto == [
        f"ok=True codigo=0 relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True",
        f"ok=False codigo=1 relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False",
    ]
    try:
        avaliar_lote_json_relatorio_cli_arquivo_lote([json_ok, tmp_path / "nao_existe.json"])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        avaliar_lote_json_relatorio_cli_arquivo_lote([arq_sem_chave])
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        avaliar_lote_json_relatorio_cli_arquivo_lote([arq_tipo_errado])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError")

@pytest.mark.sem_warnings_inesperados
def test_main_lote_json_relatorio_cli_arquivo_lote_e_erros(tmp_path, capsys):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_batch_main import main_lote_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    json_ok = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, json_ok)
    codigo_ok = main_lote_json_relatorio_cli_arquivo_lote([str(json_ok)])
    capturado_ok = capsys.readouterr()
    assert codigo_ok == 0
    assert capturado_ok.out == (
        f"ok=True codigo=0 relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True\n"
    )
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    destino_lote = tmp_path / "resumos" / "lote.txt"
    codigo_misto = main_lote_json_relatorio_cli_arquivo_lote([
        str(json_ok),
        str(json_truncado),
        "--destino",
        str(destino_lote),
    ])
    capturado_misto = capsys.readouterr()
    assert codigo_misto == 1
    assert capturado_misto.out == ""
    assert destino_lote.read_text(encoding="utf-8") == (
        f"ok=True codigo=0 relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True\n"
        f"ok=False codigo=1 relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False\n"
    )
    try:
        main_lote_json_relatorio_cli_arquivo_lote([])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("Esperava SystemExit")
    try:
        main_lote_json_relatorio_cli_arquivo_lote([str(tmp_path / "nao_existe.json")])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Esperava FileNotFoundError")
    arq_sem_chave = tmp_path / "sem_chave.json"
    arq_sem_chave.write_text("{\"ok\": true, \"codigo\": 0}", encoding="utf-8")
    try:
        main_lote_json_relatorio_cli_arquivo_lote([str(arq_sem_chave)])
    except KeyError:
        pass
    else:
        raise AssertionError("Esperava KeyError")
    arq_tipo_errado = tmp_path / "tipo_errado.json"
    arq_tipo_errado.write_text("{\"ok\": true, \"codigo\": true, \"linha\": \"x\"}", encoding="utf-8")
    try:
        main_lote_json_relatorio_cli_arquivo_lote([str(arq_tipo_errado)])
    except ValueError:
        pass
    else:
        raise AssertionError("Esperava ValueError")

@pytest.mark.sem_warnings_inesperados
def test_executar_script_lote_json_relatorio_cli_arquivo_lote_e_erros(tmp_path):
    import json
    import sys
    src_dir = str(ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from antivirus_monitor.batch_file_cli_report_json import serializar_saida_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_json_batch_script import executar_script_lote_json_relatorio_cli_arquivo_lote
    from antivirus_monitor.batch_file_cli_report_writer import escrever_quadro_cli_arquivo_lote
    payload_ok = json.dumps({
        "estado": {
            "alvo": "antivirus_monitor",
            "guarda_ativa": True,
            "caminho_auditoria": r"C:\Users\ozias\auditorias\antivirus_monitor",
        },
        "ocorrencias": [{"severidade": "info", "mensagem": "ok"}],
    })
    arq_ok = tmp_path / "ok.jsonl"
    arq_ok.write_text(payload_ok + "\n", encoding="utf-8")
    saida_ok = tmp_path / "relatorios" / "ok.txt"
    escrever_quadro_cli_arquivo_lote(saida_ok, [str(arq_ok)])
    json_ok = tmp_path / "diagnosticos" / "ok.json"
    serializar_saida_relatorio_cli_arquivo_lote(saida_ok, json_ok)
    proc_ok = executar_script_lote_json_relatorio_cli_arquivo_lote([str(json_ok)], cwd=ROOT)
    assert proc_ok.returncode == 0
    assert proc_ok.stdout == (
        f"ok=True codigo=0 relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True\n"
    )
    rel_truncado = tmp_path / "truncado.txt"
    rel_truncado.write_text("alvo=antivirus_monitor\nstatus=1\n", encoding="utf-8")
    json_truncado = tmp_path / "diagnosticos" / "truncado.json"
    serializar_saida_relatorio_cli_arquivo_lote(rel_truncado, json_truncado)
    destino_lote = tmp_path / "resumos" / "lote.txt"
    proc_misto = executar_script_lote_json_relatorio_cli_arquivo_lote([
        str(json_ok),
        str(json_truncado),
        "--destino",
        str(destino_lote),
    ], cwd=ROOT)
    assert proc_misto.returncode == 1
    assert proc_misto.stdout == ""
    assert destino_lote.read_text(encoding="utf-8") == (
        f"ok=True codigo=0 relatorio={saida_ok} linhas=4 cabecalho=True rodape=True valido=True\n"
        f"ok=False codigo=1 relatorio={rel_truncado} linhas=2 cabecalho=True rodape=False valido=False\n"
    )
    proc_vazio = executar_script_lote_json_relatorio_cli_arquivo_lote([], cwd=ROOT)
    assert proc_vazio.returncode == 2
    proc_ausente = executar_script_lote_json_relatorio_cli_arquivo_lote([str(tmp_path / "nao_existe.json")], cwd=ROOT)
    assert proc_ausente.returncode != 0
