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
