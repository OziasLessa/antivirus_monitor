import pytest

@pytest.fixture(autouse=True)
def _isolar_warnings_e_gc():
    yield
