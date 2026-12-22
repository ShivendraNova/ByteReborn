import py_compile
from pathlib import Path

import pytest


@pytest.fixture
def compiled_module(tmp_path: Path) -> Path:
    source = Path(__file__).parent / "fixtures" / "sample.py"
    target = tmp_path / "sample.pyc"
    py_compile.compile(str(source), cfile=str(target), doraise=True)
    return target
