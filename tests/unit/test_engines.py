import sys

import pytest

from bytereborn.engines import adapters
from bytereborn.engines.adapters import (
    _run_capped,
    choose_engines,
    engine_supports_version,
)


def test_unsupported_version_not_claimed():
    assert not engine_supports_version("decompyle3", "3.12")
    assert not engine_supports_version("uncompyle6", "3.12")
    assert choose_engines("not-a-version", "uncompyle6") == []


def test_missing_engine_is_not_selected(monkeypatch):
    monkeypatch.setattr(
        adapters,
        "engine_availability",
        lambda: {
            "uncompyle6": False,
            "decompyle3": False,
            "pycdc": False,
            "xdis": False,
            "stdlib-dis": True,
        },
    )
    assert choose_engines("3.8") == []


def test_subprocess_timeout_and_output_limit():
    with pytest.raises(TimeoutError):
        _run_capped([sys.executable, "-c", "import time; time.sleep(2)"], 1)
    with pytest.raises(ValueError, match="output exceeded"):
        _run_capped([sys.executable, "-c", "print('x' * 1000)"], 5, limit=32)
