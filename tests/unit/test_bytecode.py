import importlib.util

from bytereborn.detectors import bytecode
from bytereborn.detectors.bytecode import inspect_bytecode


def test_current_interpreter_header_detected(compiled_module):
    info = inspect_bytecode(compiled_module.read_bytes())
    assert info.valid_header
    assert info.version == ".".join(map(str, __import__("sys").version_info[:2]))


def test_invalid_and_incomplete_headers():
    assert not inspect_bytecode(b"").valid_header
    assert not inspect_bytecode(b"bad!").valid_header
    short = importlib.util.MAGIC_NUMBER + b"\x00" * 3
    assert not inspect_bytecode(short).valid_header


def test_legacy_python_27_header_is_eight_bytes(monkeypatch):
    monkeypatch.setattr(bytecode, "_known_magic_versions", lambda: {b"\x11\x22": "2.7"})
    info = inspect_bytecode(b"\x11\x22\r\n" + b"\x00" * 4)
    assert info.valid_header
    assert info.header_size == 8
