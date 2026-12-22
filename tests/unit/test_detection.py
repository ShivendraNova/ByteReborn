import zipfile

from bytereborn.core.models import InputFormat
from bytereborn.detectors.formats import detect


def test_pyc_detected(compiled_module):
    assert detect(compiled_module).format == InputFormat.PYC


def test_corrupt_pyc_keeps_tentative_evidence(tmp_path):
    path = tmp_path / "corrupt.pyc"
    path.write_bytes(b"bad")
    result = detect(path)
    assert result.format == InputFormat.PYC
    assert result.python_version is None
    assert result.warnings


def test_python_source_is_not_misclassified_as_bytecode(tmp_path):
    source = tmp_path / "source.py"
    source.write_text("def example():\n    return 42\n", encoding="utf-8")
    result = detect(source)
    assert result.format == InputFormat.UNKNOWN
    assert result.confidence < 0.3
    assert result.magic is None


def test_zip_signature_detected(tmp_path):
    path = tmp_path / "package.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("demo.py", "value = 1")
    assert detect(path).format == InputFormat.WHEEL


def test_pyinstaller_cookie_signature(tmp_path):
    path = tmp_path / "program.exe"
    path.write_bytes(b"MZ" + b"\x00" * 32 + b"MEI\x0c\x0b\x0a\x0b\x0e")
    assert detect(path).format == InputFormat.PYINSTALLER


def test_pyinstaller_pyz_and_one_directory_detection(tmp_path):
    pyz = tmp_path / "archive.pyz"
    pyz.write_bytes(b"PYZ\x00" + b"\x00" * 24)
    assert detect(pyz).packaging == "PyInstaller PYZ"

    distribution = tmp_path / "distribution"
    distribution.mkdir()
    (distribution / "app.exe").write_bytes(b"MZ" + b"\x00" * 32 + b"MEI\x0c\x0b\x0a\x0b\x0e")
    result = detect(distribution)
    assert result.format == InputFormat.DIRECTORY
    assert result.packaging == "PyInstaller one-directory distribution"
