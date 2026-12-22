import json
import shutil

from bytereborn.recovery.pipeline import recover
from bytereborn.reports.writers import write_html, write_json


def test_recovery_report_and_outputs(compiled_module, tmp_path):
    report = recover(compiled_module, tmp_path / "out")
    assert report.sha256
    assert report.input_size > 0
    assert report.detection.python_version
    assert len(report.modules) == 1
    assert report.modules[0].status.value == "disassembly-only"
    assert report.modules[0].disassembly_path
    json_path = tmp_path / "report.json"
    html_path = tmp_path / "report.html"
    write_json(report, json_path)
    write_html(report, html_path)
    assert json.loads(json_path.read_text())["modules"]
    assert "ByteReborn recovery report" in html_path.read_text()


def test_corrupt_pyc_is_reported(compiled_module, tmp_path):
    corrupt = tmp_path / "broken.pyc"
    corrupt.write_bytes(b"not bytecode")
    report = recover(corrupt, tmp_path / "out")
    assert report.modules[0].status.value == "failed"


def test_recursive_directory_and_safe_output_exclusion(compiled_module, tmp_path):
    root = tmp_path / "modules"
    nested = root / "pkg"
    nested.mkdir(parents=True)
    shutil.copyfile(compiled_module, nested / "sample.pyc")
    output = root / "recovered"

    non_recursive = recover(root, output)
    assert non_recursive.modules == []
    recursive = recover(root, output, recursive=True, overwrite=True)
    assert len(recursive.modules) == 1
    assert recursive.input_size > 0
    assert len(recursive.sha256) == 64


def test_zip_bytecode_extraction(compiled_module, tmp_path):
    import zipfile

    package = tmp_path / "package.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.write(compiled_module, "pkg/sample.pyc")
    report = recover(package, tmp_path / "out")
    assert report.extracted_count == 1
    assert len(report.modules) == 1
