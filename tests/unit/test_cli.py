import json

from typer.testing import CliRunner

from bytereborn.cli import app

runner = CliRunner()


def test_version_and_analyze_json(compiled_module):
    version = runner.invoke(app, ["--version"])
    assert version.exit_code == 0
    assert "0.1.0" in version.stdout

    result = runner.invoke(app, ["analyze", str(compiled_module), "--json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["format"] == "pyc"


def test_inspect_valid_and_corrupted_bytecode(compiled_module, tmp_path):
    valid = runner.invoke(app, ["inspect", str(compiled_module)])
    assert valid.exit_code == 0
    broken = tmp_path / "broken.pyc"
    broken.write_bytes(b"bad")
    invalid = runner.invoke(app, ["inspect", str(broken)])
    assert invalid.exit_code == 1


def test_recover_json_writes_reports_and_disassembly(compiled_module, tmp_path):
    output = tmp_path / "recovery"
    result = runner.invoke(
        app, ["recover", str(compiled_module), "--output", str(output), "--json"]
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["modules"][0]["status"] == "disassembly-only"
    assert (output / "report.json").is_file()
    assert (output / "report.html").is_file()
