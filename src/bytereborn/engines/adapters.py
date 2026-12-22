from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from bytereborn.detectors.bytecode import inspect_bytecode

COMPATIBILITY = {
    "uncompyle6": "Python 2.7 and 3.0-3.8 bytecode (engine release dependent)",
    "decompyle3": "Python 3.7-3.8 bytecode (engine release dependent)",
    "pycdc": "Python 2.x/3.x bytecode varies by build; external executable",
    "xdis": "Cross-version bytecode inspection/disassembly; not a source decompiler",
    "stdlib-dis": "Current interpreter bytecode only; disassembly, not source recovery",
}


@dataclass(slots=True)
class EngineResult:
    name: str
    source: str | None
    diagnostics: str
    error: str | None = None


def engine_availability() -> dict[str, bool]:
    return {
        "uncompyle6": importlib.util.find_spec("uncompyle6") is not None,
        "decompyle3": importlib.util.find_spec("decompyle3") is not None,
        "pycdc": shutil.which("pycdc") is not None,
        "xdis": importlib.util.find_spec("xdis") is not None,
        "stdlib-dis": True,
    }


def _console_script(name: str) -> str | None:
    executable = shutil.which(name)
    if executable:
        return executable
    script_dir = Path(sys.executable).parent
    for candidate in (name, f"{name}.exe", f"{name}.cmd"):
        path = script_dir / candidate
        if path.is_file():
            return str(path)
    return None


def choose_engines(version: str | None, requested: str | None = None) -> list[str]:
    available = engine_availability()
    if requested == "pycdc":
        return ["pycdc"] if available["pycdc"] else []
    if requested:
        candidates = [requested]
    elif version:
        candidates = ["uncompyle6", "decompyle3"]
    else:
        candidates = []
    return [
        name
        for name in candidates
        if name in available and available[name] and engine_supports_version(name, version)
    ]


def _limits() -> dict[str, object]:
    if os.name == "nt":
        return {}

    def restrict() -> None:
        try:
            import resource

            resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
            resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))
        except (ImportError, OSError, ValueError):
            return

    return {"preexec_fn": restrict}


def _run_capped(
    command: list[str], timeout: int, *, cwd: str | None = None, limit: int = 16_000_000
) -> subprocess.CompletedProcess[bytes]:
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        shell=False,
        **_limits(),
    )
    outputs = [bytearray(), bytearray()]
    exceeded = threading.Event()

    def drain(stream: BinaryIO, buffer: bytearray) -> None:
        while chunk := stream.read(64 * 1024):
            remaining = limit - len(buffer)
            if remaining > 0:
                buffer.extend(chunk[:remaining])
            if len(chunk) > remaining:
                exceeded.set()
                try:
                    process.kill()
                except OSError:
                    pass

    assert process.stdout is not None and process.stderr is not None
    readers = [
        threading.Thread(target=drain, args=(process.stdout, outputs[0]), daemon=True),
        threading.Thread(target=drain, args=(process.stderr, outputs[1]), daemon=True),
    ]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        process.wait(timeout=max(1, timeout))
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        process.wait()
    for reader in readers:
        reader.join()
    if timed_out:
        raise TimeoutError(f"subprocess timed out after {timeout} seconds")
    if exceeded.is_set():
        raise ValueError(f"subprocess output exceeded {limit} bytes per stream")
    return subprocess.CompletedProcess(
        command, process.returncode, *[bytes(item) for item in outputs]
    )


def run_decompiler(path: Path, engine: str, timeout: int = 60) -> EngineResult:
    if engine not in {"uncompyle6", "decompyle3", "pycdc"}:
        return EngineResult(engine, None, "", "engine does not support source decompilation")
    available = engine_availability()
    if not available.get(engine):
        return EngineResult(engine, None, "", f"{engine} is not installed")
    with tempfile.TemporaryDirectory(prefix="bytereborn-") as tmp:
        output = Path(tmp) / "source"
        output.mkdir()
        if engine == "pycdc":
            executable = shutil.which("pycdc")
            command = [executable or "pycdc", str(path)]
        else:
            executable = _console_script(engine)
            if executable is None:
                return EngineResult(
                    engine, None, "", f"{engine} command-line entry point is missing"
                )
            command = [executable, "-o", str(output), str(path)]
        try:
            completed = _run_capped(command, timeout, cwd=tmp)
        except (OSError, TimeoutError, ValueError) as exc:
            return EngineResult(engine, None, str(exc), f"{engine} failed: {exc}")
        stdout = completed.stdout.decode("utf-8", errors="replace")
        stderr = completed.stderr.decode("utf-8", errors="replace")
        diagnostics = (stdout + "\n" + stderr)[:200_000]
        generated = output / Path(path).with_suffix(".py").name
        if generated.is_file():
            if generated.stat().st_size > 64 * 1024 * 1024:
                return EngineResult(
                    engine, None, diagnostics, "recovered source exceeds 64 MiB limit"
                )
            source = generated.read_text(encoding="utf-8", errors="replace")
        else:
            source = stdout if engine == "pycdc" else None
        if completed.returncode != 0:
            return EngineResult(
                engine, source or None, diagnostics, f"exit status {completed.returncode}"
            )
        return EngineResult(
            engine, source or None, diagnostics, None if source else "engine produced no source"
        )


def engine_supports_version(engine: str, version: str | None) -> bool:
    if version is None:
        return False
    try:
        major, minor = (int(item) for item in version.split(".")[:2])
    except (ValueError, TypeError):
        return False
    if engine == "decompyle3":
        return major == 3 and 7 <= minor <= 8
    if engine == "uncompyle6":
        return (major == 2 and minor == 7) or (major == 3 and 0 <= minor <= 8)
    if engine == "pycdc":
        return False
    return False


def inspect_pyc_in_subprocess(path: Path, timeout: int = 30) -> str:
    info = inspect_bytecode(path.read_bytes()[:64])
    if not info.valid_header:
        raise ValueError(info.reason or "invalid bytecode header")
    if info.version != ".".join(map(str, sys.version_info[:2])):
        current_version = f"{sys.version_info.major}.{sys.version_info.minor}"
        raise ValueError(
            f"stdlib disassembly requires current Python {current_version}; input is {info.version}"
        )
    script = (
        "import dis,marshal,pathlib,sys; p=pathlib.Path(sys.argv[1]); "
        "b=p.read_bytes(); c=marshal.loads(b[16:]); dis.dis(c)"
    )
    command = [sys.executable, "-I", "-c", script, str(path)]
    result = _run_capped(command, timeout, limit=2_000_000)
    if result.returncode:
        diagnostic = result.stderr.decode("utf-8", errors="replace")
        raise ValueError((diagnostic or "bytecode disassembly failed")[:4000])
    return result.stdout.decode("utf-8", errors="replace")
