from __future__ import annotations

import ast
import hashlib
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from bytereborn.core.models import (
    InputFormat,
    ModuleResult,
    ModuleStatus,
    RecoveryReport,
)
from bytereborn.detectors.bytecode import inspect_bytecode_file
from bytereborn.detectors.formats import detect
from bytereborn.engines.adapters import (
    choose_engines,
    engine_supports_version,
    inspect_pyc_in_subprocess,
    run_decompiler,
)
from bytereborn.extractors.zipfiles import extract_zip

LOG = logging.getLogger("bytereborn")
MAX_INPUT_SIZE = 512 * 1024 * 1024


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _bytecode_candidates(root: Path, recursive: bool, exclude: Path) -> list[Path]:
    pattern = "**/*" if recursive else "*"
    candidates = [
        path
        for path in root.glob(pattern)
        if path.is_file() and not path.is_symlink() and not path.is_relative_to(exclude)
    ]
    return sorted(path for path in candidates if path.suffix.lower() in {".pyc", ".pyo"})


def _directory_metadata(root: Path, exclude: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total_size = 0
    file_count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink() or path.is_relative_to(exclude):
            continue
        file_count += 1
        if file_count > 2_000:
            raise ValueError("directory exceeds file-count limit (2000)")
        size = path.stat().st_size
        total_size += size
        if size > 128 * 1024 * 1024 or total_size > MAX_INPUT_SIZE:
            raise ValueError("directory exceeds input size limits")
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest(), total_size


def _recover_module(
    path: Path,
    relative: str,
    output: Path,
    requested_engine: str | None,
    timeout: int,
) -> ModuleResult:
    result = ModuleResult(relative, ModuleStatus.UNSUPPORTED)
    try:
        info = inspect_bytecode_file(path)
    except OSError as exc:
        result.status = ModuleStatus.FAILED
        result.errors.append(str(exc))
        return result
    if not info.valid_header:
        result.status = ModuleStatus.FAILED
        result.errors.append(info.reason or "invalid bytecode header")
        return result
    result.python_version = info.version
    result.magic = info.magic.hex() if info.magic else None
    engines = choose_engines(info.version, requested_engine)
    partial_source: str | None = None
    partial_engine: str | None = None
    for engine in engines:
        support_verified = engine_supports_version(engine, info.version)
        if not support_verified and engine != "pycdc":
            result.warnings.append(f"{engine} does not declare support for Python {info.version}")
            continue
        attempt = run_decompiler(path, engine, timeout)
        result.engine = engine
        if attempt.diagnostics:
            LOG.debug("%s diagnostics: %s", engine, attempt.diagnostics)
            result.diagnostics.append(attempt.diagnostics[:200_000])
        if attempt.error:
            result.errors.append(f"{engine}: {attempt.error}")
        if attempt.source:
            try:
                ast.parse(attempt.source)
            except SyntaxError as exc:
                result.warnings.append(f"{engine} output failed syntax validation: {exc}")
                result.syntax_valid = False
                partial_source = attempt.source
                partial_engine = engine
                continue
            if support_verified and not attempt.error:
                result.engine = engine
                result.status = ModuleStatus.RECOVERED
                result.syntax_valid = True
                partial_source = attempt.source
                partial_engine = engine
                break
            partial_source = attempt.source
            partial_engine = engine
            result.syntax_valid = True
            if not support_verified:
                result.warnings.append(
                    "pycdc output is syntax-valid, but bytecode compatibility is unverified."
                )
            elif attempt.error:
                result.warnings.append(
                    f"{engine} output is syntax-valid but the engine reported an error."
                )
    if partial_source is not None:
        result.engine = partial_engine
        if result.status != ModuleStatus.RECOVERED:
            result.status = ModuleStatus.PARTIAL
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(partial_source, encoding="utf-8")
        result.output_path = str(output)
        return result
    if not engines:
        result.errors.append(
            "No compatible source decompiler is available for this bytecode version."
        )
    try:
        listing = inspect_pyc_in_subprocess(path, timeout=min(timeout, 30))
    except (ValueError, OSError, TimeoutError) as exc:
        result.errors.append(f"Disassembly unavailable: {exc}")
        result.status = ModuleStatus.UNSUPPORTED if not engines else ModuleStatus.FAILED
        return result
    listing_path = output.with_suffix(output.suffix + ".dis.txt")
    listing_path.parent.mkdir(parents=True, exist_ok=True)
    listing_path.write_text(listing, encoding="utf-8")
    result.disassembly_path = str(listing_path)
    result.status = ModuleStatus.DISASSEMBLY
    result.warnings.append("Disassembly is not reconstructed Python source.")
    return result


def recover(
    input_path: Path,
    output_dir: Path,
    *,
    recursive: bool = False,
    engine: str | None = None,
    timeout: int = 60,
    keep_bytecode: bool = True,
    workers: int = 1,
    overwrite: bool = False,
) -> RecoveryReport:
    started = time.monotonic()
    started_at = datetime.now(timezone.utc).isoformat()
    input_path = input_path.expanduser().resolve()
    output_dir = output_dir.expanduser().resolve()
    if not input_path.exists():
        raise FileNotFoundError(input_path)
    if input_path.is_dir() and input_path == output_dir:
        raise ValueError("output directory must not be the input directory")
    if input_path.is_file() and input_path.stat().st_size > MAX_INPUT_SIZE:
        raise ValueError(f"input exceeds {MAX_INPUT_SIZE} byte limit")
    detection = detect(input_path)
    if input_path.is_dir():
        digest, input_size = _directory_metadata(input_path, output_dir)
    else:
        digest = _sha256(input_path)
        input_size = input_path.stat().st_size
    report = RecoveryReport(
        str(input_path),
        digest,
        input_size,
        started_at,
        0.0,
        detection,
        output_directory=str(output_dir),
    )
    working = output_dir / "extracted"
    candidates: list[tuple[Path, str]] = []
    if detection.format in {InputFormat.PYC, InputFormat.PYO}:
        candidates.append((input_path, input_path.name))
    elif detection.format == InputFormat.DIRECTORY:
        candidates.extend(
            (path, str(path.relative_to(input_path)))
            for path in _bytecode_candidates(input_path, recursive, output_dir)
        )
    elif detection.format in {InputFormat.ZIP, InputFormat.WHEEL, InputFormat.PYZ}:
        try:
            extracted = extract_zip(input_path, working, overwrite=overwrite)
            report.extracted_count = sum(
                path.suffix.lower() in {".pyc", ".pyo"} for path in extracted
            )
            candidates.extend(
                (path, str(path.relative_to(working)))
                for path in extracted
                if path.suffix.lower() in {".pyc", ".pyo"}
            )
            if not candidates:
                report.warnings.append("Archive contains no .pyc or .pyo modules.")
        except (OSError, ValueError) as exc:
            report.errors.append(f"Archive extraction failed: {exc}")
    elif detection.format == InputFormat.PYINSTALLER:
        report.warnings.append(
            "PyInstaller CArchive detected, but extraction is not implemented in this release."
        )
    elif detection.format in {InputFormat.PE, InputFormat.ELF, InputFormat.MACHO}:
        report.warnings.append(
            "Native executable detected. Exact Python source recovery is generally "
            "unavailable for native-compiled applications."
        )
    elif detection.format == InputFormat.RAW_MARSHAL:
        report.warnings.append(
            "Raw marshal objects need a trusted Python version/header; decoding was not attempted."
        )
    else:
        report.warnings.append("Input format is not supported for source recovery.")

    def process(candidate: tuple[Path, str]) -> ModuleResult:
        source, relative = candidate
        destination = output_dir / "source" / Path(relative).with_suffix(".py")
        return _recover_module(source, relative, destination, engine, timeout)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        report.modules.extend(executor.map(process, candidates))
    for source, _ in candidates:
        if not keep_bytecode and source.is_relative_to(working):
            source.unlink(missing_ok=True)
    report.duration_seconds = time.monotonic() - started
    return report
