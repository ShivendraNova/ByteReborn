from __future__ import annotations

import struct
import zipfile
from pathlib import Path

from bytereborn.core.models import Detection, InputFormat
from bytereborn.detectors.bytecode import inspect_bytecode

MAX_PROBE_BYTES = 2 * 1024 * 1024
PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"


def _architecture(data: bytes) -> str | None:
    if data.startswith(b"MZ") and len(data) >= 64:
        offset = struct.unpack_from("<I", data, 0x3C)[0]
        if offset + 6 <= len(data) and data[offset : offset + 4] == b"PE\0\0":
            machine = struct.unpack_from("<H", data, offset + 4)[0]
            return {0x14C: "x86", 0x8664: "x86_64", 0x1C0: "ARM", 0xAA64: "ARM64"}.get(
                machine, f"PE machine 0x{machine:04x}"
            )
    if data.startswith(b"\x7fELF") and len(data) > 5:
        return {1: "32-bit", 2: "64-bit"}.get(data[4], "unknown ELF class")
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe"):
        return "Mach-O 32-bit"
    if data[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "Mach-O 64-bit"
    if data.startswith((b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")):
        return "Mach-O universal"
    return None


def detect(path: Path) -> Detection:
    path = path.expanduser()
    if not path.exists():
        raise FileNotFoundError(path)
    if path.is_dir():
        for child in path.iterdir():
            if not child.is_file() or child.is_symlink() or child.stat().st_size < 8:
                continue
            with child.open("rb") as stream:
                head = stream.read(64)
                stream.seek(max(0, child.stat().st_size - 4096))
                tail = stream.read(4096)
            if PYINSTALLER_COOKIE in head or PYINSTALLER_COOKIE in tail:
                return Detection(
                    str(path),
                    InputFormat.DIRECTORY,
                    0.98,
                    [f"PyInstaller CArchive cookie in {child.name}"],
                    packaging="PyInstaller one-directory distribution",
                )
        return Detection(
            str(path), InputFormat.DIRECTORY, 1.0, ["filesystem directory"], packaging=None
        )
    if not path.is_file():
        raise ValueError(f"input is not a regular file: {path}")
    size = path.stat().st_size
    with path.open("rb") as stream:
        data = stream.read(MAX_PROBE_BYTES)
        if size > MAX_PROBE_BYTES:
            stream.seek(max(0, size - 4096))
            tail = stream.read(4096)
        else:
            tail = data
    suffix = path.suffix.lower()
    evidence: list[str] = [f"file size: {size} bytes"]
    bytecode = inspect_bytecode(data)
    if bytecode.valid_header:
        return Detection(
            str(path),
            InputFormat.PYO if suffix == ".pyo" else InputFormat.PYC,
            1.0,
            ["recognized Python bytecode magic and header"],
            bytecode.version,
            magic=bytecode.magic.hex() if bytecode.magic else None,
        )
    if data.startswith(b"PYZ\x00"):
        return Detection(
            str(path),
            InputFormat.PYINSTALLER,
            0.99,
            ["PyInstaller PYZ container magic"],
            packaging="PyInstaller PYZ",
        )
    has_cookie = (
        data.startswith(PYINSTALLER_COOKIE)
        or PYINSTALLER_COOKIE in data
        or PYINSTALLER_COOKIE in tail
    )
    if has_cookie:
        return Detection(
            str(path),
            InputFormat.PYINSTALLER,
            0.98,
            ["PyInstaller CArchive cookie signature"],
            packaging="PyInstaller",
            architecture=_architecture(data),
        )
    if data.startswith(b"PK\x03\x04") or zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
        except (OSError, zipfile.BadZipFile):
            names = []
        is_wheel = suffix == ".whl" or any(name.endswith(".dist-info/WHEEL") for name in names)
        is_pyz = suffix == ".pyz" or "__main__.py" in names
        kind = InputFormat.WHEEL if is_wheel else InputFormat.PYZ if is_pyz else InputFormat.ZIP
        evidence.append("ZIP local-file signature and central directory")
        if names:
            evidence.append(f"archive contains {len(names)} entries")
        return Detection(str(path), kind, 0.99, evidence, packaging="ZIP archive")
    if data.startswith(b"MZ"):
        evidence.append("DOS/PE executable signature")
        architecture = _architecture(data)
        lower = data.lower()
        if b"nuitka" in lower:
            packaging = "Nuitka"
        elif b"py2exe" in lower or b"python" in lower and b"library.zip" in lower:
            packaging = "py2exe (heuristic)"
        elif b"cython" in lower:
            packaging = "Cython/native extension (heuristic)"
        else:
            packaging = "unknown PE executable"
        return Detection(
            str(path),
            InputFormat.PE,
            0.88,
            evidence,
            packaging=packaging,
            architecture=architecture,
        )
    if data.startswith(b"\x7fELF"):
        evidence.append("ELF executable signature")
        packaging = "Nuitka (heuristic)" if b"nuitka" in data.lower() else "native ELF executable"
        return Detection(
            str(path),
            InputFormat.ELF,
            0.9,
            evidence,
            packaging=packaging,
            architecture=_architecture(data),
        )
    if _architecture(data) and _architecture(data).startswith("Mach-O"):
        return Detection(
            str(path),
            InputFormat.MACHO,
            0.9,
            ["Mach-O executable signature"],
            packaging="native Mach-O executable",
            architecture=_architecture(data),
        )
    if suffix in {".pyc", ".pyo"}:
        evidence = ["bytecode file extension"]
        if bytecode.magic:
            evidence.append(f"bytecode-like header: {bytecode.reason}")
        return Detection(
            str(path),
            InputFormat.PYC if suffix == ".pyc" else InputFormat.PYO,
            0.2,
            evidence,
            python_version=bytecode.version,
            magic=bytecode.magic.hex() if bytecode.magic else None,
            warnings=["File may be corrupted or use an unknown Python bytecode version."],
        )
    if bytecode.magic and bytecode.version is not None:
        evidence.append(f"bytecode-like header: {bytecode.reason}")
        return Detection(
            str(path),
            InputFormat.UNKNOWN,
            0.35,
            evidence,
            python_version=bytecode.version,
            magic=bytecode.magic.hex(),
            warnings=["Header is incomplete or invalid; version identification is tentative."],
        )
    if b"\xe3\x00\x00\x00" in data[:16]:
        return Detection(
            str(path),
            InputFormat.RAW_MARSHAL,
            0.2,
            ["marshal-like type code heuristic only"],
            warnings=["Raw marshal objects are not decoded without a trusted version/header."],
        )
    return Detection(
        str(path),
        InputFormat.UNKNOWN,
        0.15,
        evidence,
        architecture=_architecture(data),
        warnings=["No supported binary signature was recognized."],
    )
