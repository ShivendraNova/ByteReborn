from __future__ import annotations

import importlib.util
import struct
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class BytecodeInfo:
    valid_header: bool
    magic: bytes | None
    version: str | None
    header_size: int | None
    flags: int | None
    reason: str | None = None


def _known_magic_versions() -> dict[bytes, str]:
    versions = {importlib.util.MAGIC_NUMBER[:2]: ".".join(map(str, sys.version_info[:2]))}
    try:
        from xdis.magics import magics
    except ImportError:
        return versions
    for version, value in magics.items():
        try:
            magic = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
        except (TypeError, ValueError):
            continue
        if len(magic) >= 2:
            versions.setdefault(magic[:2], str(version))
    return versions


def inspect_bytecode(data: bytes) -> BytecodeInfo:
    if len(data) < 4:
        return BytecodeInfo(False, None, None, None, None, "file is shorter than a magic number")
    magic = data[:2]
    known = _known_magic_versions()
    version = known.get(magic)
    if data[2:4] != b"\r\n":
        return BytecodeInfo(False, magic, version, None, None, "expected CRLF after magic number")
    if version is None:
        return BytecodeInfo(False, magic, None, None, None, "unknown Python bytecode magic")
    try:
        major, minor = (int(part) for part in version.split(".")[:2])
    except (ValueError, TypeError):
        major, minor = sys.version_info[:2]
    header_size = 16 if (major, minor) >= (3, 7) else 12 if (major, minor) >= (3, 3) else 8
    if len(data) < header_size:
        return BytecodeInfo(False, magic, version, header_size, None, "incomplete bytecode header")
    flags = struct.unpack_from("<I", data, 4)[0] if header_size == 16 else None
    return BytecodeInfo(True, magic, version, header_size, flags)


def inspect_bytecode_file(path: Path) -> BytecodeInfo:
    with path.open("rb") as stream:
        return inspect_bytecode(stream.read(64))
