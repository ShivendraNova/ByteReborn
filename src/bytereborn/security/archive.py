from __future__ import annotations

import os
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

MAX_FILES = 2_000
MAX_TOTAL_UNCOMPRESSED = 512 * 1024 * 1024
MAX_SINGLE_FILE = 128 * 1024 * 1024


class UnsafeArchiveError(ValueError):
    pass


def _safe_member_path(root: Path, name: str) -> Path:
    member = PurePosixPath(name)
    if member.is_absolute() or any(part in {"..", ""} for part in member.parts):
        raise UnsafeArchiveError(f"unsafe archive member path: {name!r}")
    destination = root.joinpath(*member.parts)
    try:
        destination.resolve().relative_to(root.resolve())
    except ValueError as exc:
        raise UnsafeArchiveError(f"archive member escapes output directory: {name!r}") from exc
    return destination


def safe_extract_zip(
    archive_path: Path,
    destination: Path,
    *,
    max_files: int = MAX_FILES,
    max_total_size: int = MAX_TOTAL_UNCOMPRESSED,
    max_file_size: int = MAX_SINGLE_FILE,
    overwrite: bool = False,
) -> list[Path]:
    destination.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    total = 0
    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = archive.infolist()
            if len(members) > max_files:
                raise UnsafeArchiveError(f"archive exceeds file-count limit ({max_files})")
            for info in members:
                target = _safe_member_path(destination, info.filename)
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise UnsafeArchiveError(
                        f"symbolic link member is not allowed: {info.filename!r}"
                    )
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if info.file_size > max_file_size:
                    raise UnsafeArchiveError(
                        f"archive member exceeds size limit: {info.filename!r}"
                    )
                total += info.file_size
                if total > max_total_size:
                    raise UnsafeArchiveError(
                        f"archive exceeds total expanded size limit ({max_total_size})"
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(
                    mode="wb", dir=target.parent, prefix=".bytereborn-", delete=False
                ) as temporary:
                    temporary_path = Path(temporary.name)
                    try:
                        with archive.open(info) as source:
                            copied = 0
                            while chunk := source.read(1024 * 1024):
                                copied += len(chunk)
                                if copied > max_file_size or copied > info.file_size:
                                    raise UnsafeArchiveError(
                                        "archive member expanded beyond declared size: "
                                        f"{info.filename!r}"
                                    )
                                temporary.write(chunk)
                        if copied != info.file_size:
                            raise UnsafeArchiveError(f"truncated archive member: {info.filename!r}")
                    except Exception:
                        temporary_path.unlink(missing_ok=True)
                        raise
                try:
                    if overwrite:
                        os.replace(temporary_path, target)
                    else:
                        os.link(temporary_path, target)
                        temporary_path.unlink()
                except FileExistsError:
                    temporary_path.unlink(missing_ok=True)
                    raise
                except OSError:
                    temporary_path.unlink(missing_ok=True)
                    raise
                written.append(target)
    except (zipfile.BadZipFile, RuntimeError) as exc:
        raise UnsafeArchiveError(f"invalid or encrypted ZIP archive: {exc}") from exc
    return written
