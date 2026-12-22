from pathlib import Path

from bytereborn.security.archive import safe_extract_zip


def extract_zip(path: Path, destination: Path, *, overwrite: bool = False) -> list[Path]:
    return safe_extract_zip(path, destination, overwrite=overwrite)
