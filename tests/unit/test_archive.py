import zipfile

import pytest

from bytereborn.security.archive import UnsafeArchiveError, safe_extract_zip


def test_safe_archive_extracts_files(tmp_path):
    archive_path = tmp_path / "safe.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("pkg/mod.pyc", b"data")
    files = safe_extract_zip(archive_path, tmp_path / "out")
    assert files[0].read_bytes() == b"data"


def test_path_traversal_rejected(tmp_path):
    archive_path = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("../escaped.pyc", b"bad")
    with pytest.raises(UnsafeArchiveError):
        safe_extract_zip(archive_path, tmp_path / "out")
    assert not (tmp_path / "escaped.pyc").exists()


def test_file_count_limit(tmp_path):
    archive_path = tmp_path / "many.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("a.pyc", b"a")
        archive.writestr("b.pyc", b"b")
    with pytest.raises(UnsafeArchiveError, match="file-count"):
        safe_extract_zip(archive_path, tmp_path / "out", max_files=1)


def test_symlink_and_expanded_size_limits(tmp_path):
    archive_path = tmp_path / "symlink.zip"
    info = zipfile.ZipInfo("link")
    info.create_system = 3
    info.external_attr = 0o120777 << 16
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(info, "target")
    with pytest.raises(UnsafeArchiveError, match="symbolic link"):
        safe_extract_zip(archive_path, tmp_path / "symlink-out")

    size_archive = tmp_path / "large.zip"
    with zipfile.ZipFile(size_archive, "w") as archive:
        archive.writestr("large.pyc", b"0123456789")
    with pytest.raises(UnsafeArchiveError, match="size limit"):
        safe_extract_zip(size_archive, tmp_path / "large-out", max_file_size=5)


def test_corrupt_archive_is_reported(tmp_path):
    archive_path = tmp_path / "broken.zip"
    archive_path.write_bytes(b"not a zip")
    with pytest.raises(UnsafeArchiveError, match="invalid"):
        safe_extract_zip(archive_path, tmp_path / "broken-out")
