from filesentry.scanner import scan_directory
import pytest

def test_scans_files_recursively(tmp_path):
    (tmp_path / "first.txt").write_text("Hello")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "second.txt").write_text("World")

    result = scan_directory(tmp_path)

    assert result.total_files == 2
    assert result.directories_scanned == 2
    assert result.total_size == 10

def test_empty_directory(tmp_path):
    result = scan_directory(tmp_path)

    assert result.total_files == 0
    assert result.total_size == 0
    assert result.errors == ()

def test_file_metadata(tmp_path):
    file = tmp_path / "sample.txt"
    file.write_text("FileSentry")

    result = scan_directory(tmp_path)
    record = result.files[0]

    assert record.size == 10
    assert record.path == str(file)
    assert record.modified_ns > 0

def test_missing_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        scan_directory(tmp_path / "missing")

def test_path_is_file(tmp_path):
    file = tmp_path / "sample.txt"
    file.write_text("test")

    with pytest.raises(NotADirectoryError):
        scan_directory(file)

def test_symbolic_link_root_is_rejected(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"

    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are unavailable")

    with pytest.raises(ValueError):
        scan_directory(link)

def test_creation_time_is_not_misreported(tmp_path):
    file = tmp_path / "sample.txt"
    file.write_text("FileSentry")

    result = scan_directory(tmp_path)
    record = result.files[0]
    metadata = file.lstat()

    assert record.created_ns == getattr(
        metadata, "st_birthtime_ns", None
    )