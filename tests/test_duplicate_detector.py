import os

from filesentry.duplicate_detector import find_duplicates
from filesentry.scanner import scan_directory

def test_finds_identical_files(tmp_path):
    (tmp_path / "first.txt").write_text("same content")
    (tmp_path / "second.txt").write_text("same content")
    (tmp_path / "different.txt").write_text("different")

    result = find_duplicates(scan_directory(tmp_path))

    assert len(result.groups) == 1
    assert set(result.groups[0]) == {
        str(tmp_path / "first.txt"),
        str(tmp_path / "second.txt")
    }

def test_different_sizes_are_not_duplicates(tmp_path):
    (tmp_path / "first.txt").write_text("hello")
    (tmp_path / "second.txt").write_text("hello world")

    result = find_duplicates(scan_directory(tmp_path))

    assert result.groups == ()
    assert result.errors == ()

def test_empty_directory_has_no_duplicates(tmp_path):
    result = find_duplicates(scan_directory(tmp_path))

    assert result.groups == ()
    assert result.errors == ()

def test_same_size_different_content(tmp_path):
    (tmp_path / "first.txt").write_text("abc")
    (tmp_path / "second.txt").write_text("xyz")

    result = find_duplicates(scan_directory(tmp_path))

    assert result.groups == ()
    assert result.errors == ()

def test_skips_files_that_cannot_be_hashed(tmp_path, monkeypatch):
    (tmp_path / "first.txt").write_text("same content")
    (tmp_path / "second.txt").write_text("same content")
    scan_result = scan_directory(tmp_path)

    def failing_hash(file):
        if file.name.endswith("first.txt"):
            raise PermissionError("Access denied")
        return "same-hash"

    monkeypatch.setattr(
        "filesentry.duplicate_detector.calculate_hash_stream",
        failing_hash
    )

    result = find_duplicates(scan_result)

    assert result.groups == ()
    assert len(result.errors) == 1
    assert result.errors[0].path.endswith("first.txt")

def test_reports_file_changed_during_hashing(tmp_path, monkeypatch):
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_text("same content")
    second.write_text("same content")

    scan_result = scan_directory(tmp_path)

    def changing_hash(file):
        if file.name.endswith("first.txt"):
            first.write_text("modified content")
        return "same-hash"

    monkeypatch.setattr(
        "filesentry.duplicate_detector.calculate_hash_stream",
        changing_hash
    )

    result = find_duplicates(scan_result)

    assert result.groups == ()
    assert len(result.errors) == 1
    assert result.errors[0].path.endswith("first.txt")

def test_detects_file_replaced_after_scan(tmp_path):
    first = tmp_path / "first.text"
    second = tmp_path / "second.txt"
    replacement = tmp_path / "replcement.txt"

    first.write_text("same content")
    second.write_text("same content")

    scan_result = scan_directory(tmp_path)

    replacement.write_text("same content")
    original_time = first.stat().st_mtime_ns
    os.utime(replacement, ns=(original_time, original_time))

    original = tmp_path / "original.txt"
    os.replace(first, original)
    os.replace(replacement, first)

    result = find_duplicates(scan_result)

    assert result.groups == ()
    assert len(result.errors) == 1
    assert result.errors[0].path == str(first)
    assert "replaced since directory scan" in result.errors[0].message