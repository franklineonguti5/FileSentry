import hashlib
import pytest
from filesentry.hasher import calculate_hash, calculate_file_fingerprints

def test_sha256_hash(tmp_path):
    file = tmp_path / "sample.txt"
    file.write_bytes(b"FileSentry")
    assert calculate_hash(file) == hashlib.sha256(b"FileSentry").hexdigest()

def test_sha512_hash(tmp_path):
    file = tmp_path / "sample.txt"
    file.write_bytes(b"FileSentry")
    assert calculate_hash(file, "sha512") == hashlib.sha512(b"FileSentry").hexdigest()

def test_multiple_fingerprints(tmp_path):
    file = tmp_path / "sample.txt"
    file.write_bytes(b"FileSentry")
    result = calculate_file_fingerprints(file)
    assert result["sha256"] ==hashlib.sha256(b"FileSentry").hexdigest()
    assert result["sha512"] == hashlib.sha512(b"FileSentry").hexdigest()

def test_empty_files(tmp_path):
    file = tmp_path / "empty.txt"
    file.write_bytes(b"")
    assert calculate_hash(file) == hashlib.sha256(b"").hexdigest()

def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        calculate_hash(tmp_path / "missing.txt")

def test_invalid_algorithm(tmp_path):
    file = tmp_path / "sample.txt"
    file.write_bytes(b"FileSentry")
    with pytest.raises(ValueError):
        calculate_hash(file, "invalid-hash")