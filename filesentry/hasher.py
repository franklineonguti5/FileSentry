import hashlib
from pathlib import Path
from typing import BinaryIO

CHUNK_SIZE = 1024 * 1024

def calculate_hash_stream(file, algorithm: str = "sha256") -> str:
    try:
        digest = hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"Unsupported hashing algorithm: {algorithm}") from exc
    while chunk := file.read(CHUNK_SIZE):
        digest.update(chunk)
    return digest.hexdigest()

def calculate_hash(file_path: str | Path, algorithm: str = "sha256") -> str:
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    with path.open("rb") as file:
        return calculate_hash_stream(file, algorithm)

def calculate_file_fingerprints(file_path: str | Path) -> dict[str, str]:
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    sha256  = hashlib.sha256()
    sha512 = hashlib.sha512()
    with path.open("rb") as file:
        while chunk := file.read(CHUNK_SIZE):
            sha256.update(chunk)
            sha512.update(chunk)
    return {"sha256": sha256.hexdigest(), "sha512": sha512.hexdigest()}