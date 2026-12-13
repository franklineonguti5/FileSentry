import os
import stat
from dataclasses import dataclass
from pathlib import Path

@dataclass(frozen=True, slots=True)
class FileRecord:
    path: str
    size: int
    modified_ns: int
    created_ns: int | None
    device_id: int
    file_id: int


@dataclass(frozen=True, slots=True)
class ScanError:
    path: str
    operation: str
    message: str

@dataclass(frozen=True, slots=True)
class ScanResult:
    root: str
    files: tuple[FileRecord, ...]
    errors: tuple[ScanError, ...]
    directories_scanned: int

    @property
    def total_files(self) -> int:
        return len(self.files)

    @property
    def total_size(self) -> int:
        return sum(file.size for file in self.files)


def scan_directory(directory: str | Path) -> ScanResult:
    root = Path(directory).expanduser()

    if root.is_symlink():
        raise ValueError(f"Symbolic link roots are not supported: {root}")
    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    root = root.resolve()
    files = []
    errors = []
    directories_scanned = 0

    def handle_error(error: OSError) -> None:
        errors.append(ScanError(
            path=error.filename or str(root),
            operation="directory_access",
            message=str(error)
        ))

    for current_dir, directories, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=handle_error
    ):
        directories_scanned += 1
        current_path = Path(current_dir)
        directories[:] = [
            name for name in directories
            if not (current_path / name).is_symlink()
        ]

        for filename in filenames:
            file_path = current_path / filename

            try:
                metadata = file_path.lstat()
                if not stat.S_ISREG(metadata.st_mode):
                    continue

                files.append(FileRecord(
                    path=str(file_path),
                    size=metadata.st_size,
                    modified_ns=metadata.st_mtime_ns,
                    created_ns=getattr(metadata, "st_birthtime_ns", None),
                    device_id=metadata.st_dev,
                    file_id=metadata.st_ino
                ))
            except OSError as error:
                errors.append(ScanError(
                    path=str(file_path),
                    operation="file_metadata",
                    message=str(error)
                ))

    files.sort(key=lambda record: record.path.casefold())

    return ScanResult(
        root=str(root),
        files=tuple(files),
        errors=tuple(errors),
        directories_scanned=directories_scanned
    )