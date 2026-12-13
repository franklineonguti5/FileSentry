import os
import stat
from pathlib import Path
from filesentry.hasher import calculate_hash_stream
from dataclasses import dataclass
from filesentry.scanner import ScanResult

@dataclass(frozen=True, slots=True)
class IntegrityError:
    path: str
    message: str

@dataclass(frozen=True, slots=True)
class BaselineEntry:
    path: str
    size: int
    modified_ns: int
    sha256: str

@dataclass(frozen=True, slots=True)
class BaselineResult:
    entries: tuple[BaselineEntry, ...]
    errors: tuple[IntegrityError, ...]

@dataclass(frozen=True, slots=True)
class IntegrityChange:
    path: str
    status: str
    previous_sha256: str | None
    current_sha256: str | None

@dataclass(frozen=True, slots=True)
class IntegrityReport:
    changes:tuple[IntegrityChange, ...]
    errors: tuple[IntegrityError, ...]
    complete: bool

def _hash_record(record) -> str:
    path = Path(record.path)

    with path.open("rb") as file:
        before = os.fstat(file.fileno())

        if not stat.S_ISREG(before.st_mode):
            raise OSError("Path is no longer a regular file")

        if (before.st_dev != record.device_id or
            before.st_ino != record.file_id):
            raise OSError("File was replaced since directory scan")

        if (before.st_size != record.size or
            before.st_mtime_ns != record.modified_ns):
            raise OSError("File changed since directory scan")

        file_hash = calculate_hash_stream(file)
        after = os.fstat(file.fileno())

        if (after.st_size != before.st_size or
            after.st_mtime_ns != before.st_mtime_ns):
            raise OSError("File changed during hashing")

        current = path.stat()

        if (current.st_dev != after.st_dev or
            current.st_ino != after.st_ino):
            raise OSError("File was replaced during hashing")

    return file_hash

def create_baseline(scan_result: ScanResult) -> BaselineResult:
    entries = []
    errors = [
        IntegrityError(error.path, error.message)
        for error in scan_result.errors
    ]

    for record in scan_result.files:
        try:
            file_hash = _hash_record(record)
            entries.append(BaselineEntry(
                path=record.path,
                size=record.size,
                modified_ns=record.modified_ns,
                sha256=file_hash
            ))
        except (OSError, ValueError) as error:
            errors.append(IntegrityError(record.path, str(error)))

    entries.sort(key=lambda entry: entry.path.casefold())
    errors.sort(key=lambda error: error.path.casefold())

    return BaselineResult(tuple(entries), tuple(errors))

def check_integrity(baseline: BaselineResult, scan_result: ScanResult) -> IntegrityReport:
    previous_files = {entry.path: entry for entry in baseline.entries}
    current_files = {record.path: record for record in scan_result.files}
    changes = []
    errors = list(baseline.errors)

    errors.extend(
        IntegrityError(error.path, error.message)
        for error in scan_result.errors
    )

    for record in scan_result.files:
        previous = previous_files.get(record.path)

        try:
            current_hash = _hash_record(record)

            if previous is None:
                status = "NEW" if not baseline.errors else "UNVERIFIED"
                previous_hash = None
            elif previous.sha256 != current_hash:
                status = "MODIFIED"
                previous_hash = previous.sha256
            else:
                status = "UNCHANGED"
                previous_hash = previous.sha256

            changes.append(IntegrityChange(
                path=record.path,
                status=status,
                previous_sha256=previous_hash,
                current_sha256=current_hash
            ))
        except (OSError, ValueError) as error:
            errors.append(IntegrityError(record.path, str(error)))

    # Only report deletiona when both scans were complete.
    if not errors:
        for path, previous in previous_files.items():
            if path not in current_files:
                changes.append(IntegrityChange(
                    path=path,
                    status="DELETED",
                    previous_sha256=previous.sha256,
                    current_sha256=None
                ))

    changes.sort(key=lambda change: change.path.casefold())
    errors.sort(key=lambda error: error.path.casefold())

    return IntegrityReport(
        changes=tuple(changes),
        errors=tuple(errors),
        complete=not errors
    )