from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from filesentry.hasher import calculate_hash
from filesentry.scanner import ScanResult

@dataclass(frozen=True, slots=True)
class HashingError:
    path: str
    message: str

@dataclass(frozen=True, slots=True)
class DuplicateResult:
    groups: tuple[tuple[str, ...], ...]
    errors: tuple[HashingError, ...]

def find_duplicates(scan_result: ScanResult) -> DuplicateResult:
    files_by_size = defaultdict(list)

    for record in scan_result.files:
        files_by_size[record.size].append(record)

    duplicate_groups = []
    errors = []

    for records in files_by_size.values():
        if len(records) < 2:
            continue

        files_by_hash = defaultdict(list)

        for record in records:
            path = Path(record.path)

            try:
                before = path.stat()
                if (before.st_size != record.size or
                    before.st_mtime_ns != record.modified_ns):
                    raise OSError("File changed since directory scan")

                file_hash = calculate_hash(path)
                after = path.stat()

                if (after.st_size != before.st_size or
                    after.st_mtime_ns != before.st_mtime_ns):
                    raise OSError("File changed during hashing")

                files_by_hash[file_hash].append(record.path)
            except (OSError, ValueError) as error:
                errors.append(HashingError(record.path, str(error)))
        for matching_paths in files_by_hash.values():
            if len(matching_paths) > 1:
                duplicate_groups.append(tuple(sorted(matching_paths)))

    duplicate_groups.sort(key=lambda group: group[0].casefold())
    errors.sort(key=lambda error:error.path.casefold())

    return DuplicateResult(tuple(duplicate_groups), tuple(errors))