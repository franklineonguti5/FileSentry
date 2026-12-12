from dataclasses import replace
from unittest.mock import patch

from filesentry.integrity import create_baseline, check_integrity
from filesentry.scanner import scan_directory, ScanError

def test_baseline_records_file_hashes(tmp_path):
    (tmp_path / "first.txt").write_text("original content")
    result = create_baseline(scan_directory(tmp_path))

    assert len(result.entries) == 1
    assert result.entries[0].sha256
    assert result.errors == ()

def test_unchanged_file_is_detected(tmp_path):
    file = tmp_path / "first.txt"
    file.write_text("original content")

    baseline = create_baseline(scan_directory(tmp_path))
    report = check_integrity(baseline, scan_directory(tmp_path))

    assert len(report.changes) == 1
    assert report.changes[0].status == "UNCHANGED"
    assert report.complete is True

def test_modified_file_is_defected(tmp_path):
    file = tmp_path / "first.txt"
    file.write_text("original content")

    baseline = create_baseline(scan_directory(tmp_path))
    file.write_text("different content")

    report = check_integrity(baseline, scan_directory(tmp_path))

    assert report.changes[0].status == "MODIFIED"
    assert report.changes[0].previous_sha256 != report.changes[0].current_sha256

def test_new_file_is_detected(tmp_path):
    first = tmp_path / "first.txt"
    first.write_text("original content")

    baseline = create_baseline(scan_directory(tmp_path))
    (tmp_path / "second.txt").write_text("new_file")

    report = check_integrity(baseline, scan_directory(tmp_path))

    new_changes = [change for change in report.changes if change.status == "NEW"]
    assert len(new_changes) == 1
    assert new_changes[0].path.endswith("second.txt")

def test_deleted_file_is_detected(tmp_path):
    file = tmp_path / "first.txt"
    file.write_text("original content")

    baseline = create_baseline(scan_directory(tmp_path))
    file.unlink()

    report = check_integrity(baseline, scan_directory(tmp_path))

    assert len(report.changes) == 1
    assert report.changes[0].status == "DELETED"

def test_baseline_and_report_handle_empty_directory(tmp_path):
    baseline = create_baseline(scan_directory(tmp_path))
    report = check_integrity(baseline, scan_directory(tmp_path))

    assert baseline.entries == ( )
    assert report.changes == ( )
    assert report.errors == ( )
    assert report.complete is True

def test_incomplete_baseline_doesnot_claim_new_files(tmp_path):
    first = tmp_path / "first.txt"
    first.write_text("original content")

    scan = scan_directory(tmp_path)
    incomplete_scan = replace(
        scan,
        errors=(ScanError(str(tmp_path), "directory_access", "Access denied"),)
    )
    baseline = create_baseline(incomplete_scan)

    (tmp_path / "second.txt").write_text("new content")
    report = check_integrity(baseline, scan_directory(tmp_path))

    second = next(
        change for change in report.changes
        if change.path.endswith("second.txt")
    )

    assert second.status == "UNVERIFIED"
    assert report.complete is False

def test_incomplete_current_scan_does_not_claim_deletionns(tmp_path):
    first = tmp_path / "first.txt"
    first.write_text("original_content")

    baseline = create_baseline(scan_directory(tmp_path))
    current_scan = scan_directory(tmp_path)
    incomplete_scan = replace(
        current_scan,
        files=(),
        errors=(ScanError(str(tmp_path),"directory_access", "Access denied"),)
    )

    report = check_integrity(baseline, incomplete_scan)

    assert not any(change.status == "DELETED" for change in report.changes)
    assert report.complete is False

def test_hashing_failure_is_reported(tmp_path):
    file = tmp_path / "first.txt"
    file.write_text("original content")

    baseline = create_baseline(scan_directory(tmp_path))

    with patch(
        "filesentry.integrity.calculate_hash_stream",
        side_effect=PermissionError("Access denied")
    ):
        report = check_integrity(baseline, scan_directory(tmp_path))

        assert len(report.errors) == 1
        assert report.errors[0].path == str(file)
        assert report.complete is False
        assert not any(change.status == "DELETED" for change in report.changes)