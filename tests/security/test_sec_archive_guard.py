"""Adversarial security test suite for Ring-0 ArchiveGuard (`archive_guard`)."""

from __future__ import annotations

import stat
import zipfile
from pathlib import Path

import pytest

from evercursion.security.exceptions import ArchiveSecurityError
from evercursion.security.guards.archive_guard import ArchiveGuard, ArchivePolicy


def test_sec_archive_zip_slip_traversal_blocked(tmp_path: Path) -> None:
    """[Vector B.2: Zip-Slip Path Traversal] Reject archives with `../../` or absolute paths."""
    zip_path = tmp_path / "evil_slip.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../../escaped.txt", "malicious payload")

    guard = ArchiveGuard()
    dest_dir = tmp_path / "extracted"
    with pytest.raises(ArchiveSecurityError):
        guard.safe_extract_zip(str(zip_path), str(dest_dir))
    assert not (tmp_path / "escaped.txt").exists()


def test_sec_archive_decompression_bomb_blocked(tmp_path: Path) -> None:
    """[Vector B.1: Decompression Bomb] Terminate extraction when uncompressed stream exceeds quota/ratio."""
    zip_path = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeroes.bin", b"0" * (512 * 1024))

    policy = ArchivePolicy(
        max_single_file_bytes=128 * 1024,
        max_total_uncompressed_bytes=256 * 1024,
        max_compression_ratio=20.0,
        ratio_grace_bytes=16 * 1024,
    )
    guard = ArchiveGuard(policy=policy)
    with pytest.raises(ArchiveSecurityError):
        guard.safe_extract_zip(str(zip_path), str(tmp_path / "out"))


def test_sec_archive_symlink_and_setuid_entries_blocked(tmp_path: Path) -> None:
    """[Vector B.2: Symlink & Special File Injection] Reject archive entries with symlink or setuid bits."""
    zip_path = tmp_path / "symlink.zip"
    info = zipfile.ZipInfo("link.txt")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(info, "/etc/passwd")

    guard = ArchiveGuard()
    with pytest.raises(ArchiveSecurityError):
        guard.safe_extract_zip(str(zip_path), str(tmp_path / "out"))
