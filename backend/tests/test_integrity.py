from pathlib import Path
import hashlib

from app.services import sha256_file


def test_sha256_reads_file_in_binary_mode(tmp_path: Path) -> None:
    target = tmp_path / "config.yaml"
    target.write_bytes(b"service: payment\n")
    expected = hashlib.sha256(b"service: payment\n").hexdigest()
    assert sha256_file(target) == expected


def test_sha256_returns_none_for_deleted_object(tmp_path: Path) -> None:
    assert sha256_file(tmp_path / "missing.txt") is None
