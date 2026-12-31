"""Collector credential storage tests."""

import stat

import pytest

from collectors import credential_files


@pytest.fixture(autouse=True)
def private_root(monkeypatch, tmp_path):
    monkeypatch.setattr(
        credential_files,
        "KEY_ROOT",
        tmp_path / "secrets",
    )


def test_private_storage():
    path = credential_files.write_key(
        "test.key", "synthetic-test-material"
    )

    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    assert credential_files.read_key("test.key") == (
        "synthetic-test-material"
    )


def test_existing_key_not_overwritten():
    credential_files.write_key("test.key", "first-material")

    with pytest.raises(FileExistsError):
        credential_files.write_key("test.key", "second-material")

    assert credential_files.read_key("test.key") == "first-material"


def test_path_traversal_rejected():
    with pytest.raises(ValueError):
        credential_files.write_key("../outside.key", "test-material")


def test_insecure_permissions_rejected():
    path = credential_files.write_key("test.key", "test-material")
    path.chmod(0o644)

    with pytest.raises(ValueError):
        credential_files.read_key("test.key")


def test_symlink_rejected():
    path = credential_files.write_key("test.key", "test-material")
    path.unlink()
    path.symlink_to("nonexistent.key")

    with pytest.raises(OSError):
        credential_files.read_key("test.key")
