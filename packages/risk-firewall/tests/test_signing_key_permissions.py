"""The authority signing key file must be 0600: on creation and when loaded from disk."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from clearfills_firewall.attestation import AttestationAuthority

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX file modes only")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_new_key_created_0600_even_with_permissive_umask(tmp_path: Path) -> None:
    pem = tmp_path / "authority_ed25519.pem"
    old = os.umask(0o000)
    try:
        AttestationAuthority.from_pem_file(pem)
    finally:
        os.umask(old)
    assert _mode(pem) == 0o600


@pytest.mark.parametrize("loose_mode", [0o644, 0o640, 0o604, 0o666])
def test_existing_loose_key_tightened_on_load(tmp_path: Path, loose_mode: int) -> None:
    pem = tmp_path / "authority_ed25519.pem"
    first = AttestationAuthority.from_pem_file(pem)
    os.chmod(pem, loose_mode)

    reloaded = AttestationAuthority.from_pem_file(pem)

    assert _mode(pem) == 0o600
    # Same key, just tightened permissions.
    assert reloaded.key_id == first.key_id


def test_already_strict_key_left_alone(tmp_path: Path) -> None:
    pem = tmp_path / "authority_ed25519.pem"
    AttestationAuthority.from_pem_file(pem)
    os.chmod(pem, 0o400)
    AttestationAuthority.from_pem_file(pem)
    assert _mode(pem) == 0o400


def test_key_that_cannot_be_tightened_still_loads_with_a_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A key owned by another user or on a read-only mount: chmod fails, but the service must still start."""
    from clearfills_firewall import attestation

    pem = tmp_path / "authority_ed25519.pem"
    first = AttestationAuthority.from_pem_file(pem)
    os.chmod(pem, 0o644)

    def refuse(path: object, mode: int) -> None:
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(attestation.os, "chmod", refuse)
    with caplog.at_level("WARNING"):
        reloaded = AttestationAuthority.from_pem_file(pem)
    assert reloaded.key_id == first.key_id
    assert _mode(pem) == 0o644
    assert "could not be tightened" in caplog.text
