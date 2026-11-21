"""Ed25519 evidence signing — isolated key material module.

Repo-local signatures prove tamper-evidence within this repository.
Sworn does not provide a CA or external trust root. Signatures attest to local integrity.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any


class SigningError(Exception):
    """Base error for signing operations."""


class SigningUnavailableError(SigningError):
    """PyNaCl not installed but signing key exists."""


def _nacl_available() -> bool:
    """Check if PyNaCl is importable."""
    try:
        import nacl.signing  # noqa: F401
        return True
    except ImportError:
        return False


def generate_keypair(key_dir: Path) -> tuple[Path, Path]:
    """Generate Ed25519 keypair. Returns (private_path, public_path).

    Directory is created/tightened to 0700 and private key is opened with
    O_CREAT | O_EXCL | O_NOFOLLOW at mode 0600 so it is never world-readable.
    Raises SigningError if PyNaCl is not installed, a symlink is encountered,
    or key already exists.
    """
    if not _nacl_available():
        raise SigningUnavailableError(
            "PyNaCl is required for signing: pip install pynacl"
        )

    import nacl.signing

    if key_dir.is_symlink():
        raise SigningError(f"Refusing symlinked key directory: {key_dir}")

    priv_path = key_dir / "active.key"
    if priv_path.is_symlink() or priv_path.exists():
        raise SigningError(f"Signing key already exists: {priv_path}")

    key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if key_dir.is_symlink() or not key_dir.is_dir():
        raise SigningError(f"Invalid key directory: {key_dir}")
    os.chmod(key_dir, 0o700)

    signing_key = nacl.signing.SigningKey.generate()
    verify_key = signing_key.verify_key
    pub_path = key_dir / f"{compute_key_id(verify_key)}.pub"
    if pub_path.is_symlink() or pub_path.exists():
        raise SigningError(f"Public key already exists: {pub_path}")

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    priv_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow
    try:
        priv_fd = os.open(priv_path, priv_flags, 0o600)
    except FileExistsError as exc:
        raise SigningError(f"Signing key already exists: {priv_path}") from exc
    except OSError as exc:
        raise SigningError(
            f"Failed to create signing key {priv_path}: {exc}"
        ) from exc

    try:
        if hasattr(os, "fchmod"):
            os.fchmod(priv_fd, 0o600)
        os.write(priv_fd, (signing_key.encode().hex() + "\n").encode("ascii"))
        os.fsync(priv_fd)
    finally:
        os.close(priv_fd)

    pub_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow
    try:
        pub_fd = os.open(pub_path, pub_flags, 0o644)
    except OSError as exc:
        try:
            priv_path.unlink()
        except OSError:
            pass
        raise SigningError(
            f"Failed to create public key {pub_path}: {exc}"
        ) from exc

    try:
        os.write(pub_fd, (verify_key.encode().hex() + "\n").encode("ascii"))
        os.fsync(pub_fd)
    finally:
        os.close(pub_fd)

    return priv_path, pub_path


def compute_key_id(verify_key: Any) -> str:
    """Derive short key identifier from the verify key bytes."""
    return hashlib.sha256(verify_key.encode()).hexdigest()[:16]


def load_signing_key(path: Path) -> Any:
    """Load Ed25519 signing key from hex file.

    Raises SigningError on failure. Fails closed.
    """
    if not _nacl_available():
        raise SigningUnavailableError(
            "PyNaCl is required for signing: pip install pynacl"
        )

    import nacl.signing

    try:
        if path.is_symlink():
            raise SigningError(f"Refusing symlinked signing key: {path}")
        key_hex = path.read_text().strip()
        key_bytes = bytes.fromhex(key_hex)
        return nacl.signing.SigningKey(key_bytes)
    except SigningError:
        raise
    except Exception as exc:
        raise SigningError(f"Failed to load signing key: {exc}") from exc


def load_verify_key(path: Path) -> Any:
    """Load Ed25519 verify key from hex file.

    Raises SigningError on failure. Fails closed.
    """
    if not _nacl_available():
        raise SigningUnavailableError(
            "PyNaCl is required for verification: pip install pynacl"
        )

    import nacl.signing

    try:
        if path.is_symlink():
            raise SigningError(f"Refusing symlinked verify key: {path}")
        key_hex = path.read_text().strip()
        key_bytes = bytes.fromhex(key_hex)
        return nacl.signing.VerifyKey(key_bytes)
    except SigningError:
        raise
    except Exception as exc:
        raise SigningError(f"Failed to load verify key: {exc}") from exc


def sign_entry(signing_key: Any, canonical_json: str) -> str:
    """Sign canonical JSON string, return hex signature.

    Raises SigningError on failure. Fails closed.
    """
    try:
        signed = signing_key.sign(canonical_json.encode())
        return signed.signature.hex()
    except Exception as exc:
        raise SigningError(f"Failed to sign entry: {exc}") from exc


def verify_signature(verify_key: Any, canonical_json: str, sig_hex: str) -> bool:
    """Verify signature on canonical JSON. Returns True if valid."""
    try:
        sig_bytes = bytes.fromhex(sig_hex)
        verify_key.verify(canonical_json.encode(), sig_bytes)
        return True
    except Exception:
        return False
