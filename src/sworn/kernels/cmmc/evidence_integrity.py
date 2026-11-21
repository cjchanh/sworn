"""AU+CM cross-cut — Evidence integrity: hash chain and signatures valid."""
from __future__ import annotations

from pathlib import Path

from sworn.kernels.sdk import KernelInput, KernelResult


def evaluate(kernel_input: KernelInput) -> KernelResult:
    """BLOCKED when evidence chain is broken or signatures invalid."""
    from sworn.config import load_config
    from sworn.evidence.log import verify_chain

    evidence: list[str] = []
    rules: list[str] = ["AU.L2-3.3.1", "CM.L2-3.4.1"]

    repo_root = Path(kernel_input.repo_root)
    config = kernel_input.config
    raw_log = config.get("evidence_log_path", ".sworn/evidence.jsonl")
    log_path = Path(raw_log) if Path(raw_log).is_absolute() else (repo_root / raw_log)

    if log_path.is_symlink():
        evidence.append(f"Refusing symlinked evidence log: {log_path}")
        return KernelResult(
            decision="BLOCKED",
            triggered_rules=rules,
            evidence_summary=evidence,
            required_next_action="Investigate evidence chain integrity breach",
        )

    if not log_path.exists():
        evidence.append("No evidence log found (new installation)")
        return KernelResult(
            decision="PASS",
            triggered_rules=rules,
            evidence_summary=evidence,
        )

    trusted_ci_mode = bool(config.get("trusted_ci_mode", False))
    if "signing_enabled" in config:
        signing_enabled = bool(config["signing_enabled"])
    elif not trusted_ci_mode and (repo_root / ".sworn" / "config.toml").exists():
        try:
            signing_enabled = load_config(repo_root).signing_enabled
        except Exception as exc:
            evidence.append(f"Could not parse .sworn/config.toml: {exc}")
            return KernelResult(
                decision="BLOCKED",
                triggered_rules=rules,
                evidence_summary=evidence,
                required_next_action="Fix .sworn/config.toml before running CMMC check",
            )
    else:
        signing_enabled = False

    private_key_present = False
    if not trusted_ci_mode:
        raw_key = config.get("signing_key_path", ".sworn/keys/active.key")
        key_path = Path(raw_key) if Path(raw_key).is_absolute() else (repo_root / raw_key)
        legacy_key = repo_root / ".sworn" / "signing.key"
        private_key_present = (
            key_path.exists()
            or key_path.is_symlink()
            or legacy_key.exists()
            or legacy_key.is_symlink()
        )

    verify_key = None
    verify_key_dir: Path | None = None
    has_verify_keys = False
    raw_pub = config.get("signing_pub_path", ".sworn/keys/")
    pub_path = Path(raw_pub) if Path(raw_pub).is_absolute() else (repo_root / raw_pub)

    if pub_path.is_symlink():
        evidence.append(f"Refusing symlinked verify key path: {pub_path}")
        return KernelResult(
            decision="BLOCKED",
            triggered_rules=rules,
            evidence_summary=evidence,
            required_next_action="Fix or restore signing public key",
        )

    if pub_path.exists():
        try:
            from sworn.evidence.signing import compute_key_id, load_verify_key

            if pub_path.is_dir():
                pub_files = sorted(pub_path.glob("*.pub"))
                if pub_files:
                    for candidate in pub_files:
                        if candidate.is_symlink():
                            raise ValueError(
                                f"symlinked public key refused: {candidate.name}"
                            )
                        loaded_vk = load_verify_key(candidate)
                        if (
                            len(candidate.stem) == 16
                            and compute_key_id(loaded_vk) != candidate.stem
                        ):
                            raise ValueError(
                                f"key_id mismatch for {candidate.name}"
                            )
                    verify_key_dir = pub_path
                    has_verify_keys = True
                elif signing_enabled or private_key_present:
                    evidence.append("Signing enabled but no public keys found")
                    return KernelResult(
                        decision="BLOCKED",
                        triggered_rules=rules,
                        evidence_summary=evidence,
                        required_next_action="Restore or generate signing public key",
                    )
            else:
                verify_key = load_verify_key(pub_path)
                has_verify_keys = True
        except Exception as exc:
            evidence.append(f"Could not load verify key: {exc}")
            return KernelResult(
                decision="BLOCKED",
                triggered_rules=rules,
                evidence_summary=evidence,
                required_next_action="Fix or restore signing public key",
            )
    elif signing_enabled or private_key_present:
        evidence.append(
            f"Signing enabled but public key path missing: {pub_path}"
        )
        return KernelResult(
            decision="BLOCKED",
            triggered_rules=rules,
            evidence_summary=evidence,
            required_next_action="Restore signing public key path",
        )

    require_signatures = bool(
        signing_enabled or private_key_present or has_verify_keys
    )
    effective_key_dir = (
        verify_key_dir
        if verify_key_dir is not None
        else (pub_path if verify_key is None else None)
    )
    valid, msg = verify_chain(
        log_path,
        verify_key=verify_key,
        verify_key_dir=effective_key_dir,
        require_signatures=require_signatures,
    )

    if not valid or msg.startswith("EMPTY"):
        evidence.append(f"Evidence chain BROKEN: {msg}")
        return KernelResult(
            decision="BLOCKED",
            triggered_rules=rules,
            evidence_summary=evidence,
            required_next_action="Investigate evidence chain integrity breach",
        )

    evidence.append(f"Evidence chain valid: {msg}")
    if verify_key is not None or verify_key_dir is not None:
        evidence.append("Signatures verified")

    return KernelResult(
        decision="PASS",
        triggered_rules=rules,
        evidence_summary=evidence,
    )
