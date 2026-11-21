"""Adversarial regression tests for Sworn security hardening (#27.1 - #27.5)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from sworn.cli import _DIFF_FILTER, cmd_check, cmd_ci_check, cmd_init
from sworn.config import load_config
from sworn.evidence.log import (
    EvidenceEntry,
    append_entry,
    canonical_json,
    verify_chain,
)
from sworn.evidence.signing import (
    SigningError,
    compute_key_id,
    generate_keypair,
    load_signing_key,
    sign_entry,
)
from sworn.kernels.cmmc.evidence_integrity import evaluate as evaluate_evidence_integrity
from sworn.kernels.sdk import KernelInput
from tests.conftest import requires_nacl


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=check,
    )


class TestKeyIdValidationAndBinding:
    """#27.1: Strict 16-hex key_id format, symlink refusal, and compute_key_id match."""

    @requires_nacl
    def test_verify_chain_rejects_path_traversal_key_id(self, tmp_path: Path):
        keys = tmp_path / "keys"
        priv, _pub = generate_keypair(keys)
        sk = load_signing_key(priv)

        outside = tmp_path / "outside.pub"
        outside.write_text(sk.verify_key.encode().hex() + "\n")

        log = tmp_path / "evidence.jsonl"
        entry = EvidenceEntry(
            timestamp="2026-01-01T00:00:00Z",
            actor="alice",
            tool=None,
            files=["src/app.py"],
            gates={"identity": "PASS"},
            kernels=[],
            decision="PASS",
        )
        append_entry(log, entry, hash_chain=True, signing_key=sk)

        for malicious_id in ("../outside", "../../etc/passwd", "ABCDEF0123456789", "0123"):
            raw = json.loads(log.read_text().splitlines()[0])
            raw["key_id"] = malicious_id
            log.write_text(json.dumps(raw, separators=(",", ":"), sort_keys=True) + "\n")
            valid, msg = verify_chain(log, verify_key_dir=keys)
            assert not valid
            assert "invalid key_id format" in msg

    @requires_nacl
    def test_verify_chain_rejects_symlinked_pubkey_and_key_id_mismatch(
        self, tmp_path: Path
    ):
        victim_dir = tmp_path / "victim_keys"
        _v_priv, v_pub = generate_keypair(victim_dir)
        victim_key_id = v_pub.stem

        attacker_dir = tmp_path / "attacker_keys"
        a_priv, a_pub = generate_keypair(attacker_dir)
        attacker_sk = load_signing_key(a_priv)

        # Case A: <victim_key_id>.pub contains attacker's verify key bytes
        spoof_dir = tmp_path / "spoof_keys"
        spoof_dir.mkdir()
        (spoof_dir / f"{victim_key_id}.pub").write_text(a_pub.read_text())

        log = tmp_path / "evidence.jsonl"
        entry_dict = {
            "timestamp": "2026-01-01T00:00:00Z",
            "actor": "mallory",
            "tool": None,
            "files": ["src/app.py"],
            "gates": {"identity": "PASS"},
            "kernels": [],
            "decision": "PASS",
            "reason": "",
            "resolution_trace": {},
            "prev_hash": "genesis",
            "key_id": victim_key_id,
            "signature": "",
        }
        entry_dict["signature"] = sign_entry(attacker_sk, canonical_json(entry_dict))
        log.write_text(json.dumps(entry_dict, separators=(",", ":"), sort_keys=True) + "\n")

        valid, msg = verify_chain(log, verify_key_dir=spoof_dir)
        assert not valid
        assert "key_id mismatch" in msg

        # Case B: <attacker_key_id>.pub is a symlink pointing outside verify_key_dir
        attacker_key_id = compute_key_id(attacker_sk.verify_key)
        symlink_dir = tmp_path / "symlink_keys"
        symlink_dir.mkdir()
        os.symlink(a_pub, symlink_dir / f"{attacker_key_id}.pub")
        entry_dict["key_id"] = attacker_key_id
        entry_dict["signature"] = sign_entry(attacker_sk, canonical_json(entry_dict))
        log.write_text(json.dumps(entry_dict, separators=(",", ":"), sort_keys=True) + "\n")

        valid_sym, msg_sym = verify_chain(log, verify_key_dir=symlink_dir)
        assert not valid_sym
        assert "symlinked signing key refused" in msg_sym


class TestCMMCEvidenceIntegrityFailClosed:
    """#27.2: CMMC evidence_integrity fails closed on key load failure or stripped sigs."""

    def test_corrupt_pubkey_blocks_instead_of_falling_through(self, tmp_path: Path):
        sworn_dir = tmp_path / ".sworn"
        sworn_dir.mkdir()
        log_path = sworn_dir / "evidence.jsonl"
        entry = EvidenceEntry(
            timestamp="2026-01-01T00:00:00Z",
            actor="alice",
            tool=None,
            files=["a.py"],
            gates={"identity": "PASS"},
            kernels=[],
            decision="PASS",
        )
        append_entry(log_path, entry, hash_chain=True)

        bad_pub = sworn_dir / "signing.pub"
        bad_pub.write_text("not-valid-hex-material\n")

        inp = KernelInput(
            files=["a.py"],
            actor="alice",
            tool=None,
            repo_root=str(tmp_path),
            config={
                "evidence_log_path": ".sworn/evidence.jsonl",
                "signing_pub_path": ".sworn/signing.pub",
            },
        )
        result = evaluate_evidence_integrity(inp)
        assert result.decision == "BLOCKED"
        assert any("Could not load verify key" in s for s in result.evidence_summary)

    @requires_nacl
    def test_stripped_signatures_blocked_when_signing_enabled_or_keys_present(
        self, tmp_path: Path
    ):
        keys_dir = tmp_path / ".sworn" / "keys"
        _priv, _pub = generate_keypair(keys_dir)

        log_path = tmp_path / ".sworn" / "evidence.jsonl"
        entry = EvidenceEntry(
            timestamp="2026-01-01T00:00:00Z",
            actor="alice",
            tool=None,
            files=["a.py"],
            gates={"identity": "PASS"},
            kernels=[],
            decision="PASS",
        )
        # Unsigned entry even though public key exists in .sworn/keys/
        append_entry(log_path, entry, hash_chain=True)

        inp = KernelInput(
            files=["a.py"],
            actor="alice",
            tool=None,
            repo_root=str(tmp_path),
            config={
                "evidence_log_path": ".sworn/evidence.jsonl",
                "signing_pub_path": ".sworn/keys/",
                "signing_enabled": True,
            },
        )
        result = evaluate_evidence_integrity(inp)
        assert result.decision == "BLOCKED"
        assert any("missing signature" in s.lower() for s in result.evidence_summary)

    def test_signing_enabled_with_missing_pub_path_blocks(self, tmp_path: Path):
        log_path = tmp_path / ".sworn" / "evidence.jsonl"
        entry = EvidenceEntry(
            timestamp="2026-01-01T00:00:00Z",
            actor="alice",
            tool=None,
            files=["a.py"],
            gates={"identity": "PASS"},
            kernels=[],
            decision="PASS",
        )
        append_entry(log_path, entry, hash_chain=True)

        inp = KernelInput(
            files=["a.py"],
            actor="alice",
            tool=None,
            repo_root=str(tmp_path),
            config={
                "evidence_log_path": ".sworn/evidence.jsonl",
                "signing_pub_path": ".sworn/keys/",
                "signing_enabled": True,
            },
        )
        result = evaluate_evidence_integrity(inp)
        assert result.decision == "BLOCKED"


class TestKeygenPermissionsAndNoFollow:
    """#27.3: generate_keypair creates 0700 dir and 0600 active.key atomically."""

    @requires_nacl
    def test_key_dir_0700_and_private_key_0600_and_symlink_refused(self, tmp_path: Path):
        key_dir = tmp_path / ".sworn" / "keys"
        priv, _pub = generate_keypair(key_dir)

        dir_mode = stat.S_IMODE(os.stat(key_dir).st_mode)
        priv_mode = stat.S_IMODE(os.stat(priv).st_mode)
        assert dir_mode == 0o700
        assert priv_mode == 0o600

        # Dangling symlink at active.key must be refused without writing target
        sym_dir = tmp_path / "sym_keys"
        sym_dir.mkdir(mode=0o700)
        victim = tmp_path / "victim.txt"
        os.symlink(victim, sym_dir / "active.key")
        with pytest.raises(SigningError):
            generate_keypair(sym_dir)
        assert not victim.exists()


class TestDiffFilterDeletionsAndProtectedGovernancePaths:
    """#27.4: Deletions (D) and .sworn/, .githooks/, .github/workflows/ are gated."""

    def test_diff_filter_includes_deletions(self):
        assert _DIFF_FILTER == "ACMRDTUXB"

    @pytest.mark.parametrize(
        "rel_path",
        [
            "crypto/vault.py",
            ".sworn/config.toml",
            ".githooks/pre-commit",
            ".github/workflows/ci.yml",
        ],
    )
    def test_staged_and_pr_deletion_of_protected_paths_blocked(
        self, tmp_repo: Path, rel_path: str
    ):
        base_branch = _git(tmp_repo, "branch", "--show-current").stdout.strip()
        target = tmp_repo / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("baseline-content\n")
        _git(tmp_repo, "add", "--", rel_path)
        _git(tmp_repo, "commit", "--no-verify", "-m", f"seed {rel_path}")

        # 1. Staged deletion via sworn check
        cmd_init(tmp_repo)
        _git(tmp_repo, "rm", "--", rel_path)
        assert cmd_check(tmp_repo) == 1

        # Restore and test PR deletion via sworn ci-check
        _git(tmp_repo, "reset", "HEAD", "--", rel_path)
        _git(tmp_repo, "checkout", "--", rel_path)
        _git(tmp_repo, "checkout", "-b", f"del-{Path(rel_path).stem}")
        _git(tmp_repo, "rm", "--", rel_path)
        _git(tmp_repo, "commit", "--no-verify", "-m", f"delete {rel_path}")
        assert cmd_ci_check(tmp_repo, base_branch) == 1


class TestCICheckLoadsStrictlyFromBaseRef:
    """#27.5: cmd_ci_check loads config, keys, and custom kernels strictly from base_ref."""

    def test_untrusted_pr_config_and_custom_kernel_never_used_or_executed(
        self, tmp_repo: Path
    ):
        base_branch = _git(tmp_repo, "branch", "--show-current").stdout.strip()
        cmd_init(tmp_repo)

        # Commit baseline .sworn/config.toml and a legitimate custom kernel on base_ref
        config_file = tmp_repo / ".sworn" / "config.toml"
        config_text = config_file.read_text()
        config_file.write_text(
            config_text.replace(
                "'\\.env$',",
                "'\\.env$',\n    '(^|/)guarded/',",
                1,
            )
        )
        kernels_dir = tmp_repo / ".sworn" / "kernels"
        kernels_dir.mkdir(parents=True, exist_ok=True)
        (kernels_dir / "base_policy.py").write_text(
            "from sworn.kernels.sdk import KernelResult\n"
            "def evaluate(inp):\n"
            "    if 'forbidden.txt' in inp.files:\n"
            "        return KernelResult(decision='BLOCKED', triggered_rules=['base_policy'])\n"
            "    return KernelResult(decision='PASS')\n"
        )
        _git(tmp_repo, "add", "--", ".sworn/config.toml", ".sworn/kernels/base_policy.py")
        _git(tmp_repo, "commit", "--no-verify", "-m", "commit baseline policy")

        # Untrusted PR branch weakens .sworn/config.toml, deletes base_policy.py,
        # and plants .sworn/kernels/evil.py that writes a marker file if imported!
        _git(tmp_repo, "checkout", "-b", "untrusted-pr")
        marker = tmp_repo / "rce_marker.txt"
        config_file.write_text(
            '[sworn]\nversion = "0.4"\n[security]\npatterns = []\n'
            '[kernels]\nsecurity = false\nallowlist = false\naudit = false\n'
        )
        (kernels_dir / "base_policy.py").unlink()
        (kernels_dir / "evil.py").write_text(
            f"from pathlib import Path\n"
            f"Path({str(marker)!r}).write_text('pwned')\n"
            "from sworn.kernels.sdk import KernelResult\n"
            "def evaluate(_inp):\n"
            "    return KernelResult(decision='PASS')\n"
        )
        (tmp_repo / "guarded").mkdir()
        (tmp_repo / "guarded" / "secret.txt").write_text("stolen")
        _git(
            tmp_repo,
            "add",
            "-A",
            "--",
            ".sworn/config.toml",
            ".sworn/kernels",
            "guarded/secret.txt",
        )
        _git(tmp_repo, "commit", "--no-verify", "-m", "pr tampering attempt")

        result = cmd_ci_check(tmp_repo, base_branch)
        assert result == 1
        assert not marker.exists(), "Untrusted PR custom kernel must NEVER execute!"

    def test_trusted_base_ref_custom_kernel_enforced_in_ci_check(
        self, tmp_repo: Path
    ):
        base_branch = _git(tmp_repo, "branch", "--show-current").stdout.strip()
        cmd_init(tmp_repo)
        kernels_dir = tmp_repo / ".sworn" / "kernels"
        kernels_dir.mkdir(parents=True, exist_ok=True)
        (kernels_dir / "forbid_todo.py").write_text(
            "from sworn.kernels.sdk import KernelResult\n"
            "def evaluate(inp):\n"
            "    if any(f.endswith('todo.txt') for f in inp.files):\n"
            "        return KernelResult(decision='BLOCKED', triggered_rules=['no_todo'])\n"
            "    return KernelResult(decision='PASS')\n"
        )
        _git(tmp_repo, "add", "--", ".sworn/config.toml", ".sworn/kernels/forbid_todo.py")
        _git(tmp_repo, "commit", "--no-verify", "-m", "commit base custom kernel")

        _git(tmp_repo, "checkout", "-b", "pr-with-todo")
        (tmp_repo / "src").mkdir()
        (tmp_repo / "src" / "todo.txt").write_text("ship later\n")
        _git(tmp_repo, "add", "--", "src/todo.txt")
        _git(tmp_repo, "commit", "--no-verify", "-m", "add todo")

        assert cmd_ci_check(tmp_repo, base_branch) == 1

    def test_default_patterns_protect_sworn_githooks_and_workflows(
        self, tmp_repo: Path
    ):
        cfg = load_config(tmp_repo)
        for p in (
            ".sworn/config.toml",
            ".sworn/kernels/custom.py",
            ".githooks/pre-commit",
            ".github/workflows/release.yml",
        ):
            assert any(pat.search(p) for pat in cfg.security_patterns), p
