"""Kernel SDK — KernelInput, KernelResult, and kernel loader."""
from __future__ import annotations

import importlib.util
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal


@dataclass
class KernelInput:
    """Input provided to every kernel's evaluate() function."""

    files: list[str]
    actor: str
    tool: str | None
    repo_root: str
    gate_blocked: bool = False
    config: dict = field(default_factory=dict)


@dataclass
class KernelResult:
    """Result returned by every kernel's evaluate() function."""

    decision: Literal["PASS", "BLOCKED"]
    triggered_rules: list[str] = field(default_factory=list)
    evidence_summary: list[str] = field(default_factory=list)
    required_next_action: str = ""


EvaluateFn = Callable[[KernelInput], KernelResult]


def load_builtin_kernels(
    enabled: dict[str, bool],
) -> list[tuple[str, EvaluateFn]]:
    """Load built-in kernels based on config. Returns (name, evaluate) pairs."""
    kernels: list[tuple[str, EvaluateFn]] = []

    if enabled.get("security", True):
        from sworn.kernels.security_kernel import evaluate

        kernels.append(("security", evaluate))

    if enabled.get("allowlist", True):
        from sworn.kernels.allowlist_kernel import evaluate as al_evaluate

        kernels.append(("allowlist", al_evaluate))

    if enabled.get("audit", True):
        from sworn.kernels.audit_kernel import evaluate as au_evaluate

        kernels.append(("audit", au_evaluate))

    # CMMC kernel pack (group toggle or per-control)
    cmmc_enabled = enabled.get("cmmc", False)
    if cmmc_enabled:
        _cmmc_kernels = [
            ("cmmc_ac_access", "sworn.kernels.cmmc.ac_access"),
            ("cmmc_au_records", "sworn.kernels.cmmc.au_records"),
            ("cmmc_au_traceability", "sworn.kernels.cmmc.au_traceability"),
            ("cmmc_cm_baseline", "sworn.kernels.cmmc.cm_baseline"),
            ("cmmc_cm_settings", "sworn.kernels.cmmc.cm_settings"),
            ("cmmc_cm_access", "sworn.kernels.cmmc.cm_access"),
            ("cmmc_sc_boundary", "sworn.kernels.cmmc.sc_boundary"),
            ("cmmc_si_flaw", "sworn.kernels.cmmc.si_flaw"),
            ("cmmc_evidence_integrity", "sworn.kernels.cmmc.evidence_integrity"),
        ]
        for name, module_path in _cmmc_kernels:
            if not enabled.get(name, True):
                continue
            import importlib
            mod = importlib.import_module(module_path)
            kernels.append((name, mod.evaluate))

    return kernels


def make_blocked_kernel(
    name: str,
    summary: str,
    next_action: str | None = None,
) -> EvaluateFn:
    """Build a fail-closed kernel function when loading fails."""
    action = next_action or f"Fix kernel {name}"

    def _blocked_kernel(_input: KernelInput) -> KernelResult:
        return KernelResult(
            decision="BLOCKED",
            triggered_rules=["kernel_import_failure"],
            evidence_summary=[summary],
            required_next_action=action,
        )

    return _blocked_kernel


def load_custom_kernels(
    custom_dir: Path,
) -> list[tuple[str, EvaluateFn]]:
    """Load custom kernels from directory. Fail-closed on import errors."""
    kernels: list[tuple[str, EvaluateFn]] = []

    if custom_dir.is_symlink():
        kernels.append(
            (
                "custom_dir",
                make_blocked_kernel(
                    "custom_dir",
                    f"Refusing symlinked custom kernel directory: {custom_dir}",
                    f"Replace symlinked directory {custom_dir}",
                ),
            )
        )
        return kernels

    if not custom_dir.is_dir():
        return kernels

    resolved_dir = custom_dir.resolve()
    for py_file in sorted(custom_dir.glob("*.py")):
        if py_file.name.startswith("_"):
            continue
        name = py_file.stem
        try:
            if py_file.is_symlink():
                raise ImportError(f"Refusing symlinked kernel: {py_file}")
            resolved_file = py_file.resolve(strict=True)
            if not resolved_file.is_relative_to(resolved_dir):
                raise ImportError(f"Kernel escapes custom_dir: {py_file}")
            spec = importlib.util.spec_from_file_location(
                f"sworn_custom_kernel_{name}", resolved_file
            )
            if spec is None or spec.loader is None:
                raise ImportError(f"Cannot load spec for {py_file}")
            mod = importlib.util.module_from_spec(spec)
            sys.modules[f"sworn_custom_kernel_{name}"] = mod
            spec.loader.exec_module(mod)
            evaluate_fn = getattr(mod, "evaluate", None)
            if evaluate_fn is None:
                raise ImportError(f"No evaluate() function in {py_file}")
            kernels.append((name, evaluate_fn))
        except Exception:
            kernels.append(
                (
                    name,
                    make_blocked_kernel(
                        name,
                        f"Failed to import kernel: {py_file}",
                        f"Fix kernel {name} at {py_file}",
                    ),
                )
            )

    return kernels


def load_custom_kernels_from_sources(
    sources: list[tuple[str, str, str]],
) -> list[tuple[str, EvaluateFn]]:
    """Load custom kernels strictly from trusted in-memory source strings.

    ``sources`` is a list of ``(stem_name, source_label, python_source)``
    triples read from a trusted git tree (such as ``base_ref`` in ``ci-check``),
    never touching the untrusted working tree. Fail-closed on compile/exec
    failure or missing ``evaluate()``.
    """
    kernels: list[tuple[str, EvaluateFn]] = []
    for name, source_label, code in sources:
        try:
            mod_name = f"sworn_custom_kernel_{name}"
            mod = types.ModuleType(mod_name)
            mod.__file__ = source_label
            compiled = compile(code, source_label, "exec")
            sys.modules[mod_name] = mod
            exec(compiled, mod.__dict__)
            evaluate_fn = getattr(mod, "evaluate", None)
            if evaluate_fn is None or not callable(evaluate_fn):
                raise ImportError(f"No evaluate() function in {source_label}")
            kernels.append((name, evaluate_fn))
        except Exception:
            kernels.append(
                (
                    name,
                    make_blocked_kernel(
                        name,
                        f"Failed to import kernel: {source_label}",
                        f"Fix kernel {name} at {source_label}",
                    ),
                )
            )
    return kernels
