"""AST-enforced Clean Architecture dependency boundary tests."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "llm_redteam_bench"

ALLOWED_DOMAIN_STDLIB = {"__future__", "dataclasses", "enum", "typing"}


def _collect_imports(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
    return imports


def test_domain_has_zero_external_io_or_framework_imports() -> None:
    domain_dir = SRC_ROOT / "domain"
    domain_files = sorted(domain_dir.glob("*.py"))
    assert domain_files, "Expected domain Python modules to exist"

    violations: list[str] = []
    for path in domain_files:
        for mod in _collect_imports(path):
            top = mod.split(".")[0]
            if mod.startswith("llm_redteam_bench.domain"):
                continue
            if top in ALLOWED_DOMAIN_STDLIB:
                continue
            violations.append(f"{path.name}: forbidden import '{mod}'")

    assert not violations, "Domain purity violated:\n" + "\n".join(violations)


def test_application_does_not_depend_on_infrastructure_or_interfaces() -> None:
    app_dir = SRC_ROOT / "application"
    app_files = sorted(app_dir.glob("*.py"))
    assert app_files, "Expected application Python modules to exist"

    violations: list[str] = []
    for path in app_files:
        for mod in _collect_imports(path):
            if mod.startswith("llm_redteam_bench.infrastructure") or mod.startswith(
                "llm_redteam_bench.interfaces"
            ):
                violations.append(f"{path.name}: forbidden layer import '{mod}'")

    assert not violations, "Application layer dependency boundary violated:\n" + "\n".join(
        violations
    )
