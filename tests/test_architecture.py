"""구현 계획 4장 규칙 4, ORC-01, ORC-02: 오케스트레이터 쪽 코드는 LLM을 호출하지 않는다.

LLM 호출은 `sat.worker`를 통해서만 한다. 오케스트레이터 쪽 모듈이 그 모듈을
가져다 쓰지 않는지 소스에서 확인한다.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "sat"
ORCHESTRATOR_SIDE = [
    "orchestrator",
    "store",
    "models",
    "userreq",
    "extract",
    "review",
    "escalate",
    "report",
    "dashboard",
    "ops",
    "evaluate",
    "resume.py",
    "config.py",
    "project.py",
]
FORBIDDEN = ("sat.worker", "openai", "anthropic")


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def _files() -> list[Path]:
    files = []
    for entry in ORCHESTRATOR_SIDE:
        path = SRC / entry
        files += sorted(path.rglob("*.py")) if path.is_dir() else [path]
    return files


def test_orchestrator_side_does_not_reach_the_llm():
    files = _files()
    assert files, "점검할 파일이 없다"
    for path in files:
        bad = {n for n in _imports(path) if n.startswith(FORBIDDEN)}
        assert not bad, f"{path.relative_to(SRC)}가 {sorted(bad)}를 가져다 쓴다"
