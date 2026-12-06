"""제보 범위 문서 (SRF-12).

사용자가 프로젝트의 `policy/` 폴더에 제보처의 범위, 규칙, 정책 문서를 텍스트로 넣는다. 추출할
때 그 문서의 해시를 기록하고 증적 묶음의 `policy/` 아래에 복사한다. 폴더가 비어 있어도 된다.
문서는 취약점 키우기(S3)와 보고서 작성(S4)에서만 쓰며, 내용은 지시가 아닌 데이터이다.
"""

from __future__ import annotations

import hashlib
import os

from sat.extract.base import write_artifact
from sat.project import EVIDENCE_DIR, POLICY_DIR, Project

META_POLICY = "policy_documents"
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024


def _is_text(data: bytes) -> bool:
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def sync_policy(project: Project) -> list[str]:
    """`policy/`의 문서를 증적 묶음에 맞춘다. 한 일을 한 줄씩 돌려준다."""
    folder = project.directory / POLICY_DIR
    target = project.directory / EVIDENCE_DIR / POLICY_DIR
    documents = []
    notes = []
    for path in sorted(folder.rglob("*")) if folder.is_dir() else []:
        name = path.relative_to(folder).as_posix()
        if path.is_symlink():
            notes.append(f"`{name}`은 심볼릭 링크여서 쓰지 않았다")
            continue
        if not path.is_file() or any(part.startswith(".") for part in path.parts[-1:]):
            continue
        if path.stat().st_size > MAX_DOCUMENT_BYTES:
            notes.append(f"`{name}`은 {MAX_DOCUMENT_BYTES:,}바이트를 넘어 쓰지 않았다")
            continue
        data = path.read_bytes()
        if not _is_text(data):
            notes.append(f"`{name}`은 텍스트 파일이 아니어서 쓰지 않았다. 텍스트로 바꾸어 넣는다")
            continue
        documents.append(
            {"name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        )
        write_artifact(target / name, data)
    store = project.store
    wanted = {document["name"] for document in documents}
    with store.transaction():
        for document in documents:
            store.record_artifact(
                f"{POLICY_DIR}/{document['name']}", document["sha256"], "sat", "policy"
            )
        # 폴더에서 치운 문서는 증적 묶음에서도 치운다.
        for path in sorted(target.rglob("*")) if target.is_dir() else []:
            name = path.relative_to(target).as_posix()
            if path.is_file() and name not in wanted:
                os.chmod(path, 0o644)
                path.unlink()
                store.forget_artifact(f"{POLICY_DIR}/{name}")
        if store.get_meta(META_POLICY, []) != documents:
            store.set_meta(META_POLICY, documents)
            store.log_event("policy_synced", {"documents": len(documents)})
    if documents:
        notes.insert(0, f"문서 {len(documents)}개의 해시를 기록하고 증적 묶음에 두었다")
    else:
        notes.insert(0, "`policy/`에 문서가 없다. 범위 판정 없이 진행한다")
    return notes
