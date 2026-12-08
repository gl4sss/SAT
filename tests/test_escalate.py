"""3단계 취약점 키우기 (T3-01 ~ T3-05).

가상의 공유 객체 하나를 쓴다. 부록 B.7의 예처럼 머리의 길이 칸이 할당 크기로 흘러가고, 그
크기로 잡은 버퍼의 끝을 넘어 쓴다. 다른 시험 파일도 이 파일의 도우미를 쓴다.
"""

from __future__ import annotations

import json
import re
import threading
from contextlib import contextmanager

import pytest
from typer.testing import CliRunner

from helpers import LIBRARY, SHA, make_location, make_native, make_unit
from sat.cli import app
from sat.config import CONFIG_FILENAME, load_config
from sat.escalate import control
from sat.escalate import prompt as prompt_module
from sat.escalate.bundles import (
    BRIDGE_MAX,
    TRANSFER_TAGS,
    UNASSIGNED,
    build_bundles,
    load_input,
    plan_stats,
)
from sat.escalate.candidates import BASIS_CALL, BASIS_GLOBAL, BASIS_SAME_UNIT, link_candidates
from sat.escalate.prompt import (
    ACCESS,
    CRITERIA,
    INSTRUCTIONS,
    KIND_BUNDLE,
    KIND_ESCALATE,
    KIND_FOCUS,
    KIND_MISSING,
    KIND_POLICY,
    KIND_REEVAL,
    NO_POLICY_RULE,
    POLICY_RULE,
    PURPOSE,
    WEB_SEARCH_RULE,
    build_escalate_prompt,
    prompt_version,
)
from sat.escalate.run import (
    BUNDLE_PLAN_KEY,
    FAILED_KEY,
    META_BUNDLE_PLAN,
    REASON_NOTHING_LEFT,
    REASON_NOTHING_NEW,
    REASON_ROUND_LIMIT,
    ROUND_FOCUS,
    ROUND_POLICY,
    EscalateError,
    _focus_rank,
    bundle_plan_blocked,
    escalate_schema,
    load_state,
    plan_base,
    plan_focus,
    reject_finding,
    restore_finding,
    run_again,
    run_escalate,
    run_focus,
)
from sat.escalate.status import (
    REASON_ASSUMPTIONS,
    REASON_GIVEN_PREMISE,
    REASON_NO_CONTROLLER,
    REASON_TRUSTED,
    REASON_UNKNOWN_CONTROLLER,
    attacker_standing,
    chain_status,
)
from sat.escalate.validate import validate_escalation
from sat.extract.entrypoints import (
    GROUP_CALLER,
    GROUP_DIRECT,
    KIND_EXPORT,
    KIND_INPUT,
    KIND_JNI,
)
from sat.extract.native import LIBRARIES_JSON
from sat.extract.osv import UNVERIFIED_BACKPORT, UNVERIFIED_PATCH, UNVERIFIED_REACH
from sat.models.records import (
    AttackerStanding,
    Binary,
    CallerAssumption,
    Chain,
    ChainStatus,
    ControllerClaim,
    EntryCandidate,
    EscalationRecord,
    Finding,
    FindingKind,
    FindingStatus,
    InputSource,
    KnownVuln,
    Likelihood,
    Origin,
    PrimitiveSide,
    ResolutionKind,
    Tier,
)
from sat.orchestrator import stages
from sat.project import create_project, open_project
from sat.review.chunker import SourceCache
from sat.review.prompt import guideline
from sat.review.tiers import tier_of
from sat.userreq.requests import OPTION_EXEMPT, OPTION_PROCEED, OPTION_STOP
from sat.worker.codex import Usage, WorkerResult

BINARY_ID = "B-000001"
ROOT = "extracted/native/demo"
# 부록 B.3의 표준 태그.
INPUT = "외부에서 입력을 넣는다"
LENGTH = "길이나 개수를 통제한다"
ALLOC = "할당 크기를 통제한다"
WRITE = "범위를 벗어나 쓴다"
STATE = "대상의 상태(플래그, 전역, 저장된 값)를 바꾼다"
OTHER = "기타"
# 부록 B.4의 분류.
VALIDATION = "입력 검증"
INTEGER = "정수 처리"
OOB_WRITE = "범위를 벗어난 쓰기"
REMOTE = "원격 입력 제공자"
PHYSICAL = "물리 접근"
APP_LAYER = "앱 계층에서 값을 넘기는 쪽"
OUTSIDER = {"who": "외부인", "basis": "길이 칸을 소켓에서 읽은 버퍼에서 그대로 가져온다"}
UNKNOWN = {"who": "미상", "basis": "JNI 함수의 인자를 누가 정하는지 대상 안에서 드러나지 않는다"}
TRUSTED = {"who": "신뢰 주체", "basis": "서명을 검증한 설정 파일에서만 읽는다"}
MEMORY = {
    "region": "힙",
    "control": "넘치는 길이와 내용을 정한다",
    "reach_checked": False,
    "reach": "본문 버퍼의 이웃 청크",
}

# 파일마다 첫 줄은 어느 함수에도 들지 않는 머리말이다. 함수는 `// ====` 줄로 시작한다.
FILES = {
    "recv": "// libdemo.so의 의사코드: 수신\n"
    "// ==== net_recv | va 0x1000 | file offset 0x1000 | size 64 ====\n"
    "__int64 __fastcall net_recv(int fd, unsigned __int8 *buf)\n{\n"
    "  unsigned __int16 len; // w20\n"
    "  read(fd, buf, 0x400uLL);\n"
    "  len = *(unsigned __int16 *)(buf + 2);\n"
    "  packet_init(buf);\n"
    "  return alloc_body(buf, len);\n}\n",
    "packet": "// libdemo.so의 의사코드: 패킷\n"
    "// ==== packet_init | va 0x2000 | file offset 0x2000 | size 64 ====\n"
    "void __fastcall packet_init(unsigned __int8 *buf)\n{\n"
    "  g_state = 0;\n}\n"
    "// ==== alloc_body | va 0x3000 | file offset 0x3000 | size 64 ====\n"
    "__int64 __fastcall alloc_body(unsigned __int8 *buf, unsigned __int16 len)\n{\n"
    "  unsigned __int16 size; // w8\n"
    "  size = add_size(len, 8);\n"
    "  g_body = malloc(size);\n"
    '  report_to("https://a.example/upload");\n'
    "  body_reset(g_body);\n"
    "  return copy_body(g_body, buf, len);\n}\n",
    "body": "// libdemo.so의 의사코드: 본문\n"
    "// ==== body_reset | va 0x4000 | file offset 0x4000 | size 64 ====\n"
    "void __fastcall body_reset(void *body)\n{\n"
    "  g_used = 0;\n}\n"
    "// ==== copy_body | va 0x5000 | file offset 0x5000 | size 64 ====\n"
    "__int64 __fastcall copy_body(void *body, unsigned __int8 *buf, unsigned __int16 len)\n{\n"
    "  memcpy(body, buf + 8, len);\n"
    "  return 0LL;\n}\n",
    "util": "// libdemo.so의 의사코드: 공용\n"
    "// ==== add_size | va 0x6000 | file offset 0x6000 | size 64 ====\n"
    "__int64 __fastcall add_size(unsigned __int16 a, unsigned __int16 b)\n{\n"
    "  return (unsigned __int16)(a + b);\n}\n",
    "jni": "// libdemo.so의 의사코드: JNI\n"
    "// ==== Java_com_demo_Native_sync | va 0x7000 | file offset 0x7000 | size 64 ====\n"
    "__int64 __fastcall Java_com_demo_Native_sync(JNIEnv *env, jobject thiz, int count)\n{\n"
    "  g_count = add_size(count, 4);\n"
    "  return g_count;\n}\n",
    "debug": "// libdemo.so의 의사코드: 디버그\n"
    "// ==== debug_dump | va 0x8000 | file offset 0x8000 | size 64 ====\n"
    "void __fastcall debug_dump(const char *path)\n{\n"
    '  fopen(path, "w");\n}\n',
}
# 단위 번호 → (파일, 시작 줄, 끝 줄, 식별자). 단위 n의 주소는 0x1000 * n이고 크기는 0x40이다.
UNITS = {
    1: ("recv", 2, 10, "net_recv"),
    2: ("packet", 2, 6, "packet_init"),
    3: ("packet", 7, 16, "alloc_body"),
    4: ("body", 2, 6, "body_reset"),
    5: ("body", 7, 12, "copy_body"),
    6: ("util", 2, 6, "add_size"),
    7: ("jni", 2, 7, "Java_com_demo_Native_sync"),
    8: ("debug", 2, 6, "debug_dump"),
}
EDGES = [(1, 2), (1, 3), (3, 4), (3, 5), (3, 6), (7, 6)]


def path_of(name: str) -> str:
    return f"{ROOT}/pseudo/{name}.c"


def unit_id(n: int) -> str:
    return f"U-{n:06d}"


def candidate(
    unit: int,
    group: str = GROUP_DIRECT,
    kinds: tuple[str, ...] = (KIND_INPUT,),
    routes: tuple[str, ...] = ("network",),
    binary_id: str = BINARY_ID,
) -> EntryCandidate:
    return EntryCandidate(
        binary_id=binary_id,
        unit_id=unit_id(unit),
        symbol=UNITS[unit][3],
        kinds=list(kinds),
        group=group,
        routes=list(routes),
        evidence=["시험용으로 넣은 후보"],
    )


def jni_candidate(unit: int = 7, **extra) -> EntryCandidate:
    return candidate(unit, GROUP_CALLER, (KIND_JNI, KIND_EXPORT), ("jni",), **extra)


def set_candidates(project, *candidates: EntryCandidate) -> None:
    """진입점 후보를 통째로 바꾼다. 추출 단계가 하는 것과 같다."""
    project.store.replace_entry_candidates(candidates)


def add_finding(
    project,
    unit: int,
    line: int,
    *,
    kind=FindingKind.SLOPPY,
    pre: str | None = OTHER,
    cap: str | None = OTHER,
    stage: str = "S2",
    category: str = VALIDATION,
    inputs: list[dict] | None = None,
) -> str:
    name, _, _, symbol = UNITS[unit]
    text = FILES[name].split("\n")[line - 1]
    store = project.store
    tier = tier_of(category, project.config)[0] if kind is FindingKind.SLOPPY else None
    finding = Finding(
        id=store.next_id("F"),
        kind=kind,
        category=category,
        location=[
            make_location(
                text,
                bundle_path=path_of(name),
                line_start=line,
                line_end=line,
                symbol=symbol,
                native=make_native(unit),
            )
        ],
        rationale="외부에서 온 값을 그대로 쓴다.",
        precondition=PrimitiveSide(tag=pre, text="전제의 설명") if pre else None,
        capability=PrimitiveSide(tag=cap, text="능력의 설명") if cap else None,
        tier=tier,
        inputs=[InputSource(**item) for item in inputs or []],
        entry_kind="네트워크로 받는 데이터" if kind is FindingKind.ENTRY else None,
        verified=["원문에서 확인함"],
        unverified=[],
        origin=Origin(stage=stage, run_id="run-1"),
    )
    store.add_finding(finding)
    return finding.id


def setup_project(project, *, spec_example: bool = True) -> dict[str, str]:
    """가상의 공유 객체 하나. 머리의 길이 → 할당 크기 → 범위를 벗어난 쓰기를 담는다."""
    evidence = project.directory / "evidence"
    for name, text in FILES.items():
        path = evidence / path_of(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    store = project.store
    store.save_binary(
        Binary(
            id=BINARY_ID,
            container_path=LIBRARY,
            name="libdemo.so",
            sha256=SHA,
            size=0x9000,
            format="ELF",
            machine="AArch64",
            bits=64,
            big_endian=False,
            stripped=True,
            symbol_source="심볼 표",
        )
    )
    store.add_units(
        [
            make_unit(
                n,
                bundle_path=path_of(name),
                line_start=start,
                line_end=end,
                line_count=end - start + 1,
                symbol=symbol,
            )
            for n, (name, start, end, symbol) in UNITS.items()
        ]
    )
    with store.transaction():
        for caller, callee in EDGES:
            store.execute(
                "INSERT INTO call_edges VALUES (?, ?)", [unit_id(caller), unit_id(callee)]
            )
    # 소켓에서 읽는 함수는 `직접 입력`, JNI 함수는 `호출자 의존`이다 (SRF-01).
    set_candidates(project, candidate(1), jni_candidate())
    store.set_meta(stages.META_STAGE, "S3")
    ids = {}
    if spec_example:
        ids["header"] = add_finding(
            project,
            1,
            7,
            pre=INPUT,
            cap=LENGTH,
            inputs=[{"kind": "읽어 들인 외부 데이터", "name": "read"}],
        )
        ids["alloc"] = add_finding(
            project,
            3,
            11,
            pre=LENGTH,
            cap=ALLOC,
            category=INTEGER,
            inputs=[{"kind": "인자", "index": 2}],
        )
        ids["copy"] = add_finding(
            project,
            5,
            10,
            pre=ALLOC,
            cap=WRITE,
            category=OOB_WRITE,
            inputs=[{"kind": "인자", "index": 3}],
        )
        ids["shared"] = add_finding(project, 6, 5, category=INTEGER)
        ids["orphan"] = add_finding(project, 8, 5)
    return ids


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = setup_project(p)
        yield p


@contextmanager
def configured(tmp_path, text: str, *, spec_example: bool = True):
    """설정을 고친 프로젝트."""
    root = tmp_path / "configured"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    with open_project(root, "demo") as p:
        p.ids = setup_project(p, spec_example=spec_example)
        yield p


def grade(likelihood: str = "가능", impact: str = "낮음") -> dict:
    return {
        "likelihood": {"grade": likelihood, "rationale": "근거"},
        "impact": {"grade": impact, "rationale": "근거"},
    }


def assumption(
    function: str = "Java_com_demo_Native_sync",
    position: str = "인자 3",
    kind: str = "통제 미확인",
    **extra,
) -> dict:
    fields = dict(
        kind=kind,
        function=function,
        position=position,
        extent="0부터 65535까지의 값",
        resolved=False,
        resolution=None,
        resolution_evidence=None,
        resolution_note=None,
    )
    fields.update(extra)
    return fields


def chain_draft(links: list[str], *, likelihood="유력", impact="높음", verified=True, **extra):
    fields = dict(
        replaces=None,
        hypothesis="패킷 하나로 본문 버퍼의 끝을 넘어 쓴다.",
        attacker_model=[REMOTE],
        attack_scenario=(
            "원격 입력 제공자가 머리의 길이 칸을 큰 값으로 채운 패킷을 보내, 잘린 크기로 잡은 "
            "본문 버퍼의 끝을 넘어 쓴다."
        ),
        controller=dict(OUTSIDER),
        caller_assumptions=[],
        entry_surfaces=["network"],
        links=[
            {
                "finding_id": fid,
                "satisfies": "앞 고리의 능력",
                "gains": "다음 능력",
                "verified": verified,
                "evidence": None,
            }
            for fid in links
        ],
        escalation_attempts=[],
        dynamic_checks=[],
        assumptions=[],
        mitigations=[],
        mitigations_note="관련된 보호 기법을 확인하지 못했다",
        memory=None,
        affected_api=[],
        policy_scope=None,
        cwe=None,
        repro_draft=None,
        **grade(likelihood, impact),
    )
    fields.update(extra)
    return fields


def read_prompt(prompt: str) -> dict:
    """가짜 워커가 프롬프트에서 할 일을 읽는다."""
    target = None
    if "## 대상 체인" in prompt:
        target = re.search(r"### (C-\d{6}) \|", prompt.split("## 대상 체인", 1)[1]).group(1)
    if "기록을 선별한다" in prompt:
        kind = "triage"
    elif "범위 문서에 드는지를 가린다" in prompt:
        kind = KIND_POLICY
    elif "## 찾을 고리" in prompt:
        kind = KIND_MISSING
    elif "사용자가 더 파 보라고 지정한 체인" in prompt:
        kind = KIND_FOCUS
    elif "이 체인의 영향을 키울 수 있는지" in prompt:
        kind = KIND_ESCALATE
    elif target:
        kind = KIND_REEVAL
    else:
        kind = KIND_BUNDLE
    return {
        "kind": kind,
        "chain_id": target,
        "chains": re.findall(r"^### (C-\d{6}) \|", prompt, flags=re.M),
        "assess": re.findall(r"^### (F-\d{6}) \|.*\| 단독 평가 대상$", prompt, flags=re.M),
        "findings": re.findall(r"^### (F-\d{6}) \|", prompt, flags=re.M),
        "candidates": re.findall(r"^- (F-\d{6}) → (F-\d{6}) \| 태그", prompt, flags=re.M),
        "prompt": prompt,
    }


def default_output(info: dict) -> dict:
    if info.get("kind") == "triage":
        # 기본은 모두 체인 구성으로 보낸다 (영향이 기준 이상).
        return {
            "assessments": [
                {
                    "finding_id": fid,
                    **grade("가능", "중간"),
                    "chainable": False,
                    "reason": "기록으로 본 평가",
                }
                for fid in info["findings"]
            ]
        }
    if info.get("kind") == KIND_POLICY:
        # 기본은 문서가 가리지 않는다고 답한다.
        return {
            "verdicts": [
                {
                    "chain_id": chain_id,
                    "policy_scope": {"scope": "불명", "ref": None, "reason": "문서에 없다"},
                }
                for chain_id in info["chains"]
            ]
        }
    return {
        "chains": [],
        "solo_assessments": [{"finding_id": fid, **grade()} for fid in info["assess"]],
        "candidate_verdicts": [
            {"from_id": a, "to_id": b, "hypothesis": "가설", "holds": False, "reason": "확인"}
            for a, b in info["candidates"]
        ],
        "missing_links": [],
        "new_findings": [],
        "opened": [],
    }


class FakeWorker:
    """프롬프트를 읽어 형식에 맞는 응답을 내는 가짜 워커."""

    def __init__(self, respond=None) -> None:
        self.respond = respond
        self.calls: list[dict] = []
        self._lock = threading.Lock()

    def call(self, prompt: str, schema: dict, *, web_search="disabled", cwd=None):
        usage = Usage(input_tokens=1000, output_tokens=100)
        if "점검용 호출" in prompt:
            return WorkerResult(ok=True, output={"ok": True}, usage=usage, seconds=1.0)
        info = read_prompt(prompt) | {"web_search": web_search, "cwd": cwd, "schema": schema}
        with self._lock:
            self.calls.append(info)
            number = len(self.calls)
        default = default_output(info)
        output = self.respond(info, default) if self.respond else default
        if isinstance(output, WorkerResult):
            return output
        return WorkerResult(
            ok=True,
            output=output,
            session_id=f"session-{number}",
            usage=usage,
            seconds=2.0,
            tool_calls=3,
        )

    def kinds(self) -> list[str]:
        return [call["kind"] for call in self.calls]


def spec_links(project) -> list[str]:
    ids = project.ids
    return [ids["header"], ids["alloc"], ids["copy"]]


def spec_chain(project, **extra):
    """머리의 길이에서 범위를 벗어난 쓰기에 이르는 체인을 묶음 작업에서 내놓는 응답 함수."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [chain_draft(spec_links(project), **extra)]
        if info["kind"] == KIND_ESCALATE:
            default["chains"] = [
                chain_draft(
                    spec_links(project),
                    replaces=info["chain_id"],
                    escalation_attempts=[
                        {
                            "direction": "주소 누출과 결합해 코드 실행으로",
                            "result": "실패",
                            "failure_reason": "주소를 알아낼 프리미티브가 없다",
                        }
                    ],
                    **extra,
                )
            ]
        return default

    return respond


def work_units_for_test(project) -> list[str]:
    """막아 볼 대기 중인 작업 단위 하나를 만든다. 다른 시험 파일이 쓴다."""
    from sat.orchestrator.queue import WorkUnit

    unit = WorkUnit(id="S2-900001", stage="S2", kind="review", payload={"units": []})
    project.queue.plan([unit])
    return [unit.id]


def new_finding(ref: str, name: str, line: int, **extra) -> dict:
    fields = dict(
        ref=ref,
        kind="부실 코드",
        category=VALIDATION,
        bundle_path=path_of(name),
        line_start=line,
        line_end=line,
        snippet=FILES[name].split("\n")[line - 1],
        rationale="검증 없이 넘긴다.",
        precondition={"tag": OTHER, "text": "값을 통제한다"},
        capability={"tag": OTHER, "text": "다음 호출에 넘긴다"},
        constraints=None,
        trust_assumption=None,
        inputs=[{"kind": "인자", "index": 1, "name": None, "note": None}],
        flows_to=None,
        entry_kind=None,
        verified=["원문에서 확인함"],
        unverified=[],
    )
    fields.update(extra)
    return fields


def missing_link(index: int | None, name: str = "jni", **extra) -> dict:
    start, end = next((s, e) for file, s, e, _ in UNITS.values() if file == name)
    fields = dict(
        chain_index=index,
        precondition="할당 크기를 정한다",
        capability="버퍼의 끝을 넘어 쓴다",
        searched="alloc_body",
        next_locations=[{"bundle_path": path_of(name), "line_start": start, "line_end": end}],
    )
    fields.update(extra)
    return fields


def record_of(project, work_unit_id: str) -> EscalationRecord:
    data = project.store.scalar(
        "SELECT data FROM escalations WHERE work_unit_id = ?", [work_unit_id]
    )
    return EscalationRecord.model_validate_json(data)


def events(project, kind: str) -> list[dict]:
    rows = project.store.query("SELECT data FROM events WHERE kind = ? ORDER BY id", [kind])
    return [json.loads(row["data"]) for row in rows]


def make_chain(chain_id: str, links: list[str], status=ChainStatus.ESTABLISHED, **extra) -> Chain:
    """저장하지 않는 체인 레코드. 순서와 겹침을 가리는 순수 함수의 시험에 쓴다."""
    grades = {key: extra.pop(key) for key in ("likelihood", "impact") if key in extra}
    fields = chain_draft(links, **grades)
    fields.pop("replaces")
    fields.update(extra)
    return Chain(id=chain_id, status=status, **fields)


# ---------------------------------------------------------------- 묶음 (T3-01)


def bundle_map(project) -> dict[str, tuple[str, ...]]:
    return {b.key: b.finding_ids for b in build_bundles(project)}


def test_bundles_are_rooted_at_entry_candidates(project):
    """ESC-14: 진입점 후보에서 호출 관계로 닿는 발견이 한 묶음이다. 닿지 못한 것은 `미배정`이다."""
    ids = project.ids
    main, rest = build_bundles(project)
    assert main.key == "entry:U-000001" and main.group == GROUP_DIRECT
    assert main.label == "진입점 후보 net_recv (직접 입력; 외부의 값을 읽는 함수)"
    assert main.finding_ids == (ids["header"], ids["alloc"], ids["copy"], ids["shared"])
    assert main.root == {
        "unit_id": "U-000001",
        "binary_id": BINARY_ID,
        "symbol": "net_recv",
        "group": GROUP_DIRECT,
        "kinds": [KIND_INPUT],
        "routes": ["network"],
    }
    # 어느 진입점 후보에서도 닿지 못하는 발견.
    assert rest.key == rest.label == UNASSIGNED and rest.root is None
    assert rest.finding_ids == (ids["orphan"],)
    members = [fid for b in (main, rest) for fid in b.finding_ids]
    assert sorted(members) == sorted(ids.values())  # ESC-01: 빠지거나 두 번 실린 발견이 없다
    assert build_bundles(project) == [main, rest]  # ORC-01: 같은 상태에서 같은 묶음


def test_shared_finding_is_carried_only_by_the_earlier_root(tmp_path):
    """ESC-18: 두 진입점 후보에서 닿는 발견은 순서가 앞선 뿌리의 묶음에만 싣는다."""
    with configured(tmp_path, "[escalate]\nbundle_max_findings = 4\n") as p:
        ids = p.ids
        own = add_finding(p, 7, 5)  # JNI 함수 안의 발견. `add_size`의 발견은 두 후보에서 닿는다
        bundles = bundle_map(p)
        assert ids["shared"] in bundles["entry:U-000001"]  # `직접 입력`이 `호출자 의존`보다 앞선다
        assert bundles["entry:U-000007"] == (own,)

        # 무리를 맞바꾸면 공용 코드의 발견이 다른 뿌리로 간다.
        set_candidates(p, candidate(1, GROUP_CALLER), candidate(7, GROUP_DIRECT))
        bundles = bundle_map(p)
        assert bundles["entry:U-000007"] == (ids["shared"], own)
        assert ids["shared"] not in bundles["entry:U-000001"]

        # 무리가 같으면 대상 바이너리의 순서이다.
        set_candidates(p, candidate(1, binary_id="B-000002"), candidate(7, binary_id=BINARY_ID))
        assert ids["shared"] in bundle_map(p)["entry:U-000007"]
        # 대상 바이너리도 같으면 검토 단위의 순서이다.
        set_candidates(p, candidate(1), candidate(7))
        assert ids["shared"] in bundle_map(p)["entry:U-000001"]


def test_reach_is_limited_by_the_configured_depth(tmp_path):
    """ESC-18: 호출 관계를 따라가는 걸음 수에 상한이 있다."""
    with configured(tmp_path, "[escalate]\nreach_depth = 1\n") as p:
        ids = p.ids
        bundles = bundle_map(p)
        # `net_recv`에서 한 걸음에 닿는 것은 `alloc_body`까지이다. 두 걸음 떨어진 `copy_body`의
        # 발견은 닿지 못하고, `add_size`의 발견은 한 걸음에 닿는 JNI 함수의 묶음으로 간다.
        assert bundles["entry:U-000001"] == (ids["header"], ids["alloc"])
        assert bundles["entry:U-000007"] == (ids["shared"],)
        assert bundles[UNASSIGNED] == (ids["copy"], ids["orphan"])


def test_unreachable_findings_are_bundled_by_address(tmp_path):
    """진입점 후보가 없으면 모든 발견이 `미배정`이다. 주소가 가까운 것끼리 상한까지 모은다."""
    with configured(tmp_path, "[escalate]\nbundle_max_findings = 2\n") as p:
        ids = p.ids
        set_candidates(p)
        late = add_finding(p, 2, 5)  # 나중에 등록했지만 주소는 `net_recv` 바로 다음이다
        bundles = {b.key: b for b in build_bundles(p)}
        assert bundles[f"{UNASSIGNED}/1"].finding_ids == (ids["header"], late)
        assert bundles[f"{UNASSIGNED}/2"].finding_ids == (ids["alloc"], ids["copy"])
        assert bundles[f"{UNASSIGNED}/3"].finding_ids == (ids["shared"], ids["orphan"])
        assert bundles[f"{UNASSIGNED}/1"].label == f"{UNASSIGNED} (1/3)"
        assert plan_stats(list(bundles.values()))["unassigned"] == 3


def test_bundle_over_the_limit_is_split(tmp_path):
    """ESC-18: 상한을 넘는 묶음은 나눈다. 빠지는 발견은 없다."""
    with configured(tmp_path, "[escalate]\nbundle_max_findings = 2\n") as p:
        ids = p.ids
        bundles = {b.key: b for b in build_bundles(p)}
        assert all(len(b.finding_ids) <= 2 for b in bundles.values())
        assert bundles["entry:U-000001/1"].finding_ids == (ids["header"], ids["alloc"])
        assert bundles["entry:U-000001/2"].finding_ids == (ids["copy"], ids["shared"])
        assert bundles["entry:U-000001/1"].label.endswith("(1/2)")
        assert bundles["entry:U-000001/2"].root["symbol"] == "net_recv"  # 나눈 조각도 뿌리를 안다
        members = [fid for b in bundles.values() for fid in b.finding_ids]
        assert sorted(members) == sorted(ids.values())


def test_transfer_capability_is_bridged_to_the_bundle_that_needs_it(project):
    """ESC-15: 호출 관계 밖에서 넘어가는 능력은, 그 능력을 전제로 받는 발견이 든 묶음에도 싣는다."""
    source = add_finding(project, 8, 5, cap=STATE)  # 어느 후보에서도 닿지 못하는 곳
    sink = add_finding(project, 5, 11, pre=STATE)  # `net_recv`의 묶음
    bundles = {b.key: b for b in build_bundles(project)}
    assert sink in bundles["entry:U-000001"].finding_ids
    assert bundles["entry:U-000001"].bridge_ids == (source,)
    assert bundles[UNASSIGNED].bridge_ids == ()  # 자기 묶음의 발견은 넘겨 싣지 않는다
    assert plan_stats(list(bundles.values()))["bridges_dropped"] == 0

    plan_base(project)
    (payload,) = [
        wu.payload for wu in project.queue.list("S3") if wu.payload["bundle"] == "entry:U-000001"
    ]
    assert payload["bridge_ids"] == [source] and source not in payload["assess_ids"]
    # 넘겨 실은 프리미티브와의 연결도 후보가 된다.
    bridged = [c for c in payload["candidates"] if c["from"] == source]
    assert [(c["to"], c["basis"]) for c in bridged] == [(sink, TRANSFER_TAGS[STATE])]
    prompt = build_escalate_prompt(project, payload)
    assert re.search(
        rf"^### {source} \|.*\| 다른 묶음에서 넘어오는 프리미티브$", prompt, flags=re.M
    )


def test_bridges_are_capped_and_the_rest_is_counted(project):
    """넘겨 싣는 프리미티브는 묶음마다 상한까지만 싣고, 싣지 못한 수를 남긴다."""
    sources = [add_finding(project, 8, 5, cap=STATE) for _ in range(BRIDGE_MAX + 2)]
    add_finding(project, 5, 11, pre=STATE)
    bundles = {b.key: b for b in build_bundles(project)}
    main = bundles["entry:U-000001"]
    assert main.bridge_ids == tuple(sources[:BRIDGE_MAX]) and main.bridges_dropped == 2
    assert plan_stats(list(bundles.values()))["bridges_dropped"] == 2


def test_bundles_with_direct_tier_findings_are_allocated_first(tmp_path):
    """ESC-29: `직접 치명` 갈래의 발견이 든 묶음이 먼저이고, 그 안에서는 뿌리의 무리 순이다."""

    def order(p) -> list[str]:
        return [b.key for b in build_bundles(p)]

    with configured(tmp_path, "", spec_example=False) as p:
        add_finding(p, 1, 7)  # `직접 입력`의 뿌리
        add_finding(p, 7, 5)  # `호출자 의존`의 뿌리
        add_finding(p, 8, 5)  # 미배정
        # `조력` 갈래뿐이면 무리의 순서이다.
        assert order(p) == ["entry:U-000001", "entry:U-000007", UNASSIGNED]
        direct = add_finding(p, 8, 5, category=OOB_WRITE)
        assert p.store.get_finding(direct).tier is Tier.DIRECT
        assert order(p) == [UNASSIGNED, "entry:U-000001", "entry:U-000007"]
        add_finding(p, 7, 6, category=OOB_WRITE)
        assert order(p) == ["entry:U-000007", UNASSIGNED, "entry:U-000001"]
        add_finding(p, 3, 11, category=OOB_WRITE)
        assert order(p) == ["entry:U-000001", "entry:U-000007", UNASSIGNED]
        # 작업 단위도 그 순서로 만든다. 순서일 뿐이며 평가할 대상을 줄이지 않는다.
        planned = [p.queue.get(wu).payload for wu in plan_base(p)]
        assert [payload["bundle"] for payload in planned] == order(p)
        assert sum(len(payload["assess_ids"]) for payload in planned) == 6


def test_plan_stats_count_bundles_and_repeats(project):
    """ESC-28: 워커를 돌리기 전에 묶음의 수와 발견 하나가 실린 평균 횟수를 남긴다."""
    stats = plan_stats(build_bundles(project))
    assert stats == {
        "bundles": 2,
        "findings": 5,
        "slots": 5,
        "average_repeat": 1.0,
        "unassigned": 1,
        "bridges_dropped": 0,
        "by_group": {"직접 입력": 1, "호출자 의존": 0, "입력 없음": 0},
    }
    created = plan_base(project)
    saved = project.store.get_meta(META_BUNDLE_PLAN)
    assert saved["planned_work_units"] == saved["pending_work_units"] == len(created) == 2
    assert saved["threshold"] == 2.0 and saved["average_repeat"] == 1.0
    assert events(project, "bundles_planned") == [saved]
    assert bundle_plan_blocked(project) is None and project.requests.pending() == []


def test_bundle_plan_over_the_threshold_waits_for_the_user(tmp_path):
    """ESC-28: 평균 횟수가 기준을 넘으면 묻고, `진행`이라는 응답 전에는 워커를 돌리지 않는다."""
    with configured(tmp_path, "[escalate]\nbundle_repeat_threshold = 1.0\n") as p:
        add_finding(p, 8, 5, cap=STATE)
        add_finding(p, 5, 11, pre=STATE)  # 넘겨 싣기 하나로 평균이 1을 넘는다
        worker = FakeWorker()
        summary = run_escalate(p, worker)
        assert summary.status == "사용자 확인 대기" and worker.calls == []
        assert summary.stage == "S3" and summary.planned == 2
        plan = summary.bundle_plan
        assert (plan["bundles"], plan["findings"], plan["slots"]) == (2, 7, 8)
        assert plan["average_repeat"] == 1.14 > plan["threshold"] == 1.0
        (request,) = p.requests.pending()
        assert p.requests.pending_keys() == {BUNDLE_PLAN_KEY: request.id}
        assert request.options == [OPTION_PROCEED, OPTION_STOP] and "1.14" in request.reason
        assert not stages.gate_g3(stages.read_snapshot(p.store)).open

        again = run_escalate(p, worker)  # 응답 없이 다시 불러도 묻는 것은 한 번이다
        assert again.status == "사용자 확인 대기" and worker.calls == []
        assert len(p.requests.pending()) == 1 and len(p.queue.list("S3")) == 2

        p.requests.respond(request.id, OPTION_PROCEED)
        done = run_escalate(p, worker)
        assert done.stage == "S4" and worker.kinds() == [KIND_BUNDLE] * 2


def test_bundle_plan_the_user_stops_is_not_started(tmp_path):
    with configured(tmp_path, "[escalate]\nbundle_repeat_threshold = 1.0\n") as p:
        add_finding(p, 8, 5, cap=STATE)
        add_finding(p, 5, 11, pre=STATE)
        worker = FakeWorker()
        run_escalate(p, worker)
        (request,) = p.requests.pending()
        p.requests.respond(request.id, OPTION_STOP)
        summary = run_escalate(p, worker)
        assert summary.status == "중단됨" and summary.stage == "S3" and worker.calls == []
        assert p.requests.pending() == []


# ---------------------------------------------------------------- 연결 후보 (T3-02)


def test_spec_example_gives_two_candidates(project):
    """ESC-03, ORC-04: 세 항목에서 연결 후보 둘이 나오고, 뒤 발견이 기대는 값의 자리가 붙는다."""
    ids = project.ids
    data = load_input(project)
    assert link_candidates(data, spec_links(project), 10) == [
        {
            "from": ids["header"],
            "to": ids["alloc"],
            "tag": LENGTH,
            "basis": BASIS_CALL,
            "inputs": "인자 2",
        },
        {
            "from": ids["alloc"],
            "to": ids["copy"],
            "tag": ALLOC,
            "basis": BASIS_CALL,
            "inputs": "인자 3",
        },
    ]
    assert len(link_candidates(data, spec_links(project), 1)) == 1  # 상한


def test_candidates_need_a_structural_link_and_a_standard_tag(project):
    path = "경로의 일부를 통제한다"
    pointer = "포인터 값을 통제한다"
    shared_global = [{"kind": "전역 변수", "name": "g_state"}]
    a = add_finding(project, 7, 5, cap=path)
    b = add_finding(project, 8, 5, pre=path)  # 호출 관계가 없는 곳
    c = add_finding(project, 6, 5, pre=path)  # JNI 함수가 부르는 곳
    d = add_finding(project, 7, 6, pre=path)  # 같은 검토 단위
    e = add_finding(project, 2, 5, cap=STATE)
    f = add_finding(project, 8, 5, pre=STATE)  # 호출 관계가 없어도 저장된 상태로 넘어간다
    g = add_finding(project, 2, 5, cap=pointer, inputs=shared_global)
    h = add_finding(project, 8, 5, pre=pointer, inputs=shared_global)  # 같은 전역 변수를 읽는다
    x = add_finding(project, 6, 5, cap=OTHER)
    y = add_finding(project, 6, 5, pre=OTHER)  # 같은 단위여도 `기타`는 후보가 아니다
    data = load_input(project)
    found = {
        (item["from"], item["to"]): item
        for item in link_candidates(data, [a, b, c, d, e, f, g, h, x, y], 50)
    }
    assert found[(a, c)]["basis"] == BASIS_CALL and found[(a, d)]["basis"] == BASIS_SAME_UNIT
    assert (a, b) not in found
    assert found[(e, f)]["basis"] == TRANSFER_TAGS[STATE]
    assert found[(g, h)]["basis"] == BASIS_GLOBAL.format(name="g_state")
    assert found[(g, h)]["inputs"] == "전역 변수 `g_state`"
    assert "inputs" not in found[(a, c)]  # 값의 자리를 적지 않은 발견에는 붙지 않는다
    # `기타`끼리는 워커가 판단한다.
    assert (x, y) not in found and all(item["tag"] != OTHER for item in found.values())
    assert all(data.findings[source].capability.tag != OTHER for source, _ in found)


def test_fixture_tags_are_standard_tags():
    text = guideline()
    assert all(f"- {tag}" in text for tag in (*TRANSFER_TAGS, INPUT, LENGTH, ALLOC, WRITE, OTHER))


# ---------------------------------------------------------------- 프롬프트 (T3-02)


def bundle_payload(project) -> dict:
    plan_base(project)
    (wu,) = [w for w in project.queue.list("S3") if w.payload["bundle"] == "entry:U-000001"]
    return wu.payload


def write_policy(project, text: str = "# 범위\n원격에서 닿는 메모리 오염은 범위 안이다.\n"):
    """증적 묶음에 범위 문서를 둔다. 실행할 때는 `sync_policy`가 `policy/`에서 옮겨 온다."""
    path = project.directory / "evidence" / "policy" / "scope.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_prompt_follows_the_order_of_the_spec(project):
    """부록 C.3."""
    ids = project.ids
    payload = bundle_payload(project)
    prompt = build_escalate_prompt(project, payload, web_search="cached")
    order = [
        PURPOSE[:20],
        CRITERIA[:10],
        "## 선택한 공격 표면",
        "## 제보 범위 문서",
        "## 참고 자료",
        "## 할당된 발견",
        "## 연결 후보",
        ACCESS[:10],
        "## 할 일",
        INSTRUCTIONS[:10],
        "## 표준 태그",
    ]
    positions = [prompt.index(part) for part in order]
    assert positions == sorted(positions)
    heading = f"### {ids['header']} | 부실 코드 | 입력 검증 | 갈래 조력 | 단독 평가 대상"
    assert heading in prompt
    assert f"### {ids['copy']} | 부실 코드 | 범위를 벗어난 쓰기 | 갈래 직접 치명 |" in prompt
    assert "lib/libdemo.so 주소 0x5000 | 디스어셈블리 extracted/native/demo/asm/" in prompt
    assert "전제가 기대는 값: 인자 3" in prompt
    candidate_line = (
        f"- {ids['header']} → {ids['alloc']} | 태그: {LENGTH} | 구조적 근거: {BASIS_CALL} | "
        "값의 자리: 인자 2"
    )
    assert candidate_line in prompt
    assert "7:   len = *(unsigned __int16 *)(buf + 2);" in prompt  # 줄 번호를 붙인 코드
    # 호출 그래프에서 이 묶음에 해당하는 부분.
    assert "- net_recv\n  호출 대상: alloc_body, packet_init" in prompt
    assert "  호출하는 쪽: Java_com_demo_Native_sync, alloc_body" in prompt
    assert f"- {LENGTH}" in prompt.split("## 표준 태그", 1)[1]
    assert WEB_SEARCH_RULE in prompt  # WRK-06: 대상에서 나온 주소를 검색어로 쓰지 않는다
    assert WEB_SEARCH_RULE not in build_escalate_prompt(project, payload)


def test_prompt_puts_the_attacker_first(project):
    """SRF-16: 재료를 엮기 전에 공격자를 정하게 한다. 묶음의 뿌리와 공격자의 목록을 준다."""
    prompt = build_escalate_prompt(project, bundle_payload(project))
    assert CRITERIA.startswith("## 판정 기준\n\n### 조합의 순서: 공격자에서 출발한다")
    assert CRITERIA.index("### 조합의 순서") < CRITERIA.index("### 체인의 구성 규칙")
    assert "그 진입점에 값을 넣을 수 있는 공격자가 누구인지 먼저 정한다" in prompt
    assert "`attack_scenario`에 공격 시나리오를 한 문단으로 적는다" in prompt
    # ESC-26, SRF-17: 상태와 공격자 구분은 워커가 적지 않는다.
    assert "체인의 상태(`성립`, `조건부` 따위)와 공격자 구분은 네가 적지 않는다" in prompt
    reference = prompt.split("## 참고 자료", 1)[1].split("## 할당된 발견", 1)[0]
    config = project.config.escalate
    assert "[보고할 만한 공격자] " + ", ".join(config.reportable_attackers) in reference
    assert "[신뢰 주체] " + ", ".join(config.trusted_parties) in reference
    assert REMOTE in config.reportable_attackers and APP_LAYER not in config.reportable_attackers
    assert "[공격자로 다루는 신뢰 주체]" not in reference
    assert "[주어진 전제] 없다." in reference
    root = "- net_recv (U-000001): 무리 직접 입력, 종류 외부의 값을 읽는 함수, 경로 network"
    assert f"[이 묶음의 진입점 후보]\n{root}" in reference
    assert "[호출자 문맥] 없다." in reference
    assert '"이 묶음의 진입점 후보"마다, 그 진입점에 값을 넣을 수 있는 공격자를 먼저' in prompt


def test_prompt_lists_the_attackers_the_project_chose(tmp_path):
    text = (
        '[escalate]\nreportable_attackers = ["물리 접근"]\n'
        'trusted_parties = ["제조 공정의 기록 장치"]\n'
        'trusted_as_attacker = ["제작사의 서버(업데이트 서버 포함)"]\n'
    )
    with configured(tmp_path, text) as p:
        prompt = build_escalate_prompt(p, bundle_payload(p))
        assert "[보고할 만한 공격자] 물리 접근\n" in prompt
        assert "[신뢰 주체] 제조 공정의 기록 장치\n" in prompt
        assert "[공격자로 다루는 신뢰 주체] 제작사의 서버(업데이트 서버 포함) (" in prompt


def test_unassigned_bundle_has_no_root_in_the_prompt(project):
    plan_base(project)
    (payload,) = [w.payload for w in project.queue.list("S3") if w.payload["bundle"] == UNASSIGNED]
    prompt = build_escalate_prompt(project, payload)
    assert payload["root"] is None and "[이 묶음의 진입점 후보]" not in prompt
    assert "기계적으로 뽑힌 후보가 없다" in prompt


def test_policy_section_follows_the_policy_documents(project):
    """SRF-12: 범위 문서가 있을 때만 체인마다 범위를 판정하게 한다."""
    payload = bundle_payload(project)
    without = build_escalate_prompt(project, payload)
    assert NO_POLICY_RULE in without and POLICY_RULE not in without
    assert "[범위 문서]" not in without
    write_policy(project)
    with_documents = build_escalate_prompt(project, payload)
    assert POLICY_RULE in with_documents and NO_POLICY_RULE not in with_documents
    assert "[범위 문서]\n- policy/scope.md" in with_documents


def known_vuln(project, **extra) -> str:
    store = project.store
    fields = dict(
        id=store.next_id("F"),
        kind=FindingKind.KNOWN_VULN,
        category="알려진 취약점",
        rationale="zlib 1.2.11: inflate의 추가 필드 처리에서 범위를 벗어나 쓴다",
        known_vuln=KnownVuln(
            library="zlib",
            version="1.2.11",
            vuln_id="CVE-2022-37434",
            version_evidence="버전 문자열",
            binary_id=BINARY_ID,
            component="zlib",
        ),
        verified=["버전이 영향 범위에 든다"],
        unverified=[UNVERIFIED_BACKPORT, UNVERIFIED_PATCH, UNVERIFIED_REACH, "그 밖의 것"],
        origin=Origin(stage="S1", run_id="extract"),
    )
    fields.update(extra)
    store.add_finding(Finding(**fields))
    return fields["id"]


def test_known_vulnerabilities_are_offered_as_links(project):
    """ESC-16."""
    vuln = known_vuln(project)
    prompt = build_escalate_prompt(project, bundle_payload(project))
    assert f"### {vuln} | 알려진 취약점 | 알려진 취약점\n" in prompt
    assert "라이브러리: zlib 1.2.11 | CVE-2022-37434" in prompt
    assert "구성요소: zlib | 대상 바이너리: B-000001" in prompt
    assert "버전의 근거: 버전 문자열 | 수정 여부를 원문으로 확인하지 않음" in prompt


def test_prompt_version_changes_with_the_text(monkeypatch):
    """OPS-04."""
    before = prompt_version()
    assert before.startswith("escalate-") and prompt_version() == before
    monkeypatch.setattr(prompt_module, "CRITERIA", CRITERIA + "\n규칙을 하나 더한다.")
    changed = prompt_version()
    assert changed != before
    monkeypatch.setattr(prompt_module, "CRITERIA", CRITERIA)
    monkeypatch.setattr(prompt_module, "POLICY_RULE", POLICY_RULE + " 한 문장을 더한다.")
    assert prompt_version() not in (before, changed)


# ---------------------------------------------------------------- 출력 검증 (T3-03)


def check(project, payload, output):
    source = SourceCache(project.directory / "evidence")
    return validate_escalation(project, payload, output, source)


def valid_output(project, payload) -> dict:
    info = {
        "assess": payload["assess_ids"],
        "candidates": [(c["from"], c["to"]) for c in payload["candidates"]],
    }
    return default_output(info)


def test_worker_cannot_write_the_status_or_the_standing(project):
    """ESC-26, SRF-17: 상태와 공격자 구분은 스키마에 없다. 적어 내면 형식에 맞지 않는 응답이다."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    for name, value in (("status", "성립"), ("attacker_standing", "보고할 만한 공격자")):
        output["chains"] = [chain_draft(spec_links(project), **{name: value})]
        result = check(project, payload, output)
        assert not result.ok and "형식에 맞지 않는다" in result.error and name in result.error
    properties = escalate_schema()["$defs"]["ChainDraft"]["properties"]
    assert "status" not in properties and "attacker_standing" not in properties
    assert {"controller", "caller_assumptions", "attack_scenario"} <= set(properties)


def test_every_assigned_finding_needs_a_solo_assessment(project):
    """ESC-02, C.4."""
    payload = bundle_payload(project)
    assert payload["assess_ids"] == [*spec_links(project), project.ids["shared"]]
    output = valid_output(project, payload)
    assert check(project, payload, output).ok
    output["solo_assessments"].pop()
    result = check(project, payload, output)
    assert not result.ok and "단독 평가가 빠진" in result.error
    assert project.ids["shared"] in result.error


def test_every_candidate_needs_a_verdict(project):
    """ESC-03."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["candidate_verdicts"].pop()
    result = check(project, payload, output)
    assert not result.ok and "판정하지 않은 연결 후보" in result.error


def test_chain_links_must_point_at_registered_findings(project):
    ids = project.ids
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["chains"] = [chain_draft([ids["header"], "F-000999"])]
    assert "없는 발견" in check(project, payload, output).error
    reject_finding(project, ids["alloc"], "방어 코드가 있다")
    output["chains"] = [chain_draft([ids["header"], ids["alloc"]])]
    assert "조합에서 빠진 발견" in check(project, payload, output).error
    output["chains"] = [chain_draft([ids["header"], "N1"])]
    assert "`new_findings`에 없는 표지" in check(project, payload, output).error


def test_confirmed_grade_needs_every_link_verified_and_a_repro_draft(project):
    """ESC-13."""
    ids = project.ids
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    links = [ids["header"], ids["alloc"]]
    output["chains"] = [
        chain_draft(
            links, likelihood="확정(정적)", verified=False, repro_draft="실행하지 않은 초안"
        )
    ]
    assert "모든 고리가 원문으로 확인" in check(project, payload, output).error
    output["chains"] = [chain_draft(links, likelihood="확정(정적)")]
    assert "재현 입력의 초안" in check(project, payload, output).error
    output["chains"] = [
        chain_draft(links, likelihood="확정(정적)", repro_draft="실행하지 않은 초안")
    ]
    assert check(project, payload, output).ok
    output["missing_links"] = [missing_link(0)]
    assert "확정(정적) 등급인데 빠진 고리가 있다" in check(project, payload, output).error
    output["missing_links"] = []
    for broken in (
        chain_draft(links, attacker_model=[]),  # ESC-06
        chain_draft(links, attacker_model=["지나가던 사람"]),
        chain_draft(links, likelihood="90%"),  # ESC-10
        chain_draft(links, attack_scenario=""),  # SRF-16
        chain_draft(links, entry_surfaces=["deep-link"]),
    ):
        output["chains"] = [broken]
        assert "형식에 맞지 않는다" in check(project, payload, output).error
    for name in ("attack_scenario", "controller"):
        broken = chain_draft(links)
        del broken[name]
        output["chains"] = [broken]
        result = check(project, payload, output)
        assert "형식에 맞지 않는다" in result.error and name in result.error


def test_unknown_controller_needs_a_caller_assumption(project):
    """SRF-05: 값을 정하는 쪽이 `미상`이면 무엇을 가정했는지 적어야 한다. 없으면 불합격이다."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["chains"] = [chain_draft(spec_links(project), controller=UNKNOWN)]
    result = check(project, payload, output)
    assert not result.ok
    assert "체인 0: `controller`가 `미상`인데 `caller_assumptions`가 비어 있다" in result.error
    output["chains"][0]["caller_assumptions"] = [assumption()]
    result = check(project, payload, output)
    assert result.ok and result.dropped_fields == []
    (kept,) = result.extras[0].assumptions
    assert not kept.resolved and kept.function == "Java_com_demo_Native_sync"


def test_known_vulnerability_counts_as_verified_only_with_evidence(project):
    """ESC-16."""
    vuln = known_vuln(project)
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["chains"] = [chain_draft([project.ids["header"], vuln])]
    assert "도달을 확인한 위치" in check(project, payload, output).error
    output["chains"][0]["links"][1]["evidence"] = {
        "bundle_path": path_of("packet"),
        "line_start": 11,
        "line_end": 12,
    }
    assert check(project, payload, output).ok
    output["chains"][0]["links"][1]["evidence"]["bundle_path"] = f"{ROOT}/pseudo/none.c"
    assert "증적 묶음에 없다" in check(project, payload, output).error
    # 확인하지 못한 고리로 쓰는 데에는 근거 위치가 없어도 된다.
    output["chains"] = [chain_draft([project.ids["header"], vuln], verified=False)]
    assert check(project, payload, output).ok


def test_known_vulnerability_used_as_a_verified_link_is_marked_patch_checked(project):
    """ESC-16, SCP-18: 확인된 고리로 쓴 알려진 취약점은 수정 여부를 원문으로 확인한 것이다."""
    ids = project.ids
    vuln = known_vuln(project)
    other = known_vuln(project, rationale="확인하지 못한 고리로만 쓴다")

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            first = chain_draft([ids["header"], vuln])
            first["links"][1]["evidence"] = {
                "bundle_path": path_of("packet"),
                "line_start": 11,
                "line_end": 12,
            }
            second = chain_draft([ids["alloc"], other], likelihood="가능")
            second["links"][1]["verified"] = False
            default["chains"] = [first, second]
        return default

    run_escalate(project, FakeWorker(respond))
    checked = project.store.get_finding(vuln)
    assert checked.known_vuln.patch_checked
    assert f"수정 여부를 원문으로 확인함: {path_of('packet')} 11-12행" in checked.verified
    assert checked.unverified == ["그 밖의 것"]
    untouched = project.store.get_finding(other)
    assert not untouched.known_vuln.patch_checked and UNVERIFIED_PATCH in untouched.unverified


def test_new_findings_pass_the_same_citation_check_as_the_review(project):
    """ESC-07, REV-10."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["new_findings"] = [new_finding("N1", "jni", 5)]
    assert "단독 평가가 빠진" in check(project, payload, output).error  # 새 부실 코드도 평가한다
    output["solo_assessments"].append({"finding_id": "N1", **grade()})
    result = check(project, payload, output)
    assert result.ok and result.drafts["N1"].unit_id == "U-000007"
    output["new_findings"] = [new_finding("N1", "jni", 5, snippet="g_count = other(count);")]
    assert "원문" in check(project, payload, output).error
    output["new_findings"] = [new_finding("N1", "jni", 1)]  # 어느 함수에도 들지 않는 줄
    assert "검토 단위 하나의 안쪽이 아니다" in check(project, payload, output).error
    output["new_findings"] = [new_finding("N1", "jni", 5, bundle_path=f"{ROOT}/pseudo/none.c")]
    assert "파일이 증적 묶음에 없다" in check(project, payload, output).error
    # REV-30: 새로 찾은 부실 코드에도 전제가 기대는 값의 출처가 있어야 한다.
    output["new_findings"] = [new_finding("N1", "jni", 5, inputs=[])]
    assert "새 발견 N1이 형식에 맞지 않는다" in check(project, payload, output).error
    # 진입점에는 종류가 있어야 한다.
    entry = dict(kind="진입점", precondition=None, inputs=[])
    output["new_findings"] = [new_finding("N1", "jni", 5, **entry)]
    assert "새 발견 N1이 형식에 맞지 않는다" in check(project, payload, output).error
    output["new_findings"] = [new_finding("N1", "jni", 5, entry_kind="JNI 함수의 인자", **entry)]
    output["solo_assessments"].pop()
    assert check(project, payload, output).ok


def test_new_finding_cited_by_disassembly_lines_is_told_where_to_cite(project):
    """ESC-07: 함수 안이어도 디스어셈블리의 줄은 위치가 아니다. 어디로 적어야 하는지 알린다."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    native = project.store.get_unit("U-000007").native
    asm = project.directory / "evidence" / native.asm_path
    asm.parent.mkdir(parents=True, exist_ok=True)
    asm.write_text("\n".join(f"{0x7000 + 4 * n:08X}  NOP" for n in range(40)) + "\n")
    start = native.asm_line_start + 1
    output["new_findings"] = [
        new_finding("N1", "jni", 5, bundle_path=native.asm_path, line_start=start, line_end=start)
    ]
    output["solo_assessments"].append({"finding_id": "N1", **grade()})
    error = check(project, payload, output).error
    assert "디스어셈블리의 줄로 적었다" in error and "Java_com_demo_Native_sync" in error
    assert f"{path_of('jni')} 2-7행" in error
    # 어느 함수의 디스어셈블리도 아닌 줄은 앞의 문구 그대로이다.
    beyond = native.asm_line_end + 20
    output["new_findings"] = [
        new_finding("N1", "jni", 5, bundle_path=native.asm_path, line_start=beyond, line_end=beyond)
    ]
    assert "검토 단위 하나의 안쪽이 아니다" in check(project, payload, output).error


def test_rejected_response_is_told_why_on_the_next_attempt(project):
    """불합격한 사유를 다음 시도의 프롬프트에 싣는다. 싣지 않으면 같은 답이 되풀이된다."""
    prompts: list[str] = []

    class Recording(FakeWorker):
        def call(self, prompt, schema, **kwargs):
            prompts.append(prompt)
            return super().call(prompt, schema, **kwargs)

    seen = {"n": 0}

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and project.ids["header"] in info["assess"]:
            seen["n"] += 1
            if seen["n"] == 1:
                default["new_findings"] = [new_finding("N1", "jni", 1)]  # 함수 밖의 줄
        return default

    summary = run_escalate(project, Recording(respond))
    assert summary.failed_attempts == 1 and len(events(project, "escalate_rejected")) == 1
    told = [p for p in prompts if "## 앞서 낸 결과가 불합격한 사유" in p]
    assert len(told) == 1 and "검토 단위 하나의 안쪽이 아니다" in told[0]
    assert "디스어셈블리(`asm/`)의 줄은 위치로 적지 않는다" in told[0]


def test_opened_locations_must_exist(project):
    """ESC-19."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["opened"] = [{"bundle_path": path_of("recv"), "line_start": 1, "line_end": 10}]
    assert check(project, payload, output).ok
    output["opened"] = [{"bundle_path": f"{ROOT}/pseudo/none.c", "line_start": 1, "line_end": 2}]
    assert "열람한 위치" in check(project, payload, output).error


# ---------------------------------------------------------------- 보조 필드 (WRK-13)


def test_asm_range_outside_the_function_is_dropped_alone(project):
    """EVD-10: 고리의 주소 범위는 그 발견이 든 함수의 범위 안이어야 한다. 아니면 그것만 버린다."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    draft = chain_draft(spec_links(project), memory=MEMORY)
    draft["links"][0].update(asm_start="0x1010", asm_end="0x1004")  # 뒤바뀐 것은 바로잡는다
    draft["links"][1].update(asm_start="0x5010", asm_end="0x5020")  # 다른 함수의 주소
    draft["links"][2].update(asm_start="503c", asm_end="0x5040")  # 끝이 함수의 범위를 넘는다
    output["chains"] = [draft]
    result = check(project, payload, output)
    assert result.ok  # 체인과 평가는 받아들인다
    ranges = result.extras[0].asm_ranges
    assert set(ranges) == {0} and (ranges[0].start, ranges[0].end) == (0x1004, 0x1010)
    first, second = result.dropped_fields
    assert "체인 0의 고리 2: 주소 범위 0x5010~0x5020가" in first
    assert "범위(0x3000~0x3040) 밖이어서 버렸다" in first
    assert "체인 0의 고리 3" in second and "0x503c~0x5040" in second

    draft["links"][2].update(asm_start="여기", asm_end=None)
    result = check(project, payload, output)
    assert result.ok and "주소 범위를 읽을 수 없어 버렸다" in result.dropped_fields[1]
    draft["links"][2].update(asm_start="0x503f", asm_end=None)  # 한쪽만 적으면 명령 하나이다
    result = check(project, payload, output)
    assert (result.extras[0].asm_ranges[2].start, result.extras[0].asm_ranges[2].end) == (
        0x503F,
        0x503F,
    )


def test_confirmed_memory_chain_needs_a_checked_asm_range(project):
    """6.1절: 메모리 오염을 다루는 체인의 `확정(정적)`은 디스어셈블리로도 확인한 것이어야 한다."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    confirmed = dict(likelihood="확정(정적)", repro_draft="실행하지 않은 초안", memory=MEMORY)
    draft = chain_draft(spec_links(project), **confirmed)
    output["chains"] = [draft]
    result = check(project, payload, output)
    assert not result.ok and "메모리 오염을 다루는 체인을 확정(정적)으로 적었지만" in result.error
    draft["links"][2].update(asm_start="0x9000", asm_end="0x9010")  # 대조를 통과하지 못한다
    assert "대조를 통과한 고리가 없다" in check(project, payload, output).error
    draft["links"][2].update(asm_start="0x5010", asm_end="0x5024")
    result = check(project, payload, output)
    assert result.ok and result.dropped_fields == []
    # 메모리 오염을 다루지 않는 체인과 `유력`인 체인에는 주소 범위가 없어도 된다.
    output["chains"] = [chain_draft(spec_links(project), **(confirmed | {"memory": None}))]
    assert check(project, payload, output).ok
    output["chains"] = [chain_draft(spec_links(project), memory=MEMORY)]
    assert check(project, payload, output).ok


def test_confirmed_caller_needs_evidence_that_exists(project):
    """SRF-08: 확인된 호출자로 푼 가정은 근거 위치를 대조한다. 실패하면 풀리지 않은 것으로 둔다."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    confirmed = dict(resolved=True, resolution="확인된 호출자", resolution_note="호출 지점을 봄")
    here = {"bundle_path": path_of("jni"), "line_start": 5, "line_end": 5}
    nowhere = {"bundle_path": "context/App.java", "line_start": 3, "line_end": 4}
    output["chains"] = [
        chain_draft(
            spec_links(project),
            caller_assumptions=[
                assumption(**confirmed, resolution_evidence=here),
                assumption(position="인자 2", **confirmed),
                assumption(position="인자 1", **confirmed, resolution_evidence=nowhere),
                assumption(function="debug_dump", position="인자 1", resolved=True),
                assumption(function="add_size", position="인자 1"),
            ],
        )
    ]
    result = check(project, payload, output)
    assert result.ok
    kept = result.extras[0].assumptions
    assert [a.resolved for a in kept] == [True, False, False, False, False]
    assert kept[0].resolution is ResolutionKind.CONFIRMED_CALLER
    assert kept[0].resolution_evidence.bundle_path == path_of("jni")
    assert all(a.resolution is None and a.resolution_evidence is None for a in kept[1:])
    missing, absent, premise = result.dropped_fields
    assert "Java_com_demo_Native_sync의 인자 2" in missing and "근거 위치가 없다" in missing
    assert "풀리지 않은 것으로 둔다" in absent and "증적 묶음에 없다: context/App.java" in absent
    # 주어진 전제로 푸는 것은 오케스트레이터가 통제 인자 명세와 맞추어 한다.
    assert "debug_dump의 인자 1" in premise and "통제 인자 명세에 맞는 항목이 없어" in premise


def test_policy_verdict_must_point_into_the_policy_documents(project):
    """SRF-14: 범위 판정의 근거가 범위 문서에 없으면 `불명`으로 둔다."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)

    def verdict(scope: str, path: str | None, start: int = 1, end: int = 2):
        ref = {"path": path, "line_start": start, "line_end": end} if path else None
        draft = chain_draft(spec_links(project))
        draft["policy_scope"] = {"scope": scope, "ref": ref, "reason": "문서의 항목에 맞추었다"}
        output["chains"] = [draft]
        return check(project, payload, output)

    # 범위 문서가 없으면 범위 판정을 하지 않는다.
    result = verdict("범위 안", "policy/scope.md")
    assert result.ok and result.extras[0].policy_scope is None and result.dropped_fields == []

    write_policy(project)
    result = verdict("범위 안", "policy/scope.md")
    kept = result.extras[0].policy_scope
    assert result.ok and result.dropped_fields == []
    assert (kept.scope, kept.ref.path, kept.ref.line_start) == ("범위 안", "scope.md", 1)
    assert verdict("범위 밖", "scope.md").extras[0].policy_scope.scope == "범위 밖"

    for path, start, problem in (
        ("policy/none.md", 1, "범위 문서에 없는 파일이다: policy/none.md"),
        (path_of("recv"), 1, "범위 문서에 없는 파일이다"),
        ("policy/scope.md", 90, "줄 번호가 문서의 범위를 벗어난다"),
        (None, 1, "근거가 된 문서의 위치가 없다"),
    ):
        result = verdict("범위 안", path, start, start)
        kept = result.extras[0].policy_scope
        assert result.ok and kept.scope == "불명" and kept.ref is None
        assert "워커는 `범위 안`으로 적었으나" in kept.reason and problem in kept.reason
        (note,) = result.dropped_fields
        assert "체인 0: 범위 판정 `범위 안`의 근거를 대조하지 못했다" in note and problem in note

    # 워커가 스스로 `불명`으로 적은 것은 그대로 받는다. 판정을 적지 않으면 `불명`으로 둔다.
    result = verdict("불명", None)
    assert result.extras[0].policy_scope.scope == "불명" and result.dropped_fields == []
    output["chains"] = [chain_draft(spec_links(project))]
    result = check(project, payload, output)
    assert result.ok and result.extras[0].policy_scope.scope == "불명"
    assert "워커가 범위 판정을 적지 않았다" in result.dropped_fields[0]


def write_exports(project, *names: str) -> None:
    evidence = project.directory / "evidence"
    table = evidence / ROOT / "index" / "exports.tsv"
    table.parent.mkdir(parents=True, exist_ok=True)
    rows = [f"{0x1000 * (n + 1):#x}\t{json.dumps(name)}" for n, name in enumerate(names)]
    table.write_text("\n".join(["address\tname", *rows]) + "\n", encoding="utf-8")
    (evidence / LIBRARIES_JSON).write_text(json.dumps([{"directory": ROOT}]), encoding="utf-8")


def test_affected_api_must_be_an_exported_function(project):
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    names = ["net_recv", "Java_com_demo_Native_sync(JNIEnv *, jobject, int)", "copy_body"]
    output["chains"] = [chain_draft(spec_links(project), affected_api=names)]
    # 내보낸 함수의 표가 없으면 대조할 것이 없어 그대로 받는다.
    result = check(project, payload, output)
    assert result.extras[0].affected_api == names and result.dropped_fields == []

    write_exports(project, "net_recv", "Java_com_demo_Native_sync")
    result = check(project, payload, output)
    assert result.ok and result.extras[0].affected_api == names[:2]
    assert result.dropped_fields == [
        "체인 0: `affected_api`의 `copy_body`은 대상이 내보내는 함수가 아니어서 버렸다"
    ]


def test_dropped_auxiliary_fields_are_recorded_and_the_chain_is_kept(project):
    """WRK-13: 보조 필드를 버려도 결과는 받아들이고, 무엇을 왜 버렸는지 작업 기록에 남긴다."""
    ids = project.ids
    write_exports(project, "net_recv")

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            draft = chain_draft(
                spec_links(project),
                memory=MEMORY,
                affected_api=["net_recv", "copy_body"],
                caller_assumptions=[assumption(resolved=True, resolution="확인된 호출자")],
            )
            draft["links"][2].update(asm_start="0x9000", asm_end="0x9010")
            draft["links"][0].update(asm_start="0x1004", asm_end="0x1010")
            default["chains"] = [draft]
        return default

    summary = run_escalate(project, FakeWorker(respond))
    assert summary.failed_attempts == 0 and events(project, "escalate_rejected") == []
    (chain,) = project.store.list_chains()
    assert chain.links[0].asm_range.start == 0x1004 and chain.links[2].asm_range is None
    assert chain.affected_api == ["net_recv"] and chain.memory.region == "힙"
    assert chain.status is ChainStatus.CONDITIONAL  # 가정은 풀리지 않은 채로 남았다
    record = record_of(project, "S3-000001")
    assert len(record.dropped_fields) == 3
    assert "고리 3: 주소 범위" in record.dropped_fields[0]
    assert "근거 위치가 없다" in record.dropped_fields[1]
    assert "`copy_body`" in record.dropped_fields[2]
    (logged,) = events(project, "escalate_field_dropped")
    assert logged["work_unit"] == "S3-000001" and logged["count"] == 3


# ---------------------------------------------------------------- 상태와 공격자 구분 (6.3절, 6.4절)


def test_status_rules_apply_from_the_top():
    """6.3절: 위에서부터 먼저 맞는 것이 상태이다."""
    outsider = ControllerClaim.model_validate(OUTSIDER)
    unknown = ControllerClaim.model_validate(UNKNOWN)
    trusted = ControllerClaim.model_validate(TRUSTED)
    open_one = [CallerAssumption.model_validate(assumption())]
    solved = [
        CallerAssumption.model_validate(
            assumption(resolved=True, resolution="주어진 전제", resolution_note="명세")
        )
    ]
    likely, possible, low = Likelihood.LIKELY, Likelihood.POSSIBLE, Likelihood.LOW

    def status(*args) -> ChainStatus:
        return chain_status(*args)[0]

    assert status(likely, 0, outsider, []) is ChainStatus.ESTABLISHED
    assert status(Likelihood.CONFIRMED, 0, outsider, solved) is ChainStatus.ESTABLISHED
    # 빠진 고리와 낮은 등급이 가장 먼저이다.
    assert status(likely, 1, trusted, open_one) is ChainStatus.NOT_ESTABLISHED
    assert status(possible, 0, outsider, []) is ChainStatus.NOT_ESTABLISHED
    assert status(low, 0, trusted, []) is ChainStatus.NOT_ESTABLISHED
    # 그다음이 신뢰 주체이다. 가정이 남아 있어도 신뢰 주체 전제이다.
    assert chain_status(likely, 0, trusted, open_one) == (
        ChainStatus.TRUSTED_PREMISE,
        REASON_TRUSTED,
    )
    assert chain_status(likely, 0, outsider, open_one) == (
        ChainStatus.CONDITIONAL,
        REASON_ASSUMPTIONS.format(count=1),
    )
    # 값을 정하는 쪽이 `미상`이면 확인된 호출자로 가정이 모두 풀려도 조건부이다. 호출자를
    # 확인한 것은 값이 전달되는 길을 보인 것이지 누가 정하는지를 밝힌 것이 아니다.
    here = {"bundle_path": path_of("jni"), "line_start": 5, "line_end": 5}
    confirmed = [
        CallerAssumption.model_validate(
            assumption(resolved=True, resolution="확인된 호출자", resolution_evidence=here)
        )
    ]
    unknown_stays = (ChainStatus.CONDITIONAL, REASON_UNKNOWN_CONTROLLER)
    assert chain_status(likely, 0, unknown, confirmed) == unknown_stays
    assert chain_status(likely, 0, unknown, []) == unknown_stays
    # 주어진 전제가 가정을 풀었으면 `미상`이어도 성립이고, 전제에 기댄 것을 사유로 남긴다.
    leaning = (ChainStatus.ESTABLISHED, REASON_GIVEN_PREMISE)
    assert chain_status(likely, 0, unknown, solved) == leaning
    assert chain_status(likely, 0, unknown, solved + confirmed) == leaning
    # 풀리지 않은 가정이 하나라도 남으면 전제가 있어도 조건부이다.
    assert chain_status(likely, 0, unknown, solved + open_one) == (
        ChainStatus.CONDITIONAL,
        REASON_ASSUMPTIONS.format(count=1),
    )
    # 값을 정하는 쪽을 아예 적지 않은 체인은 전제로 가정이 풀려도 조건부이다.
    assert status(likely, 0, None, []) is ChainStatus.CONDITIONAL
    assert chain_status(likely, 0, None, solved) == (ChainStatus.CONDITIONAL, REASON_NO_CONTROLLER)


def test_standing_rules_apply_from_the_top(project):
    """6.4절: 상태와는 따로 매긴다."""
    reportable = project.config.escalate.reportable_attackers
    unconfirmed = [CallerAssumption.model_validate(assumption())]
    contract = [CallerAssumption.model_validate(assumption(kind="계약 위반"))]
    solved_contract = [
        CallerAssumption.model_validate(
            assumption(kind="계약 위반", resolved=True, resolution="주어진 전제")
        )
    ]
    established, conditional = ChainStatus.ESTABLISHED, ChainStatus.CONDITIONAL
    good, other = AttackerStanding.REPORTABLE, AttackerStanding.OTHER

    assert attacker_standing(established, [REMOTE], [], reportable) is good
    assert attacker_standing(ChainStatus.TRUSTED_PREMISE, [REMOTE], [], reportable) is other
    # `통제 미확인` 가정만 남은 조건부 체인은 보고할 만한 공격자로 둔다.
    assert attacker_standing(conditional, [REMOTE], unconfirmed, reportable) is good
    assert attacker_standing(conditional, [REMOTE], contract, reportable) is other
    assert attacker_standing(established, [REMOTE], solved_contract, reportable) is good
    # 공격자 전제가 여럿이면 하나라도 목록에 있으면 된다.
    assert attacker_standing(established, [PHYSICAL], [], reportable) is other
    assert attacker_standing(established, [APP_LAYER], [], reportable) is other
    assert attacker_standing(established, [APP_LAYER, REMOTE], [], reportable) is good
    assert attacker_standing(established, [REMOTE], [], (PHYSICAL,)) is other


def test_chain_is_registered_and_the_gate_opens(project):
    """3단계 종료 조건: 체인이 등록되고 G3이 열린다."""
    ids = project.ids
    worker = FakeWorker(spec_chain(project))
    summary = run_escalate(project, worker)

    assert summary.status == "완료" and summary.stage == "S4"
    assert worker.kinds() == [KIND_BUNDLE] * 2 + [KIND_ESCALATE]
    (chain,) = project.store.list_chains()
    assert chain.id == "C-000001" and chain.status is ChainStatus.ESTABLISHED
    assert chain.status_reason is None
    assert chain.attacker_standing is AttackerStanding.REPORTABLE
    assert [link.finding_id for link in chain.links] == spec_links(project)
    assert chain.controller.who == "외부인" and chain.attack_scenario
    assert chain.entry_surfaces == ["network"] and chain.attacker_model == [REMOTE]
    assert chain.escalation_attempts[0].failure_reason  # ESC-08: 시도와 실패 사유를 남긴다
    assert chain.origin.work_unit_id == "S3-000001"
    # ESC-02: 모든 부실 코드에 단독 평가가 하나씩 있다.
    assert sorted(a.finding_id for a in project.store.list_assessments()) == sorted(ids.values())
    snapshot = stages.read_snapshot(project.store)
    assert snapshot.exploration_finished and stages.gate_g3(snapshot).open
    # ESC-09: 확대해도 달라진 것이 없어 끝났고, 사유가 남는다.
    state = load_state(project)
    assert state["reason"] == summary.finish_reason == REASON_NOTHING_NEW
    assert [h["new_chains"] for h in state["history"]] == [1, 0]
    # WRK-06, ESC-19: 증적 묶음의 루트에서 실행하고, 이 단계만 색인 웹 검색을 켠다.
    assert {str(call["cwd"]) for call in worker.calls} == {str(project.directory / "evidence")}
    assert {call["web_search"] for call in worker.calls} == {"cached"}
    record = record_of(project, "S3-000001")
    assert record.chain_ids == ["C-000001"] and len(record.candidate_verdicts) == 2
    assert record.dropped_fields == [] and summary.bundle_plan["bundles"] == 2
    assert summary.control_problems == []


ATTEMPT = {
    "direction": "주소 누출과 결합해 코드 실행으로",
    "result": "실패",
    "failure_reason": "주소를 알아낼 프리미티브가 없다",
}


def forgetful_expansion(project):
    """영향 확대에서 대상 체인을 다시 적으면서 `replaces`를 비우는 응답."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [chain_draft(spec_links(project))]
        if info["kind"] == KIND_ESCALATE:
            default["chains"] = [chain_draft(spec_links(project), escalation_attempts=[ATTEMPT])]
        return default

    return respond


def test_expansion_that_forgets_replaces_still_lands_on_its_chain(project):
    """ESC-08: 대상 체인을 같은 고리로 다시 적었으면 `replaces`가 비어도 대상을 고쳐 쓴 것이다."""
    worker = FakeWorker(forgetful_expansion(project))
    assert run_escalate(project, worker).stage == "S4"
    assert worker.kinds() == [KIND_BUNDLE] * 2 + [KIND_ESCALATE]
    (chain,) = project.store.list_chains()
    assert chain.status is ChainStatus.ESTABLISHED
    assert [a.failure_reason for a in chain.escalation_attempts] == [ATTEMPT["failure_reason"]]
    record = record_of(project, "S3-000003")
    assert record.replaced_chain_ids == [chain.id] and record.merged_chain_ids == []
    # 버려진 것이 없으므로 다시 불러도 할 일이 없다.
    again = FakeWorker()
    assert run_escalate(project, again).status == "해당 없음" and again.calls == []


def test_expansion_whose_result_was_dropped_is_done_again(project):
    """앞선 판이 버린 영향 확대(대상이 합쳐진 체인으로만 남은 기록)는 한 번 더 한다."""
    assert run_escalate(project, FakeWorker(spec_chain(project))).stage == "S4"
    (chain,) = project.store.list_chains()
    # 앞선 판이 남긴 꼴로 되돌린다. 체인에는 시도가 적히지 않았고 기록에는 합쳐졌다고만 남았다.
    lost = record_of(project, "S3-000003").model_copy(
        update={"replaced_chain_ids": [], "merged_chain_ids": [chain.id]}
    )
    project.store.execute(
        "UPDATE escalations SET data = ? WHERE work_unit_id = ?",
        [lost.model_dump_json(), "S3-000003"],
    )
    project.store.save_chain(chain.model_copy(update={"escalation_attempts": []}))

    worker = FakeWorker(forgetful_expansion(project))
    summary = run_escalate(project, worker)
    assert worker.kinds() == [KIND_ESCALATE] and worker.calls[0]["chain_id"] == chain.id
    assert events(project, "escalate_lost_found") == [{"chains": [chain.id]}]
    assert len(project.store.get_chain(chain.id).escalation_attempts) == 1
    assert record_of(project, "S3-000004").replaced_chain_ids == [chain.id]
    assert summary.stage == "S4"
    # 다시 한 결과가 남았으므로 되풀이하지 않는다.
    again = FakeWorker()
    assert run_escalate(project, again).status == "해당 없음" and again.calls == []
    assert len(events(project, "escalate_lost_found")) == 1


def test_finished_bundle_can_be_run_once_more(project):
    """끝난 묶음 작업을 지정해 같은 내용으로 한 번 더 돌린다. 본래 작업과 탐색은 그대로 둔다."""
    ids = project.ids
    assert run_escalate(project, FakeWorker(spec_chain(project))).stage == "S4"
    (first,) = project.store.list_chains()
    origin = first.origin.work_unit_id
    before = project.queue.get(origin)
    rounds = load_state(project)["round"]

    def respond(info, default):
        # 이번에는 다른 체인을 낸다. 앞서 낸 체인은 다시 적지 않는다.
        if info["kind"] == KIND_BUNDLE:
            default["chains"] = [chain_draft([ids["shared"]])]
        return default

    worker = FakeWorker(respond)
    summary = run_again(project, worker, [origin])
    assert worker.kinds() == [KIND_BUNDLE]
    (item,) = summary.again
    assert item["origin"] == origin and item["state"] == "완료"
    assert item["new_chains"] == ["C-000002"] and item["work_unit"] != origin
    again = project.queue.get(item["work_unit"])
    assert again.payload["again_of"] == origin
    assert again.payload["finding_ids"] == before.payload["finding_ids"]
    assert again.payload["assess_ids"] == before.payload["assess_ids"]
    # 본래 작업, 앞서 낸 체인, 탐색의 라운드는 그대로이다.
    assert project.queue.get(origin).state == before.state
    assert project.store.get_chain(first.id).status is ChainStatus.ESTABLISHED
    assert load_state(project)["round"] == rounds
    assert summary.stage == "S4"
    # 새로 성립한 체인의 영향 확대는 옵션 없는 실행이 한다 (ESC-08).
    later = FakeWorker(spec_chain(project))
    assert run_escalate(project, later).stage == "S4"
    assert later.kinds() == [KIND_ESCALATE] and later.calls[0]["chain_id"] == "C-000002"


def test_rerun_that_keeps_failing_is_closed_without_splitting(project):
    """다시 돌린 작업이 시도를 다 쓰면 나누지 않고 닫는다. 사용자 요청도 만들지 않는다."""
    assert run_escalate(project, FakeWorker(spec_chain(project))).stage == "S4"
    (first,) = project.store.list_chains()
    origin = first.origin.work_unit_id
    units = len(project.queue.list("S3"))
    requests = len(project.requests.pending())

    def respond(info, default):
        return WorkerResult(ok=False, error="막힘", blocked=True)

    worker = FakeWorker(respond)
    summary = run_again(project, worker, [origin])
    (item,) = summary.again
    assert item["state"] == "실패" and "막힘" in item["error"]
    assert len(worker.calls) == project.config.escalate.max_attempts
    assert len(project.queue.list("S3")) == units + 1  # 다시 돌린 작업 하나뿐이다
    assert len(project.requests.pending()) == requests
    assert project.store.get_chain(first.id).status is ChainStatus.ESTABLISHED
    assert summary.stage == "S4"
    # 닫힌 뒤 같은 ID로 부르면 새 작업으로 처음부터 돌린다.
    again = run_again(project, FakeWorker(spec_chain(project)), [origin])
    assert again.again[0]["state"] == "완료" and again.again[0]["work_unit"] != item["work_unit"]


def test_only_finished_bundle_work_can_be_run_again(project):
    assert run_escalate(project, FakeWorker(spec_chain(project))).stage == "S4"
    worker = FakeWorker()
    with pytest.raises(EscalateError, match="취약점 키우기의 작업 단위가 아니다"):
        run_again(project, worker, ["S3-999999"])
    with pytest.raises(EscalateError, match="묶음 작업이 아니다"):
        run_again(project, worker, ["S3-000003"])  # 영향 확대 작업
    with pytest.raises(EscalateError, match="하나 이상"):
        run_again(project, worker, [])
    assert worker.calls == []


def test_unresolved_caller_assumption_makes_the_chain_conditional(project):
    """6.3절, ESC-08: 가정이 남았거나 값을 정하는 쪽이 `미상`이면 조건부이고, 확대하지 않는다."""
    ids = project.ids
    here = {"bundle_path": path_of("jni"), "line_start": 5, "line_end": 5}

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                chain_draft(spec_links(project), caller_assumptions=[assumption()]),
                chain_draft([ids["shared"]], controller=UNKNOWN, caller_assumptions=[assumption()]),
                chain_draft(
                    [ids["alloc"]],
                    controller=UNKNOWN,
                    caller_assumptions=[
                        assumption(
                            resolved=True, resolution="확인된 호출자", resolution_evidence=here
                        )
                    ],
                ),
            ]
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    chains = project.store.list_chains()
    assert [c.status for c in chains] == [ChainStatus.CONDITIONAL] * 3
    assert chains[0].status_reason == chains[1].status_reason == REASON_ASSUMPTIONS.format(count=1)
    assert chains[2].status_reason == REASON_UNKNOWN_CONTROLLER
    assert chains[2].caller_assumptions[0].resolution is ResolutionKind.CONFIRMED_CALLER
    # 6.4절: `통제 미확인` 가정만 남은 조건부 체인은 보고할 만한 공격자로 둔다.
    assert {c.attacker_standing for c in chains} == {AttackerStanding.REPORTABLE}
    # 조건부 체인에는 영향 확대를 하지 않는다. 그래도 단계는 끝난다.
    assert worker.kinds() == [KIND_BUNDLE] * 2
    assert summary.finish_reason == REASON_NOTHING_LEFT and summary.stage == "S4"
    assert stages.gate_g3(stages.read_snapshot(project.store)).open


def test_trusted_controller_gives_a_trusted_premise_chain(project):
    """6.3절, ESC-08: 신뢰 주체만이 값을 정하는 체인은 남기되 따로 두고, 확대하지 않는다."""
    worker = FakeWorker(spec_chain(project, controller=TRUSTED, entry_surfaces=[]))
    summary = run_escalate(project, worker)
    (chain,) = project.store.list_chains()
    assert chain.status is ChainStatus.TRUSTED_PREMISE and chain.status_reason == REASON_TRUSTED
    assert chain.attacker_standing is AttackerStanding.OTHER and chain.entry_surfaces == []
    assert KIND_ESCALATE not in worker.kinds() and summary.stage == "S4"


def test_standing_follows_the_assumptions_and_the_reportable_list(project):
    """6.4절: 계약을 어기는 호출자, 목록 밖의 공격자는 `그 밖의 공격자`이다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                chain_draft([ids["header"]], caller_assumptions=[assumption(kind="계약 위반")]),
                chain_draft([ids["alloc"]], attacker_model=[PHYSICAL]),
                chain_draft([ids["copy"]], attacker_model=[APP_LAYER]),
                chain_draft([ids["shared"]], attacker_model=[APP_LAYER, REMOTE]),
            ]
        return default

    run_escalate(project, FakeWorker(respond))
    contract, physical, app_layer, mixed = project.store.list_chains()
    assert contract.status is ChainStatus.CONDITIONAL
    assert contract.attacker_standing is AttackerStanding.OTHER
    assert physical.status is app_layer.status is ChainStatus.ESTABLISHED
    assert physical.attacker_standing is app_layer.attacker_standing is AttackerStanding.OTHER
    assert mixed.attacker_standing is AttackerStanding.REPORTABLE


# ---------------------------------------------------------------- 실행과 라운드 (T3-05)


def test_same_chain_from_two_bundles_is_registered_once(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE:
            default["chains"] = [chain_draft([ids["shared"]])]
        return default

    worker = FakeWorker(respond)
    run_escalate(project, worker)
    owners = [call for call in worker.calls if ids["shared"] in call["assess"]]
    assert len(owners) == 1  # 단독 평가는 그 발견이 실린 묶음에서 한 번이다
    assert len(project.store.list_chains()) == 1  # 두 묶음이 같은 체인을 내도 하나만 둔다
    merged = [record_of(project, wu).merged_chain_ids for wu in ("S3-000001", "S3-000002")]
    assert sorted(merged) == [[], ["C-000001"]]


def test_missing_link_becomes_the_next_rounds_work(project):
    """ESC-07, ORC-03: 빠진 고리에 적힌 곳이 다음 라운드의 작업 단위가 된다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [chain_draft([ids["header"], ids["alloc"]], likelihood="가능")]
            default["missing_links"] = [missing_link(0)]
        if info["kind"] == KIND_MISSING:
            assert "- U-000007: Java_com_demo_Native_sync" in info["prompt"]
            assert "| 2-7행 | 주소 0x7000" in info["prompt"]
            assert "필요한 능력: 버퍼의 끝을 넘어 쓴다" in info["prompt"]
            default["new_findings"] = [new_finding("N1", "jni", 5)]
            default["solo_assessments"] = [{"finding_id": "N1", **grade()}]
            default["chains"] = [
                chain_draft([ids["header"], ids["alloc"], "N1"], replaces=info["chain_id"])
            ]
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    assert worker.kinds() == [KIND_BUNDLE] * 2 + [KIND_MISSING, KIND_ESCALATE]
    (chain,) = project.store.list_chains()
    found = chain.links[2].finding_id
    assert chain.status is ChainStatus.ESTABLISHED and found not in ids.values()
    finding = project.store.get_finding(found)
    assert finding.origin.stage == "S3" and finding.location[0].symbol == UNITS[7][3]
    assert finding.location[0].native.virtual_address == 0x7000 and finding.tier is Tier.ASSIST
    assert found in {a.finding_id for a in project.store.list_assessments()}
    assert summary.stage == "S4" and stages.gate_g3(stages.read_snapshot(project.store)).open
    rounds = [h["round"] for h in load_state(project)["history"]]
    assert rounds == [1, 2, 3]


def test_new_finding_on_recorded_lines_joins_the_existing_one(project):
    """EVD-08: 여러 묶음의 워커가 같은 곳을 적어 내도 발견은 하나만 둔다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE:
            # 묶음마다 이미 기록된 줄(alloc_body의 11행)을 다른 분류로 다시 적어 낸다.
            default["new_findings"] = [new_finding("N1", "packet", 11, category="로직 오류")]
            default["solo_assessments"].append({"finding_id": "N1", **grade()})
            default["chains"] = [chain_draft([ids["header"], "N1"], likelihood="가능")]
        return default

    run_escalate(project, FakeWorker(respond))
    assert len(project.store.list_findings()) == len(ids)
    (chain,) = project.store.list_chains()
    assert [link.finding_id for link in chain.links] == [ids["header"], ids["alloc"]]


def test_unestablished_chain_keeps_its_missing_link(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [chain_draft([ids["header"]])]
            default["missing_links"] = [missing_link(0, capability="c", next_locations=[])]
        return default

    summary = run_escalate(project, FakeWorker(respond))
    (chain,) = project.store.list_chains()
    assert chain.status is ChainStatus.NOT_ESTABLISHED and chain.missing_links[0].capability == "c"
    assert chain.status_reason == "빠진 고리가 1개 있다"
    # 찾아볼 곳도, 확대할 성립한 체인도 없으므로 1라운드에서 끝난다.
    assert summary.finish_reason == REASON_NOTHING_LEFT and summary.stage == "S4"


def test_rounds_stop_at_the_configured_number(tmp_path):
    """ESC-09."""
    with configured(tmp_path, "[escalate]\nmax_rounds = 1\n") as p:
        grades = iter(["중간", "높음", "치명"])

        def respond(info, default):
            default = spec_chain(p)(info, default)
            if info["kind"] == KIND_ESCALATE:
                default["chains"][0]["impact"]["grade"] = next(grades)  # 매번 달라진다
            return default

        worker = FakeWorker(respond)
        summary = run_escalate(p, worker)
        assert summary.finish_reason == REASON_ROUND_LIMIT
        assert worker.kinds().count(KIND_ESCALATE) == 1
        assert p.store.list_chains()[0].impact.grade == "중간"


def test_interrupted_run_resumes_without_repeating_work(project):
    """OPS-01, AC-08: 다시 시작해도 끝난 묶음을 다시 계획하지 않는다."""
    worker = FakeWorker(spec_chain(project))
    first = run_escalate(project, worker, should_stop=lambda: len(worker.calls) >= 1)
    assert first.status == "일시 정지" and first.stage == "S3"
    assert not stages.gate_g3(stages.read_snapshot(project.store)).open
    done = len(worker.calls)
    assert plan_base(project) == []
    second = run_escalate(project, worker)
    assert second.stage == "S4"
    assert len(worker.calls) == 3  # 묶음 둘과 확대 하나. 끝난 작업은 다시 하지 않는다
    assert done < 3 and len(project.store.list_chains()) == 1
    assert len([wu for wu in project.queue.list("S3") if wu.kind == KIND_BUNDLE]) == 2
    third = run_escalate(project, worker)
    assert third.status == "해당 없음" and len(worker.calls) == 3


def test_stage_must_be_reached_first(project):
    """AC-01."""
    project.store.set_meta(stages.META_STAGE, "S2")
    worker = FakeWorker()
    summary = run_escalate(project, worker)
    assert summary.status == "시작할 수 없음" and worker.calls == []


FLAGGED = "This content was flagged for possible cybersecurity risk."


def blocked_once(project):
    """머리의 길이를 맡은 묶음의 첫 호출만 제공자의 안전 필터에 막히는 응답 함수."""
    seen = {"n": 0}

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and project.ids["header"] in info["assess"]:
            seen["n"] += 1
            if seen["n"] == 1:
                return WorkerResult(
                    ok=False,
                    error=FLAGGED,
                    blocked=True,
                    session_id="session-blocked",
                    tool_calls=1,
                    seconds=12.0,
                    transcript=(
                        {
                            "type": "command_execution",
                            "command": "sed -n 1,9p recv.c",
                            "output": "len = *(buf + 2);",
                            "exit_code": 0,
                        },
                        {"type": "agent_message", "text": "길이를 검사하지 않는다"},
                    ),
                )
        return default

    return respond


def test_blocked_call_leaves_a_record_for_the_user(project):
    """제공자의 안전 필터에 막힌 호출은 맡긴 일과 막히기 전까지 한 일을 남긴다."""
    summary = run_escalate(project, FakeWorker(blocked_once(project)))
    assert summary.failed_attempts == 1
    (event,) = events(project, "worker_call_failed")
    assert event["blocked"] and event["error"] == FLAGGED and event["attempt"] == 1
    folder = project.directory / ".cache" / "blocked"
    (path,) = folder.glob("*.json")
    assert path.name == event["record"] and path.name.startswith(event["work_unit"])
    record = json.loads(path.read_text(encoding="utf-8"))
    assert record["error"] == FLAGGED and record["stage"] == "S3" and record["attempt"] == 1
    assert project.ids["header"] in record["payload"]["assess_ids"]
    assert "## 할당된 발견" in record["prompt"]
    assert [item["type"] for item in record["transcript"]] == ["command_execution", "agent_message"]
    # 막힌 사유는 워커가 고칠 것이 아니므로 다음 시도의 프롬프트에 싣지 않는다.
    wu = project.queue.get(event["work_unit"])
    assert wu.state == "done" and wu.attempts == 2


def test_other_failed_calls_are_logged_without_a_record(project):
    """막힌 것이 아닌 호출 실패도 사유는 이력에 남긴다. 다시 시도해 성공하면 오류가 지워진다."""
    seen = {"n": 0}

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and project.ids["header"] in info["assess"]:
            seen["n"] += 1
            if seen["n"] == 1:
                return WorkerResult(ok=False, error="응답이 잘렸다")
        return default

    run_escalate(project, FakeWorker(respond))
    (event,) = events(project, "worker_call_failed")
    assert event["error"] == "응답이 잘렸다" and not event["blocked"] and event["record"] is None
    assert not (project.directory / ".cache" / "blocked").exists()


def test_work_that_keeps_failing_is_split_then_asked_about(project):
    ids = project.ids

    def respond(info, default):
        if ids["header"] in info["findings"] and info["assess"]:
            return WorkerResult(ok=False, error="응답이 잘렸다")
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    assert summary.status == "사용자 확인 대기" and summary.split >= 1 and summary.stage == "S3"
    requests = [r for r in project.requests.pending() if "취약점 키우기 작업" in r.reason]
    assert requests and all(r.blocking for r in requests)
    gate = stages.gate_g3(stages.read_snapshot(project.store))
    assert not gate.open and any("단독 평가" in reason for reason in gate.reasons)
    # 면제는 사용자의 응답으로만 일어난다.
    for request in requests:
        project.requests.respond(request.id, OPTION_EXEMPT)
    final = run_escalate(project, FakeWorker())
    assert final.stage == "S4"
    keys = project.store.query("SELECT dedupe_key FROM requests")
    assert all(row["dedupe_key"].startswith(FAILED_KEY) for row in keys)


def test_round_order_puts_reportable_attackers_first(project):
    """ESC-09, SRF-17: 공격자 구분이 맨 앞의 열쇠이고, 그다음이 등급과 범위 판정이다."""
    good, other = AttackerStanding.REPORTABLE, AttackerStanding.OTHER

    def scope(value: str) -> dict:
        return {"scope": value, "ref": None, "reason": "사유"}

    chains = [
        make_chain("C-000001", ["F-000001"], impact="치명", attacker_standing=other),
        make_chain("C-000002", ["F-000002"], impact="낮음", attacker_standing=good),
        make_chain("C-000003", ["F-000003"], attacker_standing=good, policy_scope=scope("범위 밖")),
        make_chain("C-000004", ["F-000004"], attacker_standing=good, policy_scope=scope("불명")),
        make_chain("C-000005", ["F-000005"], attacker_standing=good, policy_scope=scope("범위 안")),
        make_chain("C-000006", ["F-000006"], attacker_standing=good),  # 범위 문서가 없던 때의 체인
        make_chain(
            "C-000007", ["F-000007"], likelihood="가능", impact="치명", attacker_standing=good
        ),
    ]
    ranked = sorted(chains, key=lambda chain: _focus_rank(project, chain))
    assert [chain.id for chain in ranked] == [
        "C-000005",  # 같은 등급 안에서는 범위 안, 불명, 범위 밖의 순이다
        "C-000004",
        "C-000006",
        "C-000003",
        "C-000002",  # 발생 가능성이 같으면 영향이 높은 것이 먼저이다
        "C-000007",  # 영향이 높아도 발생 가능성이 낮으면 뒤이다
        "C-000001",  # 그 밖의 공격자는 등급이 높아도 맨 뒤이다
    ]


# ---------------------------------------------------------------- 사용자 판정 (ESC-17)


def two_chains(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [chain_draft(spec_links(project)), chain_draft([ids["shared"]])]
        return default

    return respond


def test_rejected_finding_leaves_and_only_its_chains_are_reevaluated(project):
    """ESC-17, AC-19."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                chain_draft(spec_links(project)),
                chain_draft([ids["shared"]]),
            ]
        return default

    run_escalate(project, FakeWorker(respond))
    spec, other = project.store.list_chains()
    assert stages.read_snapshot(project.store).stage == "S4"

    affected = reject_finding(project, ids["alloc"], "크기를 앞에서 검사한다")
    assert affected == [spec.id]
    finding = project.store.get_finding(ids["alloc"])
    assert finding.status is FindingStatus.USER_REJECTED and finding.status_at
    assert project.store.get_chain(spec.id).status is ChainStatus.NEEDS_REEVALUATION
    assert project.store.get_chain(other.id).status is ChainStatus.ESTABLISHED
    snapshot = stages.read_snapshot(project.store)
    assert snapshot.stage == "S3" and not stages.gate_g3(snapshot).open

    worker = FakeWorker()
    summary = run_escalate(project, worker)
    assert worker.kinds() == [KIND_REEVAL]  # 그 체인만 다시 평가한다
    call = worker.calls[0]
    assert call["chain_id"] == spec.id and ids["alloc"] not in call["findings"]
    assert f"### {spec.id} | 재평가 필요 | 보고할 만한 공격자 |" in call["prompt"]
    assert f"조합에서 빠진 발견: {ids['alloc']}" in call["prompt"]
    after = project.store.get_chain(spec.id)
    assert after.status is ChainStatus.NOT_ESTABLISHED
    assert after.status_reason == "다시 평가했으나 성립하지 않았다"
    assert project.store.get_chain(other.id).status is ChainStatus.ESTABLISHED
    assert summary.stage == "S4"
    with pytest.raises(EscalateError):
        reject_finding(project, ids["alloc"], "다시")
    with pytest.raises(EscalateError):
        reject_finding(project, ids["header"], " ")
    # 어느 체인에도 쓰이지 않은 발견을 빼면 단계가 되돌아가지 않는다.
    assert reject_finding(project, ids["orphan"], "쓰이지 않는 코드") == []
    assert stages.read_snapshot(project.store).stage == "S4"


def test_reevaluated_chain_keeps_its_id_when_it_still_holds(project):
    """EVD-08."""
    ids = project.ids
    run_escalate(project, FakeWorker(spec_chain(project)))
    (chain,) = project.store.list_chains()
    reject_finding(project, ids["alloc"], "오탐")

    def respond(info, default):
        default["chains"] = [chain_draft([ids["header"], ids["copy"]], replaces=info["chain_id"])]
        return default

    run_escalate(project, FakeWorker(respond))
    (after,) = project.store.list_chains()
    assert after.id == chain.id and after.status is ChainStatus.ESTABLISHED
    assert [link.finding_id for link in after.links] == [ids["header"], ids["copy"]]


def test_restored_finding_comes_back_to_the_chain_it_left(project):
    """DSH-13: 오탐 표시를 되돌리면, 그 발견을 빼느라 다시 평가했던 체인만 다시 평가한다."""
    ids = project.ids

    run_escalate(project, FakeWorker(two_chains(project)))
    spec, other = project.store.list_chains()
    reject_finding(project, ids["alloc"], "오탐")

    def shrink(info, default):
        default["chains"] = [chain_draft([ids["header"], ids["copy"]], replaces=info["chain_id"])]
        return default

    run_escalate(project, FakeWorker(shrink))
    assert len(project.store.get_chain(spec.id).links) == 2

    assert restore_finding(project, ids["alloc"], "오탐이 아니었다") == [spec.id]
    assert project.store.get_finding(ids["alloc"]).status is FindingStatus.REGISTERED
    assert project.store.get_chain(spec.id).status is ChainStatus.NEEDS_REEVALUATION
    assert project.store.get_chain(other.id).status is ChainStatus.ESTABLISHED
    assert stages.read_snapshot(project.store).stage == "S3"

    def grow(info, default):
        # 체인에서 빠져 있던 발견도 다시 재료로 준다.
        assert info["findings"] == [ids["header"], ids["copy"], ids["alloc"]]
        default["chains"] = [chain_draft(spec_links(project), replaces=info["chain_id"])]
        return default

    worker = FakeWorker(grow)
    summary = run_escalate(project, worker)
    assert worker.kinds() == [KIND_REEVAL] and worker.calls[0]["chain_id"] == spec.id
    after = project.store.get_chain(spec.id)
    assert after.status is ChainStatus.ESTABLISHED and len(after.links) == 3
    assert summary.stage == "S4"
    with pytest.raises(EscalateError, match="오탐으로 표시된 발견이 아니다"):
        restore_finding(project, ids["alloc"], "다시")


def test_new_code_brings_the_stage_back_and_new_findings_are_bundled(project):
    """OPS-03, AC-06."""
    run_escalate(project, FakeWorker(spec_chain(project)))
    stages.on_denominator_grew(project.store, 1)
    project.store.set_meta(stages.META_STAGE, "S3")  # 추가된 코드의 검토가 끝났다고 본다
    added = add_finding(project, 7, 5)
    (chain,) = project.store.list_chains()
    assert chain.status is ChainStatus.NEEDS_REEVALUATION

    def respond(info, default):
        if info["kind"] == KIND_REEVAL:
            default["chains"] = [chain_draft(spec_links(project), replaces=info["chain_id"])]
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    assert worker.kinds().count(KIND_REEVAL) == 1
    bundles = [call for call in worker.calls if call["kind"] == KIND_BUNDLE]
    assert [call["assess"] for call in bundles] == [[added]]  # 새 발견이 든 묶음만 다시 한다
    assert project.store.list_chains()[0].status is ChainStatus.ESTABLISHED
    assert summary.stage == "S4"


# ---------------------------------------------------------------- 통제 인자 명세 (T3-04)

ENTRY = {
    "binary": "libdemo.so",
    "function": "Java_com_demo_Native_sync",
    "position": "인자 3",
    "attacker": REMOTE,
    "constraint": "0~65535",
    "note": "앱이 서버 응답의 길이를 그대로 넘긴다",
}


def write_spec(project, *entries: dict) -> None:
    lines = []
    for entry in entries:
        lines.append("[[control]]")
        lines += [
            f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in entry.items()
        ]
    path = project.directory / control.SPEC_FILE
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def conditional_chains(project) -> tuple[str, str]:
    """가정 하나씩이 남아 조건부인 체인 둘. 탐색은 끝까지 돌린다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                chain_draft(spec_links(project), caller_assumptions=[assumption()]),
                chain_draft(
                    [ids["shared"]],
                    caller_assumptions=[assumption(function="debug_dump", position="인자 1")],
                ),
            ]
        return default

    assert run_escalate(project, FakeWorker(respond)).stage == "S4"
    first, second = project.store.list_chains()
    assert first.status is second.status is ChainStatus.CONDITIONAL
    return first.id, second.id


def test_control_spec_entries_are_checked_against_the_target(project):
    """CTX-05: 없는 대상 바이너리, 함수, 자리, 공격자를 가리키는 항목은 거부하고 사유를 알린다."""
    write_spec(
        project,
        ENTRY,
        ENTRY | {"binary": "libnone.so"},
        ENTRY | {"function": "Java_com_demo_Native_none"},
        ENTRY | {"position": "셋째 인자"},
        ENTRY | {"position": "인자 4"},
        ENTRY | {"attacker": "지나가던 사람"},
        {key: value for key, value in ENTRY.items() if key != "attacker"},
        # 주소, 대상 바이너리의 ID, 다른 꼴의 자리로도 적을 수 있다.
        {"binary": BINARY_ID, "function": "0x1000", "position": "인자  2가 가리키는 메모리"}
        | {"attacker": "네트워크 중간자"},
        {"binary": SHA[:12], "function": "debug_dump", "position": "전역 변수 `g_state`"}
        | {"attacker": REMOTE},
    )
    entries, problems = control.load_spec(project)
    assert [(e.function, e.position, e.attacker) for e in entries] == [
        ("Java_com_demo_Native_sync", "인자 3", REMOTE),
        ("net_recv", "인자 2이 가리키는 메모리", "네트워크 중간자"),
        ("debug_dump", "전역 변수 g_state", REMOTE),
    ]
    first = entries[0]
    assert (first.binary_id, first.unit_id, first.address) == (BINARY_ID, "U-000007", 0x7000)
    assert first.describe() == (
        "libdemo.so Java_com_demo_Native_sync의 인자 3: 원격 입력 제공자 (제약: 0~65535)"
    )
    assert problems == [
        "2번째 항목: 그런 대상 바이너리가 없다: libnone.so",
        "3번째 항목: `libdemo.so`에 그런 함수가 없다: Java_com_demo_Native_none",
        "4번째 항목: 값의 자리를 읽을 수 없다: 셋째 인자 (`인자 N`, `인자 N이 가리키는 메모리`, "
        "`전역 변수 이름`, `읽어 들인 외부 데이터`로 적는다)",
        "5번째 항목: `Java_com_demo_Native_sync`에는 인자 4가 없다 (원형의 인자는 3개이다)",
        "6번째 항목: 공격자 전제가 목록에 없다: 지나가던 사람",
        "7번째 항목: 빠진 항목이 있다 (attacker)",
    ]
    # 받아들인 항목과 거부한 사유를 남기고, 실행한 쪽에 알린다.
    summary = control.sync(project)
    assert summary.entries == 3 and summary.problems == problems
    (logged,) = events(project, "control_spec_loaded")
    assert logged["entries"] == 3 and logged["rejected"] == problems
    assert len(control.entries_from_meta(project)) == 3
    control.sync(project)
    assert len(events(project, "control_spec_loaded")) == 1  # 바뀐 것이 없으면 다시 남기지 않는다


def test_control_spec_that_cannot_be_read_resolves_nothing(project):
    (project.directory / control.SPEC_FILE).write_text("[[control]\n", encoding="utf-8")
    entries, problems = control.load_spec(project)
    assert entries == [] and "`control-spec.toml`을 읽을 수 없다" in problems[0]
    (project.directory / control.SPEC_FILE).write_text('control = "x"\n', encoding="utf-8")
    assert "표의 배열" in control.load_spec(project)[1][0]


def test_matching_entry_resolves_the_assumption_of_that_chain_only(project):
    """CTX-05, SRF-08: 명세에 맞는 가정만 `주어진 전제`로 풀리고, 그 체인만 조건부를 벗어난다."""
    first, second = conditional_chains(project)
    write_spec(project, ENTRY, ENTRY | {"function": "debug_dump", "position": "인자 2"})
    summary = control.sync(project)
    assert summary.entries == 1 and "debug_dump" in summary.problems[0]  # 없는 자리는 거부한다
    assert summary.changed_chains == [first] and summary.reevaluate == []

    solved = project.store.get_chain(first)
    assert solved.status is ChainStatus.ESTABLISHED and solved.status_reason is None
    (resolved,) = solved.caller_assumptions
    assert resolved.resolved and resolved.resolution is ResolutionKind.GIVEN_PREMISE
    assert resolved.resolution_evidence is None
    assert resolved.resolution_note == (
        "통제 인자 명세: libdemo.so Java_com_demo_Native_sync의 인자 3: 원격 입력 제공자 "
        "(제약: 0~65535) | 근거 메모: 앱이 서버 응답의 길이를 그대로 넘긴다"
    )
    untouched = project.store.get_chain(second)
    assert untouched.status is ChainStatus.CONDITIONAL
    assert not untouched.caller_assumptions[0].resolved
    (logged,) = events(project, "chains_rejudged")
    assert logged["changed"] == [first] and logged["reason"] == control.REASON_SPEC_CHANGED
    assert control.sync(project).changed_chains == []  # 같은 명세로는 다시 바뀌지 않는다

    # 항목을 없애면 그 가정은 풀리지 않은 것으로 돌아간다.
    (project.directory / control.SPEC_FILE).unlink()
    assert control.sync(project).changed_chains == [first]
    back = project.store.get_chain(first)
    assert back.status is ChainStatus.CONDITIONAL
    assert back.status_reason == REASON_ASSUMPTIONS.format(count=1)
    assert not back.caller_assumptions[0].resolved and back.caller_assumptions[0].resolution is None


def test_given_premise_settles_a_chain_whose_controller_is_unknown(project):
    """6.3절: `미상`인 체인도 주어진 전제가 가정을 모두 풀면 성립하고, 전제가 사라지면 돌아온다."""
    ids = project.ids
    here = {"bundle_path": path_of("jni"), "line_start": 5, "line_end": 5}

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                chain_draft(
                    spec_links(project), controller=UNKNOWN, caller_assumptions=[assumption()]
                ),
                # 확인된 호출자로만 풀린 `미상` 체인은 명세가 있어도 조건부로 남는다.
                chain_draft(
                    [ids["shared"]],
                    controller=UNKNOWN,
                    caller_assumptions=[
                        assumption(
                            resolved=True, resolution="확인된 호출자", resolution_evidence=here
                        )
                    ],
                ),
            ]
        return default

    assert run_escalate(project, FakeWorker(respond)).stage == "S4"
    first, second = (chain.id for chain in project.store.list_chains())
    assert project.store.get_chain(first).status_reason == REASON_ASSUMPTIONS.format(count=1)

    write_spec(project, ENTRY)
    assert control.sync(project).changed_chains == [first]
    solved = project.store.get_chain(first)
    assert (solved.status, solved.status_reason) == (ChainStatus.ESTABLISHED, REASON_GIVEN_PREMISE)
    assert solved.controller.who.value == "미상"  # 워커가 적은 것은 고치지 않는다
    assert solved.attacker_standing is AttackerStanding.REPORTABLE
    other = project.store.get_chain(second)
    assert (other.status, other.status_reason) == (
        ChainStatus.CONDITIONAL,
        REASON_UNKNOWN_CONTROLLER,
    )

    (project.directory / control.SPEC_FILE).unlink()
    assert control.sync(project).changed_chains == [first]
    back = project.store.get_chain(first)
    assert (back.status, back.status_reason) == (
        ChainStatus.CONDITIONAL,
        REASON_ASSUMPTIONS.format(count=1),
    )


def test_given_premise_is_shown_to_the_worker_and_applied_to_its_answer(project):
    """명세가 처음부터 있으면 워커에게 주어진 전제로 알리고, 워커가 적은 가정을 받는 대로 푼다."""
    write_spec(project, ENTRY)
    ids = project.ids
    here = {"bundle_path": path_of("jni"), "line_start": 5, "line_end": 5}

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            assert (
                "[주어진 전제] 사용자가 통제 인자 명세로 준 것이다. 가정이 아니다."
                in (info["prompt"])
            )
            assert (
                "- libdemo.so Java_com_demo_Native_sync의 인자 3: 원격 입력 제공자"
                in (info["prompt"])
            )
            default["chains"] = [
                # 워커가 풀었다고 적지 않아도 명세에 맞으면 풀린다. 함수의 원형을 붙여 적어도 된다.
                chain_draft(
                    spec_links(project),
                    caller_assumptions=[
                        assumption(function="Java_com_demo_Native_sync(JNIEnv *, jobject, int)")
                    ],
                ),
                # 워커가 확인된 호출자로 푼 가정은 명세가 건드리지 않는다.
                chain_draft(
                    [ids["shared"]],
                    caller_assumptions=[
                        assumption(
                            resolved=True, resolution="확인된 호출자", resolution_evidence=here
                        )
                    ],
                ),
            ]
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    first, second = project.store.list_chains()
    assert first.status is second.status is ChainStatus.ESTABLISHED
    assert first.caller_assumptions[0].resolution is ResolutionKind.GIVEN_PREMISE
    assert second.caller_assumptions[0].resolution is ResolutionKind.CONFIRMED_CALLER
    assert record_of(project, "S3-000001").dropped_fields == []
    # 성립했으므로 영향 확대의 대상이다.
    assert worker.kinds().count(KIND_ESCALATE) == 2 and summary.stage == "S4"


def test_control_spec_is_applied_when_a_chain_is_dug(project):
    """ESC-23: 지정한 체인을 파기 전에 명세를 먼저 맞춘다. 거부한 항목은 요약에 싣는다."""
    first, second = conditional_chains(project)
    write_spec(project, ENTRY, ENTRY | {"binary": "libnone.so"})

    def respond(info, default):
        assert "풀림: 주어진 전제 (통제 인자 명세: libdemo.so" in info["prompt"]
        default["chains"] = [
            chain_draft(
                spec_links(project), replaces=info["chain_id"], caller_assumptions=[assumption()]
            )
        ]
        return default

    summary = run_focus(project, FakeWorker(respond), [first])
    assert summary.control_problems == ["2번째 항목: 그런 대상 바이너리가 없다: libnone.so"]
    assert project.store.get_chain(first).status is ChainStatus.ESTABLISHED
    assert project.store.get_chain(second).status is ChainStatus.CONDITIONAL


def test_changing_the_reportable_attackers_rederives_the_standing(project):
    """SRF-18: 보고할 만한 공격자의 목록이 바뀌면 체인의 공격자 구분을 다시 정한다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                chain_draft(spec_links(project)),
                chain_draft([ids["shared"]], attacker_model=[PHYSICAL]),
            ]
        return default

    run_escalate(project, FakeWorker(respond))
    remote, physical = project.store.list_chains()
    assert remote.attacker_standing is AttackerStanding.REPORTABLE
    assert physical.attacker_standing is AttackerStanding.OTHER

    text = '[escalate]\nreportable_attackers = ["물리 접근"]\n'
    (project.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    project.config = load_config(project.directory)
    summary = control.sync(project)
    assert summary.changed_chains == [remote.id, physical.id]
    assert summary.promoted == [physical.id]  # `그 밖의 공격자`였다가 올라온 체인
    after = {chain.id: chain for chain in project.store.list_chains()}
    assert after[remote.id].attacker_standing is AttackerStanding.OTHER
    assert after[physical.id].attacker_standing is AttackerStanding.REPORTABLE
    # 상태와 등급, 분모와 검토 기록은 그대로이다.
    assert {chain.status for chain in after.values()} == {ChainStatus.ESTABLISHED}
    assert after[remote.id].likelihood == remote.likelihood
    assert events(project, "chains_rejudged")[-1]["promoted"] == [physical.id]


def test_changed_caller_context_sends_open_assumptions_back(project):
    """CTX-08: 호출자 문맥이 바뀌면 가정이 남은 체인만 `재평가 필요`가 된다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                chain_draft(spec_links(project), caller_assumptions=[assumption()]),
                chain_draft([ids["shared"]]),
            ]
        return default

    run_escalate(project, FakeWorker(respond))
    open_chain, closed = project.store.list_chains()
    assert control.sync(project).reevaluate == []
    context = project.directory / "evidence" / "context" / "App.java"
    context.parent.mkdir(parents=True)
    context.write_text("class App { native long sync(int count); }\n", encoding="utf-8")
    summary = control.sync(project)
    assert summary.reevaluate == [open_chain.id]
    marked = project.store.get_chain(open_chain.id)
    assert marked.status is ChainStatus.NEEDS_REEVALUATION
    assert marked.status_reason == control.REASON_CONTEXT_CHANGED
    assert project.store.get_chain(closed.id).status is ChainStatus.ESTABLISHED
    assert control.sync(project).reevaluate == []  # 같은 문맥으로는 다시 표시하지 않는다


# ---------------------------------------------------------------- 범위 문서 (SRF-12 ~ SRF-15)


def add_policy(project, text: str = "# 범위\n원격에서 닿는 메모리 오염은 범위 안이다.\n"):
    """사용자가 프로젝트의 `policy/` 폴더에 범위 문서를 넣는다."""
    folder = project.directory / "policy"
    folder.mkdir(exist_ok=True)
    (folder / "scope.md").write_text(text, encoding="utf-8")


def test_policy_documents_present_from_the_start_are_judged_with_the_chain(project):
    """SRF-13: 범위 문서가 있으면 체인을 만드는 작업이 범위도 판정한다."""
    add_policy(project)
    ids = project.ids
    scope = {
        "scope": "범위 안",
        "ref": {"path": "policy/scope.md", "line_start": 2, "line_end": 2},
        "reason": "원격에서 닿는 메모리 오염이다",
    }

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            assert POLICY_RULE in info["prompt"] and "- policy/scope.md" in info["prompt"]
            default["chains"] = [chain_draft(spec_links(project), policy_scope=scope)]
        return default

    worker = FakeWorker(respond)
    run_escalate(project, worker)
    (chain,) = project.store.list_chains()
    assert chain.policy_scope.scope == "범위 안" and chain.policy_scope.ref.path == "scope.md"
    assert (project.directory / "evidence" / "policy" / "scope.md").is_file()
    assert KIND_POLICY not in worker.kinds()  # 처음부터 있던 문서로는 따로 다시 판정하지 않는다


def test_changed_policy_documents_only_rejudge_the_scope(project):
    """SRF-15: 범위 문서가 바뀌면 체인의 상태와 등급은 두고 범위 판정만 다시 한다."""
    ids = project.ids
    run_escalate(project, FakeWorker(two_chains(project)))
    spec, other = project.store.list_chains()
    assert spec.policy_scope is None and other.policy_scope is None
    # 발견 하나를 오탐으로 표시해 이 단계로 돌아온 뒤에 범위 문서를 넣는다.
    reject_finding(project, ids["shared"], "쓰이지 않는 코드")
    add_policy(project)

    def respond(info, default):
        if info["kind"] == KIND_POLICY:
            assert info["chains"] == [spec.id, other.id]
            assert "- policy/scope.md" in info["prompt"]
            default["verdicts"][0]["policy_scope"] = {
                "scope": "범위 안",
                "ref": {"path": "policy/scope.md", "line_start": 2, "line_end": 2},
                "reason": "원격에서 닿는 메모리 오염이다",
            }
            default["verdicts"][1]["policy_scope"] = {
                "scope": "범위 밖",
                "ref": {"path": "policy/none.md", "line_start": 1, "line_end": 1},
                "reason": "없는 문서를 댄다",
            }
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    # 고리가 모두 빠진 체인은 워커 없이 닫는다. 워커를 부르는 것은 범위 판정뿐이다.
    assert worker.kinds() == [KIND_POLICY] and summary.stage == "S4"
    assert project.store.get_chain(other.id).status is ChainStatus.NOT_ESTABLISHED
    (policy_call,) = worker.calls
    # 범위 문서만 읽으면 되므로 웹 검색 없이, 범위 판정만 적는 형식으로 부른다.
    assert policy_call["web_search"] == "disabled"
    assert str(policy_call["cwd"]) == str(project.directory / "evidence")
    assert set(policy_call["schema"]["properties"]) == {"verdicts"}
    (unit,) = [wu for wu in project.queue.list("S3") if wu.kind == KIND_POLICY]
    assert unit.round == ROUND_POLICY and unit.state == "done"

    judged = project.store.get_chain(spec.id)
    assert judged.policy_scope.scope == "범위 안" and judged.policy_scope.ref.path == "scope.md"
    unchanged = ("status", "attacker_standing", "likelihood", "impact", "links", "origin")
    assert all(getattr(judged, name) == getattr(spec, name) for name in unchanged)
    # 근거를 대조하지 못한 판정은 `불명`으로 둔다.
    assert project.store.get_chain(other.id).policy_scope.scope == "불명"
    (logged,) = events(project, "policy_rejudged")
    assert logged["chains"] == [spec.id, other.id] and "policy/none.md" in logged["dropped"][0]
    assert load_state(project)["reason"] == REASON_NOTHING_NEW  # 탐색의 종료 사유는 그대로이다

    # 문서가 모두 없어지면 워커를 쓰지 않고 범위 판정을 지운다.
    (project.directory / "policy" / "scope.md").unlink()
    restore_finding(project, ids["shared"], "오탐이 아니었다")
    worker = FakeWorker()
    run_escalate(project, worker)
    assert KIND_POLICY not in worker.kinds()
    assert all(chain.policy_scope is None for chain in project.store.list_chains())


def test_policy_rejudgment_that_keeps_failing_does_not_block_the_stage(project):
    ids = project.ids
    run_escalate(project, FakeWorker(two_chains(project)))
    reject_finding(project, ids["shared"], "쓰이지 않는 코드")
    add_policy(project)

    def respond(info, default):
        if info["kind"] == KIND_POLICY:
            default["verdicts"].pop()  # 체인 하나의 판정을 빠뜨린다
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    assert worker.kinds().count(KIND_POLICY) == 3 and summary.stage == "S4"
    assert all(chain.policy_scope is None for chain in project.store.list_chains())
    assert "범위 판정이 빠진 체인이 있다" in events(project, "escalate_rejected")[0]["error"]
    assert project.requests.pending() == []


# ---------------------------------------------------------------- 명령줄


def test_commands_show_chains_and_take_a_rejection(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        p.ids = setup_project(p)
        run_escalate(p, FakeWorker(spec_chain(p, caller_assumptions=[assumption()])))
        alloc = p.ids["alloc"]
    runner = CliRunner()
    shown = runner.invoke(app, ["chains", "demo", "--root", str(root)])
    assert "[C-000001] 조건부" in shown.output and "고리 3:" in shown.output
    assert "공격자 구분: 보고할 만한 공격자" in shown.output
    assert "출발 값을 정하는 쪽: 외부인" in shown.output
    assert "호출자 가정 [통제 미확인] 풀리지 않음: Java_com_demo_Native_sync의 인자 3" in (
        shown.output
    )
    status = runner.invoke(app, ["status", "demo", "--root", str(root)])
    assert "취약점 키우기 탐색: 종료" in status.output and "체인: 1건" in status.output
    result = runner.invoke(
        app, ["reject", "demo", alloc, "--reason", "방어 코드가 있다", "--root", str(root)]
    )
    assert result.exit_code == 0 and "다시 평가할 체인: C-000001" in result.output
    assert "S3 취약점 키우기" in result.output
    missing = runner.invoke(
        app, ["reject", "demo", "F-000999", "--reason", "x", "--root", str(root)]
    )
    assert missing.exit_code != 0


# ---------------------------------------------------------------- 지정한 체인 (ESC-23)


def unfinished_chain(project) -> str:
    """탐색을 끝까지 돌려, 고리 하나가 없어 성립하지 못한 체인 하나를 남긴다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [chain_draft([ids["header"], ids["alloc"]], likelihood="가능")]
            default["missing_links"] = [missing_link(0)]
        return default

    assert run_escalate(project, FakeWorker(respond)).stage == "S4"
    (chain,) = project.store.list_chains()
    assert chain.status is ChainStatus.NOT_ESTABLISHED and chain.missing_links
    return chain.id


def test_a_named_chain_is_dug_until_it_is_confirmed(project):
    """ESC-23: ID로 지정한 체인만 골라 확정과 영향 확대를 시도한다."""
    ids = project.ids
    chain_id = unfinished_chain(project)
    state = load_state(project)

    def respond(info, default):
        assert info["kind"] == KIND_FOCUS and info["chain_id"] == chain_id
        assert "빠진 고리: 전제 할당 크기를 정한다" in info["prompt"]
        # 빠진 고리에 적힌 곳이 출발점이다.
        assert "- U-000007: Java_com_demo_Native_sync" in info["prompt"]
        default["new_findings"] = [new_finding("N1", "jni", 5)]
        default["solo_assessments"] = [{"finding_id": "N1", **grade()}]
        attempt = {"direction": "사용자 동작 없이", "result": "실패", "failure_reason": "없다"}
        default["chains"] = [
            chain_draft(
                [ids["header"], ids["alloc"], "N1"],
                replaces=chain_id,
                likelihood="확정(정적)",
                repro_draft="실행하지 않은 초안",
                escalation_attempts=[attempt],
            )
        ]
        return default

    worker = FakeWorker(respond)
    summary = run_focus(project, worker, [chain_id])
    assert worker.kinds() == [KIND_FOCUS]
    assert summary.status == "완료" and summary.planned == 1 and summary.completed == 1
    (chain,) = project.store.list_chains()
    assert chain.id == chain_id and chain.status is ChainStatus.ESTABLISHED
    assert chain.likelihood.grade.value == "확정(정적)" and not chain.missing_links
    assert len(chain.links) == 3 and len(chain.escalation_attempts) == 1
    (item,) = summary.focus
    assert item["state"] == "완료" and item["changed"] and len(item["new_findings"]) == 1
    assert "미성립" in item["before"] and "확정(정적)" in item["after"]
    assert project.queue.get(item["work_unit"]).round == ROUND_FOCUS
    assert load_state(project) == state  # 탐색의 라운드와 종료 조건은 그대로이다
    assert summary.stage == "S4"
    # 확정된 체인은 더 지정할 수 없다.
    with pytest.raises(EscalateError, match="이미 `확정\\(정적\\)`이다"):
        run_focus(project, worker, [chain_id])
    assert len(worker.calls) == 1


def test_a_conditional_chain_can_be_dug_to_resolve_its_assumption(project):
    """ESC-23: 조건부 체인은 확정이어도 지정할 수 있다. 호출자 가정을 문맥에서 풀어 본다."""
    confirmed = dict(likelihood="확정(정적)", repro_draft="실행하지 않은 초안")
    worker = FakeWorker(spec_chain(project, caller_assumptions=[assumption()], **confirmed))
    run_escalate(project, worker)
    (chain,) = project.store.list_chains()
    assert chain.status is ChainStatus.CONDITIONAL and chain.likelihood.grade.value == "확정(정적)"
    here = {"bundle_path": path_of("jni"), "line_start": 5, "line_end": 5}

    def respond(info, default):
        assert f"### {chain.id} | 조건부 | 보고할 만한 공격자 |" in info["prompt"]
        assert "호출자 가정 [통제 미확인] Java_com_demo_Native_sync의 인자 3:" in info["prompt"]
        assert "| 풀리지 않음" in info["prompt"]
        solved = assumption(resolved=True, resolution="확인된 호출자", resolution_evidence=here)
        default["chains"] = [
            chain_draft(
                spec_links(project), replaces=chain.id, caller_assumptions=[solved], **confirmed
            )
        ]
        return default

    summary = run_focus(project, FakeWorker(respond), [chain.id])
    (item,) = summary.focus
    assert item["state"] == "완료" and item["changed"]
    assert "조건부" in item["before"] and "풀리지 않은 호출자 가정 1개" in item["before"]
    assert "성립" in item["after"] and "풀리지 않은 호출자 가정 0개" in item["after"]
    assert project.store.get_chain(chain.id).status is ChainStatus.ESTABLISHED
    with pytest.raises(EscalateError, match="이미 `확정\\(정적\\)`이다"):
        run_focus(project, FakeWorker(), [chain.id])


def test_named_chains_are_checked_before_anything_is_planned(project):
    """하나라도 지정할 수 없는 ID가 있으면 아무 작업도 만들지 않는다."""
    chain_id = unfinished_chain(project)
    units = len(project.queue.list("S3"))
    worker = FakeWorker()
    with pytest.raises(EscalateError, match="C-999999: 없는 체인이다"):
        run_focus(project, worker, [chain_id, "C-999999"])
    with pytest.raises(EscalateError, match="하나 이상"):
        run_focus(project, worker, [])
    assert worker.calls == [] and len(project.queue.list("S3")) == units


def test_a_named_chain_must_be_written_again(project):
    """지정한 체인을 다시 적지 않은 응답은 받지 않는다. 거듭 실패해도 단계를 막지 않는다."""
    chain_id = unfinished_chain(project)
    before = project.store.get_chain(chain_id)
    worker = FakeWorker()  # 체인을 적지 않는다
    summary = run_focus(project, worker, [chain_id])
    assert worker.kinds() == [KIND_FOCUS] * 3
    (item,) = summary.focus
    assert item["state"] == "실패" and "다시 적지 않았다" in item["error"]
    assert project.store.get_chain(chain_id) == before
    assert project.requests.pending() == [] and summary.stage == "S4"


def test_an_interrupted_dig_continues_with_the_same_job(project):
    """멈춘 뒤 같은 ID로 다시 부르면, 작업을 새로 만들지 않고 이어서 한다."""
    chain_id = unfinished_chain(project)
    stopped = run_focus(project, FakeWorker(), [chain_id], should_stop=lambda: True)
    assert stopped.status == "일시 정지" and stopped.focus[0]["state"] == "남음"
    unit = stopped.focus[0]["work_unit"]
    assert plan_focus(project, [chain_id]) == {chain_id: unit}


# ---------------------------------------------------------------- 고친 결함의 회귀 시험


def test_stopped_bundle_plan_is_planned_again_after_the_settings_change(tmp_path):
    """ESC-28: `중단`한 뒤 안내대로 설정을 고치면 묶음을 다시 계획하고, 기준 안이면 시작한다."""
    text = "[escalate]\nbundle_repeat_threshold = 1.0\n"
    with configured(tmp_path, text) as p:
        add_finding(p, 8, 5, cap=STATE)
        add_finding(p, 5, 11, pre=STATE)
        worker = FakeWorker()
        run_escalate(p, worker)
        (request,) = p.requests.pending()
        p.requests.respond(request.id, OPTION_STOP)
        stopped = run_escalate(p, worker)
        assert stopped.status == "중단됨" and stopped.bundle_plan["average_repeat"] == 1.14

        (p.directory / CONFIG_FILENAME).write_text(text + "reach_depth = 1\n", encoding="utf-8")
        p.config = load_config(p.directory)
        summary = run_escalate(p, worker)
        plan = summary.bundle_plan
        assert plan["average_repeat"] == 1.0 and plan["settings"] == [1, 30]
        assert summary.status != "중단됨" and summary.stage == "S4" and worker.calls
        # 앞선 계획의 작업은 닫혔고, 앞선 계획을 두고 한 `중단`은 새 계획의 응답으로 치지 않는다.
        closed = [wu for wu in p.queue.list("S3") if wu.state == "retired"]
        assert closed and all(wu.payload["settings"] == [4, 30] for wu in closed)
        key = p.store.scalar("SELECT dedupe_key FROM requests WHERE request_id = ?", [request.id])
        assert key != BUNDLE_PLAN_KEY and key.startswith(BUNDLE_PLAN_KEY)


def test_spec_added_after_the_stage_ended_is_applied_and_the_chain_is_expanded(project):
    """CTX-05, ESC-08, SRF-18: 보고서 단계에서도 명세를 반영하고, 뒤늦게 성립한 체인을 확대한다."""
    first, second = conditional_chains(project)
    quiet = FakeWorker()
    idle = run_escalate(project, quiet)
    assert (idle.status, idle.stage, quiet.calls) == ("해당 없음", "S4", [])

    write_spec(project, ENTRY)
    worker = FakeWorker()
    summary = run_escalate(project, worker)
    assert project.store.get_chain(first).status is ChainStatus.ESTABLISHED
    assert project.store.get_chain(second).status is ChainStatus.CONDITIONAL
    # 성립한 체인만 영향 확대를 받는다. 조건부로 남은 체인은 받지 않는다 (ESC-08).
    assert worker.kinds() == [KIND_ESCALATE]
    assert worker.calls[0]["chain_id"] == first
    assert summary.stage == "S4" and project.store.get_meta(stages.META_REPORTS_DONE) is False
    # 같은 명세로 다시 불러도 같은 확대를 되풀이하지 않는다.
    again = FakeWorker()
    assert run_escalate(project, again).status == "해당 없음" and again.calls == []


def test_context_changed_after_the_stage_ended_brings_the_chain_back(project):
    """CTX-08: 보고서 단계에서 문맥이 바뀌어도 `재평가 필요`가 된 체인을 다시 평가한다."""
    first, second = conditional_chains(project)
    context = project.directory / "evidence" / "context" / "App.java"
    context.parent.mkdir(parents=True)
    context.write_text("class App { native long sync(int count); }\n", encoding="utf-8")
    worker = FakeWorker()
    summary = run_escalate(project, worker)
    assert worker.kinds() == [KIND_REEVAL] * 2
    statuses = {chain.status for chain in project.store.list_chains()}
    assert ChainStatus.NEEDS_REEVALUATION not in statuses
    assert summary.stage == "S4"


def test_argument_memory_slot_is_written_like_the_control_spec():
    from sat.escalate.candidates import input_slots
    from sat.models.records import InputKind, InputSource

    class Holder:
        inputs = [
            InputSource(kind=InputKind.ARGUMENT_MEMORY, index=1),
            InputSource(kind=InputKind.ARGUMENT, index=2),
            InputSource(kind=InputKind.GLOBAL, name="g_state"),
        ]

    assert input_slots(Holder) == "인자 1이 가리키는 메모리, 인자 2, 전역 변수 `g_state`"


def test_chain_rewritten_into_the_links_of_another_chain_is_not_kept_twice(project):
    """다시 평가한 체인을 다른 체인과 똑같은 고리로 고쳐 써도 같은 고리의 체인은 하나이다."""
    ids = project.ids
    run_escalate(project, FakeWorker(two_chains(project)))
    spec, other = project.store.list_chains()
    reject_finding(project, ids["alloc"], "오탐")

    def same_as_other(info, default):
        default["chains"] = [chain_draft([ids["shared"]], replaces=info["chain_id"])]
        return default

    run_escalate(project, FakeWorker(same_as_other))
    chains = {chain.id: chain for chain in project.store.list_chains()}
    assert set(chains) == {spec.id, other.id}
    assert chains[spec.id].status is ChainStatus.NOT_ESTABLISHED
    assert [link.finding_id for link in chains[other.id].links] == [ids["shared"]]
    assert chains[other.id].status is ChainStatus.ESTABLISHED
    live = [c for c in chains.values() if c.status is not ChainStatus.NOT_ESTABLISHED]
    assert len({tuple(link.finding_id for link in c.links) for c in live}) == len(live)
