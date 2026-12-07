"""시험용 가짜 내보내기 스크립트. IDA 없이 `export_binary.py`의 약속을 흉내 낸다.

    python fake_ida_export.py <계획.json> <작업 명세.json>

계획은 시험이 쓴다.

    functions   내보낼 함수의 주소들
    slow        {주소: 초}. 그 함수에서 그만큼 멈춘다 (건너뛸 목록에 있으면 멈추지 않는다)
    crash_after 이만큼의 함수를 쓴 뒤 종료 코드 1로 죽는다 (처음 띄웠을 때만)
    stale       이만큼의 횟수까지는 종료 코드 3을 낸다

띄울 때마다 받은 작업 명세를 `<계획>.launches`에 한 줄씩 남긴다.
"""

import json
import os
import sys
import time

EXIT_STALE = 3


def write_json(path, data):
    with open(path + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    os.replace(path + ".tmp", path)


def function_record(va, status="ok"):
    done = status == "ok"
    return {
        "record": "function",
        "va": va,
        "file_offset": va,
        "size": 8,
        "chunks": [[va, va + 8]],
        "segment": ".text",
        "section_offset": va,
        "name": f"sub_{va:X}",
        "name_from": "auto",
        "demangled": None,
        "full_name": None,
        "signature": None,
        "mode": None,
        "thunk": False,
        "thunk_target": None,
        "library": False,
        "decompile": {"status": status, "code": None, "ea": None, "text": None},
        "pseudo": ["void f()", "{", "}"] if done else [],
        "pseudo_ea": [[], [va], [va + 4]] if done else [],
        "warnings": [],
        "asm": [[va, 4, "NOP"], [va + 4, 4, "RET"]],
        "calls": [],
        "switches": [],
        "refs": [],
    }


def header(total):
    return {
        "record": "header",
        "format_version": 1,
        "backend": "fake",
        "backend_version": "0",
        "input_sha256": None,
        "hexrays": True,
        "processor": "ARM",
        "bits": 64,
        "big_endian": False,
        "ptr_size": 8,
        "image_base": 0,
        "relocatable": False,
        "segments": [],
        "functions_total": total,
        "extern_functions": 0,
        "named": 0,
        "only_named": False,
        "added_functions": [],
    }


TABLES = {
    "format_version": 1,
    "imports": [],
    "exports": [],
    "strings": [],
    "data_names": [],
    "pointer_slots": [],
    "address_taken": {},
    "types": "",
    "exec_coverage": [],
}


def main(plan_path, job_path):
    with open(plan_path, encoding="utf-8") as handle:
        plan = json.load(handle)
    with open(job_path, encoding="utf-8") as handle:
        job = json.load(handle)
    with open(plan_path + ".launches", "a", encoding="utf-8") as handle:
        handle.write(json.dumps(job) + "\n")
    with open(plan_path + ".launches", encoding="utf-8") as handle:
        launch = sum(1 for _ in handle)
    print(f"fake export launch {launch}")
    if launch <= plan.get("stale", 0):
        return EXIT_STALE

    out = job["out_dir"]
    functions_path = os.path.join(out, "functions.jsonl")
    generation = job["generation"]

    def checkpoint(offset):
        nonlocal generation
        previous = os.path.join(job["snapshot_dir"], f"base-{generation}.i64")
        generation += 1
        name = f"base-{generation}.i64"
        with open(os.path.join(job["snapshot_dir"], name), "w") as handle:
            handle.write("database")
        write_json(
            os.path.join(out, "checkpoint.json"),
            {"snapshot": name, "generation": generation, "offset": offset},
        )
        if os.path.isfile(previous):
            os.remove(previous)

    if not job["database"]:
        checkpoint(0)
    done = set()
    if os.path.isfile(functions_path):
        with open(functions_path, "r+b") as handle:
            handle.truncate(job["resume_offset"])
        with open(functions_path, encoding="utf-8") as handle:
            done = {json.loads(line)["va"] for line in list(handle)[1:]}
    skip = set(job["skip"])
    slow = {int(va): seconds for va, seconds in plan.get("slow", {}).items()}
    wanted = plan["functions"]
    written = 0
    with open(functions_path, "ab") as handle:
        if handle.tell() == 0:
            handle.write(json.dumps(header(len(wanted))).encode() + b"\n")
            handle.flush()
        for number, va in enumerate(wanted):
            if va in done:
                continue
            if launch == 1 and written == plan.get("crash_after"):
                print("fake export crashed on purpose")
                return 1
            write_json(
                os.path.join(out, "progress.json"),
                {"phase": "function", "va": va, "seq": number, "total": len(wanted)},
            )
            if va in skip:
                record = function_record(va, "timeout")
            else:
                time.sleep(slow.get(va, 0))
                record = function_record(va)
            handle.write(json.dumps(record).encode() + b"\n")
            handle.flush()
            written += 1
            if va in skip or job["checkpoint_seconds"] == 0:
                checkpoint(handle.tell())
    write_json(os.path.join(out, "tables.json"), TABLES)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
