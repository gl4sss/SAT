"""SAT의 네이티브 내보내기 스크립트. idalib로 화면 없이 실행한다 (EXT-05, EXT-18 ~ EXT-23).

    IDADIR=<IDA 설치 폴더> python export_binary.py <작업 명세.json>

작업 명세는 `sat.extract.idaexport`가 쓴다. 형식은 그 모듈의 설명을 따른다. 이 스크립트는
출력 폴더에 파일 셋을 쓴다.

- `functions.jsonl`: 첫 줄은 머리 기록, 그 뒤는 함수마다 한 줄. 함수 하나가 끝날 때마다
  덧붙이므로 중단된 뒤 다시 실행하면 이미 쓴 함수는 건너뛴다.
- `tables.json`: 바이너리 전체에 걸친 표. 함수가 모두 끝난 뒤 한 번에 쓴다.
- `progress.json`: 지금 하는 일. 부모 프로세스가 이것을 보고 시간 상한을 건다.

디컴파일을 스크립트 안에서 끊을 방법이 없다. 그래서 함수를 시작하기 전에 그 주소를
`progress.json`에 적어 두고, 부모가 상한을 넘은 프로세스를 죽인 뒤 그 주소를 건너뛸
목록에 넣어 다시 실행한다.

디컴파일러는 함수를 풀 때마다 알아낸 원형을 데이터베이스에 남기고, 뒤에 푸는 함수는
그것을 쓴다. 그래서 죽은 프로세스가 풀어 둔 함수를 그대로 두고 이어서 풀면 끊기지 않은
실행과 결과가 달라진다. 이를 막으려고 일정한 간격으로 데이터베이스를 저장하고 그때까지
쓴 기록의 길이를 함께 적어 둔다(`checkpoint.json`). 다시 실행하면 저장해 둔 데이터베이스를
열고 기록을 그 길이로 잘라, 그 지점부터 다시 푼다. 자동 분석도 되풀이하지 않는다.

그래도 남는 차이가 있다. 디컴파일러는 호출하는 쪽을 풀면서 짐작한 피호출 함수의 원형을
메모리에만 두고 데이터베이스에는 남기지 않는다. 프로세스가 바뀌면 그 짐작이 사라져, 본문이
없는 함수(thunk)의 원형 표기가 끊기지 않은 실행과 다를 수 있다(`f(void)`와 `f()`).

시간 값은 기록에 넣지 않는다. 같은 입력을 두 번 내보낸 결과가 같아야 한다 (NFR-01).
"""

import fcntl
import json
import os
import struct
import sys
import time

import idapro  # IDA의 다른 모듈보다 먼저 불러야 한다

FORMAT_VERSION = 1
FUNCTIONS_FILE = "functions.jsonl"
TABLES_FILE = "tables.json"
PROGRESS_FILE = "progress.json"
PREP_FILE = "prep.json"
CHECKPOINT_FILE = "checkpoint.json"
LOCK_FILE = "lock"
# 이미 쓴 머리 기록이 지금의 분석 결과와 다르다. 부모가 기록을 지우고 처음부터 다시 한다.
EXIT_STALE = 3
# 같은 출력 폴더에 쓰는 다른 프로세스가 아직 살아 있다.
EXIT_BUSY = 4
# 띄운 프로세스가 사라졌다. 혼자 남아 돌지 않는다.
EXIT_ORPHAN = 5

# 포인터 칸을 훑을 섹션. 이 이름이 아니어도 쓰기 가능한 데이터 섹션이면 훑는다.
POINTER_SECTIONS = {".data.rel.ro", ".init_array", ".fini_array", ".preinit_array", ".got"}
# 포인터처럼 보이는 값이 있어도 함수 포인터 표가 아닌 곳.
NOT_POINTER_SECTIONS = {".got.plt", ".dynamic", ".dynsym", ".dynstr", ".bss", "extern", "LOAD"}

# 시험용. `주소:초`를 주면 그 함수에서 그만큼 멈춘다. 시간 상한의 동작을 확인하는 데 쓴다.
STALL_ENV = "SAT_EXPORT_STALL"


def write_json(path, data):
    """다른 프로세스가 반쯤 쓰인 파일을 읽지 않게, 곁 파일에 쓰고 이름을 바꾼다."""
    temporary = f"{path}.tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, sort_keys=True)
    os.replace(temporary, path)


def read_done(path, keep):
    """기록을 `keep` 바이트로 자르고, 남은 것에서 머리 기록과 끝난 함수의 주소를 읽는다.

    끊긴 마지막 줄이 있으면 그것도 잘라 낸다.
    """
    if not os.path.isfile(path):
        return None, set()
    with open(path, "r+b") as handle:
        handle.truncate(min(keep, os.path.getsize(path)))
    header, done, good = None, set(), 0
    with open(path, "rb") as handle:
        for raw in handle:
            if not raw.endswith(b"\n"):
                break
            try:
                record = json.loads(raw)
            except ValueError:
                break
            if header is None:
                header = record
            else:
                done.add(record["va"])
            good += len(raw)
    with open(path, "r+b") as handle:
        handle.truncate(good)
    return header, done


def export(job):
    import ida_auto
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_ida
    import ida_idaapi
    import ida_idp
    import ida_kernwin
    import ida_lines
    import ida_loader
    import ida_nalt
    import ida_name
    import ida_segment
    import ida_ua
    import idautils
    import idc

    out_dir = job["out_dir"]
    progress_path = os.path.join(out_dir, PROGRESS_FILE)
    functions_path = os.path.join(out_dir, FUNCTIONS_FILE)
    prep_path = os.path.join(out_dir, PREP_FILE)
    BAD = ida_idaapi.BADADDR

    def progress(phase, **more):
        write_json(progress_path, {"phase": phase, **more})

    progress("analysis")
    ida_auto.auto_wait()
    have_hexrays = bool(ida_hexrays.init_hexrays_plugin())
    base = ida_nalt.get_imagebase()
    ptr = 8 if ida_ida.inf_is_64bit() else 4
    big = bool(ida_ida.inf_is_be())
    processor = ida_ida.inf_get_procname()
    arm32 = processor.lower().startswith("arm") and ptr == 4

    # ------------------------------------------------------------ 세그먼트

    def segment_kind(seg):
        if seg.type == ida_segment.SEG_XTRN:
            return "extern"
        if seg.type == ida_segment.SEG_BSS:
            return "bss"
        if seg.perm & ida_segment.SEGPERM_EXEC:
            return "code"
        return "data"

    def all_segments():
        return [ida_segment.getnseg(n) for n in range(ida_segment.get_segm_qty())]

    def is_exec(ea):
        seg = ida_segment.getseg(ea)
        return bool(
            seg and seg.perm & ida_segment.SEGPERM_EXEC and seg.type != ida_segment.SEG_XTRN
        )

    def is_extern(ea):
        seg = ida_segment.getseg(ea)
        return bool(seg and seg.type == ida_segment.SEG_XTRN)

    def segment_name(ea):
        seg = ida_segment.getseg(ea)
        return ida_segment.get_segm_name(seg) if seg else None

    # ------------------------------------------------------------ 포인터 칸

    def scan_slots():
        """데이터 섹션을 포인터 크기로 훑어, 값이 실행 영역을 가리키는 칸을 모은다."""
        found = {}
        code = struct.Struct((">" if big else "<") + ("Q" if ptr == 8 else "I"))
        for seg in all_segments():
            name = ida_segment.get_segm_name(seg)
            if segment_kind(seg) != "data" or name in NOT_POINTER_SECTIONS:
                continue
            if name not in POINTER_SECTIONS and not seg.perm & ida_segment.SEGPERM_WRITE:
                continue
            start = (seg.start_ea + ptr - 1) // ptr * ptr
            size = (seg.end_ea - start) // ptr * ptr
            data = ida_bytes.get_bytes(start, size) if size > 0 else None
            if not data or len(data) != size:
                continue  # 파일에 내용이 없는 곳이다
            for number, (value,) in enumerate(code.iter_unpack(data)):
                if value and is_exec(value & ~1 if arm32 else value):
                    found[start + number * ptr] = value
        return found

    def collect_slots():
        """칸의 주소 → (원래 값, 출처). 재배치에서 온 것이 훑어서 찾은 것보다 앞선다."""
        slots = {slot: (value, "scan") for slot, value in scan_slots().items()}
        for slot, value in job.get("pointer_hints") or []:
            slots[base + slot] = (base + value, "reloc")
        return slots

    def slot_target(value):
        return value & ~1 if arm32 else value

    # ------------------------------------------------------------ 준비 (처음 한 번)

    listed = {}
    only = False
    if job.get("names"):
        with open(job["names"], encoding="utf-8") as handle:
            table = json.load(handle)
        only = bool(table.get("only"))
        listed = {base + item["va"]: item for item in table["functions"]}

    def prepare():
        """이름표를 붙이고, 포인터 칸이 가리키는데 함수가 아닌 곳에 함수를 만든다."""
        progress("prepare")
        flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE
        for ea in sorted(listed):
            if ida_funcs.get_func(ea) is None:
                ida_funcs.add_func(ea)
            name = listed[ea]["name"]
            safe = "".join(c if c.isalnum() or c in "_$.@?" else "_" for c in name)
            ida_name.set_name(ea, safe, flags)
        added = []
        if not only:  # 이름표에 있는 함수만 낼 때에는 그 밖의 함수를 만들 까닭이 없다.
            slots = collect_slots()
            for slot in sorted(slots):
                value, source = slots[slot]
                target = slot_target(value)
                if not is_exec(target) or ida_funcs.get_func(target) is not None:
                    continue
                if arm32:  # 명령 모드를 먼저 정해야 맞게 풀린다.
                    idc.split_sreg_range(target, "T", value & 1, idc.SR_user)
                if ida_funcs.add_func(target):
                    added.append({"va": target, "slot": slot, "source": source})
        ida_auto.auto_wait()
        return {"added_functions": added}

    checkpoint_path = os.path.join(out_dir, CHECKPOINT_FILE)
    generation = int(job.get("generation") or 0)

    def checkpoint(offset):
        """데이터베이스를 저장하고, 그것이 기록의 어디까지에 해당하는지 적는다.

        적는 일이 끝나야 저장한 것이 쓰인다. 그 전에 죽으면 앞선 저장 지점이 그대로 남는다.
        """
        nonlocal generation
        progress("checkpoint")
        previous = generation
        generation += 1
        name = f"base-{generation}.i64"
        ida_loader.save_database(os.path.join(job["snapshot_dir"], name), 0)
        write_json(checkpoint_path, {"snapshot": name, "generation": generation, "offset": offset})
        with_previous = os.path.join(job["snapshot_dir"], f"base-{previous}.i64")
        if os.path.isfile(with_previous):
            os.remove(with_previous)

    if job.get("resumed"):
        with open(prep_path, encoding="utf-8") as handle:
            prep = json.load(handle)
    else:
        prep = prepare()
        write_json(prep_path, prep)
        checkpoint(0)

    # ------------------------------------------------------------ 함수 하나의 기록

    def targets():
        if only:
            return sorted(listed)
        # 이름표가 가리킨 주소는 함수가 되지 못했어도 빠뜨리지 않는다.
        return sorted({ea for ea in idautils.Functions() if not is_extern(ea)} | set(listed))

    def name_source(ea):
        if ea in listed:
            return "table"
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.has_dummy_name(flags):
            return "auto"
        if ida_bytes.has_auto_name(flags):
            return "label"
        return "symbol"

    def follow_thunks(target):
        """thunk를 끝까지 따라가 끝 대상과 처음 거친 thunk를 준다."""
        via = None
        current = target
        for _ in range(8):
            fn = ida_funcs.get_func(current)
            if not (fn and fn.start_ea == current and fn.flags & ida_funcs.FUNC_THUNK):
                break
            result = ida_funcs.calc_thunk_func_target(fn)
            following = result[0] if isinstance(result, (tuple, list)) else result
            if following in (None, BAD) or following == current:
                break
            via = current if via is None else via
            current = following
        return current, via

    def call(at, kind, target, tail):
        final, via = (target, None) if target is None else follow_thunks(target)
        imported = final is not None and is_extern(final)
        return {
            "at": at,
            "kind": "imported" if imported and kind == "direct" else kind,
            "tail": tail,
            "target": final,
            "name": (idc.get_name(final) or None) if final is not None else None,
            "via": via,
        }

    def calls_and_switches(ea, items, inside):
        calls, switches = [], []
        for item in items:
            if not ida_bytes.is_code(ida_bytes.get_flags(item)):
                continue
            insn = ida_ua.insn_t()
            size = ida_ua.decode_insn(insn, item)
            if not size:
                continue
            switch = ida_nalt.get_switch_info(item)
            if switch is not None:
                switches.append(
                    {
                        "at": item,
                        "table": switch.jumps,
                        "cases": switch.get_jtable_size(),
                        "element_size": switch.get_jtable_element_size(),
                    }
                )
                continue
            refs = list(idautils.CodeRefsFrom(item, 0))
            if ida_idp.is_call_insn(insn):
                if not refs:
                    # 다음 명령으로 가는 호출에는 IDA가 참조를 달지 않는다. 피연산자에서 읽는다.
                    refs = [op.addr for op in insn.ops if op.type in (ida_ua.o_near, ida_ua.o_far)]
                    if not refs:
                        calls.append(call(item, "indirect", None, False))
                # 대상이 바로 다음 명령인 호출은 위치를 얻는 관용구이다 (x86의 `call $+5`).
                calls += [call(item, "direct", ref, False) for ref in refs if ref != item + size]
                continue
            # 호출 명령이 아닌데 다른 함수의 처음으로 가면 꼬리 호출이다.
            for ref in refs:
                if inside(ref):
                    continue
                fn = ida_funcs.get_func(ref)
                if is_extern(ref) or (fn and fn.start_ea == ref):
                    calls.append(call(item, "direct", ref, True))
            if (
                not refs
                and ida_idp.is_indirect_jump_insn(insn)
                and not ida_idp.is_ret_insn(insn)  # `BX LR`, `jr $ra`는 돌아가는 명령이다
            ):
                calls.append(call(item, "indirect", None, True))
        return calls, switches

    def pseudocode(cfunc, inside):
        """의사코드의 줄과, 줄마다 그 줄이 나온 명령의 주소를 준다."""
        tag = ida_lines.SCOLOR_ON + ida_lines.SCOLOR_ADDR
        width = ida_lines.COLOR_ADDR_SIZE
        lines, addresses = [], []
        for row in cfunc.get_pseudocode():
            line = row.line
            found = set()
            at = line.find(tag)
            while at != -1:
                try:
                    anchor = int(line[at + 2 : at + 2 + width], 16)
                except ValueError:
                    anchor = None
                if (
                    anchor is not None
                    and (anchor & ida_hexrays.ANCHOR_MASK) == ida_hexrays.ANCHOR_CITEM
                ):
                    index = anchor & ida_hexrays.ANCHOR_INDEX
                    if index < len(cfunc.treeitems):
                        ea = cfunc.treeitems.at(index).ea
                        if ea != BAD and inside(ea):
                            found.add(ea)
                at = line.find(tag, at + 2)
            lines.append(ida_lines.tag_remove(line))
            addresses.append(sorted(found))
        return lines, addresses

    stall_at, stall_seconds = None, 0.0
    if os.environ.get(STALL_ENV):
        address, seconds = os.environ[STALL_ENV].split(":")
        stall_at, stall_seconds = int(address, 0), float(seconds)
    skip = set(job.get("skip") or [])

    def function_record(ea):
        fn = ida_funcs.get_func(ea)
        item = listed.get(ea, {})
        seg = ida_segment.getseg(ea)
        name = ida_funcs.get_func_name(ea) or idc.get_name(ea) or f"sub_{ea:X}"
        record = {
            "record": "function",
            "va": ea,
            "file_offset": int(ida_loader.get_fileregion_offset(ea)),
            "size": 0,
            "chunks": [],
            "segment": ida_segment.get_segm_name(seg) if seg else None,
            "section_offset": ea - seg.start_ea if seg else None,
            "name": name,
            "name_from": name_source(ea),
            "demangled": idc.demangle_name(name, idc.get_inf_attr(idc.INF_SHORT_DN)) or None,
            "full_name": item.get("name"),
            "signature": item.get("signature"),
            "mode": None,
            "thunk": False,
            "thunk_target": None,
            "library": False,
            "decompile": {"status": "no-function", "code": None, "ea": None, "text": None},
            "pseudo": [],
            "pseudo_ea": [],
            "warnings": [],
            "asm": [],
            "calls": [],
            "switches": [],
            "refs": [],
        }
        if fn is None or fn.start_ea != ea:
            # 이름표가 가리킨 주소에 함수를 만들지 못했다. 빠뜨리지 않고 사유와 함께 남긴다.
            record["name"] = idc.get_name(ea) or item.get("name") or f"loc_{ea:X}"
            record["decompile"]["text"] = (
                "이 주소에 함수를 만들 수 없다"
                if fn is None
                else f"다른 함수 {fn.start_ea:#x}의 안이라 따로 함수로 만들 수 없다"
            )
            return record

        chunks = [[start, end] for start, end in idautils.Chunks(ea)]

        def inside(address):
            return any(start <= address < end for start, end in chunks)

        items = list(idautils.FuncItems(ea))
        record["chunks"] = chunks
        record["size"] = sum(end - start for start, end in chunks)
        if arm32:
            record["mode"] = "thumb" if idc.get_sreg(ea, "T") == 1 else "arm"
        record["thunk"] = bool(fn.flags & ida_funcs.FUNC_THUNK)
        record["library"] = bool(fn.flags & ida_funcs.FUNC_LIB)
        if record["thunk"]:
            final, _ = follow_thunks(ea)
            if final != ea:
                record["thunk_target"] = {
                    "va": final,
                    "name": idc.get_name(final) or None,
                    "imported": is_extern(final),
                }
        record["asm"] = [
            [
                at,
                ida_bytes.get_item_size(at),
                ida_lines.tag_remove(idc.generate_disasm_line(at, 0) or ""),
            ]
            for at in items
        ]
        record["calls"], record["switches"] = calls_and_switches(ea, items, inside)
        refs = set()
        for at in items:
            refs.update(ref for ref in idautils.DataRefsFrom(at) if not inside(ref))
        record["refs"] = sorted(refs)

        if ea in skip:
            record["decompile"] = {
                "status": "timeout",
                "code": None,
                "ea": None,
                "text": "시간 상한을 넘겨 디컴파일을 그만두었다",
            }
        elif not have_hexrays:
            record["decompile"]["status"] = "no-decompiler"
        else:
            if ea == stall_at:
                time.sleep(stall_seconds)
            failure = ida_hexrays.hexrays_failure_t()
            # 결과를 IDA 안에 쌓아 두지 않는다. 함수가 수십만 개이면 메모리가 모자란다.
            flags = ida_hexrays.DECOMP_WARNINGS | ida_hexrays.DECOMP_NO_CACHE
            cfunc = ida_hexrays.decompile(ea, failure, flags)
            if cfunc is None:
                record["decompile"] = {
                    "status": "failed",
                    "code": int(failure.code),
                    "ea": None if failure.errea == BAD else int(failure.errea),
                    "text": failure.desc(),
                }
            else:
                record["decompile"]["status"] = "ok"
                record["pseudo"], record["pseudo_ea"] = pseudocode(cfunc, inside)
                record["warnings"] = [
                    {"ea": None if w.ea == BAD else int(w.ea), "id": int(w.id), "text": w.text}
                    for w in cfunc.warnings
                ]
        return record

    # ------------------------------------------------------------ 머리 기록과 함수들

    wanted = targets()
    sha = ida_nalt.retrieve_input_file_sha256()
    header = {
        "record": "header",
        "format_version": FORMAT_VERSION,
        "backend": "ida",
        "backend_version": ida_kernwin.get_kernel_version(),
        "input_sha256": sha.hex() if sha else None,
        "hexrays": have_hexrays,
        "processor": processor,
        "bits": ptr * 8,
        "big_endian": big,
        "ptr_size": ptr,
        "image_base": base,
        "relocatable": bool(job.get("relocatable")),
        "segments": [
            {
                "name": ida_segment.get_segm_name(seg),
                "start": seg.start_ea,
                "end": seg.end_ea,
                "perm": "".join(
                    letter if seg.perm & bit else "-"
                    for letter, bit in (
                        ("r", ida_segment.SEGPERM_READ),
                        ("w", ida_segment.SEGPERM_WRITE),
                        ("x", ida_segment.SEGPERM_EXEC),
                    )
                ),
                "kind": segment_kind(seg),
                "file_offset": int(ida_loader.get_fileregion_offset(seg.start_ea)),
            }
            for seg in all_segments()
        ],
        "functions_total": len(wanted),
        "extern_functions": sum(1 for ea in idautils.Functions() if is_extern(ea)),
        "named": len(listed),
        "only_named": only,
        "added_functions": prep["added_functions"],
    }
    # 파일에 쓰인 꼴과 견주려면 JSON을 한 번 거친 값이어야 한다.
    header = json.loads(json.dumps(header, ensure_ascii=False))
    written, done = read_done(functions_path, int(job.get("resume_offset") or 0))
    if written is not None and written != header:
        return EXIT_STALE, 0, 0
    counts = {"ok": 0, "other": 0}
    parent = job.get("parent_pid")
    interval = float(job.get("checkpoint_seconds", 600))
    saved = time.monotonic()
    with open(functions_path, "ab") as out:
        if written is None:
            out.write(json.dumps(header, ensure_ascii=False).encode() + b"\n")
            out.flush()
        for number, ea in enumerate(wanted):
            if ea in done:
                continue
            if parent and os.getppid() != parent:
                return EXIT_ORPHAN, counts["ok"], counts["other"]
            progress("function", va=ea, seq=number, total=len(wanted))
            record = function_record(ea)
            out.write(json.dumps(record, ensure_ascii=False).encode() + b"\n")
            out.flush()
            counts["ok" if record["decompile"]["status"] == "ok" else "other"] += 1
            # 건너뛴 함수를 지난 직후에도 저장한다. 다음에 죽어도 여기까지 되돌아오지 않는다.
            if ea in skip or time.monotonic() - saved >= interval:
                checkpoint(out.tell())
                saved = time.monotonic()

    # ------------------------------------------------------------ 표

    progress("tables", total=len(wanted))

    def imports():
        rows = []
        for number in range(ida_nalt.get_import_module_qty()):
            module = ida_nalt.get_import_module_name(number)

            def visit(ea, name, ordinal, module=module):
                rows.append({"name": name, "va": ea, "module": module or None})
                return True

            ida_nalt.enum_import_names(number, visit)
        return sorted(rows, key=lambda row: (row["va"], row["name"] or ""))

    def pointer_slots():
        rows = []
        group, previous = -1, None
        slots = collect_slots()
        for slot in sorted(slots):
            value, source = slots[slot]
            target = slot_target(value)
            if not is_exec(target):
                continue
            fn = ida_funcs.get_func(target)
            state = "none" if fn is None else "start" if fn.start_ea == target else "inside"
            # 붙어 있는 칸끼리 한 무리이다. 섹션이 바뀌면 붙어 있어도 다른 무리로 본다.
            home = segment_name(slot)
            if previous is None or slot != previous[0] + ptr or home != previous[1]:
                group += 1
            previous = (slot, home)
            rows.append(
                {
                    "slot": slot,
                    "segment": home,
                    "target": target,
                    "state": state,
                    "owner": fn.start_ea if fn else None,
                    "group": group,
                    "source": source,
                    "mode": ("thumb" if value & 1 else "arm") if arm32 else None,
                }
            )
        return rows

    def address_taken():
        rows = {}
        for ea in idautils.Functions():
            if is_extern(ea):
                continue
            sources = sorted(x.frm for x in idautils.XrefsTo(ea, 0) if not x.iscode)
            if sources:
                rows[str(ea)] = sources
        return rows

    def exec_coverage():
        """실행 세그먼트마다 함수에 속한 바이트와 속하지 않은 바이트를 센다 (EXT-22)."""
        chunks = []
        for number in range(ida_funcs.get_fchunk_qty()):
            chunk = ida_funcs.getn_fchunk(number)
            chunks.append((chunk.start_ea, chunk.end_ea))
        chunks.sort()
        rows = []
        for seg in all_segments():
            if segment_kind(seg) != "code":
                continue
            row = {
                "segment": ida_segment.get_segm_name(seg),
                "start": seg.start_ea,
                "end": seg.end_ea,
                "in_function": 0,
                "code_outside": 0,
                "data": 0,
                "unknown": 0,
                "code_outside_runs": [],
            }
            gaps, at = [], seg.start_ea
            for start, end in chunks:
                if end <= seg.start_ea or start >= seg.end_ea:
                    continue
                start, end = max(start, seg.start_ea), min(end, seg.end_ea)
                if start > at:
                    gaps.append((at, start))
                row["in_function"] += max(0, end - max(start, at))
                at = max(at, end)
            if at < seg.end_ea:
                gaps.append((at, seg.end_ea))
            for start, end in gaps:
                ea, run = start, None
                while ea < end:
                    size = max(ida_bytes.get_item_size(ea), 1)
                    size = min(size, end - ea)
                    flags = ida_bytes.get_flags(ea)
                    if ida_bytes.is_code(flags):
                        row["code_outside"] += size
                        run = ea if run is None else run
                    else:
                        row["unknown" if ida_bytes.is_unknown(flags) else "data"] += size
                        if run is not None:
                            row["code_outside_runs"].append([run, ea])
                            run = None
                    ea += size
                if run is not None:
                    row["code_outside_runs"].append([run, end])
            rows.append(row)
        return rows

    def local_types():
        import ida_typeinf

        limit = ida_typeinf.get_ordinal_limit()
        if limit <= 1:
            return ""
        return idc.print_decls(",".join(str(n) for n in range(1, limit)), 0) or ""

    tables = {
        "format_version": FORMAT_VERSION,
        "imports": imports(),
        "exports": sorted(
            ({"name": name, "va": ea} for _, _, ea, name in idautils.Entries()),
            key=lambda row: (row["va"], row["name"] or ""),
        ),
        "strings": [
            {"va": s.ea, "length": s.length, "type": s.strtype, "text": str(s)}
            for s in idautils.Strings()
        ],
        "data_names": [
            {"va": ea, "name": name, "segment": segment_name(ea)}
            for ea, name in idautils.Names()
            if not is_exec(ea) and not is_extern(ea)
        ],
        "pointer_slots": pointer_slots(),
        "address_taken": address_taken(),
        "types": local_types(),
        "exec_coverage": exec_coverage(),
    }
    write_json(os.path.join(out_dir, TABLES_FILE), tables)
    progress("done", total=len(wanted))
    return 0, counts["ok"], counts["other"]


def main(argv):
    if len(argv) != 2:
        sys.exit("usage: export_binary.py <job.json>")
    with open(argv[1], encoding="utf-8") as handle:
        job = json.load(handle)
    os.makedirs(job["out_dir"], exist_ok=True)
    # 앞서 띄운 프로세스가 남아 같은 기록에 쓰고 있으면 섞인다. 하나만 쓰게 잠근다.
    lock = open(os.path.join(job["out_dir"], LOCK_FILE), "w")  # noqa: SIM115
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return EXIT_BUSY
    # 저장해 둔 데이터베이스가 있으면 그것을 연다. 자동 분석을 되풀이하지 않는다.
    resumed = bool(job.get("database"))
    job["resumed"] = resumed
    if idapro.open_database(job["database"] if resumed else job["input"], not resumed) != 0:
        sys.exit("open_database failed")
    try:
        code, good, other = export(job)
        print(f"decompiled={good} other={other}")
    finally:
        idapro.close_database(False)  # 작업용 데이터베이스는 남기지 않는다
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
