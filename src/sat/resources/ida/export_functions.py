"""SAT의 네이티브 추출 보조 스크립트. idalib로 화면 없이 실행한다.

    IDADIR=<IDA 설치 폴더> python export_functions.py <입력 바이너리> <출력.jsonl> [이름표.json]

이름표는 `{"only": true, "functions": [{"va": 4096, "name": "A.B$$Run", "signature": "..."}]}`
형식이다. 주소는 이미지 기준 상대 주소이다. 이름표가 있으면 그 이름을 함수에 붙이고,
`only`가 참이면 이름표에 있는 함수만 내보낸다.

첫 줄에 바이너리의 정보를, 그다음 줄부터 함수 하나에 한 줄씩 쓴다. 디컴파일에 실패한
함수는 디스어셈블리를 대신 싣는다. 함수를 하나도 빠뜨리지 않기 위함이다.
"""

import json
import sys

import idapro  # IDA의 다른 모듈보다 먼저 불러야 한다


def export(out_path, names_path=None):
    import ida_auto
    import ida_funcs
    import ida_hexrays
    import ida_ida
    import ida_kernwin
    import ida_lines
    import ida_loader
    import ida_nalt
    import ida_name
    import ida_segment
    import idautils
    import idc

    ida_auto.auto_wait()
    have_hexrays = bool(ida_hexrays.init_hexrays_plugin())

    def disassembly(ea):
        lines = []
        for item in idautils.FuncItems(ea):
            text = ida_lines.tag_remove(idc.generate_disasm_line(item, 0) or "")
            lines.append(f"{item:08X}  {text}")
        return "\n".join(lines)

    base = ida_nalt.get_imagebase()
    listed = {}
    only = False
    if names_path:
        with open(names_path, encoding="utf-8") as handle:
            table = json.load(handle)
        only = bool(table.get("only"))
        flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE
        for item in table["functions"]:
            ea = base + item["va"]
            if ida_funcs.get_func(ea) is None:
                ida_funcs.add_func(ea)
            safe = "".join(c if c.isalnum() or c in "_$.@?" else "_" for c in item["name"])
            ida_name.set_name(ea, safe, flags)
            listed[ea] = item
        ida_auto.auto_wait()

    def targets():
        if only:
            return sorted(listed)
        return list(idautils.Functions())  # 주소 순서

    count = failed = 0
    with open(out_path, "w", encoding="utf-8") as out:
        sha = ida_nalt.retrieve_input_file_sha256()
        header = {
            "backend": "ida",
            "backend_version": ida_kernwin.get_kernel_version(),
            "input_sha256": sha.hex() if sha else None,
            "format": ida_loader.get_file_type_name(),
            "processor": ida_ida.inf_get_procname(),
            "image_base": base,
            "hexrays": have_hexrays,
            "named": len(listed),
            "only_named": only,
        }
        out.write(json.dumps(header, ensure_ascii=False) + "\n")
        for ea in targets():
            fn = ida_funcs.get_func(ea)
            seg = ida_segment.getseg(ea)
            item = listed.get(ea, {})
            record = {
                "name": ida_funcs.get_func_name(ea) or item.get("name") or f"sub_{ea:X}",
                "full_name": item.get("name"),
                "signature": item.get("signature"),
                "va": ea,
                "file_offset": int(ida_loader.get_fileregion_offset(ea)),
                "size": sum(end - start for start, end in idautils.Chunks(ea)) if fn else 0,
                "segment": ida_segment.get_segm_name(seg) if seg else None,
                "thunk": bool(fn and fn.flags & ida_funcs.FUNC_THUNK),
                "library": bool(fn and fn.flags & ida_funcs.FUNC_LIB),
                "code": None,
                "error": None,
            }
            if fn is None:
                record["error"] = "이 주소에 함수를 만들 수 없다"
                record["code"] = ""
                failed += 1
                out.write(json.dumps(record, ensure_ascii=False) + "\n")
                count += 1
                continue
            # 파일에 본문이 없는 함수(가져오기 항목)는 디컴파일하지 않는다.
            if record["file_offset"] >= 0:
                try:
                    if not have_hexrays:
                        raise RuntimeError("Hex-Rays를 쓸 수 없다")
                    cfunc = ida_hexrays.decompile(ea)
                    if cfunc is None:
                        raise RuntimeError("decompile returned None")
                    record["code"] = str(cfunc)
                except Exception as exc:  # ida_hexrays.DecompilationFailure 등
                    record["error"] = str(exc)
                    record["code"] = disassembly(ea)
                    failed += 1
            out.write(json.dumps(record, ensure_ascii=False) + "\n")
            count += 1
    return count, failed


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit("usage: export_functions.py <input> <output.jsonl> [names.json]")
    if idapro.open_database(sys.argv[1], True) != 0:
        sys.exit("open_database failed")
    try:
        total, bad = export(sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else None)
        print(f"functions={total} failed={bad}")
    finally:
        idapro.close_database(False)  # 데이터베이스 파일을 남기지 않는다
