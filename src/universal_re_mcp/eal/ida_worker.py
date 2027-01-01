"""idalib worker: one process = one IDA database (HexRaysSA/ida-mcp style).

The parent server speaks line-delimited JSON on stdin/stdout. All native
stdout/stderr noise from IDA is redirected to stderr before idapro is imported,
so the protocol channel stays clean.
"""

from __future__ import annotations

import json
import os
import sys
import time
import traceback
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from typing import Any

# --- protocol channel first, before any IDA import -------------------------
_PROTO_FD = os.dup(1)
os.dup2(2, 1)  # C-level stdout now goes to stderr
PROTO = os.fdopen(_PROTO_FD, "w", encoding="utf-8", errors="replace", buffering=1)


def reply(req_id: int, result: Any = None, error: dict | None = None) -> None:
    msg = {"id": req_id, "ok": error is None}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    PROTO.write(json.dumps(msg, ensure_ascii=False, default=str) + "\n")
    PROTO.flush()


def fail(code: str, message: str, fix: str | None = None, retryable: bool = False, detail: Any = None):
    e = {"code": code, "message": message, "retryable": retryable}
    if fix:
        e["suggested_fix"] = fix
    if detail:
        e["detail"] = detail
    return e


def _int_target(target: Any) -> int:
    """Resolve address / symbol / name+offset to an EA, or raise ValueError."""
    import ida_idaapi
    import ida_name

    if isinstance(target, int):
        return target
    t = str(target).strip()
    try:
        if t.lower().startswith("0x"):
            return int(t, 16)
        return int(t, 10)
    except ValueError:
        pass
    # name + optional offset: name+0x10
    base, sign, off = t, None, 0
    for sep in ("+", "-"):
        if sep in t[1:]:
            idx = t.index(sep, 1)
            base = t[:idx]
            try:
                off = int(t[idx + 1:], 0)
            except ValueError:
                off = 0
            sign = sep
            break
    ea = ida_name.get_name_ea(ida_idaapi.BADADDR, base)
    if ea == ida_idaapi.BADADDR:
        raise ValueError(f"cannot resolve {target!r}")
    return ea + (off if sign != "-" else -off)


def _func_name(ea: int) -> str | None:
    import ida_funcs
    import ida_name
    f = ida_funcs.get_func(ea)
    if f:
        n = ida_funcs.get_func_name(f.start_ea)
        if n:
            return n
    return ida_name.get_ea_name(ea) or None


def _paginate(items: list, offset: int, limit: int) -> tuple[list, dict]:
    total = len(items)
    sliced = items[offset: offset + limit]
    nxt = offset + limit if offset + limit < total else None
    return sliced, {"total": total, "returned": len(sliced), "offset": offset, "next_offset": nxt}


# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------
def op_info(args: dict) -> dict:
    import ida_ida, ida_nalt, ida_funcs, ida_idaapi
    import idapro

    path = args.get("path") or ida_nalt.get_input_file_path() or ""
    return {
        "engine": "ida",
        "path": path,
        "image_base": ida_nalt.get_imagebase(),
        "arch": ida_ida.inf_get_procname(),
        "bits": 64 if ida_idaapi.BADADDR > 0xFFFFFFFF else 32,
        "functions": ida_funcs.get_func_qty(),
        "ida_version": idapro.get_library_version(),
    }


def op_functions(args: dict) -> dict:
    import ida_funcs
    import idautils

    flt = (args.get("filter") or "").lower()
    items = []
    for ea in idautils.Functions():
        name = ida_funcs.get_func_name(ea) or f"sub_{ea:x}"
        if flt and flt not in name.lower():
            continue
        f = ida_funcs.get_func(ea)
        items.append({
            "ea": ea,
            "end": int(f.end_ea) if f else None,
            "name": name,
            "size": int(f.end_ea - f.start_ea) if f else None,
        })
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 50)))
    return {"functions": sliced, **page}


def op_decompile(args: dict) -> dict:
    import ida_hexrays
    import ida_funcs

    ea = _int_target(args["target"])
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays decompiler not available/licensed")
    f = ida_funcs.get_func(ea)
    if not f:
        raise ValueError(f"no function at {ea:#x}")
    t0 = time.time()
    cf = ida_hexrays.decompile(f.start_ea)
    if cf is None:
        raise RuntimeError(f"decompilation failed at {ea:#x}")
    text = str(cf)
    return {
        "ea": f.start_ea,
        "name": ida_funcs.get_func_name(f.start_ea),
        "pseudocode": text,
        "lines": len(text.splitlines()),
        "elapsed_ms": int((time.time() - t0) * 1000),
        "engine": "ida",
    }


def op_disasm(args: dict) -> dict:
    import ida_bytes
    import idc
    import ida_lines

    ea = _int_target(args["target"])
    count = int(args.get("count", 20))
    out = []
    cur = ea
    for _ in range(max(1, min(count, 5000))):
        line = idc.generate_disasm_line(cur, idc.GENDSM_FORCE_CODE)
        size = ida_bytes.get_item_size(cur) or 1
        raw = ida_bytes.get_bytes(cur, size) or b""
        out.append({
            "ea": cur,
            "bytes": raw.hex(),
            "text": ida_lines.tag_remove(line) if line else "",
        })
        cur += size
        if cur >= 0xFFFFFFFFFFFFFFFF:
            break
    return {"start": ea, "instructions": out, "count": len(out)}


def op_strings(args: dict) -> dict:
    import idautils

    flt = (args.get("filter") or "").lower()
    minlen = int(args.get("min_length", 4))
    items = []
    try:
        strings = idautils.Strings()
        strings.setup(strtypes=[0, 1, 2, 3, 4, 5, 6])
    except Exception:
        strings = idautils.Strings()
    for s in strings:
        try:
            text = str(s)
        except Exception:
            continue
        if len(text) < minlen:
            continue
        if flt and flt not in text.lower():
            continue
        items.append({"ea": s.ea, "string": text, "length": s.length, "type": int(s.strtype)})
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 50)))
    return {"strings": sliced, **page}


def op_imports(args: dict) -> dict:
    import ida_nalt

    items = []
    qty = ida_nalt.get_import_module_qty()
    for i in range(qty):
        mod = ida_nalt.get_import_module_name(i) or ""

        def cb(ea, name, ordinal, _mod=mod):
            items.append({"module": _mod, "ea": ea, "name": name or f"ord_{ordinal}",
                          "ordinal": ordinal})
            return True

        ida_nalt.enum_import_names(i, cb)
    flt = (args.get("filter") or "").lower()
    if flt:
        items = [x for x in items if flt in (x["name"] or "").lower() or flt in x["module"].lower()]
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 100)))
    return {"imports": sliced, **page}


def op_exports(args: dict) -> dict:
    import ida_entry

    items = []
    qty = ida_entry.get_entry_qty()
    for i in range(qty):
        ord_ = ida_entry.get_entry_ordinal(i)
        name = ida_entry.get_entry_name(ord_) or ""
        ea = None
        try:
            ea = ida_entry.get_entry(ord_)
        except Exception:
            try:
                import idc
                ea = idc.get_entry_ea(ord_)
            except Exception:
                ea = None
        items.append({"ordinal": ord_, "name": name, "ea": ea})
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 100)))
    return {"exports": sliced, **page}


def op_xrefs(args: dict) -> dict:
    import idautils
    import ida_xref

    ea = _int_target(args["target"])
    direction = (args.get("direction") or "to").lower()
    limit = int(args.get("limit", 50))
    items = []
    if direction == "to":
        refs = idautils.XrefsTo(ea, ida_xref.XREF_ALL)
        for x in refs:
            items.append({"from": x.frm, "to": x.to, "type": int(x.type),
                          "from_func": _func_name(x.frm), "from_name": _name_or_none(x.frm)})
            if len(items) >= limit:
                break
    else:
        refs = idautils.XrefsFrom(ea, ida_xref.XREF_ALL)
        for x in refs:
            items.append({"from": x.frm, "to": x.to, "type": int(x.type),
                          "to_func": _func_name(x.to), "to_name": _name_or_none(x.to)})
            if len(items) >= limit:
                break
    return {"address": ea, "direction": direction, "xrefs": items, "returned": len(items)}


def _name_or_none(ea: int):
    import ida_name
    try:
        return ida_name.get_ea_name(ea) or None
    except Exception:
        return None


def op_search_bytes(args: dict) -> dict:
    import ida_bytes
    import ida_ida
    import ida_idaapi

    pattern = args["pattern"]
    limit = int(args.get("limit", 20))
    results = []
    start = ida_idaapi.BADADDR
    try:
        start = ida_ida.inf_get_min_ea()
        end = ida_ida.inf_get_max_ea()
    except Exception:
        start, end = 0, ida_idaapi.BADADDR
    # modern compiled-pattern API
    try:
        compiled = ida_bytes.compiled_binpat_vec_t()
        err = ida_bytes.parse_binpat_str(compiled, start, pattern, 16)
        if err:
            raise ValueError(f"bad byte pattern: {pattern!r}")
        ea = start
        while len(results) < limit:
            found = ida_bytes.bin_search(ea, end, compiled, ida_bytes.BIN_SEARCH_NOSHOW)
            if isinstance(found, tuple):
                found = found[0]
            if found == ida_idaapi.BADADDR:
                break
            results.append({"ea": found, "func": _func_name(found)})
            ea = found + 1
        return {"pattern": pattern, "matches": results, "returned": len(results)}
    except AttributeError:
        pass
    # deprecated fallback
    import idc
    ea = start
    while len(results) < limit:
        found = idc.find_binary(ea, idc.SEARCH_DOWN | idc.SEARCH_NEXT, pattern)
        if found == idc.BADADDR:
            break
        results.append({"ea": found, "func": _func_name(found)})
        ea = found + 1
    return {"pattern": pattern, "matches": results, "returned": len(results), "note": "legacy search API"}


def op_search_text(args: dict) -> dict:
    res = op_strings({"filter": args["text"], "limit": args.get("limit", 20), "offset": 0})
    return {"text": args["text"], "matches": res["strings"], "total": res["total"]}


def _type_items(flt: str = "", structs_only: bool = False) -> list[dict]:
    import ida_typeinf

    items = []
    til = ida_typeinf.get_idati()
    # IDA 9.5: free functions get_numbered_type_name / get_ordinal_limit
    try:
        limit = ida_typeinf.get_ordinal_limit(til)
    except Exception:
        try:
            limit = til.get_final_ordinal()
        except Exception:
            limit = 1000
    for ord_ in range(1, int(limit)):
        try:
            name = ida_typeinf.get_numbered_type_name(til, ord_)
        except Exception:
            continue
        if not name:
            continue
        if flt and flt not in name.lower():
            continue
        tif = ida_typeinf.tinfo_t()
        try:
            if not tif.get_numbered_type(til, ord_):
                continue
        except Exception:
            continue
        if structs_only and not (tif.is_udt() or "struct" in str(tif).lower()):
            continue
        items.append({"ordinal": ord_, "name": name, "decl": str(tif), "size": tif.get_size()})
    return items


def op_types(args: dict) -> dict:
    flt = (args.get("filter") or "").lower()
    try:
        items = _type_items(flt=flt)
    except Exception as exc:
        return {"types": [], "total": 0, "note": f"type enumeration limited: {exc}"}
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 50)))
    return {"types": sliced, **page}


def op_structs(args: dict) -> dict:
    try:
        items = _type_items(structs_only=True)
    except Exception as exc:
        return {"structs": [], "total": 0, "note": f"struct enumeration limited: {exc}"}
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 50)))
    return {"structs": sliced, **page}


def op_rename(args: dict) -> dict:
    import ida_name
    import ida_funcs

    ea = _int_target(args["target"])
    new = args["new_name"]
    ok = ida_name.set_name(ea, new, ida_name.SN_CHECK | ida_name.SN_NOWARN)
    if not ok:
        raise ValueError(f"rename failed at {ea:#x} -> {new!r} (invalid or duplicate name)")
    return {"ea": ea, "new_name": new, "old_name": args["target"], "renamed": True}


def op_comment(args: dict) -> dict:
    import ida_bytes

    ea = _int_target(args["target"])
    text = args.get("text", "")
    repeatable = bool(args.get("repeatable", False))
    ok = ida_bytes.set_cmt(ea, text, 1 if repeatable else 0)
    return {"ea": ea, "comment": text, "ok": bool(ok)}


def op_set_type(args: dict) -> dict:
    import idc

    ea = _int_target(args["target"])
    ok = idc.SetType(ea, args["type_text"])
    return {"ea": ea, "type": args["type_text"], "ok": bool(ok)}


def op_patch_bytes(args: dict) -> dict:
    import ida_bytes

    ea = _int_target(args["target"])
    data = bytes.fromhex(args["hex_bytes"].replace(" ", ""))
    ok = ida_bytes.patch_bytes(ea, data)
    return {"ea": ea, "patched": len(data), "ok": bool(ok), "bytes": data.hex()}


def op_save(args: dict) -> dict:
    import idaapi
    import ida_nalt
    import os
    path = args.get("path") or ""
    if not path:
        src = ida_nalt.get_input_file_path() or ""
        path = os.path.splitext(src)[0] + ".i64" if src.lower().endswith((".exe", ".dll", ".sys", ".bin")) else src + ".i64"
    else:
        if not os.path.splitext(path)[1]:
            path += ".i64"
    ok = idaapi.save_database(path, 0)
    return {"saved": bool(ok), "path": path}


def op_close(args: dict) -> dict:
    import idapro
    save = bool(args.get("save", False))
    idapro.close_database(save)
    return {"closed": True, "saved": save}


def op_py(args: dict) -> dict:
    code = args.get("code", "")
    buf = StringIO()
    result = None
    with redirect_stdout(buf), redirect_stderr(buf):
        ns: dict[str, Any] = {"__name__": "__idapython__", "result": None}
        exec(compile(code, "<agent>", "exec"), ns)  # noqa: S102 - gated by --unsafe
        result = ns.get("result")
    return {"output": buf.getvalue(), "result": result}


def op_resolve(args: dict) -> dict:
    import ida_funcs
    ea = _int_target(args["target"])
    f = ida_funcs.get_func(ea)
    return {
        "ea": ea,
        "name": _func_name(ea),
        "func_start": f.start_ea if f else None,
        "func_end": int(f.end_ea) if f else None,
        "func_name": ida_funcs.get_func_name(f.start_ea) if f else None,
        "is_func": bool(f),
    }


def op_segments(args: dict) -> dict:
    import idautils
    import idc
    import ida_segment
    import ida_bytes

    items = []
    for s in idautils.Segments():
        seg = ida_segment.getseg(s)
        if not seg:
            continue
        items.append({
            "start": seg.start_ea,
            "end": seg.end_ea,
            "name": ida_segment.get_segm_name(seg),
            "perm": int(seg.perm),
            "class": ida_segment.get_segm_class(seg),
        })
    return {"segments": items, "total": len(items)}


def op_get_bytes(args: dict) -> dict:
    import ida_bytes

    ea = _int_target(args["target"])
    size = int(args.get("size", 64))
    data = ida_bytes.get_bytes(ea, size) or b""
    return {"ea": ea, "size": len(data), "hex": data.hex()}


OPS = {
    "info": op_info,
    "functions": op_functions,
    "decompile": op_decompile,
    "disasm": op_disasm,
    "strings": op_strings,
    "imports": op_imports,
    "exports": op_exports,
    "xrefs": op_xrefs,
    "search_bytes": op_search_bytes,
    "search_text": op_search_text,
    "types": op_types,
    "structs": op_structs,
    "rename": op_rename,
    "comment": op_comment,
    "set_type": op_set_type,
    "patch_bytes": op_patch_bytes,
    "save": op_save,
    "close": op_close,
    "py": op_py,
    "segments": op_segments,
    "get_bytes": op_get_bytes,
    "resolve": op_resolve,
}


def open_database(path: str, analyze: bool) -> dict:
    import idapro
    import ida_auto

    ok = idapro.open_database(path, run_auto_analysis=analyze)
    if ok != 0:
        raise RuntimeError(idapro.error_description(ok) if hasattr(idapro, "error_description") else f"open failed ({ok})")
    if analyze:
        ida_auto.auto_wait()
    return op_info({})


def main() -> None:
    db_path = None
    analyze = True
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--db" and i + 1 < len(args):
            db_path = args[i + 1]
            i += 2
        elif args[i] == "--no-analyze":
            analyze = False
            i += 1
        else:
            i += 1
    if not db_path:
        reply(0, error=fail("BAD_ARGS", "--db PATH required"))
        return
    try:
        info = open_database(db_path, analyze)
        reply(0, result=info)
    except Exception as exc:
        reply(0, error=fail("DB_NOT_OPEN", f"{type(exc).__name__}: {exc}",
                            detail=traceback.format_exc()[-2000:]))
        return

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        req_id = int(req.get("id", 0))
        op = req.get("op", "")
        if req_id == 0:
            # notification (e.g. shutdown)
            if op == "shutdown":
                break
            continue
        fn = OPS.get(op)
        if fn is None:
            reply(req_id, error=fail("BAD_ARGS", f"unknown op {op!r}"))
            continue
        try:
            result = fn(req.get("args") or {})
            reply(req_id, result=result)
        except Exception as exc:
            reply(req_id, error=fail("INTERNAL", f"{type(exc).__name__}: {exc}",
                                     detail=traceback.format_exc()[-1500:]))
        if op == "close":
            break
    try:
        import idapro
        idapro.close_database(False)
    except Exception:
        pass


if __name__ == "__main__":
    main()
