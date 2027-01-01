"""PyGhidra worker: one JVM = one open program (Ghidra EAL engine).

Line-delimited JSON on stdin/stdout, identical protocol to the IDA worker.
Requires GHIDRA_INSTALL_DIR and JAVA_HOME in the environment (set by parent).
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

_PROTO_FD = os.dup(1)
os.dup2(2, 1)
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


STATE: dict[str, Any] = {}


def _api():
    return STATE["api"]


def _program():
    return STATE["program"]


def _mk_addr(value: int):
    """Build a Ghidra Address from a 64-bit int without JPype int overflow."""
    p = _program()
    try:
        return p.getAddressFactory().getAddress(hex(value))
    except Exception:
        return _api().toAddr(value)


def _to_addr(target: Any):
    api = _api()
    if isinstance(target, int):
        return _mk_addr(target)
    t = str(target).strip()
    try:
        if t.lower().startswith("0x"):
            return _mk_addr(int(t, 16))
        return _mk_addr(int(t, 10))
    except ValueError:
        pass
    fm = _program().getFunctionManager()
    st = _program().getSymbolTable()
    try:
        sym = st.getGlobalSymbol(t)
        if sym is not None:
            return sym.getAddress()
    except Exception:
        pass
    try:
        it = st.getSymbols(t)
        syms = list(it) if it is not None else []
        if syms:
            return syms[0].getAddress()
    except Exception:
        pass
    try:
        f = fm.getFunction(t)
        if f is not None:
            return f.getEntryPoint()
    except Exception:
        pass
    raise ValueError(f"cannot resolve {target!r}")


def _tx(name: str):
    class _Tx:
        def __enter__(self):
            self.tid = _program().startTransaction(name)
            return self

        def __exit__(self, exc_type, exc, tb):
            _program().endTransaction(self.tid, exc_type is None)
            return False

    return _Tx()


def _paginate(items: list, offset: int, limit: int) -> tuple[list, dict]:
    total = len(items)
    sliced = items[offset: offset + limit]
    nxt = offset + limit if offset + limit < total else None
    return sliced, {"total": total, "returned": len(sliced), "offset": offset, "next_offset": nxt}


# ---------------------------------------------------------------------------
def op_info(args: dict) -> dict:
    p = _program()
    return {
        "engine": "ghidra",
        "path": STATE.get("path"),
        "name": p.getName(),
        "language": str(p.getLanguage().getLanguageID()),
        "compiler": str(p.getCompilerSpec().getCompilerSpecID()),
        "image_base": p.getImageBase().getOffset(),
        "bits": 64 if p.getDefaultPointerSize() == 8 else 32,
        "functions": p.getFunctionManager().getFunctionCount(),
        "ghidra_version": STATE.get("ghidra_version"),
    }


def op_functions(args: dict) -> dict:
    fm = _program().getFunctionManager()
    flt = (args.get("filter") or "").lower()
    items = []
    for f in fm.getFunctions(True):
        name = f.getName()
        if flt and flt not in name.lower():
            continue
        entry = f.getEntryPoint().getOffset()
        items.append({
            "ea": entry,
            "end": entry + f.getBody().getNumAddresses(),
            "name": name,
            "size": f.getBody().getNumAddresses(),
        })
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 50)))
    return {"functions": sliced, **page}


def op_decompile(args: dict) -> dict:
    from ghidra.app.decompiler import DecompInterface

    addr = _to_addr(args["target"])
    fm = _program().getFunctionManager()
    f = fm.getFunctionContaining(addr)
    if f is None:
        raise ValueError(f"no function containing {addr}")
    t0 = time.time()
    di = DecompInterface()
    di.openProgram(_program())
    try:
        res = di.decompileFunction(f, 120, None)
        if not res.decompileCompleted():
            raise RuntimeError(f"decompile failed: {res.getErrorMessage()}")
        text = res.getDecompiledFunction().getC()
    finally:
        di.dispose()
    return {
        "ea": f.getEntryPoint().getOffset(),
        "name": f.getName(),
        "pseudocode": text,
        "lines": len(text.splitlines()),
        "elapsed_ms": int((time.time() - t0) * 1000),
        "engine": "ghidra",
    }


def op_disasm(args: dict) -> dict:
    addr = _to_addr(args["target"])
    count = int(args.get("count", 20))
    listing = _program().getListing()
    out = []
    for ins in listing.getInstructions(addr, True):
        b = ins.getBytes()
        raw = "".join(f"{int(x) & 0xFF:02x}" for x in b)
        out.append({"ea": ins.getAddress().getOffset(), "bytes": raw, "text": ins.toString()})
        if len(out) >= count:
            break
    return {"start": addr.getOffset(), "instructions": out, "count": len(out)}


def op_strings(args: dict) -> dict:
    flt = (args.get("filter") or "").lower()
    minlen = int(args.get("min_length", 4))
    items = []
    listing = _program().getListing()
    for data in listing.getDefinedData(True):
        try:
            dt_name = str(data.getDataType().getName()).lower()
            if "string" not in dt_name and "unicode" not in dt_name and "char" not in dt_name:
                continue
            val = data.getValue()
            text = str(val) if val is not None else ""
        except Exception:
            continue
        if len(text) < minlen:
            continue
        if flt and flt not in text.lower():
            continue
        items.append({"ea": data.getAddress().getOffset(), "string": text,
                      "length": len(text), "type": str(data.getDataType().getName())})
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 50)))
    return {"strings": sliced, **page}


def op_imports(args: dict) -> dict:
    st = _program().getSymbolTable()
    items = []
    try:
        symbols = st.getExternalSymbols()
        for sym in symbols:
            items.append({"module": str(sym.getParentNamespace().getName()),
                          "ea": sym.getAddress().getOffset(), "name": sym.getName(),
                          "ordinal": None})
    except Exception as exc:
        return {"imports": [], "total": 0, "note": f"external symbols limited: {exc}"}
    flt = (args.get("filter") or "").lower()
    if flt:
        items = [x for x in items if flt in x["name"].lower() or flt in x["module"].lower()]
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 100)))
    return {"imports": sliced, **page}


def op_exports(args: dict) -> dict:
    st = _program().getSymbolTable()
    items = []
    for sym in st.getAllSymbols(True):
        try:
            if sym.isExternalEntryPoint():
                items.append({"ordinal": None, "name": sym.getName(),
                              "ea": sym.getAddress().getOffset()})
        except Exception:
            continue
    if not items:
        # fall back to global function symbols
        for sym in st.getAllSymbols(True):
            try:
                if sym.getSymbolType().toString() == "Function" and sym.isGlobal():
                    items.append({"ordinal": None, "name": sym.getName(),
                                  "ea": sym.getAddress().getOffset()})
            except Exception:
                continue
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 100)))
    return {"exports": sliced, **page}


def op_xrefs(args: dict) -> dict:
    addr = _to_addr(args["target"])
    rm = _program().getReferenceManager()
    direction = (args.get("direction") or "to").lower()
    limit = int(args.get("limit", 50))
    items = []
    try:
        refs = rm.getReferencesTo(addr) if direction == "to" else rm.getReferencesFrom(addr)
    except Exception as exc:
        return {"address": addr.getOffset(), "direction": direction, "xrefs": [],
                "returned": 0, "note": str(exc)}
    for r in refs:
        frm = r.getFromAddress().getOffset()
        to = r.getToAddress().getOffset()
        f = _program().getFunctionManager().getFunctionContaining(r.getFromAddress())
        items.append({"from": frm, "to": to, "type": str(r.getReferenceType()),
                      "from_func": f.getName() if f else None})
        if len(items) >= limit:
            break
    return {"address": addr.getOffset(), "direction": direction, "xrefs": items, "returned": len(items)}


def op_search_bytes(args: dict) -> dict:
    pattern = args["pattern"].replace(" ", "")
    if len(pattern) % 2:
        raise ValueError("odd hex pattern")
    n = len(pattern) // 2
    mask_pairs = []
    data = bytearray(n)
    mask = bytearray(n)
    for i in range(n):
        pair = pattern[i * 2: i * 2 + 2]
        if pair in ("??", "**"):
            data[i] = 0
            mask[i] = 0
        else:
            data[i] = int(pair, 16)
            mask[i] = 0xFF
    p = _program()
    start = p.getMinAddress()
    end = p.getMaxAddress()
    limit = int(args.get("limit", 20))
    results = []
    cur = start
    monitor = None
    while len(results) < limit:
        found = p.getMemory().findBytes(cur, end, bytes(data), bytes(mask), True, monitor)
        if found is None:
            break
        f = p.getFunctionManager().getFunctionContaining(found)
        results.append({"ea": found.getOffset(), "func": f.getName() if f else None})
        cur = found.add(1)
    return {"pattern": args["pattern"], "matches": results, "returned": len(results)}


def op_search_text(args: dict) -> dict:
    res = op_strings({"filter": args["text"], "limit": args.get("limit", 20), "offset": 0})
    return {"text": args["text"], "matches": res["strings"], "total": res["total"]}


def op_types(args: dict) -> dict:
    dtm = _program().getDataTypeManager()
    flt = (args.get("filter") or "").lower()
    items = []
    for dt in dtm.getAllDataTypes():
        name = dt.getName()
        if flt and flt not in name.lower():
            continue
        items.append({"ordinal": None, "name": name, "decl": dt.getDescription() or name,
                      "path": str(dt.getPathName())})
        if len(items) > 5000:
            break
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 50)))
    return {"types": sliced, **page}


def op_structs(args: dict) -> dict:
    from ghidra.program.model.data import Structure

    dtm = _program().getDataTypeManager()
    items = []
    for dt in dtm.getAllDataTypes():
        if isinstance(dt, Structure):
            items.append({"ordinal": None, "name": dt.getName(), "decl": dt.getDescription() or "",
                          "size": dt.getLength(), "path": str(dt.getPathName())})
    sliced, page = _paginate(items, int(args.get("offset", 0)), int(args.get("limit", 50)))
    return {"structs": sliced, **page}


def op_rename(args: dict) -> dict:
    from ghidra.program.model.symbol import SourceType

    addr = _to_addr(args["target"])
    f = _program().getFunctionManager().getFunctionContaining(addr)
    if f is None:
        raise ValueError(f"no function at {addr}")
    old = f.getName()
    with _tx("agent rename"):
        f.setName(args["new_name"], SourceType.USER_DEFINED)
    return {"ea": f.getEntryPoint().getOffset(), "old_name": old,
            "new_name": args["new_name"], "renamed": True}


def op_comment(args: dict) -> dict:
    from ghidra.program.model.listing import CommentType

    addr = _to_addr(args["target"])
    ctype = CommentType.EOL if not args.get("repeatable") else CommentType.PRE
    with _tx("agent comment"):
        _program().getListing().setComment(addr, ctype, args.get("text", ""))
    return {"ea": addr.getOffset(), "comment": args.get("text", ""), "ok": True}


def op_patch_bytes(args: dict) -> dict:
    addr = _to_addr(args["target"])
    data = bytes.fromhex(args["hex_bytes"].replace(" ", ""))
    with _tx("agent patch"):
        _program().getMemory().setBytes(addr, data)
    return {"ea": addr.getOffset(), "patched": len(data), "bytes": data.hex(), "ok": True}


def op_save(args: dict) -> dict:
    with _tx("agent save"):
        pass
    _program().getMemory()
    # project.save happens when the worker closes; explicit save via program.save
    _program().save("agent save", None)
    return {"saved": True}


def op_py(args: dict) -> dict:
    code = args.get("code", "")
    buf = StringIO()
    ns: dict[str, Any] = {
        "__name__": "__ghidra__",
        "currentProgram": _program(),
        "program": _program(),
        "api": _api(),
        "result": None,
    }
    with redirect_stdout(buf), redirect_stderr(buf):
        exec(compile(code, "<agent>", "exec"), ns)  # noqa: S102 - gated by --unsafe
    return {"output": buf.getvalue(), "result": ns.get("result")}


def op_segments(args: dict) -> dict:
    items = []
    for block in _program().getMemory().getBlocks():
        items.append({"start": block.getStart().getOffset(), "end": block.getEnd().getOffset(),
                      "name": block.getName(), "perm": str(block.getPermissions())})
    return {"segments": items, "total": len(items)}


def op_resolve(args: dict) -> dict:
    addr = _to_addr(args["target"])
    f = _program().getFunctionManager().getFunctionContaining(addr)
    return {"ea": addr.getOffset(), "name": f.getName() if f else None,
            "func_start": f.getEntryPoint().getOffset() if f else None,
            "func_name": f.getName() if f else None, "is_func": f is not None}


def op_get_bytes(args: dict) -> dict:
    addr = _to_addr(args["target"])
    size = int(args.get("size", 64))
    data = _program().getMemory().getBytes(addr, size)
    return {"ea": addr.getOffset(), "size": size, "hex": bytes(x & 0xFF for x in data).hex()}


OPS = {
    "info": op_info, "functions": op_functions, "decompile": op_decompile,
    "disasm": op_disasm, "strings": op_strings, "imports": op_imports,
    "exports": op_exports, "xrefs": op_xrefs, "search_bytes": op_search_bytes,
    "search_text": op_search_text, "types": op_types, "structs": op_structs,
    "rename": op_rename, "comment": op_comment, "patch_bytes": op_patch_bytes,
    "save": op_save, "py": op_py, "segments": op_segments, "resolve": op_resolve,
    "get_bytes": op_get_bytes,
}


def main() -> None:
    db_path = None
    analyze = True
    project_location = None
    project_name = None
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--db" and i + 1 < len(args):
            db_path = args[i + 1]; i += 2
        elif args[i] == "--no-analyze":
            analyze = False; i += 1
        elif args[i] == "--project-location" and i + 1 < len(args):
            project_location = args[i + 1]; i += 2
        elif args[i] == "--project-name" and i + 1 < len(args):
            project_name = args[i + 1]; i += 2
        else:
            i += 1
    if not db_path:
        reply(0, error=fail("BAD_ARGS", "--db PATH required"))
        return
    try:
        t0 = time.time()
        import pyghidra
        kwargs: dict = {"analyze": analyze}
        if project_location:
            # persistent project cache: a previously analyzed program is
            # re-opened as-is (no re-import, no re-analysis)
            os.makedirs(project_location, exist_ok=True)
            kwargs["project_location"] = project_location
            kwargs["nested_project_location"] = False
        if project_name:
            kwargs["project_name"] = project_name
        ctx = pyghidra.open_program(db_path, **kwargs)
        api = ctx.__enter__()
        STATE["ctx"] = ctx
        STATE["api"] = api
        STATE["program"] = api.getCurrentProgram()
        STATE["path"] = db_path
        try:
            props = os.path.join(os.environ.get("GHIDRA_INSTALL_DIR", ""), "Ghidra", "application.properties")
            ver = None
            if os.path.exists(props):
                for line in open(props, encoding="utf-8", errors="replace"):
                    if line.startswith("application.version="):
                        ver = line.split("=", 1)[1].strip()
            STATE["ghidra_version"] = ver
        except Exception:
            STATE["ghidra_version"] = None
        reply(0, result=op_info({}))
    except Exception as exc:
        reply(0, error=fail("DB_NOT_OPEN", f"{type(exc).__name__}: {exc}",
                            detail=traceback.format_exc()[-2500:]))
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
            if op in ("shutdown", "close"):
                break
            continue
        fn = OPS.get(op)
        if fn is None:
            reply(req_id, error=fail("BAD_ARGS", f"unknown op {op!r}"))
            continue
        try:
            reply(req_id, result=fn(req.get("args") or {}))
        except Exception as exc:
            reply(req_id, error=fail("INTERNAL", f"{type(exc).__name__}: {exc}",
                                     detail=traceback.format_exc()[-1500:]))
        if op == "close":
            break
    try:
        ctx = STATE.get("ctx")
        if ctx is not None:
            ctx.__exit__(None, None, None)
    except Exception:
        pass


if __name__ == "__main__":
    main()
