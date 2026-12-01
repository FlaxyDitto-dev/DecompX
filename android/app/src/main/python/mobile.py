"""The calls the Android screen makes into decompx_core. Every result is JSON."""
from __future__ import annotations

import json
import os

from com.chaquo.python import Python

# Capstone looks for a file, so point them at the app's unpacked native libraries.
_libraries = Python.getPlatform().getApplication().getApplicationInfo().nativeLibraryDir
os.environ["LIBCAPSTONE_PATH"] = _libraries

from decompx_core import ai_engine, textedit
from decompx_core.session import Session

LIMIT = 3000
state: dict = {"session": None, "strings_at": {}}


def _session() -> Session:
    if state["session"] is None:
        raise ValueError("open a file first")
    return state["session"]


def _function(address: str):
    return _session().function(int(address, 16))


def open_file(path: str):
    state["session"] = Session(path)
    state["session"].analyze()
    return info()


def info():
    s = _session()
    b = s.binary
    main = s.user_main()
    return {"name": b.path.name, "format": b.fmt, "arch": b.arch, "entry": hex(b.entry), "size": len(b.data),
            "functions": len(s.functions), "main": hex(main[0]) if main else None,
            "sections": [[x.name, hex(x.vaddr), x.size, x.perms] for x in b.sections],
            "imports": [f"{i.library} {i.name}".strip() for i in b.imports[:LIMIT]],
            "edits": len(s.patcher.undo_stack)}


def functions(query: str = ""):
    found = [(a, f.name) for a, f in sorted(_session().functions.items()) if query.lower() in f.name.lower()]
    return [[hex(a), name] for a, name in found[:LIMIT]]


def disasm(address: str):
    s = _session()
    f = _function(address)
    names = s.names()
    lines = []
    for insn in sorted(f.instructions, key=lambda i: i.address):
        note = next((names[r] for r in (insn.target, *insn.refs) if r in names and insn.kind != "cjump"), "")
        if not note:
            item = next(filter(None, (textedit.read_string(s.binary, r) for r in insn.refs)), None)
            note = repr(item.text[:60]) if item else ""
        lines.append(f"{insn.address:x}  {insn.text}" + (f"   ; {note}" if note else ""))
    return {"name": f.name, "address": hex(f.address), "text": "\n".join(lines)}


def literals(address: str):
    s = _session()
    f = _function(address)
    return {"strings": [[hex(x.address), x.text] for x in textedit.function_strings(s, f)],
            "constants": [[hex(c.address), c.value, c.text] for c in textedit.function_constants(s, f)]}


def strings(query: str = ""):
    s = _session()
    out = []
    for section in s.binary.sections:
        if section.executable or section.name.startswith(("/", ".debug")):
            continue
        address, end = section.vaddr, section.vaddr + section.size
        while address < end and len(out) < LIMIT:
            item = textedit.read_string(s.binary, address)
            if item and len(item.text) >= 3:
                if query.lower() in item.text.lower():
                    out.append([hex(item.address), item.text])
                address = item.address + item.size
            else:
                address += 1
    return out


def set_string(address: str, text: str):
    return textedit.set_string(_session(), int(address, 16), text)


def set_constant(function: str, at: str, old: str, new: str):
    return textedit.set_constant(_session(), _function(function), int(old), int(new, 0), int(at, 16))


def assemble(address: str, source: str):
    s = _session()
    with s.patcher.group():
        s.patcher.asm(int(address, 16), source)
    s.invalidate()
    return ["patched"]


def hexdump(offset: str = "0"):
    data = _session().binary.data
    start = max(0, min(int(offset, 0), max(len(data) - 1, 0))) & ~15
    rows = []
    for at in range(start, min(start + 512, len(data)), 8):
        row = bytes(data[at:at + 8])
        rows.append(f"{at:08x}  {row.hex(' '):<23}  " + "".join(chr(c) if 32 <= c < 127 else "." for c in row))
    return {"offset": start, "text": "\n".join(rows)}


def undo():
    s = _session()
    done = s.patcher.undo()
    s.invalidate()
    return "undone" if done else "nothing to undo"


def redo():
    s = _session()
    done = s.patcher.redo()
    s.invalidate()
    return "redone" if done else "nothing to redo"


def save(path: str):
    _session().patcher.save(path)
    return path


def decompile(address: str):
    """Needs Ollama running on this device (for example inside Termux)."""
    s = _session()
    client = ai_engine.get_client(None)
    context = ai_engine.function_context(s.binary, _function(address), s.names())
    return ai_engine.decompile(client, context)


CALLS = {f.__name__: f for f in (open_file, info, functions, disasm, literals, strings, set_string, set_constant,
                                 assemble, hexdump, undo, redo, save, decompile)}


def call(method: str, arguments: str) -> str:
    try:
        return json.dumps({"ok": CALLS[method](*json.loads(arguments))})
    except Exception as exc:  # shown to the user instead of crashing the app
        return json.dumps({"error": str(exc) or type(exc).__name__})
