"""C struct/enum definitions with natural-alignment layout."""
from __future__ import annotations

import re

TYPE_SIZES = {
    "char": 1, "bool": 1, "int8_t": 1, "uint8_t": 1, "int16_t": 2, "uint16_t": 2, "short": 2,
    "int32_t": 4, "uint32_t": 4, "int": 4, "float": 4, "int64_t": 8, "uint64_t": 8, "double": 8,
}
_IDENT = re.compile(r"[A-Za-z_]\w*\Z")


def check_ident(name: str) -> str:
    if not _IDENT.match(name):
        raise ValueError(f"not a valid C identifier: {name!r}")
    return name


def layout(fields: list[dict], pointer_size: int = 8, structs: dict | None = None, packed: bool = False,
           _seen: frozenset = frozenset()) -> tuple[list[dict], int, int]:
    """fields: [{name, type, count}] -> (fields with offset/size/padding, total size, alignment)."""
    structs = structs or {}
    out, offset, align = [], 0, 1
    for f in fields:
        t, count = f["type"].strip(), int(f.get("count", 1))
        check_ident(f["name"])
        if count < 1:
            raise ValueError("array count must be at least 1")
        if t.endswith("*"):
            size = a = pointer_size
        elif t in TYPE_SIZES:
            size = a = TYPE_SIZES[t]
        elif t in structs and structs[t].get("kind", "struct") == "enum":
            size = a = 4
        elif t in structs and t not in _seen:
            _, size, a = layout(structs[t]["fields"], pointer_size, structs, structs[t].get("packed", False),
                                _seen | {t})
        else:
            raise ValueError(f"unknown or recursive type {t!r}")
        if packed:
            a = 1
        pad = (-offset) % a
        offset += pad
        out.append({**f, "count": count, "offset": offset, "size": size * count, "padding": pad})
        offset += size * count
        align = max(align, a)
    return out, offset + (-offset) % align, align


def render(name: str, definition: dict, pointer_size: int = 8, structs: dict | None = None) -> str:
    check_ident(name)
    if definition.get("kind") == "enum":
        body = "".join(f"    {check_ident(m['name'])} = {int(m['value'])},\n" for m in definition["fields"])
        return f"typedef enum {name} {{\n{body}}} {name};\n"
    laid, total, _ = layout(definition["fields"], pointer_size, structs, definition.get("packed", False))
    lines = []
    for f in laid:
        t = f["type"].strip()
        if not re.fullmatch(r"[A-Za-z_]\w*(\s*\*+)?", t):
            raise ValueError(f"invalid type {t!r}")
        arr = f"[{f['count']}]" if f["count"] > 1 else ""
        lines.append(f"    {t} {f['name']}{arr};  /* 0x{f['offset']:02x} */\n")
    text = f"typedef struct {name} {{\n{''.join(lines)}}} {name};  /* size 0x{total:x} */\n"
    if definition.get("packed"):
        text = "#pragma pack(push, 1)\n" + text + "#pragma pack(pop)\n"
    return text
