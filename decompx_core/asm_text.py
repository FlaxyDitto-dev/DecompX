"""Write a function the way the built-in decompiler model learned it: objdump-style AT&T text, System V ABI.

The model was trained on Linux builds. Windows x64 code passes arguments in different registers, so the
registers are renamed with a one-to-one mapping that leaves the meaning of the code unchanged.
"""
from __future__ import annotations

import json
import re

from .disasm import make_cs

# Windows register -> the register with the same role under System V (a permutation, so nothing collides).
_ROLES = {"c": "di", "d": "si", "r8": "d", "r9": "c", "di": "r8", "si": "r9"}
_FORMS = {  # family: (64, 32, 16, 8 bit)
    "c": ("rcx", "ecx", "cx", "cl"), "d": ("rdx", "edx", "dx", "dl"),
    "di": ("rdi", "edi", "di", "dil"), "si": ("rsi", "esi", "si", "sil"),
    "r8": ("r8", "r8d", "r8w", "r8b"), "r9": ("r9", "r9d", "r9w", "r9b"),
}
_RENAME = {_FORMS[old][i]: _FORMS[new][i] for old, new in _ROLES.items() for i in range(4)}
_RENAME_RE = re.compile(r"%(" + "|".join(sorted(_RENAME, key=len, reverse=True)) + r")\b")
_SUFFIXED = {"mov", "push", "pop", "cmp", "sub", "add", "and", "xor", "or", "test", "lea", "shl", "shr", "sar",
             "imul", "neg", "not", "adc", "sbb", "ret", "inc", "dec"}


_SHORT_TYPES = {"u8": "uint8_t", "u16": "uint16_t", "u32": "uint32_t", "u64": "uint64_t", "s8": "int8_t",
                "s16": "int16_t", "s32": "int32_t", "s64": "int64_t", "uint": "unsigned int",
                "ulong": "unsigned long", "uchar": "unsigned char", "ushort": "unsigned short"}


def prelude(code: str) -> str:
    """typedefs for the short type names the model likes, so its answer compiles."""
    return "".join(f"typedef {full} {short};\n" for short, full in _SHORT_TYPES.items()
                   if re.search(rf"\b{short}\b", code) and not re.search(rf"typedef[^;]*\b{short}\s*;", code))


def to_system_v(operands: str) -> str:
    return _RENAME_RE.sub(lambda m: "%" + _RENAME[m[1]], operands)


_SHADOW = re.compile(r"(?<![-\w])0x(10|18|20|28)\(%rbp\)")
_LOCAL = re.compile(r"-(0x[0-9a-f]+|\d+)\(%rbp\)")


def move_shadow_space(lines: list[str]) -> list[str]:
    """Unoptimised Windows code saves arguments above %rbp; System V code saves them below the locals."""
    if not any(re.match(r"mov\s+%rsp,%rbp", line) for line in lines):
        return lines
    deepest = max((int(m, 0) for line in lines for m in _LOCAL.findall(line)), default=0)
    start = (deepest + 15) // 16 * 16 + 4

    def place(match):
        slot = (int(match[1], 16) - 0x10) // 8
        return f"-0x{start + 4 * slot:x}(%rbp)"

    return [_SHADOW.sub(place, line) for line in lines]


def literal_at(binary, address: int) -> str | None:
    """The text of a string constant at `address`, quoted as C, or None."""
    section = binary.section_at(address)
    if not section or section.executable or "w" in section.perms:
        return None
    raw = binary.read(address, 128)
    end = raw.find(b"\0")
    if end < 0 or not all(32 <= c < 127 or c in (9, 10) for c in raw[:end]):
        return None
    if end == 0 and binary.read(address - 1, 1) != b"\0":
        return None
    return json.dumps(raw[:end].decode())


def listing(binary, func, names: dict[int, str] | None = None) -> str:
    names = names or {}
    md = make_cs(binary.arch, binary.endian)
    md.syntax = 2  # CS_OPT_SYNTAX_ATT
    windows = binary.fmt == "PE" and binary.arch == "x86_64"
    lines = [f"<{func.name}>:"]
    for insn in sorted(func.instructions, key=lambda i: i.address):
        decoded = next(md.disasm(binary.read(insn.address, insn.size), insn.address, 1))
        mnemonic, operands = decoded.mnemonic, decoded.op_str.replace(", ", ",")
        if mnemonic in ("nop", "nopw", "nopl", "int3"):
            continue
        if mnemonic == "callq":
            mnemonic = "call"
        base = mnemonic[:-1]
        if mnemonic[-1] in "qlwb" and base in _SUFFIXED and (
                base == "ret" or any(o.startswith("%") for o in operands.split(","))):
            mnemonic = base  # objdump omits the size suffix when a register implies it
        if insn.kind in ("jump", "cjump", "call") and insn.target is not None:
            symbol = names.get(insn.target) or next(
                (s.name for s in binary.imports if s.address == insn.target), None)
            if insn.kind == "call" or insn.target not in func.blocks:
                operands = f"{insn.target:x} <{symbol or f'sub_{insn.target:x}'}>"
            else:
                operands = f"{insn.target:x} <{func.name}+0x{insn.target - func.address:x}>"
        elif windows:
            operands = to_system_v(operands)
        if windows and insn.kind == "call" and operands.endswith("<__main>"):
            continue  # MinGW start-up call that Linux builds do not have
        line = f"{mnemonic:<6} {operands}".rstrip()
        if insn.kind == "normal":
            # The model cannot see the data sections, so string constants are written next to their use.
            text = next(filter(None, (literal_at(binary, r) for r in insn.refs)), None)
            if text is not None:
                line += f"  # {text}"
        lines.append(line)
    if windows:
        lines = [lines[0], "endbr64", *move_shadow_space(lines[1:])]
    return "\n".join(lines)
