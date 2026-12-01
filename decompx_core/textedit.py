"""Edit a program's strings and integer constants, including edits made in decompiled code.

Longer strings are placed in a new read-only `.dcx` section and every reference found is repointed.
DecompX does not recompile C++: only literal values can be carried from decompiled code into the binary.
"""
from __future__ import annotations

import difflib
import re
import struct
from dataclasses import dataclass, field

from .disasm import make_cs
from .loader import DCX_MAGIC, Binary
from .patcher import PatchError

SECTION_SIZE = 0x1000


@dataclass
class TextRef:
    address: int
    text: str
    encoding: str  # utf-8 | utf-16-le
    size: int  # bytes occupied, including the terminator
    code_refs: list[int] = field(default_factory=list)  # instruction addresses
    data_refs: list[int] = field(default_factory=list)  # addresses of pointers to the string


@dataclass
class Constant:
    address: int  # instruction
    value: int
    size: int  # immediate width in bytes
    text: str


def _printable(text: str) -> bool:
    return all(c.isprintable() or c in "\n\r\t" for c in text)


def read_string(binary: Binary, address: int) -> TextRef | None:
    section = binary.section_at(address)
    if not section or section.executable or section.name.startswith(("/", ".debug")):
        return None
    raw = binary.read(address, 4096)
    if len(raw) >= 4 and raw[0] and not raw[1] and raw[2] and not raw[3]:
        end = next((i for i in range(0, len(raw) - 1, 2) if raw[i:i + 2] == b"\0\0"), None)
        encoding, width = "utf-16-le", 2
    else:
        end = raw.find(b"\0")
        end = None if end < 0 else end
        encoding, width = "utf-8", 1
    if not end:
        return None
    try:
        text = raw[:end].decode(encoding)
    except UnicodeDecodeError:
        return None
    if not _printable(text):
        return None
    start = address + (DCX_MAGIC == binary.read(address, 8)) * 8
    return TextRef(start, text, encoding, end + width)


# ---- references ----

def find_refs(session, address: int) -> tuple[list[int], list[int]]:
    """(instructions referencing `address`, data slots holding a pointer to it)."""
    binary = session.binary
    code = sorted({i.address for f in session.functions.values() for i in f.instructions if address in i.refs})
    width = binary.bits // 8
    needle = address.to_bytes(width, binary.endian)
    data = []
    for s in binary.sections:
        if s.executable or s.name.startswith(("/", ".debug")):
            continue
        blob = bytes(binary.data[s.offset:s.offset + s.size])
        at = blob.find(needle)
        while at >= 0:
            if (s.vaddr + at) % width == 0:
                data.append(s.vaddr + at)
            at = blob.find(needle, at + 1)
    return code, data


def function_strings(session, func) -> list[TextRef]:
    binary, found = session.binary, {}
    width = binary.bits // 8
    for insn in func.instructions:
        for ref in insn.refs:
            item = read_string(binary, ref)
            if item is None:  # perhaps a pointer variable such as `const char *msg`
                slot = binary.read(ref, width)
                if len(slot) == width and binary.section_at(ref) and not binary.section_at(ref).executable:
                    item = read_string(binary, int.from_bytes(slot, binary.endian))
            if item:
                found.setdefault(item.address, item).code_refs.append(insn.address)
    return list(found.values())


def find_string(binary: Binary, text: str) -> list[TextRef]:
    """Every complete, terminated copy of `text` in the data sections."""
    out = []
    for encoding, width in (("utf-8", 1), ("utf-16-le", 2)):
        needle = text.encode(encoding) + b"\0" * width
        for s in binary.sections:
            if s.executable or s.name.startswith(("/", ".debug")):
                continue
            blob = bytes(binary.data[s.offset:s.offset + s.size])
            at = blob.find(needle)
            while at >= 0:
                boundary = at == 0 or blob[at - width:at] == b"\0" * width or (
                    at >= 8 and blob[at - 8:at] == DCX_MAGIC)
                if boundary:
                    out.append(TextRef(s.vaddr + at, text, encoding, len(needle)))
                at = blob.find(needle, at + 1)
    return out


# ---- instruction fields ----

def _decode(binary: Binary, address: int, md):
    insn = next(md.disasm(binary.read(address, 16), address, 1), None)
    if insn is None:
        raise PatchError(f"cannot decode the instruction at 0x{address:x}")
    return insn


def _require_x86(binary: Binary, what: str):
    if binary.arch not in ("x86", "x86_64"):
        raise PatchError(f"{what} is only supported for x86 and x86_64")


def _repoint_code(session, address: int, old: int, new: int, md):
    binary = session.binary
    insn = _decode(binary, address, md)
    raw = bytearray(insn.bytes)
    changed = False
    for op in insn.operands:
        if op.type == 3 and op.mem.base and insn.reg_name(op.mem.base) == "rip":
            if insn.address + insn.size + op.mem.disp == old:
                struct.pack_into("<i", raw, insn.disp_offset, new - (insn.address + insn.size))
                changed = True
        elif op.type == 3 and not op.mem.base and not op.mem.index and op.mem.disp == old:
            raw[insn.disp_offset:insn.disp_offset + 4] = new.to_bytes(4, "little")
            changed = True
        elif op.type == 2 and op.imm == old and insn.imm_size >= 4:
            raw[insn.imm_offset:insn.imm_offset + insn.imm_size] = new.to_bytes(insn.imm_size, "little")
            changed = True
    if not changed:
        raise PatchError(f"cannot repoint '{insn.mnemonic} {insn.op_str}' at 0x{address:x}")
    session.patcher.patch(address, bytes(raw), "repoint string")


def _length_immediates(session, ref: TextRef) -> list[int]:
    """Instructions that pass the string's length as an argument next to a reference to it."""
    binary = session.binary
    if binary.arch not in ("x86", "x86_64"):
        return []
    units = len(ref.text.encode(ref.encoding)) // (2 if ref.encoding == "utf-16-le" else 1)
    if units < 2:
        return []
    registers = {"r8d", "r8", "edx", "rdx"} if binary.fmt == "PE" else {"esi", "rsi", "edx", "rdx"}
    out = set()
    for func in session.functions.values():
        insns = func.instructions
        for n, insn in enumerate(insns):
            if insn.address not in ref.code_refs:
                continue
            window = insns[max(0, n - 4):n + 6]
            if not any(w.kind in ("call", "jump") for w in insns[n:n + 6]):
                continue
            for w in window:
                parts = [p.strip() for p in w.op_str.split(",")]
                if w.mnemonic == "mov" and len(parts) == 2 and parts[0] in registers:
                    try:
                        if int(parts[1], 0) == units:
                            out.add(w.address)
                    except ValueError:
                        pass
    return sorted(out)


def _set_immediate(session, address: int, value: int, md, note: str):
    insn = _decode(session.binary, address, md)
    displacement = insn.mnemonic == "lea"
    width = insn.disp_size if displacement else insn.imm_size
    if not width:
        raise PatchError(f"no editable number at 0x{address:x}")
    # A displacement is always sign-extended; an immediate only when narrower than its operand.
    operand = 8 if displacement else (insn.operands[0].size or width)
    start = insn.disp_offset if displacement else insn.imm_offset
    bits = width * 8
    top = 1 << (bits - 1) if width < operand else 1 << bits  # sign-extended immediates lose a bit
    if not -(1 << (bits - 1)) <= value < top:
        raise PatchError(f"{value} does not fit the {width}-byte value in '{insn.mnemonic} {insn.op_str}'")
    raw = bytearray(insn.bytes)
    raw[start:start + width] = (value & ((1 << bits) - 1)).to_bytes(width, "little")
    session.patcher.patch(address, bytes(raw), note)


# ---- new storage for longer strings ----

def _align(value: int, to: int) -> int:
    return (value + to - 1) // to * to


def _add_pe_section(session, content: bytes):
    import pefile
    data = session.binary.data
    pe = pefile.PE(data=bytes(data), fast_load=True)
    opt = pe.OPTIONAL_HEADER
    count = pe.FILE_HEADER.NumberOfSections
    table = pe.sections[0].get_file_offset()
    header = table + count * 40
    first_raw = min((s.PointerToRawData for s in pe.sections if s.PointerToRawData), default=opt.SizeOfHeaders)
    if header + 40 > min(opt.SizeOfHeaders, first_raw) or any(data[header:header + 40]):
        raise PatchError("no room in the PE headers for another section")
    raw_size = _align(len(content), opt.FileAlignment)
    raw_offset = _align(len(data), opt.FileAlignment)
    rva = _align(max(s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) for s in pe.sections),
                 opt.SectionAlignment)
    entry = struct.pack("<8sIIIIIIHHI", b".dcx", raw_size, rva, raw_size, raw_offset, 0, 0, 0, 0, 0x40000040)
    at_count = pe.FILE_HEADER.get_field_absolute_offset("NumberOfSections")
    at_image = opt.get_field_absolute_offset("SizeOfImage")
    patcher = session.patcher
    # Append first so the headers never describe bytes that do not exist yet.
    patcher.patch_offset(len(data), bytes(raw_offset - len(data)) + content.ljust(raw_size, b"\0"),
                         "add .dcx data", grow=True)
    patcher.patch_offset(header, entry, "add .dcx header")
    patcher.patch_offset(at_count, struct.pack("<H", count + 1), "section count")
    patcher.patch_offset(at_image, struct.pack("<I", _align(rva + raw_size, opt.SectionAlignment)), "image size")


def _add_elf_segment(session, content: bytes):
    """Turn a PT_NOTE program header into a read-only PT_LOAD for the new data."""
    data = session.binary.data
    if data[5] != 1:
        raise PatchError("only little-endian ELF files can be extended")
    is64 = data[4] == 2
    phoff = struct.unpack_from("<Q" if is64 else "<I", data, 0x20 if is64 else 0x1C)[0]
    size, count = struct.unpack_from("<HH", data, 0x36 if is64 else 0x2A)
    fmt = "<IIQQQQQQ" if is64 else "<IIIIIIII"
    headers = [list(struct.unpack_from(fmt, data, phoff + i * size)) for i in range(count)]
    vaddr_i, memsz_i = (3, 6) if is64 else (2, 5)
    loads = [h for h in headers if h[0] == 1]
    notes = [h for h in headers if h[0] == 4]
    if not notes or not loads:
        raise PatchError("this ELF has no spare PT_NOTE header to reuse")
    offset = _align(len(data), 0x1000)
    vaddr = _align(max(h[vaddr_i] + h[memsz_i] for h in loads), 0x1000)
    n = len(content)
    new = [1, 4, offset, vaddr, vaddr, n, n, 0x1000] if is64 else [1, offset, vaddr, vaddr, n, n, 4, 0x1000]
    headers.remove(notes[-1])
    last_load = max(i for i, h in enumerate(headers) if h[0] == 1)
    headers.insert(last_load + 1, new)  # loaders require PT_LOAD entries in address order
    session.patcher.patch_offset(len(data), bytes(offset - len(data)) + content, "add .dcx data", grow=True)
    session.patcher.patch_offset(phoff, b"".join(struct.pack(fmt, *h) for h in headers), "program headers")


def _allocate(session, blob: bytes) -> int:
    binary = session.binary
    for s in binary.sections:
        if s.name == ".dcx":
            content = bytes(binary.data[s.offset:s.offset + s.size])
            used = _align(max(len(content.rstrip(b"\0")) + 4, 16), 16)
            if used + len(blob) <= s.size:
                session.patcher.patch(s.vaddr + used, blob, "new string")
                return s.vaddr + used
    content = (DCX_MAGIC.ljust(16, b"\0") + blob).ljust(_align(16 + len(blob) + 16, SECTION_SIZE), b"\0")
    if binary.fmt == "PE":
        _add_pe_section(session, content)
    elif binary.fmt == "ELF":
        _add_elf_segment(session, content)
    else:
        raise PatchError(f"longer strings are not supported for {binary.fmt} files; use text of equal or shorter length")
    section = max((s for s in session.binary.sections if s.name == ".dcx"), key=lambda s: s.vaddr)
    return section.vaddr + 16


# ---- public edits ----

def set_string(session, address: int, new_text: str, fix_lengths: bool = True) -> list[str]:
    """Replace the string at `address` with text of any length. Returns a human-readable report."""
    binary = session.binary
    old = read_string(binary, address)
    if old is None:
        raise PatchError(f"no editable string at 0x{address:x}")
    if new_text == old.text:
        return ["unchanged"]
    if "\0" in new_text:
        raise PatchError("text cannot contain a NUL character")
    width = 2 if old.encoding == "utf-16-le" else 1
    blob = new_text.encode(old.encoding) + b"\0" * width
    old.code_refs, old.data_refs = find_refs(session, address)
    lengths = _length_immediates(session, old) if fix_lengths else []
    md = make_cs(binary.arch, binary.endian)
    report = []
    with session.patcher.group():
        if len(blob) <= old.size:
            session.patcher.patch(address, blob.ljust(old.size, b"\0"), "edit string")
            report.append(f"edited in place at 0x{address:x}")
        else:
            _require_x86(binary, "making a string longer")
            if not old.code_refs and not old.data_refs:
                raise PatchError("no references to this string were found, so it cannot be moved; "
                                 f"use at most {old.size - width} bytes")
            new_address = _allocate(session, blob)
            for ref in old.code_refs:
                _repoint_code(session, ref, address, new_address, md)
            pointer = binary.bits // 8
            for slot in old.data_refs:
                session.patcher.patch(slot, new_address.to_bytes(pointer, binary.endian), "repoint pointer")
            report.append(f"moved to 0x{new_address:x} and repointed {len(old.code_refs)} instruction(s), "
                          f"{len(old.data_refs)} pointer(s)")
        units = len(new_text.encode(old.encoding)) // width
        for ref in lengths:
            _set_immediate(session, ref, units, md, "string length")
            report.append(f"updated the length argument at 0x{ref:x} to {units}")
    if not old.code_refs and not old.data_refs:
        report.append("warning: no references found; check that this is the text the program uses")
    if not lengths and len(new_text) != len(old.text):
        report.append("note: if the program hard-codes this text's length, output may be cut off or padded")
    session.invalidate()
    return report


def function_constants(session, func) -> list[Constant]:
    binary = session.binary
    if binary.arch not in ("x86", "x86_64"):
        return []
    md = make_cs(binary.arch, binary.endian)
    out = []
    for insn in func.instructions:
        if insn.kind != "normal" or re.search(r"\b[re]?[sb]p\b,", insn.op_str):
            continue
        decoded = _decode(binary, insn.address, md)
        # Compilers often write `x + 1000` as `lea reg, [x + 1000]`.
        if decoded.mnemonic == "lea" and decoded.disp_size:
            mem = decoded.operands[1].mem
            if mem.base and mem.disp and decoded.reg_name(mem.base) not in ("rip", "rsp", "rbp", "esp", "ebp"):
                out.append(Constant(insn.address, mem.disp, decoded.disp_size, insn.text))
        for op in decoded.operands:
            if op.type == 2 and decoded.imm_size and op.imm not in insn.refs:
                out.append(Constant(insn.address, op.imm, decoded.imm_size, insn.text))
    return out


def set_constant(session, func, old: int, new: int, at: int | None = None) -> list[str]:
    _require_x86(session.binary, "editing constants")
    matches = [c for c in function_constants(session, func)
               if (c.value - old) % (1 << 32) == 0 and (at is None or c.address == at)]
    if not matches:
        raise PatchError(f"{old} is not stored as a plain value in {func.name} (the compiler may have transformed it)")
    if len(matches) > 1:
        where = ", ".join(f"0x{c.address:x}" for c in matches)
        raise PatchError(f"{old} appears {len(matches)} times ({where}); choose one address")
    with session.patcher.group():
        _set_immediate(session, matches[0].address, new, make_cs(session.binary.arch), "edit constant")
    session.invalidate()
    return [f"changed {old} to {new} at 0x{matches[0].address:x}"]


# ---- edits made in decompiled code ----

_TOKEN = re.compile(r'''(?P<skip>//[^\n]*|/\*.*?\*/|^[ \t]*\#[^\n]*|\s+)
    |(?P<string>(?:u8|[LuU])?"(?:\\.|[^"\\\n])*")
    |(?P<char>'(?:\\.|[^'\\\n])+')
    |(?P<number>\b(?:0[xX][0-9a-fA-F']+|\d[\d']*)[uUlL]*\b)
    |(?P<word>[A-Za-z_]\w*)
    |(?P<punct>.)''', re.VERBOSE | re.DOTALL | re.MULTILINE)
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}


def tokenize(code: str) -> list[tuple[str, str]]:
    # DOTALL is needed for block comments; line comments and directives must still stop at a newline.
    return [(m.lastgroup, m.group()) for m in _TOKEN.finditer(code) if m.lastgroup != "skip"]


def unescape(body: str) -> str:
    return re.sub(r"\\(x[0-9a-fA-F]{2}|.)",
                  lambda m: chr(int(m[1][1:], 16)) if len(m[1]) == 3 else _ESCAPES.get(m[1], m[0]), body)


def literal_value(token: str) -> str:
    return unescape(token[token.index('"') + 1:-1])


def _number(token: str) -> int:
    text = token.rstrip("uUlL").replace("'", "")
    return int(text, 8) if len(text) > 1 and text[0] == "0" and text[1].isdigit() else int(text, 0)


def apply_code_edits(session, func, before: str, after: str) -> tuple[list[str], list[str]]:
    """Carry changed string and integer literals from `before` to `after` into the binary.

    Returns (applied, not applied). All applied edits form one undo step.
    """
    a, b = tokenize(before), tokenize(after)
    edits, problems = [], []
    matcher = difflib.SequenceMatcher(None, [t for _, t in a], [t for _, t in b], autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        pairs = list(zip(a[i1:i2], b[j1:j2]))
        if tag == "replace" and i2 - i1 == j2 - j1 and all(
                x[0] == y[0] and x[0] in ("string", "number") for x, y in pairs):
            edits.extend((x[0], x[1], y[1]) for x, y in pairs)
        else:
            was = " ".join(t for _, t in a[i1:i2]) or "(nothing)"
            now = " ".join(t for _, t in b[j1:j2]) or "(removed)"
            problems.append(f"not a literal change, cannot be applied: {was[:60]} -> {now[:60]}")
    applied = []
    with session.patcher.group():
        for kind, old, new in edits:
            try:
                if kind == "string":
                    old_text, new_text = literal_value(old), literal_value(new)
                    targets = [s for s in function_strings(session, func) if s.text == old_text]
                    targets = targets or find_string(session.binary, old_text)
                    if len(targets) != 1:
                        raise PatchError(f"{old} matches {len(targets)} strings in the binary; "
                                         "use the strings list to pick one")
                    report = set_string(session, targets[0].address, new_text)
                    applied.append(f"{old} -> {new}: " + "; ".join(report))
                else:
                    set_report = set_constant(session, session.function(func.address), _number(old), _number(new))
                    applied.append(f"{old} -> {new}: " + "; ".join(set_report))
            except (PatchError, ValueError) as exc:
                problems.append(f"{old} -> {new}: {exc}")
    return applied, problems
