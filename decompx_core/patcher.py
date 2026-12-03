"""Byte patching, NOP sleds, Keystone assembly and an undo/redo stack."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .disasm import disassemble
from .loader import Binary, refresh


class PatchError(ValueError):
    pass


@dataclass
class Patch:
    offset: int
    old: bytes
    new: bytes
    note: str = ""
    group: int = 0  # patches sharing a non-zero group undo together


def assemble(asm: str, arch: str, address: int = 0, endian: str = "little") -> bytes:
    try:
        import keystone as ks
    except ImportError as exc:
        raise PatchError("keystone-engine is not installed") from exc
    big = ks.KS_MODE_BIG_ENDIAN if endian == "big" else ks.KS_MODE_LITTLE_ENDIAN
    table = {
        "x86": (ks.KS_ARCH_X86, ks.KS_MODE_32), "x86_64": (ks.KS_ARCH_X86, ks.KS_MODE_64),
        "arm": (ks.KS_ARCH_ARM, ks.KS_MODE_ARM | big), "thumb": (ks.KS_ARCH_ARM, ks.KS_MODE_THUMB | big),
        "arm64": (ks.KS_ARCH_ARM64, ks.KS_MODE_LITTLE_ENDIAN),
        "mips": (ks.KS_ARCH_MIPS, ks.KS_MODE_MIPS32 | big), "mips64": (ks.KS_ARCH_MIPS, ks.KS_MODE_MIPS64 | big),
        "ppc": (ks.KS_ARCH_PPC, ks.KS_MODE_PPC32 | big), "ppc64": (ks.KS_ARCH_PPC, ks.KS_MODE_PPC64 | big),
    }
    if arch not in table:
        raise PatchError(f"assembling {arch} is not supported; patch the bytes directly")
    try:
        encoded, _ = ks.Ks(*table[arch]).asm(asm, address)
    except ks.KsError as exc:
        raise PatchError(f"assembly failed: {exc}") from exc
    if not encoded:
        raise PatchError("assembly produced no bytes")
    return bytes(encoded)


def nop_bytes(arch: str, length: int, endian: str = "little") -> bytes:
    unit = {
        "x86": b"\x90", "x86_64": b"\x90", "arm": b"\x00\xf0\x20\xe3", "thumb": b"\x00\xbf",
        "arm64": b"\x1f\x20\x03\xd5", "mips": b"\0\0\0\0", "mips64": b"\0\0\0\0",
        "ppc": b"\x60\0\0\0", "ppc64": b"\x60\0\0\0", "riscv32": b"\x13\0\0\0", "riscv64": b"\x13\0\0\0",
    }[arch]
    if arch.startswith("ppc") and endian == "little":
        unit = unit[::-1]
    if arch.startswith("riscv") and length % 4:
        unit = b"\x01\0"  # the 2-byte compressed NOP
    if endian == "big" and arch in ("arm", "thumb"):
        unit = unit[::-1]
    if length <= 0 or length % len(unit):
        raise PatchError(f"NOP length must be a positive multiple of {len(unit)} on {arch}")
    return unit * (length // len(unit))


class Patcher:
    def __init__(self, binary: Binary):
        self.binary = binary
        self.undo_stack: list[Patch] = []
        self.redo_stack: list[Patch] = []
        self._group = 0
        self._last_group = 0
        self.revision = 0  # bumps on every byte change

    @contextmanager
    def group(self):
        """Make the patches inside one undo step, rolling them back on error. Nesting joins the outer step."""
        outermost = not self._group
        if outermost:
            self._last_group = max([self._last_group] + [p.group for p in self.undo_stack]) + 1
            self._group = self._last_group
        start = len(self.undo_stack)
        try:
            yield
        except BaseException:
            while len(self.undo_stack) > start:
                p = self.undo_stack.pop()
                self._apply(p.offset, len(p.new), p.old)
            raise
        finally:
            if outermost:
                self._group = 0

    def _offset(self, va: int, length: int) -> int:
        off = self.binary.va_to_offset(va)
        sec = self.binary.section_at(va)
        if off is None or off + length > sec.offset + sec.size:
            raise PatchError(f"0x{va:x}+{length} is not file-backed within one section")
        return off

    def patch_offset(self, offset: int, new: bytes, note: str = "", grow: bool = False) -> Patch:
        size = len(self.binary.data)
        if not new or offset < 0 or offset > size or (not grow and offset + len(new) > size):
            raise PatchError("patch is empty or outside the file")
        p = Patch(offset, bytes(self.binary.data[offset:offset + len(new)]), bytes(new), note, self._group)
        if p.old == p.new:  # nothing changes, so there is nothing to undo
            return p
        self._apply(offset, len(p.old), p.new)
        self.undo_stack.append(p)
        self.redo_stack.clear()
        return p

    def _apply(self, offset: int, remove: int, data: bytes):
        self.binary.data[offset:offset + remove] = data
        self.revision += 1
        if remove != len(data) or offset < 0x1000:  # file size or headers changed
            refresh(self.binary)

    def patch(self, va: int, new: bytes, note: str = "") -> Patch:
        return self.patch_offset(self._offset(va, len(new)), new, note)

    def nop(self, va: int, length: int) -> Patch:
        return self.patch(va, nop_bytes(self.binary.arch, length, self.binary.endian), "nop")

    def instruction_span(self, va: int, at_least: int) -> int:
        """Total length of whole instructions at `va` covering at least `at_least` bytes."""
        total = 0
        for i in disassemble(self.binary.read(va, at_least + 32), va, self.binary.arch, self.binary.endian):
            total += i.size
            if total >= at_least:
                return total
        return at_least

    def asm(self, va: int, source: str, pad: bool = True, allow_overflow: bool = False) -> Patch:
        """Assemble over existing code. Refuses to spill past the first instruction unless allowed."""
        code = assemble(source, self.binary.arch, va, self.binary.endian)
        first = self.instruction_span(va, 1)
        if len(code) > first and not allow_overflow:
            raise PatchError(f"{len(code)} bytes would overwrite more than the {first}-byte instruction at "
                             f"0x{va:x}; pass allow_overflow to permit it")
        if pad:
            span = self.instruction_span(va, len(code))
            if span > len(code):
                code += nop_bytes(self.binary.arch, span - len(code), self.binary.endian)
        return self.patch(va, code, f"asm: {source}")

    def undo(self) -> Patch | None:
        p = None
        while self.undo_stack and (p is None or (p.group and self.undo_stack[-1].group == p.group)):
            p = self.undo_stack.pop()
            self._apply(p.offset, len(p.new), p.old)
            self.redo_stack.append(p)
        return p

    def redo(self) -> Patch | None:
        p = None
        while self.redo_stack and (p is None or (p.group and self.redo_stack[-1].group == p.group)):
            p = self.redo_stack.pop()
            self._apply(p.offset, len(p.old), p.new)
            self.undo_stack.append(p)
        return p

    def modified_offsets(self) -> set[int]:
        return {p.offset + i for p in self.undo_stack for i, b in enumerate(p.new)
                if i >= len(p.old) or p.old[i] != b}

    def save(self, output: str | Path, overwrite_original: bool = False) -> Path:
        output = Path(output)
        if output.resolve() == self.binary.path.resolve() and not overwrite_original:
            raise PatchError("refusing to overwrite the original file; choose another output path")
        data = bytes(self.binary.data)
        if self.binary.fmt == "PE":
            import pefile
            pe = pefile.PE(data=data, fast_load=True)
            if pe.OPTIONAL_HEADER.CheckSum:  # only fix a checksum that was set
                fixed = bytearray(data)
                at = pe.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum")
                fixed[at:at + 4] = pe.generate_checksum().to_bytes(4, "little")
                data = bytes(fixed)
        output.write_bytes(data)
        if self.binary.path.exists():
            output.chmod(self.binary.path.stat().st_mode)
        return output
