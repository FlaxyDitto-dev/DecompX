"""PE, ELF, Mach-O, Xbox, packaged and raw binary loading into one common model."""
from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field
from pathlib import Path

import pefile
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from . import formats


DCX_MAGIC = b"DCXTEXT\0"  # starts every data block DecompX adds


@dataclass
class Section:
    name: str
    vaddr: int
    vsize: int
    offset: int
    size: int  # bytes present in the file
    perms: str = "r--"

    @property
    def executable(self) -> bool:
        return "x" in self.perms


@dataclass
class Symbol:
    name: str
    address: int
    size: int = 0
    library: str = ""


@dataclass
class Binary:
    path: Path
    data: bytearray
    fmt: str
    arch: str  # one of disasm.ARCHES
    endian: str = "little"
    base: int = 0
    entry: int = 0
    sections: list[Section] = field(default_factory=list)
    imports: list[Symbol] = field(default_factory=list)  # address = IAT/GOT slot
    exports: list[Symbol] = field(default_factory=list)
    symbols: list[Symbol] = field(default_factory=list)  # function symbols
    data_symbols: list[Symbol] = field(default_factory=list)  # global variables and objects
    note: str = ""  # something the user should know about how the file was opened

    @property
    def bits(self) -> int:
        return 64 if self.arch in ("x86_64", "arm64", "mips64", "ppc64", "riscv64") and self.fmt != "XEX" else 32

    def section_at(self, va: int) -> Section | None:
        for s in self.sections:
            if s.vaddr <= va < s.vaddr + max(s.vsize, s.size):
                return s
        return None

    def va_to_offset(self, va: int) -> int | None:
        s = self.section_at(va)
        if s is None or va - s.vaddr >= s.size:
            return None
        return s.offset + (va - s.vaddr)

    def offset_to_va(self, off: int) -> int | None:
        for s in self.sections:
            if s.offset <= off < s.offset + s.size:
                return s.vaddr + (off - s.offset)
        return None

    def read(self, va: int, n: int) -> bytes:
        """Read up to n file-backed bytes at a virtual address."""
        s = self.section_at(va)
        off = self.va_to_offset(va)
        if s is None or off is None:
            return b""
        return bytes(self.data[off:min(off + n, s.offset + s.size)])

    def is_code(self, va: int) -> bool:
        s = self.section_at(va)
        return bool(s and s.executable and self.va_to_offset(va) is not None)


def load(path: str | Path, arch: str | None = None, base: int = 0) -> Binary:
    """Load a binary. Passing `arch` for an unrecognised file loads it raw at `base`."""
    path = Path(path)
    data = bytearray(path.read_bytes())
    try:
        return _parse(path, data, arch, base)
    except (ValueError, OSError):
        raise
    except Exception as exc:  # third-party and struct parsers fail in many ways on damaged input
        raise ValueError(f"malformed or truncated binary: {type(exc).__name__}: {exc}") from exc


def _parse(path: Path, data: bytearray, arch: str | None, base: int) -> Binary:
    magic = bytes(data[:4])
    if magic == b"XBEH":
        return formats.load_xbe(path, data)
    if magic == b"XEX2":
        return formats.load_xex(path, data)
    if magic in (b"XEX1", b"XEX%", b"XEX-", b"XEX?"):
        raise ValueError("this early XEX variant is not supported; only XEX2 is")
    if magic == b"PK\x03\x04" and arch is None:
        _, member, note = formats.read_package(data)
        binary = _parse(path, member, None, base)
        binary.note = note
        return binary
    if magic == b"dex\n":
        raise ValueError("DEX holds Java/Kotlin bytecode, not machine code; DecompX does not decompile it")
    if magic[:2] == b"MZ":
        try:
            return _load_pe(path, data)
        except pefile.PEFormatError:
            pass
    if magic == b"\x7fELF":
        return _load_elf(path, data)
    if magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return _load_macho(path, data, 0)
    if magic == b"\xca\xfe\xba\xbe" and len(data) > 28 and struct.unpack(">I", data[4:8])[0] < 20:
        # Fat binary: load the first slice. Offsets stay relative to the whole file.
        slice_off = struct.unpack(">I", data[16:20])[0]
        return _load_macho(path, data, slice_off)
    return load_raw(path, data, arch or "x86_64", base)


def refresh(binary: Binary):
    """Re-read headers after a patch changed them, keeping the same data buffer."""
    if binary.fmt == "raw":
        return
    new = _parse(binary.path, binary.data, None, 0)
    for name in ("base", "entry", "sections", "imports", "exports", "symbols", "data_symbols"):
        setattr(binary, name, getattr(new, name))


def load_raw(path: Path, data: bytearray, arch: str, base: int = 0) -> Binary:
    sec = Section(".raw", base, len(data), 0, len(data), "rwx")
    return Binary(path, data, "raw", arch, base=base, entry=base, sections=[sec])


def _load_pe(path: Path, data: bytearray) -> Binary:
    pe = pefile.PE(data=bytes(data), fast_load=True)
    pe.parse_data_directories()
    machine = pe.FILE_HEADER.Machine
    arch = {0x14C: "x86", 0x8664: "x86_64", 0x1C0: "arm", 0x1C4: "thumb",
            0xAA64: "arm64", 0x166: "mips", 0x1F0: "ppc", 0x5032: "riscv32", 0x5064: "riscv64"}.get(machine)
    if arch is None:
        raise ValueError(f"unsupported PE machine type 0x{machine:x}")
    base = pe.OPTIONAL_HEADER.ImageBase
    b = Binary(path, data, "PE", arch, base=base, entry=base + pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(directories) > 14 and directories[14].VirtualAddress:
        b.note = ".NET assembly: its logic is bytecode, which DecompX does not decompile; only native code is shown"
    for s in pe.sections:
        ch = s.Characteristics
        perms = (("r" if ch & 0x40000000 else "-") + ("w" if ch & 0x80000000 else "-")
                 + ("x" if ch & 0x20000000 else "-"))
        off = s.PointerToRawData
        size = max(0, min(s.SizeOfRawData, len(data) - off))
        if s.Misc_VirtualSize:
            size = min(size, s.Misc_VirtualSize)
        b.sections.append(Section(s.Name.rstrip(b"\0").decode("latin-1"), base + s.VirtualAddress,
                                  s.Misc_VirtualSize or size, off, size, perms))
    for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        lib = d.dll.decode("latin-1")
        for i in d.imports:
            name = i.name.decode("latin-1") if i.name else f"ord_{i.ordinal}"
            b.imports.append(Symbol(name, i.address, library=lib))
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp:
        for e in exp.symbols:
            name = e.name.decode("latin-1") if e.name else f"ord_{e.ordinal}"
            b.exports.append(Symbol(name, base + e.address))
    # COFF symbol table, left in place by MinGW and similar toolchains.
    ptr, count = pe.FILE_HEADER.PointerToSymbolTable, pe.FILE_HEADER.NumberOfSymbols
    if ptr and count and ptr + count * 18 <= len(data):
        strtab = ptr + count * 18
        i = 0
        while i < count:
            rec = data[ptr + i * 18: ptr + (i + 1) * 18]
            raw, value, secnum, typ, _cls, naux = struct.unpack("<8sIhHBB", rec)
            function = (typ >> 4) == 2
            external_data = not function and _cls == 2  # IMAGE_SYM_CLASS_EXTERNAL
            if (function or external_data) and 0 < secnum <= len(b.sections):
                if raw[:4] == b"\0\0\0\0":
                    start = strtab + struct.unpack("<I", raw[4:])[0]
                    end = data.find(b"\0", start)
                    name = bytes(data[start:end]).decode("latin-1")
                else:
                    name = raw.rstrip(b"\0").decode("latin-1")
                section = b.sections[secnum - 1]
                if function:
                    b.symbols.append(Symbol(name, section.vaddr + value))
                elif not section.executable:
                    b.data_symbols.append(Symbol(name, section.vaddr + value))
            i += 1 + naux
    return b


def _load_elf(path: Path, data: bytearray) -> Binary:
    elf = ELFFile(io.BytesIO(bytes(data)))
    machine = elf["e_machine"]
    arch = {"EM_386": "x86", "EM_X86_64": "x86_64", "EM_ARM": "arm", "EM_AARCH64": "arm64",
            "EM_MIPS": "mips" if elf.elfclass == 32 else "mips64", "EM_PPC": "ppc", "EM_PPC64": "ppc64",
            "EM_RISCV": "riscv32" if elf.elfclass == 32 else "riscv64"}.get(machine)
    if arch is None:
        raise ValueError(f"unsupported ELF machine {machine}")
    endian = "little" if elf.little_endian else "big"
    b = Binary(path, data, "ELF", arch, endian=endian, entry=elf["e_entry"])
    if arch == "arm":
        marks = [sym["st_value"] & 1 for s in elf.iter_sections() if isinstance(s, SymbolTableSection)
                 for sym in s.iter_symbols() if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]]
        if b.entry & 1 or sum(marks) * 2 > len(marks):
            b.arch, b.entry = "thumb", b.entry & ~1
    for s in elf.iter_sections():
        flags = s["sh_flags"]
        if not flags & 0x2:  # SHF_ALLOC
            continue
        size = 0 if s["sh_type"] == "SHT_NOBITS" else s["sh_size"]
        perms = "r" + ("w" if flags & 0x1 else "-") + ("x" if flags & 0x4 else "-")
        b.sections.append(Section(s.name, s["sh_addr"], s["sh_size"], s["sh_offset"], size, perms))
    if not b.sections:  # stripped of section headers: fall back to program headers
        for n, seg in enumerate(elf.iter_segments()):
            if seg["p_type"] != "PT_LOAD":
                continue
            f = seg["p_flags"]
            perms = ("r" if f & 4 else "-") + ("w" if f & 2 else "-") + ("x" if f & 1 else "-")
            b.sections.append(Section(f"load{n}", seg["p_vaddr"], seg["p_memsz"],
                                      seg["p_offset"], seg["p_filesz"], perms))
    for seg in elf.iter_segments():  # segments DecompX added have no section header
        off = seg["p_offset"]
        if seg["p_type"] == "PT_LOAD" and bytes(data[off:off + 8]) == DCX_MAGIC:
            if not any(s.name == ".dcx" and s.vaddr == seg["p_vaddr"] for s in b.sections):
                b.sections.append(Section(".dcx", seg["p_vaddr"], seg["p_memsz"], off, seg["p_filesz"], "r--"))
    b.base = min((s.vaddr for s in b.sections), default=0)
    # Big-endian 64-bit PowerPC points at descriptors in .opd rather than at the code itself.
    opd = next((s for s in b.sections if s.name == ".opd"), None) if arch == "ppc64" else None

    relative = {}  # shared libraries leave descriptors empty and fill them in when loaded
    if opd:
        for s in elf.iter_sections():
            if isinstance(s, RelocationSection) and s.is_RELA():
                relative.update((r["r_offset"], r["r_addend"]) for r in s.iter_relocations() if not r["r_info_sym"])

    def code_address(address):
        if opd and opd.vaddr <= address < opd.vaddr + opd.size:
            return int.from_bytes(b.read(address, 8), endian) or relative.get(address, address)
        return address

    b.entry = code_address(b.entry)
    seen = set()
    for s in elf.iter_sections():
        if isinstance(s, SymbolTableSection):
            for sym in s.iter_symbols():
                addr = sym["st_value"]
                if sym.name and addr and sym["st_info"]["type"] == "STT_OBJECT" and sym["st_shndx"] != "SHN_UNDEF":
                    b.data_symbols.append(Symbol(sym.name, addr, sym["st_size"]))
                if sym.name and addr and sym["st_info"]["type"] == "STT_FUNC" and sym["st_shndx"] != "SHN_UNDEF":
                    if arch == "arm":  # also true when b.arch became "thumb"
                        addr &= ~1
                    addr = code_address(addr)
                    if (sym.name, addr) not in seen:
                        seen.add((sym.name, addr))
                        b.symbols.append(Symbol(sym.name, addr, sym["st_size"]))
                        if s.name == ".dynsym" and sym["st_info"]["bind"] == "STB_GLOBAL":
                            b.exports.append(Symbol(sym.name, addr, sym["st_size"]))
        if isinstance(s, RelocationSection):
            symtab = elf.get_section(s["sh_link"])
            if not isinstance(symtab, SymbolTableSection):
                continue
            for rel in s.iter_relocations():
                if not rel["r_info_sym"]:
                    continue
                sym = symtab.get_symbol(rel["r_info_sym"])
                if sym.name and sym["st_shndx"] == "SHN_UNDEF":
                    b.imports.append(Symbol(sym.name, rel["r_offset"]))
    return b


def _load_macho(path: Path, data: bytearray, start: int) -> Binary:
    magic = bytes(data[start:start + 4])
    e = "<" if magic[0] in (0xCE, 0xCF) else ">"
    is64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    cputype, _, _, ncmds, _, _ = struct.unpack_from(e + "IIIIII", data, start + 4)
    arch = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 18: "ppc",
            0x01000012: "ppc64"}.get(cputype)
    if arch is None:
        raise ValueError(f"unsupported Mach-O cputype 0x{cputype:x}")
    b = Binary(path, data, "Mach-O", arch, endian="little" if e == "<" else "big")
    off = start + (32 if is64 else 28)
    entry_off = None
    symtab = None
    text_base = 0
    for _ in range(ncmds):
        cmd, size = struct.unpack_from(e + "II", data, off)
        if size < 8:
            break
        if cmd in (0x1, 0x19):
            seg64 = cmd == 0x19
            segname = data[off + 8:off + 24].rstrip(b"\0").decode("latin-1")
            fmt = e + ("QQQQiiII" if seg64 else "IIIIiiII")
            vmaddr, _, fileoff, _, _, initprot, nsects, _ = struct.unpack_from(fmt, data, off + 24)
            if segname == "__TEXT":
                text_base = vmaddr - fileoff
                b.base = vmaddr
            sect = off + 24 + struct.calcsize(fmt)
            for _ in range(nsects):
                name = data[sect:sect + 16].rstrip(b"\0").decode("latin-1")
                addr, ssize, soff = struct.unpack_from(e + ("QQI" if seg64 else "III"), data, sect + 32)
                flags = struct.unpack_from(e + "I", data, sect + (64 if seg64 else 56))[0]
                zerofill = (flags & 0xFF) in (0x1, 0xC, 0x12)
                code = bool(flags & 0x80000400)
                perms = "r" + ("w" if initprot & 2 else "-") + ("x" if code else "-")
                # Object files have one unnamed segment, so take the name stored on the section.
                seg_of = data[sect + 16:sect + 32].rstrip(b"\0").decode("latin-1")
                b.sections.append(Section(f"{seg_of},{name}", addr, ssize,
                                          start + soff, 0 if zerofill else ssize, perms))
                sect += 80 if seg64 else 68
        elif cmd == 0x2:
            symtab = struct.unpack_from(e + "IIII", data, off + 8)
        elif cmd == 0x80000028:  # LC_MAIN
            entry_off = struct.unpack_from(e + "Q", data, off + 8)[0]
        off += size
    if entry_off is not None:
        b.entry = text_base + entry_off
    if symtab:
        symoff, nsyms, stroff, _ = symtab
        width = 16 if is64 else 12
        for i in range(nsyms):
            strx, ntype, _, _, value = struct.unpack_from(
                e + ("IBBHQ" if is64 else "IBBHI"), data, start + symoff + i * width)
            if ntype & 0xE0:  # debug entry
                continue
            s0 = start + stroff + strx
            name = bytes(data[s0:data.find(b"\0", s0)]).decode("latin-1")
            if not name or name.startswith("ltmp"):  # assembler temporaries
                continue
            if (ntype & 0x0E) == 0x0E and b.is_code(value):
                b.symbols.append(Symbol(name, value))
                if ntype & 1:
                    b.exports.append(Symbol(name, value))
            elif (ntype & 0x0E) == 0 and ntype & 1:
                b.imports.append(Symbol(name, 0))
    return b
