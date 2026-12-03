"""Xbox executables (XBE, XEX2) and zip packages (APK and similar) that carry native libraries.

Nothing here decrypts anything: protected Xbox 360 files are reported and not opened.
"""
from __future__ import annotations

import io
import struct
import zipfile
from pathlib import PurePosixPath

MAX_MEMBER = 1 << 30
_ABI_ORDER = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86", "armeabi")


# ---- original Xbox ----
_XBE_ENTRY_KEYS = (0xA8FC57AB, 0x94859D4B)  # retail, debug: the header stores these addresses XOR a fixed value
_XBE_THUNK_KEYS = (0x5B6D40B6, 0xEFB1F152)


def load_xbe(path, data):
    from .loader import Binary, Section, Symbol

    def u32(offset):
        return struct.unpack_from("<I", data, offset)[0]

    base, count, headers = u32(0x104), u32(0x11C), u32(0x120)
    b = Binary(path, data, "XBE", "x86", base=base)
    if count > 1000:
        raise ValueError("XBE section count is not plausible")
    for n in range(count):
        flags, vaddr, vsize, raw, size, name_at = struct.unpack_from("<6I", data, headers - base + n * 0x38)
        start = name_at - base
        end = data.find(b"\0", start)
        name = bytes(data[start:end]).decode("latin-1") if 0 <= start < end else f"section{n}"
        perms = "r" + ("w" if flags & 1 else "-") + ("x" if flags & 4 else "-")
        b.sections.append(Section(name, vaddr, vsize, raw, max(0, min(size, vsize, len(data) - raw)), perms))
    for entry_key, thunk_key in zip(_XBE_ENTRY_KEYS, _XBE_THUNK_KEYS):
        entry = u32(0x128) ^ entry_key
        if b.is_code(entry):
            b.entry = entry
            slot = u32(0x158) ^ thunk_key
            while len(b.imports) < 1000 and len(value := b.read(slot, 4)) == 4:
                ordinal = struct.unpack("<I", value)[0]
                if not ordinal & 0x80000000:
                    break
                b.imports.append(Symbol(f"ord_{ordinal & 0x7FFFFFFF}", slot, library="xboxkrnl.exe"))
                slot += 4
            break
    return b


# ---- Xbox 360 ----
def load_xex(path, data):
    from .loader import Binary, Section

    def be32(offset):
        return struct.unpack_from(">I", data, offset)[0]

    pe_offset, option_count = be32(8), be32(20)
    if option_count > 1000:
        raise ValueError("XEX header count is not plausible")
    options = dict(struct.unpack_from(">II", data, 24 + n * 8) for n in range(option_count))
    encryption, compression, blocks = 0, 0, []
    info = options.get(0x000003FF)
    if info:
        size, encryption, compression = struct.unpack_from(">IHH", data, info)
        if compression == 1:
            blocks = [struct.unpack_from(">II", data, info + 8 + n * 8) for n in range((size - 8) // 8)]
    if encryption:
        raise ValueError("this XEX is encrypted. DecompX does not remove protection; open a decrypted copy "
                         "that you are allowed to analyse")
    if compression not in (0, 1):
        raise ValueError("this XEX uses LZX or delta compression, which DecompX cannot unpack; "
                         "open an uncompressed copy")
    # (address inside the image, length, offset in the file) for each stretch stored in the file
    stored, rva, offset = [], 0, pe_offset
    for length, zeros in blocks or [(len(data) - pe_offset, 0)]:
        stored.append((rva, length, offset))
        rva, offset = rva + length + zeros, offset + length

    def image(at, length):
        for start, size, where in stored:
            if start <= at and at + length <= start + size:
                return bytes(data[where + at - start:where + at - start + length])
        raise ValueError("XEX image headers are truncated")

    if image(0, 2) != b"MZ":
        raise ValueError("no program image found inside this XEX")
    nt = struct.unpack("<I", image(0x3C, 4))[0]
    machine, sections = struct.unpack("<HH", image(nt + 4, 4))
    if machine not in (0x1F0, 0x1F2):
        raise ValueError(f"unexpected machine type 0x{machine:x} inside XEX")
    optional = struct.unpack("<H", image(nt + 20, 2))[0]
    base = options.get(0x00010201) or struct.unpack("<I", image(nt + 24 + 28, 4))[0]
    entry = options.get(0x00010100) or base + struct.unpack("<I", image(nt + 24 + 16, 4))[0]
    b = Binary(path, data, "XEX", "ppc64", endian="big", base=base, entry=entry)
    for n in range(sections):
        header = image(nt + 24 + optional + n * 40, 40)
        name = header[:8].rstrip(b"\0").decode("latin-1")
        vsize, rva = struct.unpack_from("<II", header, 8)
        flags = struct.unpack_from("<I", header, 36)[0]
        perms = "r" + ("w" if flags & 0x80000000 else "-") + ("x" if flags & 0x20000000 else "-")
        # A section can be split over several stored stretches; each becomes its own piece.
        pieces = [(max(rva, s), min(rva + vsize, s + size), where + max(rva, s) - s)
                  for s, size, where in stored if max(rva, s) < min(rva + vsize, s + size)]
        if not pieces or pieces[0][0] > rva:
            pieces.insert(0, (rva, rva, 0))
        for i, (start, end, where) in enumerate(pieces):
            following = pieces[i + 1][0] if i + 1 < len(pieces) else rva + vsize
            b.sections.append(Section(name if i == 0 else f"{name}#{i + 1}", base + start, following - start,
                                      where, max(0, min(end - start, len(data) - where)), perms))
    return b


# ---- APK, AAR, IPA-like and plain zip packages ----
def native_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """Native code inside a package, best choice first."""
    def kind(info):
        name = PurePosixPath(info.filename).name.lower()
        return name.endswith((".so", ".dll", ".exe", ".xbe", ".xex", ".elf", ".dylib"))

    def rank(info):
        parts = PurePosixPath(info.filename).parts
        abi = next((n for n, a in enumerate(_ABI_ORDER) if a in parts), len(_ABI_ORDER))
        return abi, -info.file_size, info.filename

    return sorted((i for i in archive.infolist() if not i.is_dir() and kind(i)), key=rank)


def read_package(data) -> tuple[str, bytearray, str]:
    """(member name, its bytes, a note for the user) for the main native file in a zip package."""
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as archive:
        members = native_members(archive)
        if not members:
            java = any(n.endswith(".dex") for n in archive.namelist())
            raise ValueError("this package has no native code" +
                             (" (only Java/Kotlin DEX, which DecompX does not decompile)" if java else ""))
        chosen = members[0]
        if chosen.file_size > MAX_MEMBER:
            raise ValueError(f"{chosen.filename} is too large to open")
        note = f"opened {chosen.filename} from the package"
        if len(members) > 1:
            note += f"; {len(members) - 1} other native files (use `decompx unpack` to get them all)"
        return chosen.filename, bytearray(archive.read(chosen)), note


def unpack(package, destination) -> list:
    """Write every native file in a package under `destination`; returns the paths."""
    written = []
    with zipfile.ZipFile(package) as archive:
        for info in native_members(archive):
            parts = [p for p in PurePosixPath(info.filename.replace("\\", "/")).parts
                     if p not in ("/", "..", ".") and ":" not in p]
            if not parts or info.file_size > MAX_MEMBER:
                continue
            target = destination.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(info))
            written.append(target)
    return written
