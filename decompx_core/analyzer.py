"""Strings, entropy, packer and crypto detection, and FLIRT-style byte signatures."""
from __future__ import annotations

import json
import math
import re
import struct
from collections import Counter
from dataclasses import dataclass

from .cfg import build_function
from .disasm import make_cs
from .loader import Binary


@dataclass
class FoundString:
    offset: int
    address: int | None
    encoding: str
    value: str


def extract_strings(binary: Binary, min_len: int = 4, limit: int = 100000) -> list[FoundString]:
    data = bytes(binary.data)
    out = []
    for enc, pattern, codec in (
        ("ascii", rb"[\x20-\x7e\t]{%d,}" % min_len, "ascii"),
        ("utf-16le", rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_len, "utf-16le"),
    ):
        for m in re.finditer(pattern, data):
            out.append(FoundString(m.start(), binary.offset_to_va(m.start()), enc, m.group().decode(codec)))
            if len(out) >= limit:
                break
    return sorted(out, key=lambda s: s.offset)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def section_entropy(binary: Binary) -> list[tuple[str, float, int]]:
    return [(s.name, entropy(bytes(binary.data[s.offset:s.offset + s.size])), s.size) for s in binary.sections]


PACKER_SECTIONS = {
    "UPX0": "UPX", "UPX1": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".vmp0": "VMProtect",
    ".vmp1": "VMProtect", ".themida": "Themida", ".MPRESS1": "MPRESS", ".petite": "Petite", ".nsp0": "NsPack",
}


def detect_packers(binary: Binary) -> list[str]:
    hits = []
    for s in binary.sections:
        if s.name in PACKER_SECTIONS:
            hits.append(f"{PACKER_SECTIONS[s.name]} (section name {s.name})")
    if b"UPX!" in binary.data:
        hits.append("UPX (magic 'UPX!')")
    for s in binary.sections:
        if s.executable and s.size > 1024:
            e = entropy(bytes(binary.data[s.offset:s.offset + s.size]))
            if e > 7.2:
                hits.append(f"high-entropy executable section {s.name} ({e:.2f}): likely packed or encrypted")
            if "w" in s.perms and binary.fmt != "raw":
                hits.append(f"writable and executable section {s.name}")
    return hits


def _words(*vals: int) -> list[bytes]:
    return [struct.pack("<%dI" % len(vals), *vals), struct.pack(">%dI" % len(vals), *vals)]


CRYPTO_SIGNATURES: dict[str, list[bytes]] = {
    "AES S-box": [bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")],
    "AES inverse S-box": [bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")],
    "SHA-256 constants": _words(0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5),
    "SHA-256 initial state": _words(0x6A09E667, 0xBB67AE85),
    "SHA-1 / MD5 initial state": _words(0x67452301, 0xEFCDAB89),
    "MD5 T table": _words(0xD76AA478, 0xE8C7B756),
    "CRC32 table": _words(0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA),
    "CRC32 polynomial": [struct.pack("<I", 0xEDB88320)],
    "ChaCha/Salsa constant": [b"expand 32-byte k"],
    "Base64 alphabet": [b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"],
    "TEA delta": [struct.pack("<I", 0x9E3779B9)],
}


def detect_crypto(binary: Binary) -> list[tuple[str, int]]:
    data = bytes(binary.data)
    hits = []
    for name, patterns in CRYPTO_SIGNATURES.items():
        for p in patterns:
            i = data.find(p)
            if i >= 0:
                hits.append((name, i))
                break
    return sorted(hits, key=lambda h: h[1])


# ---- FLIRT-style signatures: hex bytes with "??" wildcards ----

BUILTIN_SIGNATURES = {
    # name: pattern. Deliberately small; build your own library with make_signature().
    "__security_check_cookie": "48 3b 0d ?? ?? ?? ?? 75 ??",
    "__chkstk_ms": "51 50 48 3d 00 10 00 00 48 8d 4c 24 18",
}


def make_signature(binary: Binary, func, max_len: int = 48) -> str:
    """Signature of a function's leading bytes with address-dependent operands wildcarded."""
    out: list[str] = []
    for ins in sorted(func.instructions, key=lambda i: i.address):
        if ins.address < func.address:
            continue
        hexed = [f"{b:02x}" for b in ins.bytes]
        if (ins.target is not None or ins.refs) and binary.arch in ("x86", "x86_64"):
            n = 4 if len(hexed) >= 5 else 1
            hexed[-n:] = ["??"] * n
        elif ins.target is not None or ins.refs:
            hexed = ["??"] * len(hexed)
        out.extend(hexed)
        if len(out) >= max_len:
            break
    return " ".join(out[:max_len])


def compile_signature(pattern: str) -> re.Pattern:
    parts = [b"." if t == "??" else re.escape(bytes([int(t, 16)])) for t in pattern.split()]
    return re.compile(b"".join(parts), re.DOTALL)


def match_signatures(binary: Binary, addresses, signatures: dict[str, str] | None = None) -> dict[int, str]:
    sigs = {n: compile_signature(p) for n, p in (signatures or BUILTIN_SIGNATURES).items() if p}
    out = {}
    for addr in addresses:
        head = binary.read(addr, 128)
        for name, rx in sigs.items():
            if rx.match(head):
                out[addr] = name
                break
    return out


def load_signatures(path) -> dict[str, str]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


# ---- locating the user's main() behind the C runtime startup code ----

MAIN_NAMES = ("main", "wmain", "WinMain", "wWinMain", "_main", "_wmain", "_WinMain@16", "_wWinMain@16")
_EXIT_NAMES = {"exit", "_exit", "_cexit", "_c_exit", "ExitProcess", "quick_exit"}
_ARG_NAMES = {"__getmainargs", "__wgetmainargs", "__p___argc", "__p___argv", "__p___wargv",
              "_get_initial_narrow_environment", "_get_initial_wide_environment", "_get_narrow_winmain_command_line"}
_OUTPUT_NAMES = {"puts", "printf", "wprintf", "putchar", "printf_s", "__printf_chk", "MessageBoxA", "MessageBoxW"}
_STDOUT_HELPERS = {"__acrt_iob_func", "__iob_func"}  # used by statically linked printf wrappers
_CRT_TEXT = re.compile(r"mingw|runtime|VirtualProtect|VirtualQuery|pseudo relocation|PE image|GCC|glibc|libgcc|"
                       r"\.dll|_matherr|Argument (domain|singularity)|Address %p|section", re.IGNORECASE)


def _string_ref(binary: Binary, address: int) -> str | None:
    section = binary.section_at(address)
    if not section or section.executable:
        return None
    raw = binary.read(address, 128).split(b"\0")[0]
    if len(raw) >= 4 and all(32 <= c < 127 or c in (9, 10, 13) for c in raw):
        return raw.decode()
    return None


class _MainSearch:
    def __init__(self, binary: Binary, functions: dict):
        self.binary = binary
        self.md = make_cs(binary.arch, binary.endian)
        self.cache = dict(functions)
        self.imports = {s.address: s.name.split("@@")[0] if not s.name.startswith("?") else s.name
                        for s in binary.imports if s.address}
        self.symbols = {s.address: s.name for s in binary.symbols}

    def func(self, address: int):
        if address not in self.cache:
            self.cache[address] = build_function(self.binary, address, self.symbols.get(address, ""), self.md)
        return self.cache[address]

    def thunk(self, address: int) -> str | None:
        """Import name if `address` is a jump stub."""
        insns = self.func(address).instructions
        if insns and len(insns) <= 3:
            for i in insns:
                if i.kind == "jump":
                    for r in i.refs:
                        if r in self.imports:
                            return self.imports[r]
        return None

    def called_names(self, func) -> set[str]:
        names = set()
        for i in func.instructions:
            names.update(self.imports[r] for r in i.refs if r in self.imports)
            if i.target is not None and i.kind in ("call", "jump") and self.binary.is_code(i.target):
                name = self.symbols.get(i.target) or self.thunk(i.target)
                if name:
                    names.add(name)
        return names

    def writes_output(self, func) -> bool:
        def direct(names):
            return bool(names & _OUTPUT_NAMES) or any("cout" in n or "ZSt4cout" in n for n in names)

        if direct(self.called_names(func)):
            return True
        for target in func.calls:
            if self.binary.is_code(target):
                callee = self.func(target)
                names = self.called_names(callee)
                if direct(names) or (len(callee.instructions) < 60 and names & _STDOUT_HELPERS):
                    return True
        return False

    def content_score(self, func) -> int:
        strings = {s for i in func.instructions for r in i.refs if (s := _string_ref(self.binary, r))}
        if any(_CRT_TEXT.search(s) for s in strings):
            return -20
        score = min(len(strings), 3) * 2
        if any("hello" in s.lower() for s in strings):
            score += 4
        if self.writes_output(func):
            score += 4
        return score


def _libc_start_main_argument(search: _MainSearch) -> int | None:
    """ELF _start passes main as the first argument of __libc_start_main."""
    binary = search.binary
    candidate, page = None, None
    for i in search.func(binary.entry).instructions:
        if i.kind == "call":
            break
        ops = [o.strip() for o in i.op_str.split(",")]
        value = None
        if binary.arch == "x86_64" and ops[0] in ("rdi", "edi") and i.mnemonic in ("lea", "mov"):
            value = i.refs[0] if i.mnemonic == "lea" and i.refs else _number(ops[-1])
        elif binary.arch == "x86" and i.mnemonic == "push":
            value = _number(ops[0])
        elif binary.arch == "arm64" and ops[0] == "x0":
            if i.mnemonic == "adrp":
                page = _number(ops[1].lstrip("#"))
            elif i.mnemonic == "add" and page is not None and len(ops) == 3:
                low = _number(ops[2].lstrip("#"))
                value = page + low if low is not None else None
        if value is not None and binary.is_code(value):
            candidate = value
    return candidate


def _number(text: str) -> int | None:
    try:
        return int(text, 0)
    except ValueError:
        return None


def find_user_main(binary: Binary, functions: dict | None = None) -> tuple[int, str] | None:
    """(address, how it was found) of the user's main, or None if nothing is convincing."""
    named: dict[str, int] = {}
    for s in binary.symbols + binary.exports:
        if binary.is_code(s.address):
            named.setdefault(s.name, s.address)
    for address, f in (functions or {}).items():
        named.setdefault(f.name, address)
    for name in MAIN_NAMES:
        if name in named:
            return named[name], f"symbol {name}"
    if binary.fmt == "raw" or not binary.is_code(binary.entry):
        return None
    if binary.fmt == "Mach-O":
        return binary.entry, "LC_MAIN entry point"

    search = _MainSearch(binary, functions or {})
    if binary.fmt == "ELF":
        address = _libc_start_main_argument(search)
        if address is not None:
            return address, "argument to __libc_start_main"

    # Walk calls out of the entry point, scoring each callee.
    scores: dict[int, int] = {}
    frontier, seen = [binary.entry], {binary.entry}
    for _ in range(4):
        following = []
        for address in frontier:
            driver = search.func(address)
            is_driver = bool(search.called_names(driver) & (_EXIT_NAMES | _ARG_NAMES))
            insns = driver.instructions
            for n, i in enumerate(insns):
                t = i.target
                if i.kind != "call" or t is None or not binary.is_code(t) or search.thunk(t):
                    continue
                score = search.content_score(search.func(t))
                before = " ".join(x.op_str.split(",")[0] for x in insns[max(0, n - 6):n])
                if binary.arch == "x86":  # 32-bit CRTs push envp, argv, argc before calling main
                    pushes = sum(x.mnemonic == "push" for x in insns[max(0, n - 6):n])
                    score = search.content_score(search.func(t)) + (6 if pushes >= 3 else 0) + (3 if is_driver else 0)
                    scores[t] = max(score, scores.get(t, score))
                    if t not in seen:
                        seen.add(t)
                        following.append(t)
                    continue
                argc_argv = bool(re.search(r"\b[er]cx\b", before) and re.search(r"\b[er]dx\b", before))
                if is_driver:
                    score += 6 if argc_argv else 3
                elif argc_argv and re.search(r"\br8d?\b", before):
                    score += 6  # (argc, argv, envp): a static CRT imports nothing to identify the caller by
                if search.symbols.get(t, "").startswith("__"):
                    score -= 5
                scores[t] = max(score, scores.get(t, score))
                if t not in seen:
                    seen.add(t)
                    following.append(t)
        frontier = following
    scores.pop(binary.entry, None)
    if scores:
        best = max(scores, key=scores.get)
        if scores[best] >= 10:
            return best, f"traced from the entry point (score {scores[best]})"

    # Last resort: any function that prints user-looking strings.
    ranked = [(search.content_score(f), -a, a) for a, f in (functions or {}).items()
              if a != binary.entry and not f.name.startswith("__")]
    if ranked:
        score, _, address = max(ranked)
        if score >= 8:
            return address, f"references user strings and output calls (score {score})"
    return None
