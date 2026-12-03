"""Multi-architecture Capstone disassembly with normalised control-flow info."""
from __future__ import annotations

from dataclasses import dataclass, field

import capstone as cs

ARCHES = ("x86", "x86_64", "arm", "thumb", "arm64", "mips", "mips64", "ppc", "ppc64", "riscv32", "riscv64")


def make_cs(arch: str, endian: str = "little") -> cs.Cs:
    big = cs.CS_MODE_BIG_ENDIAN if endian == "big" else cs.CS_MODE_LITTLE_ENDIAN
    table = {
        "x86": (cs.CS_ARCH_X86, cs.CS_MODE_32),
        "x86_64": (cs.CS_ARCH_X86, cs.CS_MODE_64),
        "arm": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM | big),
        "thumb": (cs.CS_ARCH_ARM, cs.CS_MODE_THUMB | big),
        "arm64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM | big),
        "mips": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 | big),
        "mips64": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS64 | big),
        "ppc": (cs.CS_ARCH_PPC, cs.CS_MODE_32 | big),
        "ppc64": (cs.CS_ARCH_PPC, cs.CS_MODE_64 | big),
        "riscv32": (cs.CS_ARCH_RISCV, cs.CS_MODE_RISCV32 | cs.CS_MODE_RISCVC),
        "riscv64": (cs.CS_ARCH_RISCV, cs.CS_MODE_RISCV64 | cs.CS_MODE_RISCVC),
    }
    if arch not in table:
        raise ValueError(f"unsupported architecture {arch!r}; choose from {', '.join(ARCHES)}")
    md = cs.Cs(*table[arch])
    md.detail = True
    return md


@dataclass
class Insn:
    address: int
    size: int
    bytes: bytes
    mnemonic: str
    op_str: str
    kind: str = "normal"  # normal | jump | cjump | call | ret | trap
    target: int | None = None  # direct branch/call target
    refs: list[int] = field(default_factory=list)  # data addresses referenced

    @property
    def end(self) -> int:
        return self.address + self.size

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.op_str}".strip()


_ARM_CONDS = ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")
_MIPS_COND = ("beq", "bne", "bgez", "bgtz", "blez", "bltz", "bc1t", "bc1f", "beqz", "bnez")


def _imm_target(i) -> int | None:
    # The branch target is the last immediate operand (tbz and MIPS have earlier ones).
    for op in reversed(i.operands):
        if op.type == cs.CS_OP_IMM:
            return op.imm
    return None


def _classify(arch: str, i) -> tuple[str, int | None]:
    m, ops = i.mnemonic, i.op_str
    if arch in ("x86", "x86_64"):
        base = m.split()[-1]
        if base in ("ret", "retf", "iret", "iretd", "iretq"):
            return "ret", None
        if base in ("hlt", "ud2", "int3"):
            return "trap", None
        if base in ("call", "lcall"):
            return "call", _imm_target(i)
        if base in ("jmp", "ljmp"):
            return "jump", _imm_target(i)
        if base.startswith("j") or base.startswith("loop"):
            return "cjump", _imm_target(i)
    elif arch == "arm64":
        if m.startswith("ret"):
            return "ret", None
        if m in ("bl", "blr"):
            return "call", _imm_target(i)
        if m in ("b", "br"):
            return "jump", _imm_target(i)
        if m.startswith("b.") or m in ("cbz", "cbnz", "tbz", "tbnz"):
            return "cjump", _imm_target(i)
        if m in ("brk", "udf"):
            return "trap", None
    elif arch in ("arm", "thumb"):
        n = m.replace(".w", "").replace(".n", "")
        if (n == "bx" and ops == "lr") or (n in ("pop", "ldm") and "pc" in ops) or (n == "mov" and ops == "pc, lr"):
            return "ret", None
        if n in ("bl", "blx") or (n[:2] == "bl" and n[2:] in _ARM_CONDS):
            return "call", _imm_target(i)
        if n in ("b", "bx"):
            return "jump", _imm_target(i)
        if n in ("cbz", "cbnz") or (n[:1] == "b" and n[1:] in _ARM_CONDS):
            return "cjump", _imm_target(i)
    elif arch.startswith("ppc"):
        n = m.rstrip("+-")  # branch prediction hints
        if n == "blr":
            return "ret", None
        if n in ("bl", "bla", "bctrl", "blrl"):
            return "call", _imm_target(i)
        if n in ("b", "ba", "bctr"):
            return "jump", _imm_target(i)
        if n.startswith(("beq", "bne", "blt", "ble", "bgt", "bge", "bdn", "bdz", "bso", "bns", "bun", "bnu", "bc")):
            return "cjump", None if n.endswith(("lr", "ctr")) else _imm_target(i)
        if n == "trap":
            return "trap", None
    elif arch.startswith("riscv"):
        n = m.removeprefix("c.")
        offset = _imm_target(i)
        target = None if offset is None else i.address + offset
        if n == "ret" or (n == "jr" and ops == "ra"):
            return "ret", None
        if n == "jalr":
            return "call", None
        if n == "jal":
            return ("jump" if ops.startswith("zero,") else "call"), target
        if n == "j":
            return "jump", target
        if n == "jr":
            return "jump", None
        if n in ("beq", "bne", "blt", "bge", "bltu", "bgeu", "beqz", "bnez", "blez", "bgez", "bltz", "bgtz"):
            return "cjump", target
        if n in ("ebreak", "unimp"):
            return "trap", None
    else:  # mips
        if m == "jr" and ops == "$ra":
            return "ret", None
        if m in ("jal", "jalr", "bal"):
            return "call", _imm_target(i)
        if m in ("j", "b", "jr"):
            return "jump", _imm_target(i)
        if m.rstrip("l") in _MIPS_COND or m in _MIPS_COND:
            return "cjump", _imm_target(i)
    return "normal", None


def _data_refs(arch: str, i, kind: str) -> list[int]:
    refs: list[int] = []
    if arch in ("x86", "x86_64"):
        for op in i.operands:
            if op.type == cs.CS_OP_MEM:
                if op.mem.base and i.reg_name(op.mem.base) == "rip":
                    refs.append(i.address + i.size + op.mem.disp)
                elif not op.mem.base and not op.mem.index and op.mem.disp > 0xFFF:
                    refs.append(op.mem.disp)
            elif op.type == cs.CS_OP_IMM and kind == "normal" and op.imm > 0xFFFF:
                refs.append(op.imm)
    elif arch == "arm64" and i.mnemonic in ("adr", "adrp"):
        t = _imm_target(i)
        if t is not None:
            refs.append(t)
    return refs


def disassemble(code: bytes, address: int, arch: str, endian: str = "little",
                count: int = 0, md: cs.Cs | None = None) -> list[Insn]:
    md = md or make_cs(arch, endian)
    out = []
    for i in md.disasm(bytes(code), address, count):
        kind, target = _classify(arch, i)
        out.append(Insn(i.address, i.size, bytes(i.bytes), i.mnemonic, i.op_str, kind, target,
                        _data_refs(arch, i, kind)))
    return out


def disassemble_range(binary, address: int, count: int = 64) -> list[Insn]:
    """Linear sweep from a virtual address, emitting `.byte` for undecodable bytes."""
    md = make_cs(binary.arch, binary.endian)
    blob = binary.read(address, count * 16)
    step = {"x86": 1, "x86_64": 1, "thumb": 2, "riscv32": 2, "riscv64": 2}.get(binary.arch, 4)
    out: list[Insn] = []
    pos = 0
    while len(out) < count and pos < len(blob):
        got = disassemble(blob[pos:], address + pos, binary.arch, count=count - len(out), md=md)
        if got:
            out.extend(got)
            pos = got[-1].end - address
        else:
            raw = blob[pos:pos + step]
            out.append(Insn(address + pos, len(raw), raw, ".byte", ", ".join(f"0x{x:02x}" for x in raw)))
            pos += len(raw)
    return out
