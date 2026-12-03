"""Recursive-descent control-flow graphs, dominators, loops, xrefs and function discovery."""
from __future__ import annotations

from dataclasses import dataclass, field

from .disasm import Insn, disassemble, make_cs
from .loader import Binary

MAX_INSNS = 20000


@dataclass
class BasicBlock:
    start: int
    insns: list[Insn] = field(default_factory=list)
    succs: list[tuple[int, str]] = field(default_factory=list)  # (target, true|false|jump|fall)
    preds: list[int] = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.insns[-1].end if self.insns else self.start


@dataclass
class Function:
    address: int
    name: str
    blocks: dict[int, BasicBlock] = field(default_factory=dict)
    calls: set[int] = field(default_factory=set)

    @property
    def instructions(self) -> list[Insn]:
        return [i for a in sorted(self.blocks) for i in self.blocks[a].insns]

    @property
    def size(self) -> int:
        return sum(i.size for i in self.instructions)

    def dominators(self) -> dict[int, set[int]]:
        if self.address not in self.blocks:
            return {}
        nodes = set(self.blocks)
        dom = {n: set(nodes) for n in nodes}
        dom[self.address] = {self.address}
        changed = True
        while changed:
            changed = False
            for n in sorted(nodes - {self.address}):
                preds = [dom[p] for p in self.blocks[n].preds]
                new = (set.intersection(*preds) if preds else set()) | {n}
                if new != dom[n]:
                    dom[n], changed = new, True
        return dom

    def immediate_dominators(self) -> dict[int, int | None]:
        dom = self.dominators()
        # The idom is the strict dominator that is itself dominated by all the others.
        return {n: max((d for d in ds if d != n), key=lambda d: len(dom[d]), default=None)
                for n, ds in dom.items()}

    def back_edges(self) -> list[tuple[int, int]]:
        dom = self.dominators()
        return [(a, t) for a, b in self.blocks.items() for t, _ in b.succs if t in dom.get(a, ())]


def build_function(binary: Binary, address: int, name: str = "", md=None,
                   known_entries: set[int] | None = None) -> Function:
    md = md or make_cs(binary.arch, binary.endian)
    func = Function(address, name or f"sub_{address:x}")
    known = known_entries or set()
    delay = binary.arch.startswith("mips")
    insns: dict[int, Insn] = {}
    flow: dict[int, list[tuple[int, str]]] = {}  # block-terminating insn -> successors
    leaders = {address}
    work = [address]

    while work and len(insns) < MAX_INSNS:
        pc = work.pop()
        while pc not in insns and binary.is_code(pc) and len(insns) < MAX_INSNS:
            got = disassemble(binary.read(pc, 16), pc, binary.arch, count=1, md=md)
            if not got:
                got = _unknown(binary, pc)
                if not got:
                    break
            ins = got[0]
            insns[pc] = ins
            nxt = ins.end
            if ins.kind == "call":
                if ins.target is not None:
                    func.calls.add(ins.target)
            elif ins.kind in ("jump", "cjump", "ret", "trap"):
                term = pc
                if delay and ins.kind != "trap":
                    slot = disassemble(binary.read(nxt, 4), nxt, binary.arch, count=1, md=md)
                    if slot:
                        insns[nxt] = slot[0]
                        term, nxt = nxt, slot[0].end
                succs = []
                t = ins.target
                tail = t is not None and ins.kind == "jump" and t != address and t in known
                if tail:
                    func.calls.add(t)
                elif t is not None and ins.kind in ("jump", "cjump") and binary.is_code(t):
                    succs.append((t, "true" if ins.kind == "cjump" else "jump"))
                    leaders.add(t)
                    work.append(t)
                if ins.kind == "cjump":
                    succs.append((nxt, "false"))
                    leaders.add(nxt)
                    work.append(nxt)
                flow[term] = succs
                break
            pc = nxt

    block = None
    previous_end = None
    for addr in sorted(insns):
        if block is None or addr in leaders or addr != previous_end:
            if block is not None and addr == previous_end and block.insns[-1].address not in flow:
                block.succs.append((addr, "fall"))
            block = func.blocks.setdefault(addr, BasicBlock(addr))
        block.insns.append(insns[addr])
        previous_end = insns[addr].end
        if addr in flow:
            block.succs.extend(flow[addr])
            block = None
    for start, b in func.blocks.items():
        b.succs = [(t, k) for t, k in b.succs if t in func.blocks]
        for t, _ in b.succs:
            if start not in func.blocks[t].preds:
                func.blocks[t].preds.append(start)
    return func


def _unknown(binary: Binary, pc: int) -> list[Insn]:
    """Step over an instruction Capstone does not know (vector extensions on PowerPC and RISC-V)."""
    if not binary.arch.startswith(("ppc", "riscv")):
        return []
    head = binary.read(pc, 4)
    size = 2 if binary.arch.startswith("riscv") and head and head[0] & 3 != 3 else 4
    if len(head) < size or not any(head[:size]):
        return []
    return [Insn(pc, size, head[:size], ".word" if size == 4 else ".half",
                 f"0x{int.from_bytes(head[:size], binary.endian):0{size * 2}x}")]


def _prologue_candidates(binary: Binary):
    patterns = {
        "x86": [b"\x55\x8b\xec", b"\x55\x89\xe5"],
        "x86_64": [b"\x55\x48\x89\xe5", b"\xf3\x0f\x1e\xfa", b"\x48\x89\x5c\x24"],
    }.get(binary.arch, [])
    if binary.arch.startswith("ppc") and binary.endian == "big":
        patterns = [b"\x7d\x88\x02\xa6", b"\x7c\x08\x02\xa6"]  # mflr r12 / mflr r0
    for s in binary.sections:
        if not s.executable:
            continue
        blob = bytes(binary.data[s.offset:s.offset + s.size])
        for p in patterns:
            i = blob.find(p)
            while i >= 0:
                va = s.vaddr + i
                # Require alignment or preceding padding to limit false positives.
                if va % 16 == 0 or (binary.arch.startswith("ppc") and va % 4 == 0) or (
                        i and blob[i - 1] in (0xCC, 0x90, 0xC3)):
                    yield va
                i = blob.find(p, i + 1)


def discover_functions(binary: Binary, max_functions: int = 5000, progress=None) -> dict[int, Function]:
    md = make_cs(binary.arch, binary.endian)
    names: dict[int, str] = {}
    for s in binary.symbols + binary.exports:
        if binary.is_code(s.address):
            names.setdefault(s.address, s.name)
    if binary.is_code(binary.entry):
        names.setdefault(binary.entry, "_start")
    known = set(names)
    queue = list(names)
    funcs: dict[int, Function] = {}
    covered: set[int] = set()

    def drain():
        while queue and len(funcs) < max_functions:
            addr = queue.pop(0)
            if addr in funcs:
                continue
            f = build_function(binary, addr, names.get(addr, ""), md, known)
            if not f.blocks:
                continue
            funcs[addr] = f
            covered.update(i.address for i in f.instructions)
            for c in sorted(f.calls):
                if binary.is_code(c) and c not in funcs:
                    known.add(c)
                    queue.append(c)
            if progress and len(funcs) % 100 == 0:
                progress(len(funcs))

    drain()
    for va in sorted(set(_prologue_candidates(binary))):
        if va not in covered and len(funcs) < max_functions:
            queue.append(va)
            drain()
    return dict(sorted(funcs.items()))


def build_xrefs(funcs: dict[int, Function]) -> dict[int, list[tuple[int, str]]]:
    """target address -> [(referencing instruction address, kind)]"""
    xrefs: dict[int, list[tuple[int, str]]] = {}
    seen: set[int] = set()
    for f in funcs.values():
        for i in f.instructions:
            if i.address in seen:
                continue
            seen.add(i.address)
            if i.target is not None:
                xrefs.setdefault(i.target, []).append((i.address, i.kind))
            for r in i.refs:
                xrefs.setdefault(r, []).append((i.address, "data"))
    return xrefs
