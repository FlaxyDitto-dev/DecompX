"""Unicorn micro-emulation and an emulator-vs-lifted-C++ parity fuzz harness."""
from __future__ import annotations

import random
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import unicorn as uc
from unicorn import arm64_const, arm_const, mips_const, x86_const

from .disasm import disassemble
from .loader import Binary

PAGE = 0x1000
STACK_SIZE = 0x100000
RETURN_MAGIC = 0x0DEC0000
SCRATCH = 0x0BEE0000  # 64 KiB buffer for pointer arguments


class EmulationError(RuntimeError):
    pass


def _regs(module, prefix: str, names: list[str]) -> dict[str, int]:
    return {n: getattr(module, f"{prefix}{n.upper()}") for n in names}


@dataclass
class ArchInfo:
    uc_arch: int
    mode: int
    regs: dict[str, int]
    pc: str
    sp: str
    ret: str
    args: list[str] = field(default_factory=list)
    link: str = ""


def arch_info(arch: str, endian: str, fmt: str) -> ArchInfo:
    big = uc.UC_MODE_BIG_ENDIAN if endian == "big" else uc.UC_MODE_LITTLE_ENDIAN
    if arch in ("x86", "x86_64"):
        if arch == "x86_64":
            names = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"] + [f"r{i}" for i in range(8, 16)] + ["rip", "eflags"]
            args = ["rcx", "rdx", "r8", "r9"] if fmt == "PE" else ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
            return ArchInfo(uc.UC_ARCH_X86, uc.UC_MODE_64, _regs(x86_const, "UC_X86_REG_", names), "rip", "rsp", "rax", args)
        names = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags"]
        return ArchInfo(uc.UC_ARCH_X86, uc.UC_MODE_32, _regs(x86_const, "UC_X86_REG_", names), "eip", "esp", "eax")
    if arch in ("arm", "thumb"):
        names = [f"r{i}" for i in range(13)] + ["sp", "lr", "pc", "cpsr"]
        mode = (uc.UC_MODE_THUMB if arch == "thumb" else uc.UC_MODE_ARM) | big
        return ArchInfo(uc.UC_ARCH_ARM, mode, _regs(arm_const, "UC_ARM_REG_", names), "pc", "sp", "r0",
                        ["r0", "r1", "r2", "r3"], "lr")
    if arch == "arm64":
        names = [f"x{i}" for i in range(31)] + ["sp", "pc", "nzcv"]
        return ArchInfo(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM, _regs(arm64_const, "UC_ARM64_REG_", names), "pc", "sp",
                        "x0", [f"x{i}" for i in range(8)], "x30")
    if arch in ("mips", "mips64"):
        names = ["zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
                 "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "gp", "sp", "fp", "ra", "pc"]
        mode = (uc.UC_MODE_MIPS64 if arch == "mips64" else uc.UC_MODE_MIPS32) | (
            uc.UC_MODE_BIG_ENDIAN if endian == "big" else uc.UC_MODE_LITTLE_ENDIAN)
        return ArchInfo(uc.UC_ARCH_MIPS, mode, _regs(mips_const, "UC_MIPS_REG_", names), "pc", "sp", "v0",
                        ["a0", "a1", "a2", "a3"], "ra")
    raise EmulationError(f"emulation not supported for {arch}")


class Emulator:
    """Maps the binary's sections plus a stack and runs one function at a time. No OS is emulated."""

    def __init__(self, binary: Binary):
        self.binary = binary
        self.info = arch_info(binary.arch, binary.endian, binary.fmt)
        self.stack_base = 0x7FF00000
        self.trace: list[int] = []
        self.writes: list[tuple[int, int, int, int]] = []  # (pc, address, size, value)
        self.finished = False
        self.reset()

    def reset(self):
        self.uc = uc.Uc(self.info.uc_arch, self.info.mode)
        pages: set[int] = set()
        for s in self.binary.sections:
            size = max(s.vsize, s.size)
            if size:
                pages.update(range(s.vaddr // PAGE, (s.vaddr + size - 1) // PAGE + 1))
        for base in (self.stack_base, SCRATCH, RETURN_MAGIC):
            n = STACK_SIZE if base == self.stack_base else (0x10000 if base == SCRATCH else PAGE)
            wanted = set(range(base // PAGE, (base + n) // PAGE))
            if wanted & pages:
                raise EmulationError(f"binary overlaps the emulator's reserved region at 0x{base:x}")
            pages |= wanted
        if len(pages) > 0x40000:
            raise EmulationError("image too large to emulate (>1 GiB)")
        run = None
        for p in sorted(pages) + [None]:
            if run and p == run[1] + 1:
                run[1] = p
                continue
            if run:
                self.uc.mem_map(run[0] * PAGE, (run[1] - run[0] + 1) * PAGE)
            run = [p, p] if p is not None else None
        for s in self.binary.sections:
            if s.size:
                self.uc.mem_write(s.vaddr, bytes(self.binary.data[s.offset:s.offset + s.size]))
        self.trace.clear()
        self.writes.clear()
        self.finished = False
        self.uc.hook_add(uc.UC_HOOK_MEM_WRITE, self._on_write)

    def _on_write(self, mu, access, address, size, value, user):
        if len(self.writes) < 10000:
            self.writes.append((self.pc, address, size, value & ((1 << (size * 8)) - 1)))

    # ---- registers & memory ----
    def reg(self, name: str) -> int:
        return self.uc.reg_read(self.info.regs[name])

    def set_reg(self, name: str, value: int):
        bits = self.binary.bits
        self.uc.reg_write(self.info.regs[name], value & ((1 << bits) - 1))

    def registers(self) -> dict[str, int]:
        return {n: self.reg(n) for n in self.info.regs}

    @property
    def pc(self) -> int:
        return self.reg(self.info.pc)

    def read(self, address: int, size: int) -> bytes:
        try:
            return bytes(self.uc.mem_read(address, size))
        except uc.UcError as exc:
            raise EmulationError(f"cannot read 0x{address:x}: {exc}") from exc

    def write(self, address: int, data: bytes):
        self.uc.mem_write(address, data)

    def stack(self, count: int = 16) -> list[tuple[int, int]]:
        width = self.binary.bits // 8
        sp = self.reg(self.info.sp)
        out = []
        for i in range(count):
            try:
                out.append((sp + i * width, int.from_bytes(self.read(sp + i * width, width), self.binary.endian)))
            except EmulationError:
                break
        return out

    # ---- execution ----
    def setup_call(self, address: int, args: list[int] = ()):
        info, width = self.info, self.binary.bits // 8
        sp = self.stack_base + STACK_SIZE - 0x1000
        for r in info.args:
            self.set_reg(r, 0)
        in_regs = list(args[:len(info.args)])
        spill = list(args[len(info.args):])
        for r, v in zip(info.args, in_regs):
            self.set_reg(r, v)
        mask = (1 << self.binary.bits) - 1

        def put(at, v):
            self.write(at, (v & mask).to_bytes(width, self.binary.endian))

        if self.binary.arch in ("x86", "x86_64"):
            # Win64 reserves 32 bytes of shadow space above the return address.
            shadow = 32 if (self.binary.arch == "x86_64" and self.binary.fmt == "PE") else 0
            for i, v in enumerate(spill):
                put(sp + width + shadow + i * width, v)
            put(sp, RETURN_MAGIC)
        else:
            for i, v in enumerate(spill):
                put(sp + i * width, v)
            self.set_reg(info.link, RETURN_MAGIC)
        self.set_reg(info.sp, sp)
        if self.binary.arch.startswith("mips"):
            self.set_reg("t9", address)
        self.set_reg(info.pc, address)
        self.finished = False
        self.trace.clear()
        self.writes.clear()

    def _start_addr(self) -> int:
        return self.pc | 1 if self.binary.arch == "thumb" else self.pc

    def _run(self, count: int, timeout_ms: int = 5000):
        try:
            self.uc.emu_start(self._start_addr(), RETURN_MAGIC, timeout=timeout_ms * 1000, count=count)
        except uc.UcError as exc:
            hint = ""
            if any(i.address == self.pc for i in self._insn_at(self.pc)):
                hint = f" ({self._insn_at(self.pc)[0].text})"
            raise EmulationError(f"fault at 0x{self.pc:x}{hint}: {exc}. Calls into imports/OS are not emulated.") from exc
        if self.pc == RETURN_MAGIC:
            self.finished = True

    def _insn_at(self, address: int):
        try:
            code = self.read(address, 16)
        except EmulationError:
            return []
        return disassemble(code, address, self.binary.arch, self.binary.endian, count=1)

    def step(self) -> str:
        if self.finished:
            return "finished"
        got = self._insn_at(self.pc)
        self.trace.append(self.pc)
        self._run(count=1)
        return got[0].text if got else "?"

    def run(self, max_insns: int = 1_000_000) -> int:
        self._run(count=max_insns)
        if not self.finished:
            raise EmulationError(f"did not return within {max_insns} instructions / 5s (stopped at 0x{self.pc:x})")
        return self.reg(self.info.ret)

    def call(self, address: int, args: list[int] = (), max_insns: int = 1_000_000) -> int:
        self.setup_call(address, args)
        return self.run(max_insns)


# ---- parity harness ----

_FORBIDDEN = re.compile(
    r"\b(asm|__asm__|__asm|system|popen|exec\w*|fork|CreateProcess\w*|WinExec|ShellExecute\w*|LoadLibrary\w*|"
    r"dlopen|dlsym|GetProcAddress|fopen|freopen|ofstream|ifstream|fstream|socket|connect|remove|rename|getenv|"
    r"__attribute__|__declspec|extern|reinterpret_cast|_pragma|__pragma)\b|%:|\?\?=")
_ALLOWED_HEADERS = {"cstdint", "cstddef", "algorithm", "bit", "array", "limits", "utility", "climits",
                    "stdint.h", "stddef.h"}


def screen_source(source: str) -> list[str]:
    """Best-effort rejection of obviously dangerous source. This is NOT a sandbox."""
    problems = []
    joined = re.sub(r"\\\r?\n", "", source)
    rest = []
    for line in joined.splitlines():
        m = re.fullmatch(r"\s*#\s*include\s*<([\w./]+)>\s*(//.*)?", line)
        if not (m and m.group(1) in _ALLOWED_HEADERS):
            rest.append(line)
    # Any other '#' is refused, so comments cannot be used to hide a preprocessor directive.
    if any("#" in line for line in rest):
        problems.append("only plain #include lines for standard integer/algorithm headers are allowed")
    for m in _FORBIDDEN.finditer(joined):
        problems.append(f"forbidden construct: {m.group(0)}")
    return problems


def _plain_linkage(source: str) -> str:
    """Drop `extern "C"` from function definitions only; declarations of outside code stay rejected."""
    return re.sub(r'\bextern\s+"C"\s+(?=[\w:\s\*&]+\([^;{}()]*\)\s*\{)', "", source)


def find_compiler() -> str | None:
    for name in ("g++", "clang++"):
        path = shutil.which(name)
        if path:
            return path
    return None


@dataclass
class ParityResult:
    trials: int
    mismatches: list[tuple[list[int], int, int]]  # (args, emulated, native)
    errors: list[str]

    @property
    def passed(self) -> bool:
        return self.trials > 0 and not self.mismatches and not self.errors


def parity_check(binary: Binary, address: int, source: str, func_name: str, n_args: int,
                 ret_bits: int = 32, arg_bits: int = 32, trials: int = 100, seed: int = 0,
                 allow_native: bool = False) -> ParityResult:
    """Compare the machine code (in Unicorn) with lifted C++ (compiled and run natively) on random integers.

    Compiling and running the lifted code executes it on this machine, so `allow_native` must be set
    after the caller has reviewed the source. Pointer-taking functions are not supported.
    """
    if not allow_native:
        raise EmulationError("parity checking runs the lifted C++ natively; review it, then opt in with allow_native")
    if not re.fullmatch(r"[A-Za-z_]\w*", func_name):
        raise EmulationError("invalid function name")
    source = _plain_linkage(source)
    problems = screen_source(source)
    if problems:
        raise EmulationError("lifted source rejected: " + "; ".join(problems))
    compiler = find_compiler()
    if not compiler:
        raise EmulationError("no g++ or clang++ found on PATH")

    rng = random.Random(seed)
    top = (1 << arg_bits) - 1
    edges = [0, 1, 2, top, top >> 1, (top >> 1) + 1]
    cases = [[edges[(t + k) % len(edges)] if t < len(edges) else rng.getrandbits(rng.choice((4, 8, 16, arg_bits)))
              for k in range(n_args)] for t in range(trials)]

    params = ", ".join(f"a[{i}]" for i in range(n_args))
    driver = f"""#include <cstdint>
#include <cstddef>
{source}
#include <cstdio>
int main() {{
    unsigned long long a[{max(n_args, 1)}] = {{0}};
    for (int t = 0; t < {trials}; ++t) {{
        for (int i = 0; i < {n_args}; ++i) if (std::scanf("%llu", &a[i]) != 1) return 2;
        std::printf("%llu\\n", static_cast<unsigned long long>({func_name}({params})));
        std::fflush(stdout);
    }}
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="decompx_parity_") as tmp:
        src, exe = Path(tmp, "parity.cpp"), Path(tmp, "parity.exe")
        src.write_text(driver, encoding="utf-8")
        built = subprocess.run([compiler, "-std=c++20", "-O1", "-w", "-static", str(src), "-o", str(exe)],
                               capture_output=True, text=True, timeout=90, cwd=tmp)
        if built.returncode:
            return ParityResult(0, [], ["compile failed:\n" + built.stderr[:2000]])
        stdin = "\n".join(" ".join(map(str, c)) for c in cases)
        try:
            ran = subprocess.run([str(exe)], input=stdin, capture_output=True, text=True, timeout=15, cwd=tmp)
        except subprocess.TimeoutExpired:
            return ParityResult(0, [], ["lifted code timed out"])
        if ran.returncode:
            return ParityResult(0, [], [f"lifted code crashed (exit {ran.returncode})"])
        native = [int(x) for x in ran.stdout.split()]

    mask = (1 << ret_bits) - 1
    emu = Emulator(binary)
    mismatches, errors, done = [], [], 0
    for args, nat in zip(cases, native):
        try:
            emu.reset()
            got = emu.call(address, args, max_insns=200_000) & mask
        except EmulationError as exc:
            errors.append(f"args={args}: {exc}")
            if len(errors) >= 3:
                break
            continue
        done += 1
        if got != (nat & mask):
            mismatches.append((args, got, nat & mask))
    return ParityResult(done, mismatches, errors)
