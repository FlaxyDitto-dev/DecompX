"""Disassembly, CFG, diffing, patching, emulation and C++ parity tests."""
import hashlib
import shutil
import subprocess

import struct
import zipfile
import pytest
from decompx_core import disasm as dis

from decompx_core import ai_engine, asm_text, formats, local_ai, analyzer, cfg, diff_engine, emulator, exporter, loader, structs
from decompx_core.disasm import disassemble
from decompx_core.patcher import PatchError, Patcher, assemble
from decompx_core.session import Session

BASE = 0x100000
# sum of 1..n (n in edi, SysV)
SUM_ASM = "xor eax, eax; test edi, edi; jle done; loop_: add eax, edi; dec edi; jnz loop_; done: ret"
SUM_CPP = """#include <cstdint>
uint32_t sum_to(uint32_t n) {
    uint32_t r = 0;
    for (int32_t i = static_cast<int32_t>(n); i > 0; --i) r += static_cast<uint32_t>(i);
    return r;
}
"""


def raw(tmp_path, code: bytes, name="blob.bin", arch="x86_64"):
    p = tmp_path / name
    p.write_bytes(code)
    return loader.load_raw(p, bytearray(code), arch, BASE)


@pytest.fixture
def sum_bin(tmp_path):
    return raw(tmp_path, assemble(SUM_ASM, "x86_64", BASE))


@pytest.mark.parametrize("arch,src", [
    ("x86", "mov eax, 1; ret"), ("x86_64", "mov rax, 1; ret"), ("arm", "mov r0, #1; bx lr"),
    ("thumb", "movs r0, #1; bx lr"), ("mips", "addiu $v0, $zero, 1; jr $ra"),
])
def test_disasm_and_emulate_all_arches(tmp_path, arch, src):
    b = raw(tmp_path, assemble(src, arch, BASE), arch=arch)
    insns = disassemble(bytes(b.data), BASE, arch)
    assert any(i.kind == "ret" for i in insns)
    assert emulator.Emulator(b).call(BASE) == 1


def test_arm64(tmp_path):
    code = bytes.fromhex("200080d2c0035fd6")  # mov x0,#1 ; ret
    b = raw(tmp_path, code, arch="arm64")
    assert disassemble(code, BASE, "arm64")[-1].kind == "ret"
    assert emulator.Emulator(b).call(BASE) == 1


def test_cfg_blocks_loops_dominators(sum_bin):
    f = cfg.build_function(sum_bin, BASE)
    assert len(f.blocks) == 3
    assert len(f.back_edges()) == 1
    assert all(BASE in doms for doms in f.dominators().values())
    kinds = sorted(k for b in f.blocks.values() for _, k in b.succs)
    assert "true" in kinds and "false" in kinds


def test_discovery_and_xrefs(tmp_path):
    code = assemble("call 0x100006; ret; mov eax, 7; ret", "x86_64", BASE)
    b = raw(tmp_path, code)
    funcs = cfg.discover_functions(b)
    assert BASE in funcs and len(funcs) == 2
    callee = max(funcs)
    assert cfg.build_xrefs(funcs)[callee][0] == (BASE, "call")


def test_emulation_and_stepping(sum_bin):
    e = emulator.Emulator(sum_bin)
    assert e.call(BASE, [10]) == 55
    e.setup_call(BASE, [3])
    for _ in range(100):
        if e.finished:
            break
        e.step()
    assert e.finished and e.reg("rax") == 6


def test_emulation_fault_is_reported(tmp_path):
    b = raw(tmp_path, assemble("mov rax, qword ptr [0]; ret", "x86_64", BASE))
    with pytest.raises(emulator.EmulationError):
        emulator.Emulator(b).call(BASE)


def test_patch_undo_redo_and_save(sum_bin, tmp_path):
    original = bytes(sum_bin.data)
    p = Patcher(sum_bin)
    p.asm(BASE, "xor ecx, ecx")
    p.nop(BASE + 2, 2)
    assert sum_bin.data[2:4] == b"\x90\x90"
    p.undo()
    p.undo()
    assert bytes(sum_bin.data) == original
    p.redo()
    assert bytes(sum_bin.data) != original
    depth = len(p.undo_stack)
    p.patch(BASE, bytes(sum_bin.data[:2]))  # identical bytes add no undo step
    assert len(p.undo_stack) == depth
    with pytest.raises(ValueError):
        sum_bin.path.with_name("cut.elf").write_bytes(b"\x7fELF\x02\x01\x01" + bytes(20))
        loader.load(sum_bin.path.with_name("cut.elf"))
    with pytest.raises(PatchError):
        p.asm(BASE, "mov rax, 0x1122334455667788")
    with pytest.raises(PatchError):
        p.save(sum_bin.path)
    out = p.save(tmp_path / "out.bin")
    assert out.read_bytes() == bytes(sum_bin.data)


def test_diff(tmp_path):
    v1 = raw(tmp_path, assemble("mov eax, 1; add eax, 2; ret", "x86_64", BASE), "v1")
    v2 = raw(tmp_path, assemble("mov eax, 1; add eax, 3; ret", "x86_64", BASE), "v2")
    a, b = cfg.discover_functions(v1), cfg.discover_functions(v2)
    (m,) = diff_engine.diff_functions(a, b)
    assert m.status == "modified" and 0.5 <= m.similarity < 1
    assert diff_engine.diff_functions(a, a)[0].status == "identical"
    assert len(diff_engine.diff_bytes(v1.data, v2.data)) == 1


def test_analyzer(tmp_path):
    data = b"\x00\x00hello world\x00expand 32-byte k\x00\x00\x00" + "wide".encode("utf-16le")
    b = raw(tmp_path, data)
    values = [s.value for s in analyzer.extract_strings(b)]
    assert "hello world" in values and "wide" in values
    assert analyzer.detect_crypto(b)[0][0] == "ChaCha/Salsa constant"
    assert analyzer.entropy(bytes(range(256))) == pytest.approx(8.0)


def test_struct_layout():
    fields = [{"name": "a", "type": "char"}, {"name": "b", "type": "uint32_t"}, {"name": "p", "type": "void*"}]
    laid, size, align = structs.layout(fields, 8)
    assert [f["offset"] for f in laid] == [0, 4, 8] and size == 16 and align == 8
    with pytest.raises(ValueError):
        structs.layout([{"name": "x", "type": "nope"}])


def test_project_and_export(tmp_path):
    path = tmp_path / "a.bin"
    path.write_bytes(assemble(SUM_ASM, "x86_64", BASE))
    project = tmp_path / "a.dcx"
    s = Session(path, project, "x86_64", BASE)
    s.rename(BASE, "sum_to")
    s.db.comment(BASE, 'quote " and \n newline')
    s.db.save_struct("Pair", {"fields": [{"name": "x", "type": "int"}]})
    s.db.save_lifted(BASE, SUM_CPP)
    s.patcher.patch(BASE, b"\x31\xc9")
    s.save_patches()
    s.db.close()
    s2 = Session(path, project, "x86_64", BASE)
    assert s2.functions[BASE].name == "sum_to"
    assert bytes(s2.binary.data[:2]) == b"\x31\xc9"
    compile(exporter.ida_script(s2), "ida", "exec")
    compile(exporter.ghidra_script(s2), "ghidra", "exec")
    assert "Pair" in exporter.header(s2)
    assert "rule decompx_sum_to" in exporter.yara_rule(s2, s2.functions[BASE])
    files = exporter.cmake_project(s2, tmp_path / "out")
    assert (tmp_path / "out" / "CMakeLists.txt") in files
    if shutil.which("cmake") and shutil.which("g++"):
        build = tmp_path / "build"
        subprocess.run(["cmake", "-S", str(tmp_path / "out"), "-B", str(build), "-G", "Ninja"
                        if shutil.which("ninja") else "MinGW Makefiles", "-DCMAKE_CXX_COMPILER=g++"],
                       check=True, capture_output=True)
        subprocess.run(["cmake", "--build", str(build)], check=True, capture_output=True)


needs_compiler = pytest.mark.skipif(emulator.find_compiler() is None, reason="no C++ compiler")


@needs_compiler
def test_cpp_parity(tmp_path):
    # Keep n small: the loop runs n times, so use a masked variant of the function.
    code = assemble("and edi, 0xff; " + SUM_ASM, "x86_64", BASE)
    path = tmp_path / "p.bin"
    path.write_bytes(code)
    b = loader.load_raw(path, bytearray(code), "x86_64", BASE)
    b.fmt = "ELF"  # SysV argument registers
    good = SUM_CPP.replace("static_cast<int32_t>(n)", "static_cast<int32_t>(n & 0xff)")
    r = emulator.parity_check(b, BASE, good, "sum_to", 1, trials=40, allow_native=True)
    assert r.passed, (r.mismatches[:3], r.errors)
    bad = good.replace("i > 0", "i > 1")
    assert emulator.parity_check(b, BASE, bad, "sum_to", 1, trials=40, allow_native=True).mismatches


def test_parity_safety(sum_bin):
    with pytest.raises(emulator.EmulationError):
        emulator.parity_check(sum_bin, BASE, SUM_CPP, "sum_to", 1)
    for evil in ('#include <cstdlib>', 'int f(){ return system("x"); }', '#define S sys##tem',
                 '/**/#include <cstdlib>', 'extern "C" void WinApiThing();'):
        assert emulator.screen_source(evil)
    assert not emulator.screen_source(SUM_CPP)


@needs_compiler
def test_real_executable(tmp_path):
    """Load a freshly compiled native binary (PE on Windows, ELF on Linux)."""
    src = tmp_path / "t.c"
    src.write_text('#include <stdio.h>\n__attribute__((noinline)) int triple(int x){return x*3+1;}\n'
                   'int main(int c,char**v){printf("marker-string %d\\n",triple(c));return 0;}\n')
    exe = tmp_path / "t.exe"
    subprocess.run([shutil.which("gcc"), "-O1", str(src), "-o", str(exe)], check=True)
    s = Session(exe)
    assert s.binary.fmt in ("PE", "ELF") and s.binary.imports
    assert any("marker-string" in x.value for x in analyzer.extract_strings(s.binary))
    assert emulator.Emulator(s.binary).call(s.resolve("triple"), [13]) & 0xFFFFFFFF == 40


def test_assistant_pipeline():
    class Fake:
        replies = iter([])

        def stream(self, messages, **options):
            self.options = options
            yield next(self.replies)

    fake = Fake()
    # The "```\n\n" stop sequence removes the closing fence.
    Fake.replies = iter(["<think>x</think>```cpp\nint f(){return 2;}\n"])
    assert ai_engine.decompile(fake, "ctx") == "int f(){return 2;}"
    Fake.replies = iter(["I cannot help with that."])
    with pytest.raises(ai_engine.AIError):
        ai_engine.decompile(fake, "ctx")
    Fake.replies = iter(["intro\n" + "".join(f"- point {n}\n" for n in range(9))])
    assert len(ai_engine.verify(fake, "ctx", "code").splitlines()) == 5
    assert fake.options == {"num_predict": 256}


def test_decompiler_model_keeps_real_names_and_hides_made_up_ones():
    context = ai_engine.Context("listing")
    context.name = "sub_1400"
    context.asm = "<sub_1400>:\nendbr64\nlea    0x3e8(%rdi),%eax\nret"

    class Fake:
        def complete(self, prompt):
            self.prompt = prompt
            yield "u32 func0(int a)\n{\n    return a + 0x3e8;\n}"

    fake = Fake()
    code = ai_engine.decompile(fake, context)
    assert "<func0>:" in fake.prompt and "sub_1400" not in fake.prompt
    assert code == "typedef uint32_t u32;\nu32 sub_1400(int a)\n{\n    return a + 1000;\n}"


def test_real_names_reach_the_decompiler_model():
    context = ai_engine.Context("listing")
    context.name, context.asm = "bonus", "<bonus>:\nret"

    class Fake:
        def complete(self, prompt):
            assert "<bonus>:" in prompt
            yield "int bonus(void) { return 1; }"

    assert ai_engine.decompile(Fake(), context) == "int bonus(void) { return 1; }"


def test_windows_listing_uses_system_v_registers_and_shows_strings(tmp_path):
    assert asm_text.to_system_v("%ecx,%edx") == "%edi,%esi"
    assert asm_text.to_system_v("%rsi,%r8") == "%r9,%rdx"
    code = assemble("lea rcx, [rip + 0x9]; mov eax, edx; ret", "x86_64", BASE).ljust(0x10, b"\xcc")
    b = raw(tmp_path, code + b"secret\0\0")
    b.fmt = "PE"
    b.sections = [loader.Section(".text", BASE, 0x10, 0, 0x10, "r-x"),
                  loader.Section(".rdata", BASE + 0x10, 8, 0x10, 8, "r--")]
    text = asm_text.listing(b, cfg.build_function(b, BASE, "f"))
    assert '(%rip),%rdi  # "secret"' in text and "mov    %esi,%eax" in text


def test_downloads_are_checksummed(tmp_path, monkeypatch):
    source = tmp_path / "blob"
    source.write_bytes(b"model bytes")
    good = hashlib.sha256(b"model bytes").hexdigest()
    monkeypatch.setenv("DECOMPX_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(local_ai, "engine_path", lambda: source)
    for digest, ok in (("0" * 64, False), (good, True)):
        item = local_ai.Download("m.gguf", source.as_uri(), digest, 11)
        monkeypatch.setitem(local_ai.MODELS, "decompiler", item)
        if ok:
            local_ai.install()
            assert local_ai.model_path().read_bytes() == b"model bytes" and local_ai.missing() == []
        else:
            with pytest.raises(local_ai.AIError):
                local_ai.install()
            assert local_ai.model_path() is None and not list((tmp_path / "home").rglob("*.part"))


@pytest.mark.parametrize("unit", [
    "The function returns the value in eax. ",   # repeated sentence
    "mov eax then add ebx then ",                # repeated chunk, no punctuation or newlines
    "    total += values[index];\n",             # repeated line
])
def test_repetition_circuit_breaker(unit):
    produced, closed = [], []

    def endless():
        try:
            for n in range(10000):
                produced.append(n)
                yield unit[n % len(unit)]
        finally:
            closed.append(True)

    with pytest.raises(ai_engine.RepetitionError):
        list(ai_engine.guard_stream(endless()))
    assert closed and len(produced) < 6 * max(len(unit), 40)


def test_repetition_breaker_allows_normal_code():
    code = SUM_CPP + "int g(int a) {\n    if (a) {\n        return 0;\n    }\n    return 0;\n}\n" + "// " + "-" * 200
    assert "".join(ai_engine.guard_stream(iter(code))) == code


def test_complete_code_survives_a_later_loop():
    class Looping:
        def stream(self, messages, **options):
            yield from ai_engine.guard_stream(iter(
                ["```cpp\nint f(){return 3;}\n```\n"] + ["This is the final answer to it. "] * 10))

    assert ai_engine.decompile(Looping(), "ctx") == "int f(){return 3;}"


def test_context_follows_pointer_slots_to_cxx_names(tmp_path):
    # mov rax, [slot] ; ret   -- the slot holds the address of std::cout
    code = assemble("mov rax, qword ptr [rip + 0x9]; ret", "x86_64", BASE).ljust(0x10, b"\xcc")
    code += (BASE + 0x18).to_bytes(8, "little") + bytes(8)
    b = raw(tmp_path, code)
    b.sections = [loader.Section(".text", BASE, 0x10, 0, 0x10, "r-x"),
                  loader.Section(".rdata", BASE + 0x10, 0x10, 0x10, 0x10, "r--")]
    b.data_symbols = [loader.Symbol("_ZSt4cout", BASE + 0x18),
                      loader.Symbol(".refptr._ZSt4cout", BASE + 0x10)]
    context = ai_engine.function_context(b, cfg.build_function(b, BASE))
    assert "lea rax, [std::cout]" in context


def test_argument_registers_and_inline_strings(tmp_path):
    b = raw(tmp_path, assemble("lea eax, [rcx + 1000]; ret", "x86_64", BASE))
    b.fmt = "PE"
    assert ai_engine.argument_registers(b, BASE) == ["rcx"]
    context = 'Strings:\n  str_Too_young = "Too young"'
    code = 'puts(str_Too_young); // str_Too_young\nputs("str_Too_young");'
    assert ai_engine.inline_strings(code, context) == 'puts("Too young"); // str_Too_young\nputs("str_Too_young");'


def test_decimal_numbers_and_label_declarations():
    code = 'x > 0x11; y & 0xff; h = 0x811c9dc5u; z += 0x3E8u; puts("0x11"); // 0x11'
    assert ai_engine.decimal_numbers(code) == 'x > 17; y & 0xff; h = 0x811c9dc5u; z += 1000u; puts("0x11"); // 0x11'
    context = 'Strings:\n  str_secret = "secret"'
    code = "extern const char* str_secret;\nbool f(const char* p) { return strcmp(p, str_secret) == 0; }"
    assert ai_engine.inline_strings(code, context) == 'bool f(const char* p) { return strcmp(p, "secret") == 0; }'


def test_extern_c_allowed_only_on_definitions():
    ok = emulator._plain_linkage('extern "C" uint32_t f(uint32_t a) { return a; }')
    assert not emulator.screen_source(ok)
    for bad in ('extern "C" void Beep(int, int);', 'extern "C" { void Beep(); }'):
        assert emulator.screen_source(emulator._plain_linkage(bad))


def test_find_user_main_by_symbol_and_raw(sum_bin):
    assert analyzer.find_user_main(sum_bin) is None
    sum_bin.symbols.append(loader.Symbol("main", BASE + 2))
    assert analyzer.find_user_main(sum_bin) == (BASE + 2, "symbol main")


def test_find_user_main_libc_start_main(tmp_path):
    # _start: lea rdi, [rip+main]; call __libc_start_main; hlt ... main: ret
    code = assemble(f"lea rdi, [rip + 0x9]; call {BASE + 0x20:#x}; hlt", "x86_64", BASE)
    code = code.ljust(0x10, b"\xcc") + b"\xc3"
    code = code.ljust(0x20, b"\xcc") + b"\xc3"
    b = raw(tmp_path, code)
    b.fmt = "ELF"
    assert analyzer.find_user_main(b) == (BASE + 0x10, "argument to __libc_start_main")


needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="no gcc")


@needs_gcc
def test_find_user_main_in_stripped_executable(tmp_path):
    src = tmp_path / "h.c"
    src.write_text('#include <stdio.h>\nint main(void){puts("hello from user code");printf("%d\\n",7);return 0;}\n')
    plain, stripped = tmp_path / "plain.exe", tmp_path / "stripped.exe"
    subprocess.run([shutil.which("gcc"), "-O1", str(src), "-o", str(plain)], check=True)
    subprocess.run([shutil.which("gcc"), "-O1", "-s", str(src), "-o", str(stripped)], check=True)
    known = Session(plain)
    s = Session(stripped)
    assert not any(x.name == "main" for x in s.binary.symbols)
    address, how = s.user_main()
    assert address == known.resolve("main") and address != s.binary.entry, how
    context = ai_engine.function_context(s.binary, s.function(address), s.names())
    assert "rip" not in context and "hello from user code" in context


def _xbe(tmp_path):
    base, code = 0x10000, b"\x55\x89\xe5\x5d\xc3"
    data = bytearray(0x2000)
    data[:4] = b"XBEH"
    for offset, value in ((0x104, base), (0x11C, 1), (0x120, base + 0x200),
                          (0x128, 0x11000 ^ 0xA8FC57AB), (0x158, 0x11100 ^ 0x5B6D40B6)):
        struct.pack_into("<I", data, offset, value)
    struct.pack_into("<6I", data, 0x200, 4, 0x11000, 0x200, 0x1000, 0x200, base + 0x300)
    data[0x300:0x306] = b".text\0"
    data[0x1000:0x1000 + len(code)] = code
    struct.pack_into("<II", data, 0x1100, 0x80000007, 0)
    path = tmp_path / "default.xbe"
    path.write_bytes(data)
    return path


def test_original_xbox_executable(tmp_path):
    session = Session(_xbe(tmp_path))
    b = session.binary
    assert (b.fmt, b.arch, b.entry) == ("XBE", "x86", 0x11000)
    assert [x.name for x in b.imports] == ["ord_7"]
    assert [i.mnemonic for i in session.function("entry").instructions] == ["push", "mov", "pop", "ret"]


def _xex(tmp_path, encryption=0, compression=1):
    base = 0x82000000
    image = bytearray(0x400)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", image, 0x84, 0x1F2, 1)
    struct.pack_into("<H", image, 0x94, 0xE0)
    header = 0x80 + 24 + 0xE0
    image[header:header + 8] = b".text\0\0\0"
    struct.pack_into("<II", image, header + 8, 0x100, 0x1000)
    struct.pack_into("<I", image, header + 36, 0x60000020)
    code = bytes.fromhex("38600007" "4e800020")  # li r3, 7 ; blr
    data = bytearray(0x1000)
    data[:4] = b"XEX2"
    struct.pack_into(">I", data, 8, 0x1000)
    struct.pack_into(">I", data, 20, 3)
    struct.pack_into(">6I", data, 24, 0x3FF, 0x100, 0x10100, base + 0x1000, 0x10201, base)
    # Basic compression: headers, a gap of zeros up to 0x1000, then the code.
    struct.pack_into(">IHH4I", data, 0x100, 24, encryption, compression, 0x400, 0xC00, 0x100, 0)
    path = tmp_path / "default.xex"
    path.write_bytes(data + image + code.ljust(0x100, b"\0"))
    return path


def test_xbox_360_executable(tmp_path):
    session = Session(_xex(tmp_path))
    b = session.binary
    assert (b.fmt, b.arch, b.endian, b.entry, b.bits) == ("XEX", "ppc64", "big", 0x82001000, 32)
    assert [i.mnemonic for i in session.function("entry").instructions] == ["li", "blr"]
    assert b.va_to_offset(0x82001000) == 0x1400


@pytest.mark.parametrize("encryption,compression,word", [(1, 1, "encrypted"), (0, 2, "LZX")])
def test_protected_or_packed_xex_is_refused(tmp_path, encryption, compression, word):
    with pytest.raises(ValueError, match=word):
        loader.load(_xex(tmp_path, encryption, compression))


def test_apk_opens_its_best_native_library_and_unpacks_safely(tmp_path):
    xbe = _xbe(tmp_path).read_bytes()
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("lib/x86/libother.so", b"not it")
        z.writestr("lib/arm64-v8a/libmain.so", xbe)
        z.writestr("../escape.so", b"x")
        z.writestr("classes.dex", b"dex\n")
    b = loader.load(apk)
    assert b.fmt == "XBE" and "lib/arm64-v8a/libmain.so" in b.note
    written = formats.unpack(apk, tmp_path / "out")
    assert len(written) == 3 and all((tmp_path / "out") in p.parents for p in written)


@pytest.mark.parametrize("arch,endian,code,kinds", [
    ("ppc", "big", "4800000948000008" "4e800020" "41820008" "4e800421", ["call", "jump", "ret", "cjump", "call"]),
    ("riscv64", "little", "ef008000" "63040500" "67800000", ["call", "cjump", "ret"]),
])
def test_new_architectures_control_flow(arch, endian, code, kinds):
    insns = dis.disassemble(bytes.fromhex(code), 0x1000, arch, endian)
    assert [i.kind for i in insns] == kinds
    assert insns[0].target == 0x1008


def test_unknown_instructions_do_not_cut_a_function_short(tmp_path):
    code = bytes.fromhex("3325a520" "0525" "8280")  # sh1add (unknown to Capstone 5), addiw, ret
    b = loader.load_raw(tmp_path / "x", bytearray(code), "riscv64", 0x1000)
    f = cfg.build_function(b, 0x1000)
    assert [i.size for i in f.instructions] == [4, 2, 2] and f.instructions[-1].kind == "ret"
