"""Rich-formatted DecompX command line."""
from __future__ import annotations

import functools
import re
import sys
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.syntax import Syntax
from rich.table import Table
from rich.tree import Tree

from decompx_core import ai_engine, analyzer, diff_engine, disasm as dis, emulator, exporter, formats, local_ai, textedit
from decompx_core.patcher import PatchError
from decompx_core.session import Session

app = typer.Typer(help="DecompX: offline reverse engineering and local-AI decompilation.", no_args_is_help=True,
                  pretty_exceptions_enable=False)

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(errors="replace")
console = Console()
err = Console(stderr=True)

FILE = typer.Argument(..., exists=True, dir_okay=False, help="Binary to analyse")
PROJECT = typer.Option(None, "--project", "-p", help="Project file (.dcx) for renames, patches, lifted code")
ARCH = typer.Option(None, "--arch", help=f"Architecture for raw files: {', '.join(dis.ARCHES)}")
BASE = typer.Option("0", "--base", help="Load address for raw files")
FN = typer.Option(None, "--fn", help="Function name, address, 'main' or 'entry' (default: user main)")
TARGET = typer.Argument(None, help="Same as --fn")

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def safe(text) -> str:
    """Neutralise terminal escape codes and Rich markup from untrusted binary content."""
    return escape(_CONTROL.sub("?", str(text)))


def command(*args, **kwargs):
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **k):
            try:
                return fn(*a, **k)
            except typer.Exit:  # a RuntimeError subclass: must not be reported as a failure
                raise
            except (ValueError, OSError, RuntimeError) as exc:
                err.print(f"[red]error:[/] {safe(exc)}")
                raise typer.Exit(1)
        return app.command(*args, **kwargs)(wrapper)
    return deco


def open_session(file: Path, project=None, arch=None, base="0") -> Session:
    return Session(file, project, arch, int(base, 0))


def pick(s: Session, target: Optional[str], fn: Optional[str]) -> str:
    """The requested function, else the user's main, else the entry point."""
    if target and fn and target != fn:
        raise ValueError("give the function once, either positionally or with --fn")
    if fn or target:
        return fn or target
    found = s.user_main()
    if not found:
        err.print("[yellow]no user main found; using the raw entry point[/]")
        return "entry"
    err.print(f"[dim]user main at 0x{found[0]:x} ({safe(found[1])}); use --fn entry for the entry point[/]")
    return hex(found[0])


def table(title: str, *cols: str) -> Table:
    t = Table(title=title, title_justify="left", header_style="bold cyan")
    for c in cols:
        t.add_column(c, overflow="fold")
    return t


@command()
def info(file: Path = FILE, project: Optional[Path] = PROJECT, arch: Optional[str] = ARCH, base: str = BASE,
         imports: bool = typer.Option(False, "--imports", help="List imports and exports"),
         functions: bool = typer.Option(False, "--functions", help="List discovered functions")):
    """Headers, sections, entropy, packer and crypto indicators."""
    s = open_session(file, project, arch, base)
    b = s.binary
    console.print(f"[bold cyan]{safe(file.name)}[/]  {b.fmt}  {b.arch}  {b.endian}-endian  "
                  f"base=0x{b.base:x}  entry=0x{b.entry:x}  size={len(b.data):,}")
    console.print(f"sha256 {s.sha256}")
    if b.note:
        console.print(f"[yellow]{safe(b.note)}[/]")
    t = table("Sections", "name", "address", "vsize", "offset", "rawsize", "perms", "entropy")
    for sec, (_, ent, _) in zip(b.sections, analyzer.section_entropy(b)):
        t.add_row(safe(sec.name), f"0x{sec.vaddr:x}", f"0x{sec.vsize:x}", f"0x{sec.offset:x}",
                  f"0x{sec.size:x}", sec.perms, f"{ent:.2f}")
    console.print(t)
    console.print(f"imports: {len(b.imports)}  exports: {len(b.exports)}  functions: {len(s.functions)}")
    for hit in analyzer.detect_packers(b):
        console.print(f"[yellow]packer:[/] {safe(hit)}")
    for name, off in analyzer.detect_crypto(b):
        console.print(f"[magenta]crypto:[/] {name} at file offset 0x{off:x}")
    if imports:
        t = table("Imports / Exports", "kind", "library", "name", "address")
        for kind, syms in (("import", b.imports), ("export", b.exports)):
            for x in syms:
                t.add_row(kind, safe(x.library), safe(x.name), f"0x{x.address:x}")
        console.print(t)
    if functions:
        t = table("Functions", "address", "name", "blocks", "bytes")
        for a, f in s.functions.items():
            t.add_row(f"0x{a:x}", safe(f.name), str(len(f.blocks)), str(f.size))
        console.print(t)


@command()
def unpack(package: Path = FILE, output: Path = typer.Option(..., "--output", "-o", help="Folder to write into")):
    """Extract the native libraries and programs from an APK or other zip package."""
    written = formats.unpack(package, output)
    for path in written:
        console.print(safe(path))
    console.print(f"{len(written)} files")


@command()
def disasm(file: Path = FILE, target: Optional[str] = TARGET, fn: Optional[str] = FN,
           count: int = typer.Option(0, "--count", "-n", help="Linear sweep of N instructions instead"),
           project: Optional[Path] = PROJECT, arch: Optional[str] = ARCH, base: str = BASE):
    """Disassemble a function (or linearly with --count)."""
    s = open_session(file, project, arch, base)
    target = pick(s, target, fn)
    if count:
        insns, blocks = dis.disassemble_range(s.binary, s.resolve(target), count), {}
    else:
        f = s.function(target)
        insns, blocks = f.instructions, f.blocks
        console.print(f"[bold cyan]{safe(f.name)}[/] @ 0x{f.address:x}")
    names, comments = s.names(), s.db.comments()
    imports = {x.address: x.name for x in s.binary.imports}
    for i in insns:
        if i.address in blocks:
            console.print(f"[dim]loc_{i.address:x}:[/]")
        notes = [names[i.target]] if i.target in names else []
        notes += [imports[r] for r in i.refs if r in imports]
        if i.address in comments:
            notes.append(comments[i.address])
        console.print(f"  [dim]{i.address:08x}[/]  {i.bytes.hex():<20} [cyan]{i.mnemonic:<8}[/] {safe(i.op_str)}"
                      + (f"  [green]; {safe(', '.join(notes))}[/]" if notes else ""), soft_wrap=True)


@command()
def strings(file: Path = FILE, min_len: int = typer.Option(4, "--min", "-m", min=2),
            grep: Optional[str] = typer.Option(None, "--grep", "-g", help="Case-insensitive filter"),
            limit: int = typer.Option(2000, "--limit")):
    """Extract ASCII and UTF-16 strings."""
    s = open_session(file)
    found = analyzer.extract_strings(s.binary, min_len)
    if grep:
        found = [x for x in found if grep.lower() in x.value.lower()]
    for x in found[:limit]:
        where = f"0x{x.address:x}" if x.address is not None else f"+0x{x.offset:x}"
        console.print(f"[dim]{where:>14}[/] [cyan]{x.encoding:<8}[/] {safe(x.value)}", soft_wrap=True)
    console.print(f"[dim]{min(len(found), limit)} of {len(found)} strings[/]")


@command()
def cfg(file: Path = FILE, target: Optional[str] = TARGET, fn: Optional[str] = FN,
        dot: Optional[Path] = typer.Option(None, "--dot", help="Write Graphviz DOT"),
        project: Optional[Path] = PROJECT, arch: Optional[str] = ARCH, base: str = BASE):
    """Basic blocks, edges, loops, dominators and callers."""
    from decompx_core.cfg import build_xrefs
    s = open_session(file, project, arch, base)
    f = s.function(pick(s, target, fn))
    idom = f.immediate_dominators()
    tree = Tree(f"[bold cyan]{safe(f.name)}[/]  {len(f.blocks)} blocks")
    for a in sorted(f.blocks):
        b = f.blocks[a]
        node = tree.add(f"0x{a:x}  {len(b.insns)} insns" + (f"  idom=0x{idom[a]:x}" if idom.get(a) else ""))
        for t, kind in b.succs:
            node.add(f"{kind} -> 0x{t:x}")
    console.print(tree)
    for tail, head in f.back_edges():
        console.print(f"loop: 0x{tail:x} -> 0x{head:x}")
    for src, kind in build_xrefs(s.functions).get(f.address, []):
        console.print(f"xref: {kind} from 0x{src:x}")
    if dot:
        lines = ["digraph cfg {", '  node [shape=box fontname="monospace"];']
        for a, b in f.blocks.items():
            label = "".join(f"{i.address:x}: {i.text}\\l".replace('"', "'") for i in b.insns)
            lines.append(f'  b{a:x} [label="{label}"];')
            lines += [f'  b{a:x} -> b{t:x} [label="{k}"];' for t, k in b.succs]
        dot.write_text("\n".join(lines + ["}"]), encoding="utf-8")
        console.print(f"wrote {safe(dot)}")


def install_ai(kind: str, yes: bool):
    """Download what `kind` still needs, after asking."""
    needed = local_ai.missing(kind)
    if not needed:
        return
    err.print(f"The local AI needs a one-time download: {safe(local_ai.describe(needed))}")
    if not yes and not (sys.stdin.isatty() and typer.confirm("Download now?", default=True)):
        raise ValueError(f"not installed; run `decompx setup-ai{' --assistant' if kind == 'assistant' else ''}`")
    shown = {}

    def progress(name, done, total):
        percent = done * 100 // max(total, 1)
        if percent // 10 != shown.get(name):
            shown[name] = percent // 10
            err.print(f"[dim]  {safe(name)} {percent}%[/]")

    local_ai.install(kind, progress)
    err.print("[green]installed[/]")


@command("setup-ai")
def setup_ai(assistant: bool = typer.Option(False, "--assistant",
                                            help="Also install the model for questions, reviews and names"),
             yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask before downloading")):
    """Install the built-in local AI (one download, then it works offline)."""
    install_ai("decompiler", yes)
    if assistant:
        install_ai("assistant", yes)
    models()


@command()
def models():
    """Show which parts of the built-in AI are installed."""
    engine = local_ai.engine_path()
    console.print(f"engine      {safe(engine) if engine else 'not installed'}")
    for kind in local_ai.MODELS:
        path = local_ai.model_path(kind)
        console.print(f"{kind:<11} {safe(path) if path else 'not installed'}")


@command()
def decompile(file: Path = FILE, target: Optional[str] = TARGET, fn: Optional[str] = FN,
              verify: bool = typer.Option(False, "--verify", help="Add a short review of the lifted code"),
              rename: bool = typer.Option(False, "--auto-name", help="Also suggest and store a function name"),
              output: Optional[Path] = typer.Option(None, "--output", "-o"),
              project: Optional[Path] = PROJECT, arch: Optional[str] = ARCH, base: str = BASE):
    """Decompile a function to C with the built-in local AI (defaults to the user's main)."""
    s = open_session(file, project, arch, base)
    f = s.function(pick(s, target, fn))
    client = ai_engine.get_client()
    context = ai_engine.function_context(s.binary, f, s.names())
    if context.asm:
        install_ai("decompiler", False)
    else:
        err.print("[dim]the decompiler model covers x86-64 functions of up to 400 instructions; "
                  "using the assistant model instead[/]")
        install_ai("assistant", False)
    if verify or rename:
        install_ai("assistant", False)
    with err.status("decompiling with the local model..."):
        code = ai_engine.decompile(client, context)
    console.print(Syntax(_CONTROL.sub("?", code), "cpp", theme="ansi_dark"))
    s.db.save_lifted(f.address, code, client.model)
    s.db.save_baseline(f.address, code)
    if verify:
        try:
            console.print("[bold cyan]review[/]")
            console.print(safe(ai_engine.verify(client, context, code)), soft_wrap=True)
        except ai_engine.AIError as exc:
            err.print(f"[yellow]review failed:[/] {safe(exc)}")
    if rename:
        name = ai_engine.suggest_name(client, context)
        if name:
            s.rename(f.address, name)
            console.print(f"renamed to [cyan]{name}[/]")
    if output:
        output.write_text(code + "\n", encoding="utf-8")
    if not project:
        err.print("[dim]tip: pass --project x.dcx to keep this result[/]")


@command()
def diff(old: Path = typer.Argument(..., exists=True), new: Path = typer.Argument(..., exists=True),
         show: Optional[str] = typer.Option(None, "--show", help="Show assembly diff of a function (name/address in OLD)"),
         all_: bool = typer.Option(False, "--all", help="Include identical functions"),
         bytes_: bool = typer.Option(False, "--bytes", help="Also show byte-level differences")):
    """Compare two versions of a binary."""
    a, b = Session(old), Session(new)
    matches = diff_engine.diff_functions(a.functions, b.functions)
    t = table("Function diff", "status", "similarity", "old", "new", "matched by")
    colors = {"identical": "dim", "modified": "yellow", "added": "green", "removed": "red"}
    for m in matches:
        if m.status == "identical" and not all_:
            continue
        t.add_row(f"[{colors[m.status]}]{m.status}[/]", f"{m.similarity:.0%}" if m.old and m.new else "-",
                  f"{safe(m.old.name)} @0x{m.old.address:x}" if m.old else "-",
                  f"{safe(m.new.name)} @0x{m.new.address:x}" if m.new else "-", m.method)
    console.print(t)
    counts = {k: sum(m.status == k for m in matches) for k in colors}
    console.print("  ".join(f"{k}: {v}" for k, v in counts.items()))
    if show:
        addr = a.resolve(show)
        m = next((m for m in matches if m.old and m.old.address == addr), None)
        if not m or not m.new:
            raise ValueError("that function has no counterpart in the new binary")
        rows = diff_engine.side_by_side(diff_engine.normalize(m.old), diff_engine.normalize(m.new))
        t = table(f"{safe(m.old.name)}", "", "old", "new")
        mark = {"equal": " ", "replace": "[yellow]~[/]", "delete": "[red]-[/]", "insert": "[green]+[/]"}
        for tag, left, right in rows:
            t.add_row(mark[tag], safe(left), safe(right))
        console.print(t)
    if bytes_:
        for off, x, y in diff_engine.diff_bytes(a.binary.data, b.binary.data)[:200]:
            console.print(f"0x{off:08x}  [red]{x[:16].hex(' ')}[/] -> [green]{y[:16].hex(' ')}[/]  ({max(len(x), len(y))} bytes)")


@command()
def patch(file: Path = FILE,
          address: str = typer.Argument(..., help="Virtual address or function name"),
          output: Path = typer.Option(..., "--output", "-o", help="Patched copy to write"),
          hex_: Optional[str] = typer.Option(None, "--hex", help="Bytes, e.g. '90 90'"),
          asm: Optional[str] = typer.Option(None, "--asm", help="Assembly, e.g. 'mov eax, 1; ret'"),
          nop: Optional[int] = typer.Option(None, "--nop", help="NOP this many bytes"),
          overflow: bool = typer.Option(False, "--allow-overflow", help="Let --asm overwrite following instructions"),
          force: bool = typer.Option(False, "--force", help="Allow replacing an existing output file"),
          project: Optional[Path] = PROJECT, arch: Optional[str] = ARCH, base: str = BASE):
    """Write a patched copy; the original is never modified."""
    if sum(x is not None for x in (hex_, asm, nop)) != 1:
        raise PatchError("give exactly one of --hex, --asm or --nop")
    if output.exists() and not force:
        raise PatchError(f"{output} exists; pass --force to replace it")
    s = open_session(file, project, arch, base)
    va = s.resolve(address)
    if hex_ is not None:
        p = s.patcher.patch(va, bytes.fromhex(hex_), "hex")
    elif asm is not None:
        p = s.patcher.asm(va, asm, allow_overflow=overflow)
    else:
        p = s.patcher.nop(va, nop)
    s.patcher.save(output)
    s.save_patches()
    console.print(f"offset 0x{p.offset:x}: [red]{p.old.hex(' ')}[/] -> [green]{p.new.hex(' ')}[/]")
    console.print(f"wrote {safe(output)}")


@command()
def emu(file: Path = FILE, target: str = typer.Argument(...),
        args: Optional[List[str]] = typer.Argument(None, help="Integer arguments"),
        trace: bool = typer.Option(False, "--trace", help="Print each executed instruction"),
        parity: Optional[Path] = typer.Option(None, "--parity", help="C++ file to compare against the machine code"),
        func_name: Optional[str] = typer.Option(None, "--name", help="Function in the C++ file"),
        n_args: int = typer.Option(1, "--nargs"), ret_bits: int = typer.Option(32, "--ret-bits"),
        trials: int = typer.Option(200, "--trials"),
        allow_native: bool = typer.Option(False, "--allow-native", help="I reviewed the C++; compile and run it"),
        project: Optional[Path] = PROJECT, arch: Optional[str] = ARCH, base: str = BASE):
    """Emulate a function, or fuzz it against lifted C++ (--parity)."""
    s = open_session(file, project, arch, base)
    address = s.resolve(target)
    if parity:
        r = emulator.parity_check(s.binary, address, parity.read_text(encoding="utf-8"), func_name or target,
                                  n_args, ret_bits, trials=trials, allow_native=allow_native)
        for a, e, n in r.mismatches[:10]:
            console.print(f"[red]mismatch[/] args={a} machine={e:#x} c++={n:#x}")
        for e in r.errors:
            console.print(f"[red]{safe(e)}[/]")
        console.print(f"{r.trials} trials, {len(r.mismatches)} mismatches: "
                      + ("[green]PARITY OK[/]" if r.passed else "[red]FAILED[/]"))
        raise typer.Exit(0 if r.passed else 2)
    machine = emulator.Emulator(s.binary)
    machine.setup_call(address, [int(a, 0) for a in args or []])
    if trace:
        for _ in range(2000):
            if machine.finished:
                break
            pc = machine.pc
            console.print(f"[dim]{pc:08x}[/] {safe(machine.step())}")
        result = machine.reg(machine.info.ret) if machine.finished else machine.run()
    else:
        result = machine.run()
    console.print(f"return: [cyan]{result:#x}[/] ({result})")


@command()
def export(file: Path = FILE,
           kind: str = typer.Argument(..., help="cmake | header | yara | ida | ghidra | symbols"),
           output: Path = typer.Option(..., "--output", "-o"),
           function: Optional[str] = typer.Option(None, "--function", help="Function for yara"),
           project: Optional[Path] = PROJECT, arch: Optional[str] = ARCH, base: str = BASE):
    """Export project artefacts."""
    s = open_session(file, project, arch, base)
    if kind == "cmake":
        for p in exporter.cmake_project(s, output):
            console.print(safe(p))
        return
    if kind == "yara":
        if not function:
            raise ValueError("--function is required for yara")
        text = exporter.yara_rule(s, s.function(function))
    elif kind in exporter.TEXT_EXPORTS:
        text = exporter.TEXT_EXPORTS[kind](s)
    else:
        raise ValueError(f"unknown export kind {kind!r}")
    output.write_text(text, encoding="utf-8")
    console.print(f"wrote {safe(output)}")


@command()
def rename(file: Path = FILE, target: str = typer.Argument(...), name: str = typer.Argument(...),
           project: Path = typer.Option(..., "--project", "-p")):
    """Rename a function in a project."""
    s = Session(file, project)
    s.rename(s.resolve(target), name)
    console.print("renamed")


OUTPUT = typer.Option(..., "--output", "-o", help="Patched copy to write")
FORCE = typer.Option(False, "--force", help="Allow replacing an existing output file")


def finish(s: Session, output: Path, force: bool, report):
    if output.exists() and not force:
        raise PatchError(f"{output} exists; pass --force to replace it")
    s.patcher.save(output)
    s.save_patches()
    for line in report:
        console.print(safe(line), soft_wrap=True)
    console.print(f"wrote {safe(output)}", soft_wrap=True)


@command()
def text(file: Path = FILE, target: Optional[str] = TARGET, fn: Optional[str] = FN,
         project: Optional[Path] = PROJECT):
    """List the editable strings and numbers used by a function (default: user main)."""
    s = open_session(file, project)
    f = s.function(pick(s, target, fn))
    t = table(f"Strings in {safe(f.name)}", "address", "max bytes in place", "text")
    for item in textedit.function_strings(s, f):
        width = 2 if item.encoding == "utf-16-le" else 1
        t.add_row(f"0x{item.address:x}", str(item.size - width), safe(repr(item.text)))
    console.print(t)
    t = table(f"Numbers in {safe(f.name)}", "instruction", "value", "assembly")
    for c in textedit.function_constants(s, f):
        t.add_row(f"0x{c.address:x}", str(c.value), safe(c.text))
    console.print(t)


@command(name="set-text")
def set_text(file: Path = FILE,
             target: str = typer.Argument(..., help="String address (0x...) or its exact current text"),
             new: str = typer.Argument(..., help=r"New text; \n and \t are understood"),
             output: Path = OUTPUT, force: bool = FORCE,
             keep_lengths: bool = typer.Option(False, "--keep-lengths", help="Do not update length arguments"),
             project: Optional[Path] = PROJECT):
    """Change a string to longer or shorter text and write a patched copy."""
    s = open_session(file, project)
    if re.fullmatch(r"0x[0-9a-fA-F]+", target):
        address = int(target, 16)
    else:
        found = textedit.find_string(s.binary, textedit.unescape(target))
        if len(found) != 1:
            where = ", ".join(f"0x{x.address:x}" for x in found)
            raise PatchError(f"{len(found)} strings match" + (f" ({where}); give an address" if found else ""))
        address = found[0].address
    finish(s, output, force, textedit.set_string(s, address, textedit.unescape(new), not keep_lengths))


@command(name="set-const")
def set_const(file: Path = FILE, old: str = typer.Argument(...), new: str = typer.Argument(...),
              output: Path = OUTPUT, fn: Optional[str] = FN, force: bool = FORCE,
              at: Optional[str] = typer.Option(None, "--at", help="Instruction address if the value repeats"),
              project: Optional[Path] = PROJECT):
    """Change a number used by a function and write a patched copy."""
    s = open_session(file, project)
    f = s.function(pick(s, None, fn))
    finish(s, output, force, textedit.set_constant(s, f, int(old, 0), int(new, 0), int(at, 0) if at else None))


@command(name="apply-edits")
def apply_edits(file: Path = FILE,
                edited: Path = typer.Argument(..., exists=True, help="Your edited copy of the decompiled code"),
                output: Path = OUTPUT, fn: Optional[str] = FN, force: bool = FORCE,
                before: Optional[Path] = typer.Option(None, "--before", help="The unedited decompiled code"),
                project: Optional[Path] = PROJECT):
    """Apply string and number changes made in decompiled code. Logic changes cannot be applied."""
    s = open_session(file, project)
    f = s.function(pick(s, None, fn))
    original = before.read_text(encoding="utf-8") if before else s.db.baselines().get(f.address)
    if not original:
        raise ValueError("no unedited code to compare with: pass --before, or --project from `decompile`")
    code = edited.read_text(encoding="utf-8")
    applied, problems = textedit.apply_code_edits(s, f, original, code)
    for line in problems:
        err.print(f"[yellow]not applied:[/] {safe(line)}", soft_wrap=True)
    if not applied:
        raise PatchError("nothing was applied")
    s.db.save_lifted(f.address, code, "user")
    finish(s, output, force, applied)
    if problems:
        raise typer.Exit(2)


if __name__ == "__main__":
    app()
