"""A loaded binary plus its analysis and project database: the object both front ends drive."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from . import analyzer, cfg, loader
from .patcher import Patcher
from .project_db import ProjectDB


class Session:
    def __init__(self, path: str | Path, project: str | Path | None = None,
                 arch: str | None = None, base: int = 0):
        self.binary = loader.load(path, arch, base)
        self.sha256 = hashlib.sha256(self.binary.data).hexdigest()
        self.db = ProjectDB(project or ":memory:")
        stored = self.db.meta().get("sha256")
        if stored and stored != self.sha256:
            self.db.close()
            raise ValueError("this project file belongs to a different binary (SHA-256 mismatch)")
        self.db.set_meta("sha256", self.sha256)
        self.db.set_meta("filename", Path(path).name)
        self.patcher = Patcher(self.binary)
        for offset, old, new, note, group in self.db.patches():
            patch = self.patcher.patch_offset(offset, new, note, grow=len(new) > len(old))
            patch.group = group
        self._functions = None
        self._revision = 0

    def save_patches(self):
        self.db.save_patches(self.patcher.undo_stack)

    @property
    def functions(self) -> dict[int, cfg.Function]:
        if self._functions is None or self._revision != self.patcher.revision:
            self.analyze()
        return self._functions

    def analyze(self, progress=None):
        self._revision = self.patcher.revision
        funcs = cfg.discover_functions(self.binary, progress=progress)
        for addr, name in analyzer.match_signatures(self.binary, funcs).items():
            if funcs[addr].name.startswith("sub_"):
                funcs[addr].name = name
        for addr, name in self.db.renames().items():
            if addr in funcs:
                funcs[addr].name = name
        self._functions = funcs
        return funcs

    def invalidate(self):
        """Call after patching so disassembly is rebuilt."""
        self._functions = None

    def names(self) -> dict[int, str]:
        return {a: f.name for a, f in self.functions.items()}

    def rename(self, address: int, name: str):
        if not re.fullmatch(r"[A-Za-z_~][\w:~.@$?]{0,255}", name):
            raise ValueError(f"invalid symbol name {name!r}")
        self.db.rename(address, name)
        if address in self.functions:
            self.functions[address].name = name

    def resolve(self, spec: str) -> int:
        """Address from a function name, 'entry', 'main', or a hex/decimal literal."""
        if spec == "entry":
            return self.binary.entry
        for a, f in self.functions.items():
            if f.name == spec:
                return a
        for s in self.binary.exports + self.binary.symbols:
            if s.name == spec:
                return s.address
        if spec == "main" and (found := self.user_main()):
            return found[0]
        try:
            return int(spec, 0)
        except ValueError:
            raise ValueError(f"unknown function or address: {spec}") from None

    def user_main(self) -> tuple[int, str] | None:
        return analyzer.find_user_main(self.binary, self.functions)

    def function(self, spec: str | int) -> cfg.Function:
        address = self.resolve(spec) if isinstance(spec, str) else spec
        if address in self.functions:
            return self.functions[address]
        f = cfg.build_function(self.binary, address, self.db.renames().get(address, ""))
        if not f.blocks:
            raise ValueError(f"no code at 0x{address:x}")
        return f

    def function_containing(self, address: int):
        for f in self.functions.values():
            if any(b.start <= address < b.end for b in f.blocks.values()):
                return f
        return None
