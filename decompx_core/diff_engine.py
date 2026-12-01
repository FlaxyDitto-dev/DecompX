"""Function-level and byte-level diffing between two versions of a binary."""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass

from .cfg import Function

_ADDR = re.compile(r"0x[0-9a-f]{4,}")


def normalize(func: Function) -> list[str]:
    """Instruction text with relocatable values masked, so moved code still compares equal."""
    out = []
    for i in func.instructions:
        if i.target is not None:
            out.append(f"{i.mnemonic} <loc>")
        elif "rip" in i.op_str:
            out.append(f"{i.mnemonic} " + re.sub(r"rip [+-] (0x)?[0-9a-f]+", "rip + <d>", i.op_str))
        else:
            out.append(f"{i.mnemonic} {_ADDR.sub('<addr>', i.op_str) if i.refs else i.op_str}".strip())
    # Alignment padding is not a semantic change.
    return [t for t in out if not t.startswith(("nop", "int3"))]


@dataclass
class FunctionMatch:
    status: str  # identical | modified | added | removed
    similarity: float
    old: Function | None
    new: Function | None
    method: str = ""


def diff_functions(old: dict[int, Function], new: dict[int, Function], threshold: float = 0.5) -> list[FunctionMatch]:
    o_left, n_left = dict(old), dict(new)
    norm_o = {a: normalize(f) for a, f in old.items()}
    norm_n = {a: normalize(f) for a, f in new.items()}
    results: list[FunctionMatch] = []

    def pair(oa, na, method):
        f, g = o_left.pop(oa), n_left.pop(na)
        a, b = norm_o[oa], norm_n[na]
        ratio = 1.0 if a == b else difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()
        results.append(FunctionMatch("identical" if a == b else "modified", ratio, f, g, method))

    by_name = {f.name: a for a, f in new.items() if not f.name.startswith("sub_")}
    for oa, f in list(o_left.items()):
        na = by_name.get(f.name)
        if na in n_left:
            pair(oa, na, "name")

    hashes: dict[tuple, list[int]] = {}
    for na in n_left:
        hashes.setdefault(tuple(norm_n[na]), []).append(na)
    for oa in list(o_left):
        candidates = [a for a in hashes.get(tuple(norm_o[oa]), []) if a in n_left]
        if candidates:
            pair(oa, min(candidates, key=lambda a: abs(a - oa)), "hash")

    scored = []
    for oa in o_left:
        a = norm_o[oa]
        for na in n_left:
            b = norm_n[na]
            if min(len(a), len(b)) < 0.4 * max(len(a), len(b)):
                continue
            sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
            if sm.quick_ratio() >= threshold:
                r = sm.ratio()
                if r >= threshold:
                    scored.append((r, oa, na))
    for _, oa, na in sorted(scored, reverse=True):
        if oa in o_left and na in n_left:
            pair(oa, na, "fuzzy")

    results += [FunctionMatch("removed", 0.0, f, None) for f in o_left.values()]
    results += [FunctionMatch("added", 0.0, None, f) for f in n_left.values()]
    order = {"modified": 0, "added": 1, "removed": 2, "identical": 3}
    return sorted(results, key=lambda m: (order[m.status], (m.old or m.new).address))


def diff_bytes(a: bytes, b: bytes, merge_gap: int = 4, limit: int = 10000) -> list[tuple[int, bytes, bytes]]:
    """Same-offset differing runs as (offset, old, new). Suited to in-place patches."""
    runs: list[list[int]] = []
    n = min(len(a), len(b))
    chunk = 4096
    for base in range(0, n, chunk):
        end = min(base + chunk, n)
        if a[base:end] == b[base:end]:
            continue
        for i in range(base, end):
            if a[i] != b[i]:
                if runs and i - runs[-1][1] <= merge_gap:
                    runs[-1][1] = i + 1
                elif len(runs) < limit:
                    runs.append([i, i + 1])
    out = [(s, bytes(a[s:e]), bytes(b[s:e])) for s, e in runs]
    if len(a) != len(b):
        out.append((n, bytes(a[n:]), bytes(b[n:])))
    return out


def side_by_side(left: list[str], right: list[str]) -> list[tuple[str, str, str]]:
    """Aligned rows of (tag, left line, right line)."""
    rows = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, left, right, autojunk=False).get_opcodes():
        for k in range(max(i2 - i1, j2 - j1)):
            rows.append((tag, left[i1 + k] if i1 + k < i2 else "", right[j1 + k] if j1 + k < j2 else ""))
    return rows
