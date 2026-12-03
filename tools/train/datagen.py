"""Make (assembly, C source) training pairs: random small functions compiled for Windows and Linux.

    python tools/train/datagen.py --out data.jsonl --files 200 --seed 1 [--compiler gcc] [--target pe]
    (run inside Linux with --target elf for System V builds)

The benchmark functions in tools/bench are not read or copied here.
"""
import argparse
import json
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from decompx_core import asm_text  # noqa: E402
from decompx_core.session import Session  # noqa: E402

CONSTANTS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 15, 16, 17, 18, 20, 21, 24, 25, 31, 32, 50, 60, 63, 64, 65, 70,
             90, 99, 100, 127, 128, 255, 256, 360, 365, 400, 500, 1000, 1024, 1337, 4096, 10000, 31337, 65535, 65536,
             100000, 16777619, 1000003, 0x5A5A, 0xFF00, 0x1234, 0x55555555]
PARAMS = ["a", "b", "n", "y", "k", "age", "val", "lo", "hi", "d", "e", "flag", "count", "num", "key", "value", "p", "q"]  # never a local name


WORDS = ("wrong password welcome points too young members club total price error invalid access granted denied "
         "enter name value hello world game over level score start done ready failed success user admin secret open "
         "closed ticket discount weight age count result sum average maximum minimum file input output").split()
HEADERS = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
HELPERS = ("check_password check verify is_valid bonus score compute check_age scale mix adjust apply").split()


class Maker:
    def __init__(self, rng: random.Random):
        self.r = rng

    def const(self):
        r = self.r
        return str(r.choice(CONSTANTS) if r.random() < 0.7 else r.randint(-100, 5000))

    def atom(self, names):
        return self.r.choice(names) if self.r.random() < 0.72 else self.const()

    def expr(self, names, depth=0):
        r = self.r
        if depth >= 2 or r.random() < 0.45:
            return self.atom(names)
        a, b = self.expr(names, depth + 1), self.expr(names, depth + 1)
        kind = r.random()
        if kind < 0.55:
            return f"({a} {r.choice(['+', '+', '-', '-', '*', '&', '|', '^'])} {b})"
        if kind < 0.63:
            return f"({a} {r.choice(['/', '%'])} {r.choice([2, 3, 5, 7, 8, 10, 13, 16, 100, 101, 1000])})"
        if kind < 0.70:
            return f"(int)((unsigned){a} {r.choice(['/', '%', '>>'])} {r.choice([2, 3, 5, 8, 10, 16])})"
        if kind < 0.77:
            return f"({a} {r.choice(['<<', '>>'])} {r.randint(1, 12)})"
        if kind < 0.87:
            return f"({self.cond(names, depth + 1)} ? {a} : {b})"
        if kind < 0.92:
            return f"({r.choice(['-', '~', '!'])}{r.choice(names)})"
        return f"({self.cond(names, depth + 1)})"

    def cond(self, names, depth=0):
        r = self.r
        left = r.choice(names)
        if r.random() < 0.15:
            left = f"({left} {r.choice(['&', '%', '^'])} {r.choice([1, 3, 4, 7, 100, 400, 255, 23130])})"
        simple = f"{left} {r.choice(['<', '<=', '>', '>=', '==', '!='])} {self.atom(names)}"
        if depth < 1 and r.random() < 0.18:
            return f"{simple} {r.choice(['&&', '||'])} {self.cond(names, depth + 1)}"
        return simple

    # ---- statement shapes ----
    def straight(self, p):
        lines, names = [], list(p)
        for i in range(self.r.randint(0, 2)):
            lines.append(f"int t{i} = {self.expr(names)};")
            names.append(f"t{i}")
        return lines + [f"return {self.expr(names)};"]

    def branches(self, p):
        r, lines = self.r, [f"int r = {self.atom(p)};"]
        names = p + ["r"]
        for _ in range(r.randint(1, 3)):
            lines.append(f"if ({self.cond(names)}) r {r.choice(['=', '+=', '-=', '^=', '*='])} {self.expr(names, 1)};")
            if r.random() < 0.35:
                lines.append(f"else r {r.choice(['=', '+=', '-='])} {self.atom(names)};")
        return lines + ["return r;"]

    def ladder(self, p):
        r, v = self.r, self.r.choice(p)
        steps = sorted(r.sample(range(0, 120, 5), r.randint(2, 5)), reverse=True)
        op = r.choice([">=", ">"])
        lines = [f"if ({v} {op} {s}) return {self.expr(p, 1)};" for s in steps]
        if r.random() < 0.5:
            lines = [f"if ({v} < {steps[-1]}) return {self.const()};"] + lines
        return lines + [f"return {self.const()};"]

    def switch(self, p):
        r, v = self.r, self.r.choice(p)
        cases = r.sample(range(0, 12), r.randint(3, 6))
        lines = [f"switch ({v}) {{"]
        for i, case in enumerate(cases):
            if i + 1 < len(cases) and r.random() < 0.2:
                lines.append(f"case {case}:")
            else:
                lines.append(f"case {case}: return {self.expr(p, 1)};")
        return lines + [f"default: return {self.const()};", "}"]

    def counted_loop(self, p):
        r, n = self.r, self.r.choice(p)
        start = r.choice([0, 0, 1, 1, 2])
        limit = r.choice([8, 10, 12, 16, 32, 40, 64, 100, 1000])
        bound = r.choice([f"i < {n} && i < {limit}", f"i <= {n} && i <= {limit}", f"i < {limit}",
                          f"i < ({n} & {r.choice([15, 31, 63])})"])
        acc = r.choice(["s", "r", "acc", "total"])
        names = p + [acc, "i"]
        update = r.choice([f"{acc} += i;", f"{acc} *= i;", f"{acc} += i * i;", f"{acc} += {self.expr(names, 1)};",
                           f"{acc} ^= {self.expr(names, 1)};", f"{acc} = {acc} * {self.const()} + {self.atom(names)};",
                           f"if ({self.cond(names)}) {acc}++;", f"{acc} |= (({n} >> i) & 1) << ({limit - 1} - i);",
                           f"{acc} = {acc} * {self.atom(p)} % {r.choice([97, 101, 1000, 10007])};"])
        initial = "1" if "*=" in update or "%" in update else r.choice(["0", "0", "1", self.atom(p)])
        return [f"int {acc} = {initial};", f"for (int i = {start}; {bound}; i++) {update}", f"return {acc};"]

    def shrinking_loop(self, p):
        r, v = self.r, self.r.choice(p)
        base = r.choice([2, 3, 7, 10, 16])
        step = r.choice([f"x >>= {r.choice([1, 1, 2, 4, 8])};", f"x /= {base};", "x &= x - 1;"])
        body = r.choice(["c++;", "c += x & 1;", f"c += x % {base};", f"c = c * {base} + x % {base};",
                         "c ^= x;", f"c += (x & {r.choice([1, 3, 15, 255])}) == {r.choice([0, 1, 3])};"])
        return [f"unsigned x = (unsigned){v};", "int c = 0;", f"while (x) {{ {body} {step} }}", "return c;"]

    def pair_loop(self, p):
        r = self.r
        a, b = (p + p)[:2]
        if r.random() < 0.35:
            return [f"unsigned u = {a}, w = {b};", "while (w) { unsigned t = u % w; u = w; w = t; }", "return (int)u;"]
        if r.random() < 0.5:
            limit = r.choice([30, 40, 90])
            first, second = r.choice([(0, 1), (1, 1), (2, 1), (1, 3)])
            return [f"int u = {first}, w = {second};",
                    f"for (int i = 0; i < {a} && i < {limit}; i++) {{ int t = u {r.choice(['+', '+', '^', '-'])} w; u = w; w = t; }}",
                    f"return {r.choice(['u', 'w', 'u + w'])};"]
        if r.random() < 0.5:
            bound = r.choice([1000, 10000, 46340])
            test = r.choice(["(i + 1) * (i + 1) <= {a}", "i * i * i < {a}", "i * (i + 1) / 2 < {a}"]).format(a=a)
            return ["int i = 0;", f"while (i < {bound} && {test}) i++;", "return i;"]
        k = r.choice([3, 3, 5])
        return [f"unsigned x = {a};", "int steps = 0;",
                f"while (x > 1 && steps < {r.choice([100, 500, 1000])}) {{ x = x & 1 ? {k} * x + 1 : x / 2; steps++; }}",
                "return steps;"]

    def search(self, p):
        r, n = self.r, self.r.choice(p)
        test = r.choice([f"{n} % i == 0", f"i * i == {n}", f"(i * {self.const()}) % {r.choice([7, 101])} == {n}"])
        limit = r.choice([100, 1000, 4000])
        start = r.choice([1, 2])
        bound = r.choice([f"i * i <= {n} && i < {limit}", f"i < {n} && i < {limit}"])
        found, missing = r.choice([("return 0;", "return 1;"), ("return i;", "return -1;"), ("return 1;", "return 0;")])
        guard = [f"if ({n} < {start}) return 0;"] if r.random() < 0.5 else []
        return guard + [f"for (int i = {start}; {bound}; i++) if ({test}) {found}", missing]

    def array(self, p):
        r = self.r
        size = r.choice([4, 8, 10, 16])
        fill = r.choice([f"{self.atom(p)} * (i + {r.randint(0, 9)})", f"{self.atom(p)} + i * {self.const()}",
                         f"({self.atom(p)} ^ i)"])
        mod = r.choice(["", f" % {r.choice([10, 17, 101, 1000])}"])
        use = r.choice([["int m = v[0];", f"for (int i = 1; i < {size}; i++) if (v[i] > m) m = v[i];", "return m;"],
                        ["int m = v[0];", f"for (int i = 1; i < {size}; i++) if (v[i] < m) m = v[i];", "return m;"],
                        ["int m = 0;", f"for (int i = 0; i < {size}; i++) m += v[i];", "return m;"],
                        [f"return v[{self.atom(p)} & {size - 1 if size != 10 else 7}];"]])
        return [f"int v[{size}];", f"for (int i = 0; i < {size}; i++) v[i] = ({fill}){mod};"] + use

    def bits(self, p):
        r = self.r
        a, b = (p + p)[:2]
        n = r.choice([b, str(r.randint(1, 31))])
        body = r.choice([
            f"return (int)((u << (({n}) & 31)) | (u >> ((32 - (({n}) & 31)) & 31)));",
            f"return (int)((u >> (({n}) & 31)) | (u << ((32 - (({n}) & 31)) & 31)));",
            f"return (int)((u >> {r.choice([8, 16, 24])}) & {r.choice([255, 65535])});",
            f"u = (u ^ (unsigned){b}) * {r.choice([16777619, 2654435761, 31, 33])}u; return (int)(u ^ (u >> {r.randint(3, 17)}));",
            f"unsigned h = {r.choice([2166136261, 5381, 0])}u; h = (h ^ u) * 16777619u; h = (h ^ (unsigned){b}) * 16777619u; return (int)h;"])
        return [f"unsigned u = (unsigned){a};", body]

    # ---- programs that use text and the C library ----
    def phrase(self):
        r = self.r
        words = r.sample(WORDS, r.randint(1, 4))
        text = " ".join(words)
        if r.random() < 0.5:
            text = text.capitalize()
        return text + r.choice(["", "", "!", ".", ":", " ==", "?"])

    def literal(self):
        return json.dumps(self.r.choice(["== {} ==", "{}", "{}", "{}"]).format(self.phrase()))

    def library(self, name: str) -> str:
        r = self.r
        word = lambda: json.dumps(r.choice(WORDS) + r.choice(["", "123", "_key", "42", ""]))
        kind = r.randrange(7)
        if kind == 0:
            return f"int {name}(const char *s)\n{{\n    return strcmp(s, {word()}) {r.choice(['==', '!='])} 0;\n}}"
        if kind == 1:
            body = [f"puts({self.literal()});" for _ in range(r.randint(1, 3))]
            return f"int {name}(void)\n{{\n    " + "\n    ".join(body) + f"\n    return {r.choice([0, 0, 1])};\n}}"
        if kind == 2:
            fmt = json.dumps(f"{self.phrase()} %d\n")
            return (f"int {name}(int n)\n{{\n    if (n {r.choice(['<', '>', '=='])} {self.const()}) {{\n"
                    f"        puts({self.literal()});\n        return {r.choice([0, 1, -1])};\n    }}\n"
                    f"    printf({fmt}, n {r.choice(['+', '-', '*'])} {self.const()});\n    return {r.choice([0, 1])};\n}}")
        if kind == 3:
            return (f"int {name}(const char *s)\n{{\n    if (strlen(s) {r.choice(['<', '>', '==', '!='])} {r.randint(1, 20)}) "
                    f"return {r.choice([0, 1, -1])};\n    return s[{r.randint(0, 3)}] {r.choice(['==', '!='])} '{r.choice('aAkxZ0#')}';\n}}")
        if kind == 4:
            return (f"int {name}(int argc, char **argv)\n{{\n    int n = 0;\n    if (argc > 1) n = atoi(argv[1]);\n"
                    f"    printf({json.dumps(self.phrase() + ' %d' + chr(10))}, n {r.choice(['+', '*', '-'])} {self.const()});\n    return 0;\n}}")
        if kind == 5:  # a main that checks a password with a helper
            check, helper = r.choice(["check_password", "check", "verify", "is_valid"]), r.choice(["bonus", "score", "compute", "check_age"])
            return (f"int {name}(int argc, char **argv)\n{{\n    const char *password = \"\";\n    int age = 0;\n"
                    f"    if (argc > 1) {{\n        password = argv[1];\n        if (argc > 2) age = atoi(argv[2]);\n    }}\n"
                    f"    puts({self.literal()});\n    if (!{check}_x(password)) {{\n        puts({self.literal()});\n        return 1;\n    }}\n"
                    f"    printf({json.dumps(self.phrase() + ' %d' + chr(10))}, {helper}_x(age));\n    return 0;\n}}")
        a, b = r.sample(["scale", "mix", "score", "adjust", "apply"], 2)
        return (f"int {name}(int a, int b)\n{{\n    int t = {a}_x(a);\n    if (t {r.choice(['<', '>'])} b) return {b}_x(t);\n"
                f"    return t {r.choice(['+', '-', '^'])} b;\n}}")

    def function(self, name: str) -> str:
        r = self.r
        if r.random() < 0.18:
            return self.library(name)
        count = r.choices([1, 2, 3, 4], [45, 32, 18, 5])[0]
        params = r.sample(PARAMS, count)
        shape = r.choices([self.straight, self.branches, self.ladder, self.switch, self.counted_loop,
                           self.shrinking_loop, self.pair_loop, self.search, self.array, self.bits],
                          [18, 14, 10, 8, 14, 9, 9, 7, 6, 8])[0]
        body = "\n".join("    " + line for line in shape(params))
        signature = ", ".join(f"int {p}" for p in params)
        return f"int {name}({signature})\n{{\n{body}\n}}"


def build(seed: int, per_file: int, level: str, target: str, work: Path):
    rng = random.Random(seed)
    maker = Maker(rng)
    sources = {}
    for i in range(per_file):
        stem = rng.choice(["func", "fn", "f", "calc", "check", "get", "compute", "test"])
        name = f"{stem}{seed % 997}_{i}"
        sources[name] = maker.function(name)
    source = work / f"s{seed}.c"
    helpers = "".join(f"__attribute__((noinline)) int {h}_x(const void *p) {{ return p != 0; }}\n" for h in HELPERS)
    declarations = "".join(f"int {h}_x();\n" for h in HELPERS)
    source.write_text(HEADERS + declarations + "\n".join(sources.values()) + "\nint main(void) { return 0; }\n",
                      encoding="utf-8")
    (work / "helpers.c").write_text(helpers.replace("const void *p", "long long p"), encoding="utf-8")
    output = work / f"s{seed}.bin"
    command = ["gcc", level, "-std=gnu17", "-fno-inline", "-w", str(source), str(work / "helpers.c"), "-o", str(output)]
    if target == "elf":
        command[1:1] = ["-shared", "-fPIC", "-fno-semantic-interposition"]
    if subprocess.run(command, capture_output=True, timeout=120).returncode:
        return
    session = Session(output)
    by_name = {s.name: s.address for s in session.binary.symbols}
    for name, code in sources.items():
        if name not in by_name:
            continue
        func = session.function(by_name[name])
        listing = asm_text.listing(session.binary, func, session.names())
        listing = re.sub(r"\b(\w+?)_x\b", r"\1", listing)  # helpers appear under their plain names
        code = re.sub(r"\b(\w+?)_x\(", r"\1(", code)
        # The model should not depend on names, which stripped programs do not have.
        yield {"asm": listing.replace(name, "func0"), "c": code.replace(name, "func0", 1),
               "level": level, "target": target}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--files", type=int, default=100)
    parser.add_argument("--per-file", type=int, default=100)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--target", choices=("pe", "elf"), default="pe")
    args = parser.parse_args()
    levels = ["-O0", "-O1", "-O2", "-O3", "-Os"]
    count = 0
    with tempfile.TemporaryDirectory() as temp, args.out.open("w", encoding="utf-8") as out:
        for n in range(args.files):
            seed = args.seed * 100000 + n
            level = levels[n % 5] if n % 10 < 5 else ("-O0" if n % 2 else "-O2")
            for row in build(seed, args.per_file, level, args.target, Path(temp)):
                if len(row["asm"]) + len(row["c"]) < 5000:
                    out.write(json.dumps(row) + "\n")
                    count += 1
    print(args.out, count, "pairs")


if __name__ == "__main__":
    main()
