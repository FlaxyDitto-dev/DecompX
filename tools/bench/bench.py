"""Measure decompilation by behaviour: recompile the model's answer and compare it with the original.

    python tools/bench/bench.py --model m.gguf --style chat|asm --out result.json

Needs gcc, g++ and llama-server on PATH. Answers are screened with the parity checker's rules before they are
compiled and run; that is not a sandbox, so only run models you trust.
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from decompx_core import ai_engine, asm_text, emulator  # noqa: E402
from decompx_core.session import Session  # noqa: E402

HERE = Path(__file__).parent
LEVELS = ("-O0", "-O2")
PORT = 8791


def functions(source: Path):
    """(name, argument count) for each one-line or braced definition."""
    return [(m[1], len(m[2].split(","))) for m in re.finditer(r"^int (\w+)\(([^)]*)\)", source.read_text(), re.M)]


def vectors(arity: int):
    rng = random.Random(1234)
    edge = [0, 1, 2, 3, 5, 6, 7, 10, 11, 12, 13, 17, 18, 31, 60, 64, 65, 79, 80, 90, 99, 100, 101, 400, 1337, 23395,
            2000, 1900, 2024, -1, -5, -100]
    out = [[v] * arity for v in edge]
    out += [[rng.choice(edge) for _ in range(arity)] for _ in range(40)]
    out += [[rng.randint(-5000, 100000) for _ in range(arity)] for _ in range(24)]
    return out


def run_vectors(code: str, name: str, arity: int, work: Path, compiler: str, flags):
    rows = ",".join("{" + ",".join(map(str, v)) + "}" for v in vectors(arity))
    args = ",".join(f"v[{i}]" for i in range(arity))
    main = (f'\n#include <stdio.h>\nint main(void) {{ static const int t[][{arity}] = {{{rows}}};\n'
            f'for (unsigned n = 0; n < sizeof t / sizeof *t; n++) {{ const int *v = t[n];\n'
            f'printf("%u\\n", (unsigned){name}({args})); }} return 0; }}\n')
    source = work / ("c.cpp" if compiler == "g++" else "c.c")
    source.write_text("#include <stdint.h>\n#include <stdbool.h>\n#include <stdlib.h>\n" + asm_text.prelude(code) + code + main)
    exe = work / "c.exe"
    built = subprocess.run([compiler, *flags, "-w", str(source), "-o", str(exe)], capture_output=True, timeout=60)
    if built.returncode:
        return None
    try:
        done = subprocess.run([str(exe)], capture_output=True, timeout=5)
    except subprocess.TimeoutExpired:
        return None
    return done.stdout if done.returncode == 0 else None


def tidy(code: str, name: str) -> str:
    """Drop declarations of the very function being defined, which models like to add."""
    pattern = rf'^[ \t]*(?:extern\s+(?:"C"\s+)?)?[\w:\* \t]*\b{name}\s*\([^()]*\)\s*;[^\n]*\n?'
    code = re.sub(pattern, "", code, flags=re.M)
    return re.sub(r'extern\s+"C"\s*\{\s*\}', "", code)


def post(path, payload):
    request = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", json.dumps(payload).encode(),
                                     {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=600) as response:
        return json.load(response)


class Server:
    def __init__(self, model: str, gpu_layers: int, threads: int):
        self.log = tempfile.NamedTemporaryFile("w", delete=False, suffix=".log")
        self.process = subprocess.Popen(
            ["llama-server", "-m", model, "--port", str(PORT), "--host", "127.0.0.1", "-c", "4096",
             "-ngl", str(gpu_layers), "-t", str(threads), "-np", "1"], stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(240):
            time.sleep(0.5)
            if self.process.poll() is not None:
                raise SystemExit("llama-server exited:\n" + Path(self.log.name).read_text()[-2000:])
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=2)
                return
            except OSError:
                pass
        raise SystemExit("llama-server did not start")

    def close(self):
        self.process.terminate()
        self.process.wait(timeout=30)


class Client:
    """What the product sends to the decompiler model, on the benchmark's own server."""

    def __init__(self):
        self.timings = {}

    def complete(self, prompt):
        reply = post("/completion", {"prompt": prompt, "temperature": 0, "n_predict": 1024,
                                     "stop": ["\n# ", "<|EOT|>"]})
        self.timings = reply["timings"]
        yield reply["content"]


def ask(style: str, session, func):
    if style == "asm":  # exactly the product's path: func0 naming, listing and clean-up
        client = Client()
        context = ai_engine.function_context(session.binary, func, session.names())
        if os.environ.get("BENCH_STRIPPED"):
            real, hidden = context.name, f"sub_{func.address:x}"
            context.asm, context.name = context.asm.replace(f"<{real}", f"<{hidden}"), hidden

        try:
            code = ai_engine.decompile(client, context)
        except ai_engine.AIError:
            code = ""
        return code, client.timings
    context = ai_engine.function_context(session.binary, func, session.names())
    user = ai_engine.LIFT_PROMPT + ai_engine._hints(context) + context
    reply = post("/v1/chat/completions", {
        "messages": [{"role": "system", "content": ai_engine.SYSTEM}, {"role": "user", "content": user}],
        "temperature": 0, "max_tokens": 700, "repeat_penalty": 1.05,
        "chat_template_kwargs": {"enable_thinking": False}})
    text = ai_engine.extract_code(reply["choices"][0]["message"]["content"] or "")
    return ai_engine.inline_strings(text, context), reply["timings"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--style", choices=("chat", "asm"), default="chat")
    parser.add_argument("--source", type=Path, default=HERE / "functions.c")
    parser.add_argument("--gpu-layers", type=int, default=99)
    parser.add_argument("--threads", type=int, default=6)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--elf", type=Path)
    args = parser.parse_args()
    wanted = functions(args.source)[: args.limit or None]
    results, tokens, seconds = [], 0, []
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        server = Server(args.model, args.gpu_layers, args.threads)
        try:
            for level in LEVELS:
                if args.elf:  # Linux builds made beforehand: <dir>/elf-O0.so, elf-O2.so
                    exe = args.elf / f"elf{level}.so"
                else:
                    exe = work / f"bench{level}.exe"
                    subprocess.run(["gcc", level, "-fno-inline", str(args.source), "-x", "c", "-", "-o", str(exe)],
                                   input=b"int main(void){return 0;}", check=True)
                session = Session(exe)
                for name, arity in wanted:
                    func = session.function(name)
                    truth = run_vectors(args.source.read_text(), name, arity, work, "gcc", ["-O1"])
                    began = time.time()
                    code, timing = ask(args.style, session, func)
                    seconds.append(time.time() - began)
                    tokens += timing.get("predicted_n", 0)
                    code = tidy(code, name)
                    outcome = "no-compile"
                    if emulator.screen_source(emulator._plain_linkage(code)):
                        outcome = "rejected"
                    else:
                        found = re.search(r"\b(\w+)\s*\([^;{}]*\)\s*\{", code)
                        if found:
                            compilers = (("gcc", ["-O1"]), ("g++", ["-O1", "-std=c++20"]))
                            for compiler, flags in compilers if args.style == "asm" else compilers[1:]:
                                got = run_vectors(code, found[1], arity, work, compiler, flags)
                                if got is not None:
                                    outcome = "correct" if got == truth else "wrong"
                                    break
                    results.append({"level": level, "name": name, "outcome": outcome, "code": code})
        finally:
            server.close()
    summary = {"model": Path(args.model).name[-45:], "target": "elf" if args.elf else "pe", "gpu_layers": args.gpu_layers,
               "seconds_per_function": round(sum(seconds) / len(seconds), 2),
               "tokens_per_function": round(tokens / len(results))}
    for level in LEVELS:
        rows = [r for r in results if r["level"] == level]
        summary[level] = f"{sum(r['outcome'] == 'correct' for r in rows)}/{len(rows)}"
    summary["outcomes"] = {k: sum(r["outcome"] == k for r in results)
                           for k in ("correct", "wrong", "no-compile", "rejected")}
    print(json.dumps(summary))
    if args.out:
        args.out.write_text(json.dumps({"summary": summary, "results": results}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
