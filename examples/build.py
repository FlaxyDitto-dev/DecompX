"""Compile the example programs into examples/build/ with gcc and g++.

    python examples/build.py [-O2] [--strip]
"""
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
SOURCES = ("tiny.cpp", "small.c", "big.c")


def build(out_dir: Path = HERE / "build", flags: tuple[str, ...] = ("-O1",)) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    built = {}
    for name in SOURCES:
        source = HERE / name
        compiler = shutil.which("g++" if source.suffix == ".cpp" else "gcc")
        if not compiler:
            raise RuntimeError("gcc and g++ are required")
        target = out_dir / (source.stem + (".exe" if sys.platform == "win32" else ""))
        extra = []
        if source.stem == "big" and sys.platform != "win32":
            extra = ["-Dwprintf_s=wprintf"]
        subprocess.run([compiler, *flags, *extra, str(source), "-o", str(target)], check=True)
        built[source.stem] = target
    return built


if __name__ == "__main__":
    flags = ["-O2" if "-O2" in sys.argv else "-O1"] + (["-s"] if "--strip" in sys.argv else [])
    for name, path in build(flags=tuple(flags)).items():
        print(f"{name:6} {path}")
