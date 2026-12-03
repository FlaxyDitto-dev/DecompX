"""Build self-contained .deb packages (Termux and Debian/Ubuntu) and a signed apt repository.

    python packaging/build_debs.py --native <dir of Android .so per ABI> --licenses <engine sources> \
        --out dist --repo docs/apt --gpg-home <dir> --gpg-key <id>

The Android libraries come from packaging/build_native.sh. Needs pip and gpg.
"""
import argparse
import gzip
import hashlib
import io
import lzma
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from decompx_core import __version__ as VERSION  # noqa: E402

MAINTAINER = "FlaxyDitto-dev <225461658+FlaxyDitto-dev@users.noreply.github.com>"
# typer is pinned to a release that does not pull in compiled dependencies.
PURE = ["typer==0.15.4", "click==8.1.8", "rich", "pygments", "markdown-it-py", "mdurl", "shellingham",
        "typing_extensions", "pefile", "pyelftools"]
ENGINES = ["capstone==5.0.9", "keystone-engine==0.9.2", "unicorn==2.1.4"]
ANDROID_ABIS = {"aarch64": "arm64-v8a", "x86_64": "x86_64"}
TERMUX_PREFIX = "data/data/com.termux/files/usr"


def pip_wheels(packages, dest, linux=False):
    command = [sys.executable, "-m", "pip", "download", "-q", "--no-deps", "--only-binary=:all:", "-d", str(dest)]
    if linux:
        for tag in ("manylinux1_x86_64", "manylinux2014_x86_64", "manylinux_2_17_x86_64"):
            command += ["--platform", tag]
        command += ["--python-version", "3.12", "--implementation", "cp", "--abi", "abi3", "--abi", "none"]
    subprocess.run(command + packages, check=True)


def unpack(wheels: Path, target: Path):
    for wheel in sorted(wheels.glob("*.whl")):
        with zipfile.ZipFile(wheel) as archive:
            archive.extractall(target)


def copy_app(dest: Path):
    for package in ("decompx_core", "decompx_cli"):
        shutil.copytree(ROOT / package, dest / package, ignore=shutil.ignore_patterns("__pycache__"))


def stage(kind: str, arch: str, work: Path, native: Path, licenses: Path) -> Path:
    tree = work / f"{kind}-{arch}"
    prefix = TERMUX_PREFIX if kind == "termux" else "usr"
    lib = tree / prefix / "lib" / "decompx"
    vendor = lib / "vendor"
    copy_app(lib)
    wheels = work / f"wheels-{kind}-{arch}"
    pip_wheels(PURE, wheels)
    if kind == "debian":
        pip_wheels(ENGINES, wheels, linux=True)
    unpack(wheels, vendor)
    if kind == "termux":
        # Keep only the Python side of the engine bindings and add libraries built with the Android NDK.
        sources = work / "wheels-engines"
        if not sources.exists():
            pip_wheels(ENGINES, sources, linux=True)
        unpack(sources, vendor)
        for pattern in ("**/*.so*", "**/*.a", "**/*.dll"):
            for found in list(vendor.glob(pattern)):
                found.unlink()
        for name, where in (("capstone", "capstone/lib"), ("unicorn", "unicorn/lib"), ("keystone", "keystone")):
            (vendor / where).mkdir(parents=True, exist_ok=True)
            shutil.copy(native / ANDROID_ABIS[arch] / f"lib{name}.so", vendor / where)
    for junk in vendor.glob("unicorn/include"):
        shutil.rmtree(junk)

    share = tree / prefix / "share" / "doc" / "decompx"
    share.mkdir(parents=True)
    shutil.copy(ROOT / "LICENSE", share / "LICENSE")
    shutil.copy(ROOT / "packaging" / "THIRD_PARTY.md", share / "THIRD_PARTY.md")
    for source in sorted(licenses.glob("*/*")) + sorted(licenses.glob("*/src/*")):
        if source.is_file() and source.name.upper().startswith(("LICENSE", "COPYING")):
            engine = source.relative_to(licenses).parts[0]
            shutil.copy(source, share / f"{engine}-{source.name}")

    bindir = tree / prefix / "bin"
    bindir.mkdir(parents=True)
    root = f"/{prefix}"
    shell = f"{root}/bin/sh" if kind == "termux" else "/bin/sh"
    python = f"{root}/bin/python" if kind == "termux" else "/usr/bin/python3"
    (bindir / "decompx").write_bytes(
        f'#!{shell}\nPYTHONPATH="{root}/lib/decompx:{root}/lib/decompx/vendor" '
        f'exec {python} -m decompx_cli.main "$@"\n'.encode())
    return tree


def tar_xz(entries) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, data, mode, is_dir in entries:
            info = tarfile.TarInfo(name)
            info.mode, info.mtime, info.uname, info.gname = mode, int(time.time()), "root", "root"
            if is_dir:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return lzma.compress(buffer.getvalue())


def ar(members) -> bytes:
    out = b"!<arch>\n"
    for name, data in members:
        out += f"{name:<16}{int(time.time()):<12}0     0     100644  {len(data):<10}`\n".encode()
        out += data + (b"\n" if len(data) % 2 else b"")
    return out


def build_deb(tree: Path, arch: str, depends: str, out: Path, name: str) -> tuple[Path, str]:
    entries, size = [], 0
    for path in sorted(tree.rglob("*")):
        relative = "./" + path.relative_to(tree).as_posix()
        if path.is_dir():
            entries.append((relative, b"", 0o755, True))
        else:
            data = path.read_bytes()
            size += len(data)
            executable = path.parent.name == "bin" or ".so" in path.name
            entries.append((relative, data, 0o755 if executable else 0o644, False))
    control = (f"Package: decompx\nVersion: {VERSION}\nArchitecture: {arch}\nMaintainer: {MAINTAINER}\n"
               f"Installed-Size: {size // 1024}\nDepends: {depends}\nSection: devel\nPriority: optional\n"
               "Homepage: https://flaxyditto-dev.github.io/DecompX/\n"
               "Description: offline reverse engineering, patching and local-AI decompilation (command line)\n")
    deb = out / name
    deb.write_bytes(ar([("debian-binary", b"2.0\n"),
                        ("control.tar.xz", tar_xz([("./control", control.encode(), 0o644, False)])),
                        ("data.tar.xz", tar_xz(entries))]))
    return deb, control


def build_repo(repo: Path, suite: str, packages, gpg: list[str]):
    """packages: [(arch, deb path, control text)]"""
    base = repo / suite
    if base.exists():
        shutil.rmtree(base)
    indexes = []
    for arch, deb, control in packages:
        pool = base / "pool"
        pool.mkdir(parents=True, exist_ok=True)
        shutil.copy(deb, pool / deb.name)
        data = deb.read_bytes()
        text = (control + f"Filename: pool/{deb.name}\nSize: {len(data)}\n"
                f"SHA256: {hashlib.sha256(data).hexdigest()}\n\n").encode()
        folder = base / "dists" / "stable" / "main" / f"binary-{arch}"
        folder.mkdir(parents=True)
        for filename, content in (("Packages", text), ("Packages.gz", gzip.compress(text, mtime=0))):
            (folder / filename).write_bytes(content)
            indexes.append((f"main/binary-{arch}/{filename}", content))
    dist = base / "dists" / "stable"
    date = time.strftime("%a, %d %b %Y %H:%M:%S UTC", time.gmtime())
    release = (f"Origin: DecompX\nLabel: DecompX\nSuite: stable\nCodename: stable\nDate: {date}\n"
               f"Architectures: {' '.join(a for a, _, _ in packages)}\nComponents: main\nSHA256:\n")
    release += "".join(f" {hashlib.sha256(c).hexdigest()} {len(c)} {n}\n" for n, c in indexes)
    (dist / "Release").write_bytes(release.encode())
    subprocess.run(gpg + ["--clearsign", "-o", str(dist / "InRelease"), str(dist / "Release")], check=True)
    subprocess.run(gpg + ["-abs", "-o", str(dist / "Release.gpg"), str(dist / "Release")], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--licenses", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--gpg-home", required=True)
    parser.add_argument("--gpg-key", required=True)
    parser.add_argument("--gpg", default="gpg")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    args.repo.mkdir(parents=True, exist_ok=True)
    gpg = [args.gpg, "--homedir", args.gpg_home, "--batch", "--yes", "-u", args.gpg_key]
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        termux = []
        for arch in ANDROID_ABIS:
            tree = stage("termux", arch, work, args.native, args.licenses)
            termux.append((arch, *build_deb(tree, arch, "python, llama-cpp, libc++ (>= 30)", args.out, f"decompx_{VERSION}_termux_{arch}.deb")))
        tree = stage("debian", "amd64", work, args.native, args.licenses)
        debian = [("amd64", *build_deb(tree, "amd64", "python3 (>= 3.10)", args.out,
                                       f"decompx_{VERSION}_amd64.deb"))]
        build_repo(args.repo, "termux", termux, gpg)
        build_repo(args.repo, "debian", debian, gpg)
    key = subprocess.run([args.gpg, "--homedir", args.gpg_home, "--armor", "--export", args.gpg_key],
                         check=True, capture_output=True).stdout
    (args.repo / "decompx.asc").write_bytes(key)
    print("\n".join(f"{p.name}  {p.stat().st_size / 1e6:.1f} MB" for p in sorted(args.out.glob("*.deb"))))


if __name__ == "__main__":
    main()
