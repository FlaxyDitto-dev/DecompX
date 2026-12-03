"""The built-in local AI: download the models and the llama.cpp engine once, then run them offline.

Nothing is downloaded unless `install()` is called. Every download is checked against a pinned SHA-256.
The engine only listens on 127.0.0.1, with a random key, and is stopped when DecompX exits.
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator


class AIError(RuntimeError):
    pass


@dataclass(frozen=True)
class Download:
    name: str
    url: str
    sha256: str
    size: int  # bytes


MODELS = {kind: Download(**entry) for kind, entry in
          json.loads(Path(__file__).with_name("models.json").read_text(encoding="utf-8"))["models"].items()}

_LLAMA = "https://github.com/ggml-org/llama.cpp/releases/download/b12939/llama-b12939-bin-"


def _engine(name: str, sha256: str, megabytes: int) -> Download:
    return Download(name, _LLAMA + name, sha256, megabytes * 1_000_000)


ENGINES = {
    ("windows", "x64"): _engine("win-vulkan-x64.zip",
                                "c12b1deb323c3ec7158d6c16184fcd701b7da2ec5ad1c7d929c50931d3c14edf", 38),
    ("windows", "arm64"): _engine("win-cpu-arm64.zip",
                                  "25a20d1065526ac4ff48c6cda335e13629b617f2339ef0587ccb850534b8b147", 13),
    ("linux", "x64"): _engine("ubuntu-x64.tar.gz",
                              "eebe8be35ecdb31d4c34ee1c80bcc3e8b197c5373874a37818e170d60679cdd6", 23),
    ("linux", "arm64"): _engine("ubuntu-arm64.tar.gz",
                                "5053685e9da677cd272417ce2cc219dbf6667b004b71263a22d54c206bc2a1c8", 19),
    ("darwin", "arm64"): _engine("macos-arm64.tar.gz",
                                 "040040768b96fb282c6529b8df45d4b09e63bfb94e895d550c2ef1bf3143a917", 17),
}

Progress = Callable[[str, int, int], None]  # (what, bytes done, bytes total)


def data_dir() -> Path:
    if os.environ.get("DECOMPX_HOME"):
        return Path(os.environ["DECOMPX_HOME"])
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "DecompX"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "decompx"


def _platform_key() -> tuple[str, str]:
    system = {"win32": "windows", "darwin": "darwin"}.get(sys.platform, sys.platform)
    machine = platform.machine().lower()
    return system, {"amd64": "x64", "x86_64": "x64", "aarch64": "arm64"}.get(machine, machine)


def engine_path() -> Path | None:
    """llama-server: DECOMPX_ENGINE, then the copy DecompX installed, then PATH (e.g. Termux's llama-cpp)."""
    explicit = os.environ.get("DECOMPX_ENGINE")
    if explicit:
        return Path(explicit) if Path(explicit).is_file() else None
    name = "llama-server.exe" if sys.platform == "win32" else "llama-server"
    installed = sorted((data_dir() / "engine").rglob(name))
    if installed:
        return installed[0]
    found = shutil.which("llama-server")
    return Path(found) if found else None


def model_path(kind: str = "decompiler") -> Path | None:
    explicit = os.environ.get("DECOMPX_MODEL" if kind == "decompiler" else "DECOMPX_ASSISTANT_MODEL")
    path = Path(explicit) if explicit else data_dir() / "models" / MODELS[kind].name
    return path if path.is_file() else None


def missing(kind: str = "decompiler") -> list[Download]:
    """What `install(kind)` would still have to download."""
    needed = []
    if engine_path() is None:
        engine = ENGINES.get(_platform_key())
        if engine is None:
            raise AIError("no prebuilt AI engine for this system; install llama.cpp so `llama-server` is on PATH")
        needed.append(engine)
    if model_path(kind) is None:
        needed.append(MODELS[kind])
    return needed


def _fetch(item: Download, target: Path, progress: Progress | None, cancelled) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    digest, done = hashlib.sha256(), 0
    try:
        request = urllib.request.Request(item.url, headers={"User-Agent": "DecompX"})
        with urllib.request.urlopen(request, timeout=60) as response, partial.open("wb") as out:
            total = int(response.headers.get("Content-Length") or item.size)
            while block := response.read(1 << 20):
                if cancelled and cancelled():
                    raise AIError("download cancelled")
                out.write(block)
                digest.update(block)
                done += len(block)
                if progress:
                    progress(item.name, done, total)
        if digest.hexdigest() != item.sha256:
            raise AIError(f"{item.name}: the download does not match its expected checksum; nothing was installed")
        os.replace(partial, target)
    except OSError as exc:
        raise AIError(f"could not download {item.name}: {exc}") from exc
    finally:
        partial.unlink(missing_ok=True)


def _unpack(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            z.extractall(destination)  # zipfile strips absolute paths and ".." components
    else:
        with tarfile.open(archive) as t:
            if not hasattr(tarfile, "data_filter"):
                raise AIError("this Python is too old to unpack the engine safely; update Python")
            t.extractall(destination, filter="data")


def install(kind: str = "decompiler", progress: Progress | None = None, cancelled=None) -> None:
    for item in missing(kind):
        if item in MODELS.values():
            _fetch(item, data_dir() / "models" / item.name, progress, cancelled)
        else:
            with tempfile.TemporaryDirectory() as temp:
                archive = Path(temp) / item.name
                _fetch(item, archive, progress, cancelled)
                _unpack(archive, data_dir() / "engine")


def describe(items: list[Download]) -> str:
    return f"{sum(i.size for i in items) / 1e9:.2f} GB ({', '.join(i.name for i in items)})"


class Server:
    """One llama-server process serving one model on a private loopback port."""

    def __init__(self, model: Path, context: int = 4096):
        engine = engine_path()
        if engine is None:
            raise AIError("the AI engine is not installed; run `decompx setup-ai`")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.url, self.key = f"http://127.0.0.1:{port}", secrets.token_hex(16)
        self.log = Path(tempfile.gettempdir()) / f"decompx-engine-{os.getpid()}-{port}.log"
        env = {**os.environ, "LLAMA_API_KEY": self.key}
        if getattr(sys, "frozen", False) and sys.platform != "win32":
            # The packaged app points the loader at its own libraries; the engine needs the system's.
            original = env.pop("LD_LIBRARY_PATH_ORIG", None)
            env.pop("LD_LIBRARY_PATH", None)
            if original:
                env["LD_LIBRARY_PATH"] = original
        command = [str(engine), "-m", str(model), "--host", "127.0.0.1", "--port", str(port),
                   "-c", str(context), "-np", "1"]
        if os.environ.get("DECOMPX_GPU_LAYERS"):
            command += ["-ngl", os.environ["DECOMPX_GPU_LAYERS"]]
        with self.log.open("wb") as log:
            self.process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                            env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        atexit.register(self.close)
        # Ignore proxy settings so analysed code never leaves the machine.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.time() + 300
        while time.time() < deadline:
            if self.process.poll() is not None:
                tail = self.log.read_text(errors="replace")[-600:]
                raise AIError(f"the AI engine stopped while starting:\n{tail}")
            try:
                self._opener.open(f"{self.url}/health", timeout=2).close()
                return
            except OSError:
                time.sleep(0.2)
        self.close()
        raise AIError("the AI engine did not become ready")

    @property
    def alive(self) -> bool:
        return self.process.poll() is None

    def events(self, path: str, payload: dict) -> Iterator[dict]:
        """POST with streaming; yields each server-sent JSON event."""
        request = urllib.request.Request(
            self.url + path, json.dumps({**payload, "stream": True}).encode(),
            {"Content-Type": "application/json", "Authorization": f"Bearer {self.key}"})
        try:
            with self._opener.open(request, timeout=600) as response:
                for line in response:
                    if line.startswith(b"data: ") and not line.startswith(b"data: [DONE]"):
                        yield json.loads(line[6:])
        except urllib.error.HTTPError as exc:
            raise AIError(f"AI engine error {exc.code}: {exc.read().decode(errors='replace')[:300]}") from exc
        except OSError as exc:
            raise AIError(f"lost contact with the AI engine: {exc}") from exc

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.log.unlink(missing_ok=True)


_servers: dict[str, Server] = {}
_lock = threading.Lock()


def server(kind: str) -> Server:
    """The running server for `kind`, started on first use and reused afterwards."""
    with _lock:
        running = _servers.get(kind)
        if running and running.alive:
            return running
        model = model_path(kind)
        if model is None:
            raise AIError(f"the {kind} model is not installed; run `decompx setup-ai"
                          f"{' --assistant' if kind == 'assistant' else ''}`")
        for other in _servers.values():  # one model in memory at a time keeps small PCs usable
            other.close()
        _servers.clear()
        _servers[kind] = Server(model)
        return _servers[kind]


def shutdown() -> None:
    with _lock:
        for running in _servers.values():
            running.close()
        _servers.clear()
