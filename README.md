# DecompX

Offline-first reverse engineering, binary analysis, patching and local-AI decompilation workbench for
Windows and Linux. One core library (`decompx_core`) drives a CLI (`decompx`) and a desktop app (`decompx-gui`).
No cloud accounts, no API keys.

**Website:** https://flaxyditto-dev.github.io/DecompX/

![DecompX desktop app](docs/screenshot.png)

## Download

Ready-made builds are on the [releases page](https://github.com/FlaxyDitto-dev/DecompX/releases/latest):

| System | File | Notes |
|---|---|---|
| Windows x64 | `decompx.exe` (command line), `decompx-gui-windows-x64.zip` (desktop) | Not code-signed, so SmartScreen may warn |
| Linux x86_64 | `decompx-linux-x86_64`, `decompx-gui-linux-x86_64.tar.gz` | Needs a recent glibc (built on Ubuntu 26.04) |
| Android 8+ | `DecompX-0.3.0.apk` | Touch app: browse, edit text and numbers, patch, save, decompile. No emulation |
| Termux, Debian/Ubuntu | `.deb`, or the repositories below | Command line only |

### Termux (pkg)

```sh
mkdir -p $PREFIX/etc/apt/keyrings $PREFIX/etc/apt/sources.list.d
curl -fsSL https://flaxyditto-dev.github.io/DecompX/apt/decompx.asc -o $PREFIX/etc/apt/keyrings/decompx.asc
echo "deb [signed-by=$PREFIX/etc/apt/keyrings/decompx.asc] https://flaxyditto-dev.github.io/DecompX/apt/termux stable main" > $PREFIX/etc/apt/sources.list.d/decompx.list
pkg update
pkg upgrade
pkg install decompx
decompx setup-ai
```

### Debian / Ubuntu amd64 (apt)

```sh
sudo mkdir -p /etc/apt/keyrings
sudo curl -fsSL https://flaxyditto-dev.github.io/DecompX/apt/decompx.asc -o /etc/apt/keyrings/decompx.asc
echo "deb [signed-by=/etc/apt/keyrings/decompx.asc] https://flaxyditto-dev.github.io/DecompX/apt/debian stable main" | sudo tee /etc/apt/sources.list.d/decompx.list
sudo apt update
sudo apt install decompx
decompx setup-ai
```

These are this project's own repositories, not the official Termux or Debian ones. Packages that include
Keystone and Unicorn are distributed under GPL-2.0; see [third-party notices](packaging/THIRD_PARTY.md).

## Install from source

Python 3.10–3.14.

```powershell
git clone https://github.com/FlaxyDitto-dev/DecompX.git
```
```powershell
cd DecompX
```
```powershell
py -3.13 -m venv .venv
```
```powershell
.\.venv\Scripts\python -m pip install -e ".[dev]"
```

Linux: `python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"`

## Built-in AI

DecompX installs its own local AI. No other program or account is needed.

```
decompx setup-ai                 # decompiler: 0.87 GB, plus the engine (13-38 MB)
decompx setup-ai --assistant     # optional, 1.28 GB more: questions, reviews, name suggestions
```

The desktop app, the command line and the Android app also offer the download the first time you need it.
Downloads are checked against pinned checksums. After that everything runs offline on your device.

- **Decompiler:** [LLM4Decompile 1.3B v1.5](https://huggingface.co/LLM4Binary/llm4decompile-1.3b-v1.5), for x86-64
  functions of up to 400 instructions. Other code needs the assistant model, which is much weaker at decompiling.
- **Engine:** [llama.cpp](https://github.com/ggml-org/llama.cpp). On Windows x64 it can use the GPU through Vulkan;
  elsewhere the downloaded engine uses the CPU. In Termux it is the `llama-cpp` package; the APK includes it.
- **How good it is:** on our small C test functions, the recompiled output behaved like the original in 155 of
  224 cases (69%) when the program kept its function names, and 97 of 224 (43%) with names removed. Real programs
  are harder than these tests. Always check the result against the disassembly. Method: `tools/bench/`.
- **Speed:** a small function takes about a quarter of a second on a recent graphics card and around a second on a
  desktop CPU. Large functions and phones take longer.
- `DECOMPX_MODEL` / `DECOMPX_ASSISTANT_MODEL` select other GGUF files, `DECOMPX_ENGINE` another `llama-server`,
  and `DECOMPX_HOME` where they are stored.

## Supported files and processors

| File | Notes |
|---|---|
| Windows `.exe`, `.dll` | x86, x86-64, ARM, ARM64, PowerPC, RISC-V, MIPS. .NET bytecode is not decompiled |
| Linux and Android ELF, `.so` | The processors above plus PowerPC64 and RISC-V 32/64 |
| `.apk` and other zip packages | Opens the main native library; `decompx unpack app.apk -o folder` gets all. Java/Kotlin DEX is not supported |
| macOS Mach-O | x86, x86-64, ARM, ARM64, PowerPC |
| Original Xbox `.xbe` | x86. Kernel imports are listed by ordinal |
| Xbox 360 `.xex` and XEX `.dll` (XEX2) | PowerPC. Unencrypted files that are uncompressed or "basic" compressed only. DecompX does not decrypt; imports are not listed |
| Xbox One / Series | Only already-unencrypted PE files, which load like Windows ones |
| Raw code | `--arch` and `--base` |

The Xbox loaders have been tested on hand-built sample files, not on real games. Instructions that the disassembler
does not know (such as Xbox 360 vector instructions) show as `.word`. Assembling RISC-V and emulating PowerPC or
RISC-V are not supported. The built-in decompiler model covers x86-64 only; everything else uses the weaker
assistant model.

## CLI

```
decompx info app.exe --imports --functions
decompx disasm app.exe main
decompx strings app.exe --grep password
decompx cfg app.exe main --dot main.dot
decompx decompile app.exe -p app.dcx --verify     # defaults to the user's main
decompx decompile app.exe --fn entry              # raw entry point
decompx diff v1.exe v2.exe --show main --bytes
decompx patch app.exe 0x140001000 --asm "mov eax, 1; ret" --allow-overflow -o patched.exe
decompx emu app.exe triple 13
decompx emu app.exe triple --parity triple.cpp --name triple --nargs 1 --allow-native
decompx export app.exe cmake -o lifted -p app.dcx
decompx export app.exe yara --function main -o main.yar
```

Raw blobs: add `--arch arm64 --base 0x80000`.

## Desktop

```
decompx-gui [binary] [project.dcx]
```

Ctrl+P command palette · Ctrl+1…6 switch views · F5 decompile · F2 rename identifier · Ctrl+R rename function ·
`;` comment. Install JetBrains Mono for the intended look (Cascadia Mono / Consolas are used otherwise).

## Editing text and numbers

```
decompx text app.exe --fn main                          # what can be edited
decompx set-text app.exe "Hello" "A longer greeting" -o new.exe
decompx set-const app.exe 1000 5000 --fn bonus -o new.exe
decompx apply-edits app.exe edited.cpp --before original.cpp -o new.exe
```

In the GUI: edit quoted text or numbers in the Decompiler and press **Apply to binary**, use
**Strings & numbers…**, or right-click a string in the sidebar. The cursor on a literal points the other views at it;
Ctrl+click opens it. Then use **Save patched copy…**.

- Only literal values are carried over. DecompX does not recompile C++, so logic changes are reported and not applied.
- Longer text works on x86/x86-64 PE and ELF: it goes into a new `.dcx` section and references are repointed.
- Not covered: text the compiler inlined into instructions, references computed at run time, Mach-O growth,
  and some hard-coded lengths. Run the patched copy to check it. Modifying a signed file invalidates its signature.

## Example programs

`python examples/build.py` builds a tiny, a small and a big program into `examples/build/` (needs gcc and g++).
Small takes `secret 30` as arguments.

## Safety

- The original binary is never modified; patches are written to a copy.
- **Emulation** runs in Unicorn and does not emulate the OS: calls into imports stop with a fault.
- **Parity checking compiles and runs the C++ on your machine.** It requires explicit opt-in and screens for obvious
  dangers, but it is *not* a sandbox. Review AI output first, and use a VM for hostile samples.
- Text from analysed binaries is untrusted; model output derived from it may be wrong or manipulated.

## Known limits

- AI lifted code is unverified; parity checking covers integer-argument, integer-return functions only.
- Function discovery is recursive descent plus x86 prologue scanning; indirect jumps/switch tables are not resolved.
- Fat Mach-O files: only the first slice is analysed. Mach-O imports have no addresses.
- The built-in FLIRT-style signature set is tiny; use `analyzer.make_signature` to build your own.
- Byte diffing compares equal offsets (ideal for patches, noisy after a relink).

## Building the packages

- `packaging/build_native.sh <capstone|keystone|unicorn> <arm64-v8a|x86_64>` cross-compiles the engines with the Android NDK;
  `packaging/build_llama.sh <abi>` builds the AI engine for the APK.
- `python packaging/build_debs.py --help` builds the `.deb` files and signed apt repository.
- `android/` is a Gradle project (Chaquopy); its inputs are listed at the top of `android/app/build.gradle`.

## Tests

```
python -m pytest
```

## License

[MIT](LICENSE). Only analyse and modify software you have the right to.
