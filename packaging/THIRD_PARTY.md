# Third-party components in DecompX binary packages

DecompX's own source is MIT licensed. Release packages also contain these components under their own licenses.
Because Keystone and Unicorn are GPL-2.0, the binary packages that include them are distributed under GPL-2.0 terms.

| Component | Version | License | Source |
|---|---|---|---|
| Capstone | 5.0.9 | BSD-3-Clause | https://pypi.org/project/capstone/5.0.9/#files |
| Keystone | 0.9.2 | GPL-2.0 | https://pypi.org/project/keystone-engine/0.9.2/#files |
| Unicorn | 2.1.4 | GPL-2.0 | https://pypi.org/project/unicorn/2.1.4/#files |
| pefile, rich, typer, click, shellingham, markdown-it-py, mdurl | | MIT / BSD / ISC | https://pypi.org |
| pyelftools | | Public domain | https://pypi.org/project/pyelftools/ |
| Pygments | | BSD-2-Clause | https://pypi.org/project/Pygments/ |
| PySide6 / Qt (desktop binaries only) | | LGPL-3.0 | https://code.qt.io |
| llama.cpp (the engine; in the APK, downloaded by `setup-ai` elsewhere) | b12939 | MIT | https://github.com/ggml-org/llama.cpp |
| Chaquopy and CPython (APK only; the APK has no Unicorn) | | MIT / PSF | https://github.com/chaquo/chaquopy |

The Android libraries are built, unmodified, from the sources above with `packaging/build_native.sh` and
`packaging/build_llama.sh`.

## Models

DecompX does not redistribute any model. They are downloaded from Hugging Face when you ask for them.

| Model | License |
|---|---|
| [LLM4Decompile 1.3B v1.5](https://huggingface.co/LLM4Binary/llm4decompile-1.3b-v1.5) (GGUF by DevQuasar) | MIT on its model card; its repository also carries the DeepSeek license of the model it was built from, which restricts some uses |
| [Qwen3.5 2B](https://huggingface.co/unsloth/Qwen3.5-2B-GGUF) (optional assistant) | Apache-2.0 |
