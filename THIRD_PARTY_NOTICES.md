# Third-party notices

EnigmaTuner's own code is under the MIT licence (see `LICENSE`). The Windows release
`EnigmaTuner.exe` is statically linked and so also contains the components below. Each one's
full licence text is in the `LICENSES/` folder, which comes with the source and with every
release download.

| Component | Used for | Licence | Licence text |
|---|---|---|---|
| [eti-tools](https://github.com/piratfm/eti-tools) `na2ni.c` | ETI-NA (G.704) to ETI-NI conversion, ported into `src/dab/na2ni.cpp` | MPL-2.0 | `LICENSES/MPL-2.0.txt` |
| [Dear ImGui](https://github.com/ocornut/imgui) | User interface | MIT | `LICENSES/DearImGui-MIT.txt` |
| [SDL2](https://www.libsdl.org/) | Window, input and OpenGL context | zlib | `LICENSES/SDL2-Zlib.txt` |
| [libssh2](https://libssh2.org/) | SSH connection to the receiver | BSD-3-Clause | `LICENSES/libssh2-BSD-3-Clause.txt` |
| [OpenSSL](https://www.openssl.org/) | Cryptography for libssh2 | Apache-2.0 | `LICENSES/OpenSSL-Apache-2.0.txt` |
| [zlib](https://zlib.net/) | Compression for libssh2 | zlib | `LICENSES/zlib.txt` |
| [MinGW-w64](https://www.mingw-w64.org/) runtime and winpthreads | C runtime start-up and threads | BSD-style and MIT (several notices; see files) | `LICENSES/MinGW-w64-runtime.txt`, `LICENSES/winpthreads.txt` |
| GCC runtime (libgcc, libstdc++) | C++ standard library | GPL-3.0 with GCC Runtime Library Exception | `LICENSES/GCC-runtime-exception.txt` |

## eti-tools (MPL-2.0)

`src/dab/na2ni.cpp` and `src/dab/na2ni.h` are a port of `na2ni.c` from eti-tools by piratfm
and contributors. The port turns the blocking reader into a streaming state machine,
resynchronises instead of exiting, and extracts frames at any bit offset.

These two files stay under the Mozilla Public License 2.0. Their source code is in this
repository, and the original is at https://github.com/piratfm/eti-tools. The rest of
EnigmaTuner is a separate work under MIT, as MPL-2.0 section 3.3 allows.

## GCC runtime

libgcc and libstdc++ are linked under the GCC Runtime Library Exception. It places no licence
conditions on EnigmaTuner itself. The exception text is included for reference.

## System components (not included)

EnigmaTuner uses Windows' own DLLs (the Universal C Runtime, OpenGL, Winsock, IP Helper and
DPAPI) and the Segoe UI and Consolas fonts already installed with Windows. None of these is
shipped with EnigmaTuner.
