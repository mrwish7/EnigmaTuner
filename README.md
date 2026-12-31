<p align="center"><img src="assets/icon.png" width="96" alt="EnigmaTuner icon"></p>

# EnigmaTuner

EnigmaTuner is a Windows app that turns an Enigma2 satellite receiver into a network data feed.
It tunes the receiver directly over SSH, with no channel list needed. It shows what's on the
transponder, forwards IP-over-satellite (MPE) streams to your local network, and converts DAB
ETI feeds to EDI for software DAB players.

It is a single `EnigmaTuner.exe` with nothing to install.

## Features

- **Direct tuning:** frequency, polarisation and symbol rate, with optional system (DVB-S/S2),
  modulation, FEC, LNB, DiSEqC port, input stream (ISI) and PLS (root, gold or combo code).
  Shows lock, signal level and SNR, and keeps a list of recently used transponders.
- **Service list:** built from PAT, PMT and SDT. On transponders with no PAT it reads SAP
  announcements on PID 4152. Data PIDs are probed automatically to find what they carry.
- **MPE / IP streams:** decodes DVB multiprotocol encapsulation and forwards each multicast
  stream to your network on the interface you choose. Copy buttons give the receive address in
  the form players expect, and SDP files can be saved for RTP streams. If a feed's section CRCs
  are known to be wrong, you can tell EnigmaTuner to ignore them for that PID (at your own risk).
  IPv4 header checksums are still checked.
- **DAB ETI to EDI:** detects DAB ensembles carried as ETI in a TS PID and serves them as EDI
  over TCP (eti2edi style, starting at port 9201) and/or UDP multicast, with optional PFT. It
  also shows the ensemble and service labels. Supported formats:

  | Format | How it is carried | Example |
  |---|---|---|
  | ETI-NA (G.704) | E1 frames packed into a TS PID, at any bit offset, normal or inverted | 28.2°E 11425 H, 5°W 12564 V (PLS) |
  | ETI-NI "V.11" | One ETI-NI frame (FC to TIST) per TS payload unit | 9°E 11727 V |
  | EDI in MPE | Already EDI; forwarded as an IP stream | 23.5°E 12168 V |

## How it works

When you connect, EnigmaTuner logs in to the receiver over SSH and copies a small Python helper,
`box/e2tune.py`, to `/tmp`. The helper is built into the exe. It drives the Linux DVB API v5
directly and sends the selected PIDs back over the SSH channel. EnigmaTuner does all the
decoding on the PC.

enigma2 holds on to the tuner, so the helper stops it (`init 4`) while EnigmaTuner is connected.
It restarts it (`init 3`) when you disconnect or close the app, or if the connection drops for
20 seconds. **The receiver can't be used for TV while EnigmaTuner is connected.**

## Requirements

**PC:** Windows 10 or 11 (64-bit) with OpenGL 3.0. That covers any normal PC; it may not work
inside a virtual machine or over Remote Desktop.

**Receiver:** an Enigma2 box (openATV, OpenPLi and similar) with:

- SSH access as root, with a password
- Python 2.7 or 3 (present on current images)
- the Linux DVB API v5

**Tested on:** Octagon SF8008 mini (openATV 7.5, Si2166 tuner, HiSilicon demux). Other boxes
should work, but tuner drivers vary, especially for PLS and multistream. Reports are welcome.

## Getting started

1. Download `EnigmaTuner.zip` from the [Releases](../../releases) page and unzip it anywhere.
2. Run `EnigmaTuner.exe`. Windows SmartScreen may warn about an unrecognised app because the exe
   isn't code-signed. Choose **More info → Run anyway**.
3. Open **Settings** and enter the receiver's IP address, SSH user and password. Change
   frontend/demux only if the box has more than one tuner and you want a different one.
4. Click **Connect**, enter a transponder and tune.
5. Use the **Services**, **IP streams** and **DAB** tabs to see what's there and to start
   forwards. The **Log** tab shows what the helper and decoders are doing.

Windows Firewall will ask for permission the first time an EDI TCP output starts listening.
Allow it if other machines need to connect.

### Settings and privacy

Settings are stored in `%APPDATA%\EnigmaTuner\config.ini`. The SSH password is encrypted with
Windows DPAPI, so only your Windows account can read it. Nothing is sent anywhere except to your
receiver and to the network outputs you start.

### Receiving forwarded streams

Streams are sent from the interface chosen under **Settings → Forwarding**. The default, "System
default", suits most setups. If you choose loopback (127.0.0.1), receivers on the same PC must
join the group on 127.0.0.1 too. The Copy buttons add `?iface=127.0.0.1` for players that
understand it.

## Building from source

The release exe is built with [MSYS2](https://www.msys2.org/) (UCRT64 environment). Every
library is linked statically, so the result needs no DLLs.

```sh
pacman -S --needed mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,SDL2,libssh2,openssl,zlib}
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Dear ImGui is fetched by CMake at configure time. Add `-DENIGMATUNER_VERSION=x.y.z` to set
the version shown in the title bar and the exe's properties.

The CMake file also has a Linux branch (using pkg-config for SDL2 and libssh2), but only the
Windows build is tested.

### Command-line test modes

These are for development and print their results to the console:

```sh
# Decode a TS capture: services, MPE streams, ETI detection
EnigmaTuner.exe --test-file capture.ts [--write-eti PID out.eti] [--ignore-crc PID]

# Tune the receiver and report what is found, without saving any settings
EnigmaTuner.exe --test-box 11425 H 27500 [--secs 30] [--eti] [--fwd] [--probe PID]
                [--isi N] [--pls gold:131070] [--ignore-crc PID] [--iface IP]
                [--host IP] [--password PW]
```

## Releases

Pushing a version tag builds the exe on GitHub Actions and publishes a release:

```sh
git tag v0.2.0
git push origin v0.2.0
```

The release contains `EnigmaTuner.zip`, which holds the exe, `README.md`, `LICENSE`,
`THIRD_PARTY_NOTICES.md` and the `LICENSES/` folder. See `.github/workflows/release.yml`.

## Licence

EnigmaTuner is released under the [MIT licence](LICENSE).

The exception is `src/dab/na2ni.cpp` and `src/dab/na2ni.h`, which are ported from eti-tools and
remain under the [Mozilla Public License 2.0](LICENSES/MPL-2.0.txt).

## Acknowledgements

EnigmaTuner is built on these open-source projects:

- **[eti-tools](https://github.com/piratfm/eti-tools)** by piratfm and contributors. The ETI-NA
  (G.704) to ETI-NI converter is a port of its `na2ni.c` (MPL-2.0).
- **[Dear ImGui](https://github.com/ocornut/imgui)** by Omar Cornut and contributors: user
  interface (MIT).
- **[SDL2](https://www.libsdl.org/)**: window, input and OpenGL (zlib licence).
- **[libssh2](https://libssh2.org/)**: SSH client (BSD-3-Clause).
- **[OpenSSL](https://www.openssl.org/)**: cryptography for libssh2 (Apache-2.0).
- **[zlib](https://zlib.net/)** by Jean-loup Gailly and Mark Adler (zlib licence).
- **[MinGW-w64](https://www.mingw-w64.org/)** and the **[MSYS2](https://www.msys2.org/)**
  toolchain, which supply the C runtime, winpthreads and the GCC runtime.

Full licence texts are in [LICENSES/](LICENSES/), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
lists what each component is used for.

Also with thanks to:

- **[tsniv2ni](https://github.com/newspaperman/tsniv2ni)** by newspaperman, which documents the
  ETI-NI "V.11" carriage. EnigmaTuner's V.11 support was written independently; none of
  tsniv2ni's code is used. Its output was checked against tsniv2ni.
- The **enigma2** project, whose convention for packing PLS mode and code into the DVB stream ID
  EnigmaTuner follows on older kernels.
- The ETSI and EBU specifications behind it all: EN 300 401 (DAB), EN 300 799 (ETI),
  TS 102 693 and TS 102 821 (EDI and DCP/PFT), TS 101 756 (DAB character sets), EN 300 468
  (DVB SI), EN 301 192 (DVB data broadcasting, MPE) and EN 302 307 (DVB-S2). Also
  RFC 2974 (SAP) and RFC 4566 (SDP).
