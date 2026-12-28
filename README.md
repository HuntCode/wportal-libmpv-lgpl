# wportal-libmpv-lgpl

Reproducible **pure LGPL-2.1-or-later** `libmpv` (`v0.42.0`) shared builds for WPortal desktop URL playback — built strictly with `-Dgpl=false` and an embedded pure LGPL-2.1 **FFmpeg `8.1.4`** (`CONFIG_GPL=0`, `CONFIG_NONFREE=0`, `CONFIG_LGPLV3=0`, `CONFIG_LIBOPENH264=0`).

## Compliance Guarantees

Every release artifact passes automated binary & runtime verification (`scripts/audit_libmpv.py`):

- **Pure LGPL-2.1-or-later**: zero `--enable-gpl`, `--enable-nonfree`, `--enable-version3`, `libx264`, `libx265`, or `libfdk-aac`.
- **Zero `libopenh264`**: zero `openh264`, `libopenh264`, `CWelsDecoder`, or `H264SVCEncoder` symbols anywhere inside `libmpv-2.dll`.
- **Self-contained Windows DLL**: zero MinGW / MSYS2 runtime DLL dependencies (`libgcc`, `libstdc++`, `libwinpthread`, etc.) — links only native Windows OS DLLs and UCRT, verified by live `ctypes.CDLL` loading + `mpv_create` / `mpv_initialize` smoke test outside MSYS2.
- **Native Windows Capabilities**:
  - HTTPS / HLS / MP4 / MKV / MPEG-TS network streaming via native Windows Schannel (`--enable-schannel`) + `zlib`
  - Hardware video decoding via D3D11VA & DXVA2 (`d3d-hwaccel`, `d3d9-hwaccel`)
  - GPU rendering via OpenGL (`vo=gpu` / `gl-win32` / `gl-dxinterop`) + `mpv_render_context` OpenGL API (`plain-gl`)
  - Native Windows WASAPI audio (`wasapi`) & DirectWrite subtitle rendering (`libass` + `freetype` + `harfbuzz` + `fribidi`)

## Corresponding Source & Licensing

- **mpv**: LGPL-2.1-or-later (when built with `-Dgpl=false`) — https://github.com/mpv-player/mpv
- **FFmpeg**: LGPL-2.1-or-later — https://ffmpeg.org/
- **libplacebo**: LGPL-2.1-or-later — https://code.videolan.org/videolan/libplacebo
- **FriBidi**: LGPL-2.1-or-later — https://github.com/fribidi/fribidi
- **libass**: ISC — https://github.com/libass/libass
- **HarfBuzz**: MIT — https://github.com/harfbuzz/harfbuzz
- **FreeType**: FreeType License (FTL) — https://freetype.org/
- **zlib**: Zlib License — https://zlib.net/
