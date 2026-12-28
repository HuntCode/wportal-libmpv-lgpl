#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Binary compliance, dependency, export, and live runtime smoke audit for
pure-LGPLv2.1 no-openh264 Windows libmpv-2.dll builds.
"""

import argparse
import ctypes
import re
import struct
import subprocess
import sys
from pathlib import Path

FORBIDDEN_MARKERS = (
    b"--enable-gpl",
    b"--enable-nonfree",
    b"--enable-version3",
    b"nonfree and unredistributable",
    b"--enable-libx264",
    b"--enable-libx265",
    b"--enable-libfdk-aac",
    b"--enable-libopenh264",
    b"libopenh264",
    b"openh264",
    b"cwelsdecoder",
    b"h264svcencoder",
)

FORBIDDEN_DLL_PREFIXES = (
    "libgcc",
    "libstdc++",
    "libwinpthread",
    "libpthread",
    "zlib",
    "libz",
    "libbz2",
    "liblzma",
    "libiconv",
    "libopenh264",
    "libass",
    "libfreetype",
    "libharfbuzz",
    "libfribidi",
    "libplacebo",
    "libbrotli",
    "libpng",
    "libglib",
    "libintl",
    "avcodec",
    "avformat",
    "avutil",
)


def _parse_pe64_exports(dll_path: Path) -> list[str]:
    data = dll_path.read_bytes()
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off : pe_off + 4] == b"PE\x00\x00", f"Not a PE file: {dll_path}"
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    assert magic == 0x20B, f"Not PE32+ (64-bit) DLL: {dll_path}"
    exp_rva, _ = struct.unpack_from("<II", data, opt_off + 112)
    if not exp_rva:
        return []

    sec_off = opt_off + opt_sz
    sections = []
    for i in range(num_sec):
        s = sec_off + i * 40
        vsize, vrva, rsize, roff = struct.unpack_from("<IIII", data, s + 8)
        sections.append((vrva, max(vsize, rsize), roff))

    def rva_to_off(rva: int) -> int:
        for vrva, span, roff in sections:
            if vrva <= rva < vrva + span:
                return roff + (rva - vrva)
        raise ValueError(f"Unmapped RVA {hex(rva)}")

    eo = rva_to_off(exp_rva)
    num_names = struct.unpack_from("<I", data, eo + 24)[0]
    names_rva = struct.unpack_from("<I", data, eo + 32)[0]
    names_off = rva_to_off(names_rva)
    exports: list[str] = []
    for i in range(num_names):
        nrva = struct.unpack_from("<I", data, names_off + i * 4)[0]
        no = rva_to_off(nrva)
        end = data.index(b"\x00", no)
        exports.append(data[no:end].decode("ascii", errors="replace"))
    return exports


def extract_exports_and_write_def(dll_path: Path, def_path: Path, objdump: str) -> list[str]:
    del objdump  # PE32+ export table is parsed directly without relying on objdump output formatting
    exports = _parse_pe64_exports(dll_path)
    mpv_exports = sorted({sym for sym in exports if sym.startswith("mpv_")})
    assert len(mpv_exports) >= 25, f"Unexpectedly few mpv_* exports ({len(mpv_exports)} / total {len(exports)}) in {dll_path.name}"
    for req in ("mpv_create", "mpv_initialize", "mpv_command_async", "mpv_terminate_destroy", "mpv_render_context_create"):
        assert req in mpv_exports, f"Missing required export {req!r} in {dll_path.name}"
    def_lines = [f"LIBRARY {dll_path.name}", "EXPORTS"] + [f"    {sym}" for sym in mpv_exports]
    def_path.write_text("\n".join(def_lines) + "\n", encoding="utf-8", newline="\n")
    print(f"[AUDIT] Wrote {len(mpv_exports)} mpv_* exports (of {len(exports)} total) to {def_path}")
    return mpv_exports


def audit_dll(dll_path: Path, objdump: str) -> None:
    assert dll_path.is_file(), f"Missing {dll_path}"
    raw = dll_path.read_bytes()
    raw_lower = raw.lower()

    for marker in FORBIDDEN_MARKERS:
        assert marker.lower() not in raw_lower, f"Forbidden marker {marker!r} found in {dll_path.name}"

    assert b"LGPL version 2.1" in raw, f"Missing 'LGPL version 2.1' marker in {dll_path.name}"

    out = subprocess.check_output([objdump, "-p", str(dll_path)], text=True, errors="replace")
    dlls = [m.group(1) for m in re.finditer(r"DLL Name:\s*(\S+)", out)]
    print(f"[AUDIT] {dll_path.name} ({dll_path.stat().st_size / 1048576:.2f} MB) DLL imports: {dlls}")
    for d in dlls:
        dl = d.lower()
        assert not dl.startswith(FORBIDDEN_DLL_PREFIXES), (
            f"Forbidden non-system runtime DLL dependency {d!r} in {dll_path.name}"
        )

    # Live runtime load + mpv lifecycle smoke test (proves zero missing DLLs on clean Windows)
    lib = ctypes.CDLL(str(dll_path.resolve()))
    lib.mpv_client_api_version.restype = ctypes.c_ulong
    lib.mpv_create.restype = ctypes.c_void_p
    lib.mpv_set_option_string.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.mpv_set_option_string.restype = ctypes.c_int
    lib.mpv_initialize.argtypes = [ctypes.c_void_p]
    lib.mpv_initialize.restype = ctypes.c_int
    lib.mpv_get_property_string.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.mpv_get_property_string.restype = ctypes.c_void_p
    lib.mpv_free.argtypes = [ctypes.c_void_p]
    lib.mpv_terminate_destroy.argtypes = [ctypes.c_void_p]

    api_ver = lib.mpv_client_api_version()
    assert (api_ver >> 16) == 2, f"Unexpected mpv client API major version: {hex(api_ver)}"
    ctx = lib.mpv_create()
    assert ctx, "mpv_create() returned NULL"
    try:
        assert lib.mpv_set_option_string(ctx, b"vo", b"null") == 0
        assert lib.mpv_set_option_string(ctx, b"ao", b"null") == 0
        assert lib.mpv_initialize(ctx) == 0, "mpv_initialize() failed"

        def get_prop(name: bytes) -> str:
            ptr = lib.mpv_get_property_string(ctx, name)
            if not ptr:
                return ""
            try:
                return ctypes.cast(ptr, ctypes.c_char_p).value.decode("utf-8", errors="replace")
            finally:
                lib.mpv_free(ptr)

        mpv_ver = get_prop(b"mpv-version")
        ff_ver = get_prop(b"ffmpeg-version")
        print(f"[SMOKE] Loaded live {dll_path.name}: api={api_ver >> 16}.{api_ver & 0xFFFF}, mpv={mpv_ver}, ffmpeg={ff_ver}")
        assert mpv_ver, "Empty mpv-version property"
        assert ff_ver, "Empty ffmpeg-version property"
    finally:
        lib.mpv_terminate_destroy(ctx)

    print(f"[PASS] Pure-LGPLv2.1 no-openh264 audit & runtime smoke passed for {dll_path.name}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dll", required=True, type=Path)
    parser.add_argument("--write-def", type=Path, default=None)
    parser.add_argument("--objdump", default="objdump")
    args = parser.parse_args()
    if args.write_def:
        extract_exports_and_write_def(args.dll, args.write_def, args.objdump)
    audit_dll(args.dll, args.objdump)
    return 0


if __name__ == "__main__":
    sys.exit(main())
