#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Binary compliance, dependency, export, and live runtime smoke audit for
pure-LGPLv2.1 no-openh264 Windows libmpv-2.dll builds.
"""

import argparse
import ctypes
import re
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


def extract_exports_and_write_def(dll_path: Path, def_path: Path, objdump: str) -> list[str]:
    out = subprocess.check_output([objdump, "-p", str(dll_path)], text=True, errors="replace")
    exports: list[str] = []
    in_exports = False
    for line in out.splitlines():
        if "[Ordinal/Name Pointer] Table" in line:
            in_exports = True
            continue
        if in_exports:
            m = re.match(r"^\s*\[\s*\d+\]\s+([A-Za-z0-9_@]+)\s*$", line)
            if m:
                exports.append(m.group(1))
            elif line.strip() == "" and exports:
                break
    assert len(exports) >= 25, f"Unexpectedly few exports ({len(exports)}) in {dll_path.name}"
    for req in ("mpv_create", "mpv_initialize", "mpv_command_async", "mpv_terminate_destroy", "mpv_render_context_create"):
        assert req in exports, f"Missing required export {req!r} in {dll_path.name}"
    def_lines = [f"LIBRARY {dll_path.name}", "EXPORTS"] + [f"    {sym}" for sym in sorted(set(exports))]
    def_path.write_text("\n".join(def_lines) + "\n", encoding="utf-8", newline="\n")
    print(f"[AUDIT] Wrote {len(exports)} exports to {def_path}")
    return exports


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
