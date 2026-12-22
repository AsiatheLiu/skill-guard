"""Optional extra check via the antimalware interface on Windows."""
from __future__ import annotations

import ctypes as c
import os


def scan_buffers(files: dict[str, bytes]) -> list[tuple[str, str, str, int]]:
    if os.name != "nt":
        raise OSError("AMSI requires Windows")
    lib = c.WinDLL("amsi.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    context = c.c_void_p()
    init, scan, close = lib.AmsiInitialize, lib.AmsiScanBuffer, lib.AmsiUninitialize
    init.argtypes = [c.c_wchar_p, c.POINTER(c.c_void_p)]
    init.restype = c.c_long
    scan.argtypes = [c.c_void_p, c.c_void_p, c.c_ulong, c.c_wchar_p, c.c_void_p, c.POINTER(c.c_int)]
    scan.restype = c.c_long
    close.argtypes = [c.c_void_p]
    close.restype = None
    if init("Codex-Skill-Guard", c.byref(context)) != 0 or not context.value:
        raise OSError("AMSI unavailable")
    try:
        findings = []
        for path, data in files.items():
            if not data:
                continue
            result = c.c_int(-1)
            if scan(context, data, len(data), path, None, c.byref(result)) != 0 or result.value < 0:
                raise OSError("AMSI scan failed")
            if result.value >= 32768:
                findings.append(("BLOCK", path, "Windows 反恶意软件接口报告威胁", 0))
            elif result.value > 1:
                findings.append(("REVIEW", path, "Windows 安全策略阻止或风险值需复核", 0))
        return findings
    finally:
        close(context)
