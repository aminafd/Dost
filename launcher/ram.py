"""Live RAM per profile process tree (stdlib only).

POSIX: /proc/<pid>/status VmRSS summed over the tree (ppid scan).
Windows: GetProcessMemoryInfo WorkingSetSize via ctypes with
64-bit-safe HANDLE signatures. psutil, if installed, is used as a
fallback only -- never required.
"""
from __future__ import annotations

import os
from pathlib import Path

from .hibernation import process_tree_pids


def _posix_snapshot() -> list[tuple[int, int]]:
    pairs = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text()
            # comm may contain spaces/parens; fields after last ')'
            rest = stat.rsplit(")", 1)[1].split()
            ppid = int(rest[1])
            pairs.append((int(entry.name), ppid))
        except (OSError, ValueError, IndexError):
            continue
    return pairs


def _posix_rss(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _windows_rss(pid: int) -> int:
    import ctypes
    from ctypes import wintypes
    from .hibernation import _windows_kernel32

    class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                    ("PrivateUsage", ctypes.c_size_t)]

    kernel32 = _windows_kernel32()
    psapi = ctypes.windll.psapi  # type: ignore[attr-defined]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
        wintypes.DWORD]
    # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    handle = kernel32.OpenProcess(0x0400 | 0x0010, False, pid)
    if not handle:
        return 0
    try:
        counters = PROCESS_MEMORY_COUNTERS_EX()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters),
                                      counters.cb):
            return int(counters.WorkingSetSize)
        return 0
    finally:
        kernel32.CloseHandle(handle)


def process_tree_rss(root_pid: int, snapshot=None, rss_fn=None) -> int:
    """Total resident bytes for root + descendants (0 if unknown)."""
    if rss_fn is None and snapshot is None:
        try:
            import psutil  # optional; stdlib paths below are primary
            proc = psutil.Process(root_pid)
            total = proc.memory_info().rss
            for child in proc.children(recursive=True):
                try:
                    total += child.memory_info().rss
                except Exception:
                    continue
            return int(total)
        except Exception:
            pass
    if snapshot is None:
        if os.name == "nt":
            from .hibernation import _windows_snapshot
            snapshot = _windows_snapshot()
        elif Path("/proc").is_dir():
            snapshot = _posix_snapshot()
        else:
            return 0
    if rss_fn is None:
        rss_fn = _windows_rss if os.name == "nt" else _posix_rss
    return sum(rss_fn(pid) for pid in process_tree_pids(root_pid, snapshot))


def format_bytes(n: int) -> str:
    if n <= 0:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"
