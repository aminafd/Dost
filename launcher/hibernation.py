"""Idle-profile hibernation (POSIX SIGSTOP/SIGCONT, Windows NtSuspendProcess).

Limits, honestly: "idle" here means "no launcher interaction recorded for
N seconds" (launch/resume timestamps in a registry file), NOT real window
focus or CPU activity -- the launcher cannot see inside the browser.
Suspending a browser freezes it mid-state; some sites and timers will
notice the time jump on resume. Windows parity (v0.2) uses ctypes:
Toolhelp32 snapshot to enumerate the process tree, then
NtSuspendProcess/NtResumeProcess (ntdll) per process. Job Objects are
future work. NtSuspendProcess is undocumented but long-stable; if it
fails, suspend raises rather than pretending.
"""
from __future__ import annotations

import json
import os
import signal
import time
from pathlib import Path


def process_tree_pids(root_pid: int, snapshot: list[tuple[int, int]]) -> list[int]:
    """All PIDs in root's tree (root first) from (pid, ppid) pairs.
    Pure function so the Windows tree logic is unit-testable anywhere."""
    children: dict[int, list[int]] = {}
    for pid, ppid in snapshot:
        children.setdefault(ppid, []).append(pid)
    order, queue, seen = [], [root_pid], set()
    while queue:
        pid = queue.pop(0)
        if pid in seen:
            continue
        seen.add(pid)
        order.append(pid)
        queue.extend(children.get(pid, []))
    return order


def _windows_kernel32():
    """kernel32 with 64-bit-safe signatures.

    HANDLE restype/argtypes MUST be set: ctypes defaults restype to
    32-bit c_int, which truncates 64-bit HANDLEs from
    CreateToolhelp32Snapshot/OpenProcess on 64-bit Windows."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.Process32First.restype = wintypes.BOOL
    kernel32.Process32Next.restype = wintypes.BOOL
    return kernel32


def _windows_snapshot() -> list[tuple[int, int]]:
    """(pid, ppid) for every process via Toolhelp32 (Windows only)."""
    import ctypes
    from ctypes import wintypes

    class PROCESSENTRY32(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", ctypes.c_char * 260)]

    kernel32 = _windows_kernel32()
    snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if not snap or snap == -1:
        raise RuntimeError("CreateToolhelp32Snapshot failed")
    pairs = []
    try:
        entry = PROCESSENTRY32()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32)
        ok = kernel32.Process32First(snap, ctypes.byref(entry))
        while ok:
            pairs.append((entry.th32ProcessID, entry.th32ParentProcessID))
            ok = kernel32.Process32Next(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return pairs


def _windows_action_one(resume: bool):
    import ctypes
    kernel32 = _windows_kernel32()
    ntdll = ctypes.windll.ntdll  # type: ignore[attr-defined]
    from ctypes import wintypes
    action = ntdll.NtResumeProcess if resume else ntdll.NtSuspendProcess
    action.restype = ctypes.c_long  # NTSTATUS
    action.argtypes = [wintypes.HANDLE]

    def act(pid: int) -> None:
        handle = kernel32.OpenProcess(0x0800, False, pid)  # PROCESS_SUSPEND_RESUME
        if not handle:
            raise RuntimeError(f"OpenProcess failed for pid {pid}")
        try:
            status = action(handle)
            if status != 0:
                raise RuntimeError(
                    f"Nt{'Resume' if resume else 'Suspend'}Process "
                    f"failed for pid {pid} (status {status:#x})")
        finally:
            kernel32.CloseHandle(handle)
    return act


def _windows_suspend_tree(root_pid: int, resume: bool = False,
                          snapshot=None, suspend_one=None) -> list[int]:
    """Suspend/resume root + descendants, best-effort per process.

    A short-lived child exiting mid-loop must not abort the walk and
    leave earlier children frozen while the browser runs: per-process
    errors are collected and the walk continues. Only failure on the
    ROOT is fatal -- and then already-suspended children are resumed
    so the tree is never left half-frozen. Returns PIDs acted on.
    snapshot/suspend_one are injectable for tests."""
    pids = process_tree_pids(root_pid, snapshot if snapshot is not None
                             else _windows_snapshot())
    # Suspend children first, resume root first, so nothing spawns into
    # a half-frozen tree.
    ordered = pids if resume else list(reversed(pids))
    _injected = suspend_one is not None
    if suspend_one is None:
        suspend_one = _windows_action_one(resume)
    done, errors = [], []
    for pid in ordered:
        try:
            suspend_one(pid)
            done.append(pid)
        except Exception as exc:  # child exited / access denied: continue
            errors.append((pid, exc))
    root_failed = any(pid == root_pid for pid, _ in errors)
    if root_failed:
        if not resume and done:
            # Roll back: resume what we froze, never half-freeze.
            # Injected suspend_one (tests) doubles as the rollback
            # callable; the real path needs the resume action.
            rollback = suspend_one if _injected else _windows_action_one(True)
            for pid in done:
                try:
                    rollback(pid)
                except Exception:
                    pass
        raise RuntimeError(
            f"could not {'resume' if resume else 'suspend'} root pid "
            f"{root_pid}: {dict(errors)[root_pid]}")
    return done


def _windows_terminate_tree(root_pid: int, snapshot=None,
                            terminate_one=None) -> list[int]:
    """Terminate root + descendants, children first, best-effort.
    Killing only the root orphans Windows GPU/content children (or
    leaves them stuck suspended)."""
    pids = process_tree_pids(root_pid, snapshot if snapshot is not None
                             else _windows_snapshot())
    if terminate_one is None:
        kernel32 = _windows_kernel32()

        def terminate_one(pid: int) -> None:
            handle = kernel32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
            if not handle:
                raise RuntimeError(f"OpenProcess failed for pid {pid}")
            try:
                if not kernel32.TerminateProcess(handle, 0):
                    raise RuntimeError(f"TerminateProcess failed for pid {pid}")
            finally:
                kernel32.CloseHandle(handle)
    done = []
    for pid in reversed(pids):  # children first, root last
        try:
            terminate_one(pid)
            done.append(pid)
        except Exception:
            continue  # already gone is fine when closing
    return done


class HibernationManager:
    def __init__(self, home: Path):
        self.registry_path = Path(home) / "running.json"

    def _load(self) -> dict:
        if self.registry_path.exists():
            return json.loads(self.registry_path.read_text())
        return {}

    def _save(self, data: dict) -> None:
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        self.registry_path.write_text(json.dumps(data, indent=2))

    def register(self, name: str, pid: int) -> None:
        data = self._load()
        data[name] = {"pid": pid, "last_active": time.time(), "suspended": False}
        self._save(data)

    def touch(self, name: str) -> None:
        data = self._load()
        if name in data:
            data[name]["last_active"] = time.time()
            self._save(data)

    def unregister(self, name: str) -> None:
        data = self._load()
        data.pop(name, None)
        self._save(data)

    def idle_profiles(self, idle_seconds: float, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        return [name for name, info in self._load().items()
                if not info.get("suspended") and now - info["last_active"] >= idle_seconds]

    def _signal(self, name: str, sig: int) -> None:
        data = self._load()
        if name not in data:
            raise KeyError(f"profile not registered as running: {name}")
        pid = data[name]["pid"]
        # Browsers are launched in their own session/process group
        # (start_new_session=True), so signal the whole group: Firefox
        # content/GPU children must freeze too, not just the main PID.
        # Only killpg when the browser is its group leader, so we can
        # never signal Dost's own group by mistake. Windows has no
        # SIGSTOP/killpg; Windows uses NtSuspendProcess tree suspend
        # (see _windows_suspend_tree), close falls back to os.kill.
        if hasattr(os, "killpg") and hasattr(os, "getpgid"):
            try:
                pgid = os.getpgid(pid)
            except (ProcessLookupError, PermissionError):
                pgid = None
            if pgid is not None and pgid == pid and pgid != os.getpgid(0):
                os.killpg(pgid, sig)
                return
        os.kill(pid, sig)

    def suspend(self, name: str) -> None:
        if os.name == "nt":
            self._windows(name, resume=False)
        elif hasattr(signal, "SIGSTOP"):
            self._signal(name, signal.SIGSTOP)
        else:
            raise RuntimeError("suspend not supported on this platform")
        data = self._load()
        data[name]["suspended"] = True
        self._save(data)

    def resume(self, name: str) -> None:
        if os.name == "nt":
            self._windows(name, resume=True)
        elif hasattr(signal, "SIGCONT"):
            self._signal(name, signal.SIGCONT)
        else:
            raise RuntimeError("resume not supported on this platform")
        data = self._load()
        data[name]["suspended"] = False
        data[name]["last_active"] = time.time()
        self._save(data)

    def _windows(self, name: str, resume: bool) -> None:
        data = self._load()
        if name not in data:
            raise KeyError(f"profile not registered as running: {name}")
        _windows_suspend_tree(data[name]["pid"], resume=resume)

    def close(self, name: str) -> None:
        data = self._load()
        if name not in data:
            raise KeyError(f"profile not registered as running: {name}")
        if os.name == "nt":
            # Whole tree, children first -- root-only kill orphans
            # GPU/content children (possibly stuck suspended).
            if data[name].get("suspended"):
                try:
                    _windows_suspend_tree(data[name]["pid"], resume=True)
                except Exception:
                    pass
            _windows_terminate_tree(data[name]["pid"])
        else:
            self._signal(name, signal.SIGTERM)
        self.unregister(name)

    def running(self) -> dict:
        """{name: {pid, suspended, last_active}} for the GUI/CLI."""
        return self._load()

    def hibernate_idle(self, idle_seconds: float) -> list[str]:
        done = []
        for name in self.idle_profiles(idle_seconds):
            self.suspend(name)
            done.append(name)
        return done
