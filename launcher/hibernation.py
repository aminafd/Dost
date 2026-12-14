"""Idle-profile hibernation (POSIX SIGSTOP/SIGCONT).

Limits, honestly: "idle" here means "no launcher interaction recorded for
N seconds" (launch/resume timestamps in a registry file), NOT real window
focus or CPU activity -- the launcher cannot see inside the browser.
Suspending a browser with SIGSTOP freezes it mid-state; some sites and
timers will notice the time jump on resume. Windows has no SIGSTOP
equivalent in stdlib, so suspend is POSIX-only there it raises.
"""
from __future__ import annotations

import json
import os
import signal
import time
from pathlib import Path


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
        # SIGSTOP/killpg in stdlib (Job Objects would be needed);
        # suspend/resume raise there, close falls back to os.kill.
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
        if not hasattr(signal, "SIGSTOP"):
            raise RuntimeError("suspend is POSIX-only (no SIGSTOP on this platform)")
        self._signal(name, signal.SIGSTOP)
        data = self._load()
        data[name]["suspended"] = True
        self._save(data)

    def resume(self, name: str) -> None:
        if not hasattr(signal, "SIGCONT"):
            raise RuntimeError("resume is POSIX-only (no SIGCONT on this platform)")
        self._signal(name, signal.SIGCONT)
        data = self._load()
        data[name]["suspended"] = False
        data[name]["last_active"] = time.time()
        self._save(data)

    def close(self, name: str) -> None:
        self._signal(name, signal.SIGTERM)
        self.unregister(name)

    def hibernate_idle(self, idle_seconds: float) -> list[str]:
        done = []
        for name in self.idle_profiles(idle_seconds):
            self.suspend(name)
            done.append(name)
        return done
