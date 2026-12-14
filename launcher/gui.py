"""Minimal tkinter GUI (stdlib). CLI is the primary interface in v0.1;
this is a profile list + launch button, nothing more."""
from __future__ import annotations

import threading

from .profiles import ProfileStore


def run_gui(store: ProfileStore) -> int:
    try:
        import tkinter as tk
        from tkinter import messagebox
    except ImportError:
        print("tkinter not available on this Python; use the CLI instead.")
        return 1

    root = tk.Tk()
    root.title("Dost")
    root.geometry("420x320")
    listbox = tk.Listbox(root)
    listbox.pack(fill="both", expand=True, padx=8, pady=8)

    def refresh() -> None:
        listbox.delete(0, "end")
        for profile in store.list():
            listbox.insert("end", f"{profile.name}  (proxy: {profile.proxy_mode})")

    def launch_selected() -> None:
        selection = listbox.curselection()
        if not selection:
            return
        name = store.list()[selection[0]].name
        threading.Thread(target=_launch, args=(name,), daemon=True).start()

    def _launch(name: str) -> None:
        try:
            store.launch(name)
        except Exception as exc:  # surfaced to the user, not swallowed
            root.after(0, lambda: messagebox.showerror("Launch failed", str(exc)))

    tk.Button(root, text="Launch selected profile", command=launch_selected).pack(pady=4)
    tk.Button(root, text="Refresh", command=refresh).pack(pady=4)
    refresh()
    root.mainloop()
    return 0
