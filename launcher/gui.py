"""Minimal tkinter GUI (stdlib). CLI is the primary interface in v0.1;
this is a profile list + launch button, nothing more."""
from __future__ import annotations

import threading

from .profiles import ProfileStore


def schedule_error(root, showerror, message: str) -> None:
    """Queue an error dialog on the Tk thread.

    Takes the message as a plain string: capturing the exception object in
    a lambda scheduled from an except block is a bug, because Python
    deletes the except variable when the block exits (NameError later).
    """
    root.after(0, lambda msg=message: showerror("Launch failed", msg))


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
    launch_threads: list[threading.Thread] = []

    def refresh() -> None:
        listbox.delete(0, "end")
        for profile in store.list():
            listbox.insert("end", f"{profile.name}  (proxy: {profile.proxy_mode})")

    def launch_selected() -> None:
        selection = listbox.curselection()
        if not selection:
            return
        name = store.list()[selection[0]].name
        # Non-daemon: the launch thread owns tor/forwarder cleanup in its
        # finally block, so it must not be abandoned at interpreter exit.
        thread = threading.Thread(target=_launch, args=(name,), daemon=False)
        launch_threads.append(thread)
        thread.start()

    def _launch(name: str) -> None:
        try:
            store.launch(name)
        except Exception as exc:  # surfaced to the user, not swallowed
            schedule_error(root, messagebox.showerror, str(exc))

    def on_close() -> None:
        alive = [t for t in launch_threads if t.is_alive()]
        if alive:
            # Closing now would orphan the supervised tor/forwarder (or
            # kill them under a running browser). Keep the window until
            # the browser exits and cleanup has run.
            messagebox.showwarning(
                "Browser still running",
                "A profile browser is still running under Dost supervision "
                "(Tor/proxy cleanup runs when it exits). Close the browser "
                "first, then close Dost.")
            return
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    tk.Button(root, text="Launch selected profile", command=launch_selected).pack(pady=4)
    tk.Button(root, text="Refresh", command=refresh).pack(pady=4)
    refresh()
    root.mainloop()
    # Belt-and-braces: never exit while a launch thread still owns cleanup.
    for thread in launch_threads:
        thread.join()
    return 0
