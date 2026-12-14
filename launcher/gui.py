"""Tkinter dashboard GUI (stdlib only -- no CustomTkinter/PySide).

Profile table with proxy mode/tags/notes, create/edit/delete/clone
dialogs, paste-proxy field (host:port:user:pass and URL forms, parsed
by the same parser as the CLI), Test Proxy (exit IP/country/latency
through the forwarder) and Check Leak (exit IP + honest guidance: DNS/
WebRTC leaks can only be fully judged inside the browser, so the button
reports the exit IP and offers to open a leak-test page in the profile).

Launch threads are non-daemon and window close is blocked while a
supervised browser runs, preserving the v0.1.1 cleanup guarantees.
"""
from __future__ import annotations

import threading
import webbrowser

from . import engine as engine_mod
from .profiles import ProfileStore

LEAK_TEST_URL = "https://browserleaks.com/ip"


def schedule_error(root, showerror, message: str) -> None:
    """Queue an error dialog on the Tk thread.

    Takes the message as a plain string: capturing the exception object in
    a lambda scheduled from an except block is a bug, because Python
    deletes the except variable when the block exits (NameError later).
    """
    root.after(0, lambda msg=message: showerror("Launch failed", msg))


def schedule_info(root, showinfo, title: str, message: str) -> None:
    root.after(0, lambda t=title, m=message: showinfo(t, m))


def run_gui(store: ProfileStore) -> int:
    try:
        import tkinter as tk
        from tkinter import messagebox, simpledialog, ttk
    except ImportError:
        print("tkinter not available on this Python; use the CLI instead.")
        return 1

    root = tk.Tk()
    root.title("Dost — profile dashboard")
    root.geometry("820x480")
    launch_threads: list[threading.Thread] = []
    status = tk.StringVar(value="")

    columns = ("name", "proxy", "os", "tags", "notes")
    tree = ttk.Treeview(root, columns=columns, show="headings", height=14)
    for col, width in zip(columns, (160, 110, 90, 180, 260)):
        tree.heading(col, text=col.title())
        tree.column(col, width=width)
    tree.pack(fill="both", expand=True, padx=8, pady=8)
    tk.Label(root, textvariable=status, anchor="w").pack(fill="x", padx=8)

    def refresh() -> None:
        for row in tree.get_children():
            tree.delete(row)
        for p in store.list():
            tree.insert("", "end", iid=p.name,
                        values=(p.name, p.proxy_mode, p.os_name or "seeded",
                                ", ".join(p.tags), p.notes))
        plain = store.has_plaintext_credentials()
        status.set(f"{len(store.list())} profile(s)"
                   + (f" — WARNING: plaintext proxy credentials for "
                      f"{', '.join(plain)}; unlock vault to migrate"
                      if plain else ""))

    def selected() -> str | None:
        sel = tree.selection()
        return sel[0] if sel else None

    def run_bg(fn, done_title: str) -> None:
        def work():
            try:
                result = fn()
            except Exception as exc:
                schedule_error(root, messagebox.showerror, str(exc))
                return
            schedule_info(root, messagebox.showinfo, done_title, str(result))
            root.after(0, refresh)
        threading.Thread(target=work, daemon=True).start()

    # -- profile dialogs -------------------------------------------------
    def profile_dialog(existing=None) -> None:
        dialog = tk.Toplevel(root)
        dialog.title("Edit profile" if existing else "New profile")
        fields = {}
        rows = [("name", "Name", existing.name if existing else ""),
                ("proxy_mode", "Proxy (none/tor/custom)",
                 existing.proxy_mode if existing else "none"),
                ("proxy_url", "Proxy paste (host:port:user:pass or URL)",
                 existing.proxy_url if existing else ""),
                ("os_name", "OS (windows/macos/linux, blank=seeded)",
                 (existing.os_name or "") if existing else ""),
                ("tags", "Tags (comma-separated)",
                 ", ".join(existing.tags) if existing else ""),
                ("notes", "Notes", existing.notes if existing else "")]
        for i, (key, label, value) in enumerate(rows):
            tk.Label(dialog, text=label).grid(row=i, column=0, sticky="e",
                                              padx=6, pady=3)
            entry = tk.Entry(dialog, width=52)
            entry.insert(0, value)
            if key == "name" and existing:
                entry.config(state="disabled")
            entry.grid(row=i, column=1, padx=6, pady=3)
            fields[key] = entry

        def save() -> None:
            values = {k: e.get().strip() for k, e in fields.items()}
            tags = [t.strip() for t in values["tags"].split(",") if t.strip()]
            try:
                if existing:
                    store.update(existing.name, os_name=values["os_name"],
                                 proxy_mode=values["proxy_mode"] or None,
                                 proxy_url=values["proxy_url"] or None,
                                 tags=tags, notes=values["notes"])
                else:
                    store.create(values["name"], os_name=values["os_name"] or None,
                                 proxy_mode=values["proxy_mode"] or "none",
                                 proxy_url=values["proxy_url"],
                                 tags=tags, notes=values["notes"])
            except Exception as exc:
                messagebox.showerror("Profile", str(exc), parent=dialog)
                return
            dialog.destroy()
            refresh()

        tk.Button(dialog, text="Save", command=save).grid(
            row=len(rows), column=1, sticky="e", padx=6, pady=6)

    def new_profile() -> None:
        profile_dialog()

    def edit_profile() -> None:
        name = selected()
        if name:
            profile_dialog(store.get(name))

    def delete_profile() -> None:
        name = selected()
        if name and messagebox.askyesno(
                "Delete profile", f"Delete {name!r} and its browser data?"):
            store.delete(name)
            refresh()

    def clone_profile() -> None:
        name = selected()
        if not name:
            return
        new_name = simpledialog.askstring("Clone profile", "New profile name:",
                                          initialvalue=f"{name}-copy")
        if new_name:
            copy_session = messagebox.askyesno(
                "Clone profile", "Also copy cookies/session?")
            run_bg(lambda: f"cloned to {store.clone(name, new_name, copy_session).name}",
                   "Clone")

    # -- launch / test / leak ---------------------------------------------
    def launch_selected(extra_args=None) -> None:
        name = selected()
        if not name:
            return
        # Non-daemon: the launch thread owns tor/forwarder cleanup in its
        # finally block, so it must not be abandoned at interpreter exit.
        thread = threading.Thread(target=_launch, args=(name, extra_args),
                                  daemon=False)
        launch_threads.append(thread)
        thread.start()

    def _launch(name: str, extra_args=None) -> None:
        try:
            store.launch(name, extra_args=extra_args)
        except Exception as exc:  # surfaced to the user, not swallowed
            schedule_error(root, messagebox.showerror, str(exc))

    def test_proxy() -> None:
        name = selected()
        if not name:
            return
        status.set(f"testing proxy for {name} ...")

        def work():
            info = store.test_proxy(name)
            return (f"Exit IP: {info['ip']}\nCountry: {info['country']}\n"
                    f"Timezone: {info['timezone']}\nLocale: {info['locale']}\n"
                    f"Latency: {info['latency_ms']} ms")
        run_bg(work, "Test Proxy")

    def check_leak() -> None:
        name = selected()
        if not name:
            return
        profile = store.get(name)
        if profile.proxy_mode == "none":
            messagebox.showinfo(
                "Check Leak",
                "This profile has no proxy: sites see your real IP. "
                "DNS/WebRTC are hardened in user.js, but there is no "
                "proxy to leak around.")
            return

        def work():
            info = store.test_proxy(name)
            return info
        # Show exit IP first, then offer the in-browser page: DNS/WebRTC
        # leaks can only be judged from inside the browser itself.
        def work_and_offer():
            info = work()
            root.after(0, lambda: _offer_leak_page(name, info))
            return f"Exit IP {info['ip']} ({info['country']})"
        run_bg(work_and_offer, "Check Leak")

    def _offer_leak_page(name: str, info: dict) -> None:
        if messagebox.askyesno(
                "Check Leak",
                f"Exit IP: {info['ip']} ({info['country']}, "
                f"{info['timezone']}).\n\nDNS and WebRTC leaks can only be "
                "fully judged inside the browser. Open a leak-test page "
                f"in profile {name!r} now?"):
            launch_selected(extra_args=[LEAK_TEST_URL])

    def unlock_vault() -> None:
        passphrase = simpledialog.askstring(
            "Vault", "Vault passphrase (migrates plaintext proxy "
            "credentials into the encrypted vault):", show="*")
        if passphrase:
            store.vault_passphrase = passphrase
            try:
                migrated = store.migrate_plaintext_credentials()
            except Exception as exc:
                messagebox.showerror("Vault", str(exc))
                return
            messagebox.showinfo(
                "Vault", f"Unlocked. Migrated: {', '.join(migrated) or 'none'}")
            refresh()

    def run_setup_gui() -> None:
        from .setup import run_setup
        run_bg(lambda: run_setup(store.home, store.project_root),
               "Setup complete")

    def on_close() -> None:
        alive = [t for t in launch_threads if t.is_alive()]
        if alive:
            messagebox.showwarning(
                "Browser still running",
                "A profile browser is still running under Dost supervision "
                "(Tor/proxy cleanup runs when it exits). Close the browser "
                "first, then close Dost.")
            return
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    buttons = [("Launch", launch_selected), ("New", new_profile),
               ("Edit", edit_profile), ("Clone", clone_profile),
               ("Delete", delete_profile), ("Test Proxy", test_proxy),
               ("Check Leak", check_leak), ("Unlock Vault", unlock_vault),
               ("Setup", run_setup_gui), ("Refresh", refresh)]
    bar = tk.Frame(root)
    bar.pack(pady=6)
    for label, cmd in buttons:
        tk.Button(bar, text=label, command=cmd).pack(side="left", padx=3)

    refresh()
    # First-run: no engine -> offer zero-setup instead of a dead error.
    if not engine_mod.find_camoufox(store.project_root):
        if messagebox.askyesno(
                "Dost setup",
                "Camoufox engine not found. Download it now "
                "(engine + policies + Tor, checksum-verified)?"):
            run_setup_gui()
    root.mainloop()
    # Belt-and-braces: never exit while a launch thread still owns cleanup.
    for thread in launch_threads:
        thread.join()
    return 0
