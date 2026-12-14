"""Tkinter dashboard GUI (stdlib only -- no CustomTkinter/PySide).

v0.3: modern dark theme via ttk styling (clam + palette), profile
table with live status dot + RAM per active profile, Hibernate/Wake
buttons, Launch Burner, Stealth Score, .dostpack export/import,
URL-routing rules editor, kill-switch toggle and proxy chaining
modes in the profile dialog. Keeping stdlib tkinter is deliberate:
the exe stays small and dependency-free.

Launch threads are non-daemon and window close is blocked while a
supervised browser runs, preserving the cleanup guarantees.
"""
from __future__ import annotations

import queue
import threading

from . import engine as engine_mod
from .hibernation import HibernationManager
from .profiles import PROXY_MODES, ProfileStore
from .ram import format_bytes, process_tree_rss

LEAK_TEST_URL = "https://browserleaks.com/ip"

DARK = {
    "bg": "#16181d", "panel": "#1f222a", "panel2": "#262a34",
    "fg": "#e6e8ee", "muted": "#9aa3b2", "accent": "#4f8cff",
    "accent_fg": "#ffffff", "danger": "#ff6b6b", "ok": "#51cf66",
    "warn": "#ffd43b", "border": "#333947",
}


def schedule_error(root, showerror, message: str) -> None:
    """Queue an error dialog on the Tk thread. Takes the message as a
    plain string: capturing the exception in a lambda scheduled from
    an except block NameErrors (Python deletes the except variable)."""
    root.after(0, lambda msg=message: showerror("Launch failed", msg))


def schedule_info(root, showinfo, title: str, message: str) -> None:
    root.after(0, lambda t=title, m=message: showinfo(t, m))


def dialog_update_kwargs(values: dict) -> dict:
    """Profile-dialog values -> store.update kwargs. Clearing the
    proxy field must CLEAR the proxy: pass "" through (update treats
    "" as clear, None as leave-alone; v0.2 passed `or None`)."""
    tags = [t.strip() for t in values.get("tags", "").split(",") if t.strip()]
    return {
        "os_name": values.get("os_name", ""),
        "proxy_mode": values.get("proxy_mode") or None,
        "proxy_url": values.get("proxy_url", ""),
        "tags": tags,
        "notes": values.get("notes", ""),
        "kill_switch": bool(values.get("kill_switch", True)),
    }


def verify_unlock(store: ProfileStore, passphrase: str) -> list[str]:
    """Verify a vault passphrase by actually decrypting the vault
    (even with nothing to migrate -- v0.2 reported "Unlocked" for a
    wrong passphrase then), then migrate plaintext credentials.
    Raises on wrong passphrase; restores locked state."""
    from .vault import Vault
    previous = store.vault_passphrase
    store.vault_passphrase = passphrase
    try:
        if store.vault_path.exists():
            Vault(store.vault_path, passphrase).load()
        return store.migrate_plaintext_credentials()
    except Exception:
        store.vault_passphrase = previous
        raise


def setup_summary(result: dict) -> str:
    """Human summary of run_setup result (never a raw dict popup)."""
    lines = ["Setup complete.", ""]
    lines.append(f"Engine: {result.get('engine') or 'not installed'}")
    lines.append(f"Policies (uBlock Origin): "
                 f"{'installed' if result.get('policies') else 'skipped'}")
    lines.append(f"Tor: {result.get('tor') or 'not installed'}")
    lines.append("")
    lines.append("Create a profile and press Launch.")
    return "\n".join(lines)


def no_selection_message(action: str) -> str:
    return (f"Select a profile first, then press {action}. "
            "No profiles yet? Press New to create one.")


def launch_status(name: str, proxy_mode: str) -> str:
    if proxy_mode in ("tor", "tor_then_proxy", "proxy_then_tor"):
        return f"Starting Tor for {name} (first circuit can take a minute)…"
    if proxy_mode == "none":
        return f"Launching {name}…"
    return f"Verifying exit IP for {name}…"


def progress_fraction(downloaded: int, total: int) -> float | None:
    """0..1 for a determinate bar, None when total is unknown
    (indeterminate) or nothing downloaded yet."""
    if not total or total <= 0:
        return None
    return max(0.0, min(1.0, downloaded / total))


def format_progress(downloaded: int, total: int) -> str:
    """Status-line text for setup downloads: '42% (84/200 MB)' or
    '84 MB downloaded…' when the total is unknown."""
    mb = 1024 * 1024
    if total and total > 0:
        return (f"{downloaded * 100 // total}% "
                f"({downloaded // mb}/{total // mb} MB)")
    return f"{downloaded // mb} MB downloaded…"


def status_dot(running_info: dict | None) -> str:
    if not running_info:
        return "○"
    return "◐" if running_info.get("suspended") else "●"


def apply_dark_theme(root, ttk) -> None:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    c = DARK
    root.configure(bg=c["bg"])
    style.configure(".", background=c["bg"], foreground=c["fg"],
                    fieldbackground=c["panel"], bordercolor=c["border"],
                    font=("Segoe UI", 10))
    style.configure("Treeview", background=c["panel"],
                    fieldbackground=c["panel"], foreground=c["fg"],
                    rowheight=26, borderwidth=0)
    style.configure("Treeview.Heading", background=c["panel2"],
                    foreground=c["muted"], relief="flat",
                    font=("Segoe UI", 10, "bold"))
    style.map("Treeview", background=[("selected", c["accent"])],
              foreground=[("selected", c["accent_fg"])])
    style.configure("TButton", background=c["panel2"], foreground=c["fg"],
                    relief="flat", padding=(10, 5))
    style.map("TButton", background=[("active", c["accent"])],
              foreground=[("active", c["accent_fg"])])
    style.configure("Accent.TButton", background=c["accent"],
                    foreground=c["accent_fg"])
    style.configure("TLabel", background=c["bg"], foreground=c["fg"])
    style.configure("Muted.TLabel", background=c["bg"], foreground=c["muted"])
    style.configure("TEntry", fieldbackground=c["panel"], foreground=c["fg"],
                    insertcolor=c["fg"])
    style.configure("TCombobox", fieldbackground=c["panel"], foreground=c["fg"])
    style.configure("TCheckbutton", background=c["bg"], foreground=c["fg"])
    style.map("TCheckbutton", background=[("active", c["bg"])])
    style.configure("TFrame", background=c["bg"])
    style.configure("Horizontal.TProgressbar", troughcolor=c["panel"],
                    background=c["accent"], bordercolor=c["border"],
                    lightcolor=c["accent"], darkcolor=c["accent"])


def settings_dialog_rows(describe: list[dict]) -> list[dict]:
    """Settings dialog rows from SettingsStore.describe(): label,
    help, initial checkbox state, env-override note. Pure/testable."""
    rows = []
    for item in describe:
        label = item["label"]
        if item.get("env_override"):
            label += "  (env override active)"
        rows.append({"name": item["name"], "label": label,
                     "help": item["help"], "enabled": item["enabled"]})
    return rows


def run_gui(store: ProfileStore) -> int:
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, simpledialog, ttk
    except ImportError:
        print("tkinter not available on this Python; use the CLI instead.")
        return 1

    root = tk.Tk()
    root.title("Dost — profile dashboard")
    root.geometry("980x560")
    root.minsize(820, 460)
    apply_dark_theme(root, ttk)
    launch_threads: list[threading.Thread] = []
    hib = HibernationManager(store.home)
    status = tk.StringVar(value="")

    header = ttk.Frame(root)
    header.pack(fill="x", padx=12, pady=(10, 2))
    ttk.Label(header, text="Dost", font=("Segoe UI", 18, "bold")).pack(side="left")
    ttk.Label(header, text="  privacy profiles · local only · unlimited",
              style="Muted.TLabel").pack(side="left", pady=(6, 0))

    columns = ("name", "status", "ram", "proxy", "os", "tags", "notes")
    tree = ttk.Treeview(root, columns=columns, show="headings", height=14)
    widths = {"name": 170, "status": 70, "ram": 90, "proxy": 140,
              "os": 90, "tags": 160, "notes": 220}
    for col in columns:
        tree.heading(col, text=col.title())
        tree.column(col, width=widths[col],
                    anchor="center" if col in ("status", "ram") else "w")
    tree.pack(fill="both", expand=True, padx=12, pady=8)
    ttk.Label(root, textvariable=status, style="Muted.TLabel").pack(
        fill="x", padx=12)
    # First-run setup download bar; hidden until setup runs.
    progress_bar = ttk.Progressbar(root, mode="indeterminate",
                                   maximum=100)

    def refresh() -> None:
        try:
            running = hib.running()
        except Exception:
            running = {}
        selected_before = tree.selection()
        for row in tree.get_children():
            tree.delete(row)
        profiles = store.list()
        for p in profiles:
            info = running.get(p.name)
            ram = "-"
            if info:
                try:
                    ram = format_bytes(process_tree_rss(info["pid"]))
                except Exception:
                    ram = "-"
            tree.insert("", "end", iid=p.name,
                        values=(p.name, status_dot(info), ram, p.proxy_mode,
                                p.os_name or "seeded", ", ".join(p.tags),
                                p.notes))
        for name in selected_before:
            if tree.exists(name):
                tree.selection_set(name)
        if not tree.selection() and profiles:
            tree.selection_set(profiles[0].name)
        plain = store.has_plaintext_credentials()
        status.set(f"{len(profiles)} profile(s) · {len(running)} running"
                   + (f" — WARNING: plaintext proxy credentials for "
                      f"{', '.join(plain)}; unlock vault to migrate"
                      if plain else ""))

    def refresh_loop() -> None:
        try:
            refresh()
        except Exception:
            pass
        root.after(3000, refresh_loop)

    def selected() -> str | None:
        sel = tree.selection()
        return sel[0] if sel else None

    def selected_or_prompt(action: str) -> str | None:
        name = selected()
        if not name:
            messagebox.showinfo(action, no_selection_message(action))
        return name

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

    def profile_dialog(existing=None) -> None:
        dialog = tk.Toplevel(root)
        dialog.title("Edit profile" if existing else "New profile")
        dialog.configure(bg=DARK["bg"])
        fields = {}
        rows = [("name", "Name", existing.name if existing else ""),
                ("proxy_url", "Proxy paste (host:port:user:pass or URL)",
                 existing.proxy_url if existing else ""),
                ("os_name", "OS (windows/macos/linux, blank=seeded)",
                 (existing.os_name or "") if existing else ""),
                ("tags", "Tags (comma-separated)",
                 ", ".join(existing.tags) if existing else ""),
                ("notes", "Notes", existing.notes if existing else "")]
        ttk.Label(dialog, text="Proxy mode").grid(
            row=1, column=0, sticky="e", padx=6, pady=3)
        mode_var = tk.StringVar(value=existing.proxy_mode if existing else "none")
        ttk.Combobox(dialog, textvariable=mode_var, values=list(PROXY_MODES),
                     state="readonly", width=50).grid(
            row=1, column=1, padx=6, pady=3, sticky="w")
        ttk.Label(dialog, text="tor_then_proxy: exit = proxy IP, ISP sees Tor · "
                               "proxy_then_tor: ISP sees proxy",
                  style="Muted.TLabel").grid(row=2, column=1, sticky="w", padx=6)
        for i, (key, label, value) in enumerate(rows):
            row = i if i == 0 else i + 2
            ttk.Label(dialog, text=label).grid(row=row, column=0, sticky="e",
                                               padx=6, pady=3)
            entry = ttk.Entry(dialog, width=52)
            entry.insert(0, value)
            if key == "name" and existing:
                entry.config(state="disabled")
            entry.grid(row=row, column=1, padx=6, pady=3)
            fields[key] = entry
        kill_var = tk.BooleanVar(value=existing.kill_switch if existing else True)
        ttk.Checkbutton(dialog, text="Kill switch (pre-flight leak gate + "
                                     "block on proxy drop)",
                        variable=kill_var).grid(
            row=len(rows) + 2, column=1, sticky="w", padx=6, pady=3)

        def save() -> None:
            values = {k: e.get().strip() for k, e in fields.items()}
            values["proxy_mode"] = mode_var.get()
            values["kill_switch"] = kill_var.get()
            try:
                if existing:
                    store.update(existing.name, **dialog_update_kwargs(values))
                else:
                    kwargs = dialog_update_kwargs(values)
                    store.create(values["name"],
                                 os_name=kwargs["os_name"] or None,
                                 proxy_mode=kwargs["proxy_mode"] or "none",
                                 proxy_url=kwargs["proxy_url"],
                                 tags=kwargs["tags"], notes=kwargs["notes"],
                                 kill_switch=kwargs["kill_switch"])
            except Exception as exc:
                messagebox.showerror("Profile", str(exc), parent=dialog)
                return
            dialog.destroy()
            refresh()

        ttk.Button(dialog, text="Save", command=save,
                   style="Accent.TButton").grid(
            row=len(rows) + 3, column=1, sticky="e", padx=6, pady=8)

    def edit_profile() -> None:
        name = selected_or_prompt("Edit")
        if name:
            profile_dialog(store.get(name))

    def delete_profile() -> None:
        name = selected_or_prompt("Delete")
        if name and messagebox.askyesno(
                "Delete profile", f"Delete {name!r} and its browser data?"):
            store.delete(name)
            refresh()

    def clone_profile() -> None:
        name = selected_or_prompt("Clone")
        if not name:
            return
        new_name = simpledialog.askstring("Clone profile", "New profile name:",
                                          initialvalue=f"{name}-copy")
        if new_name:
            copy_session = messagebox.askyesno(
                "Clone profile", "Also copy cookies/session?")
            run_bg(lambda: f"cloned to {store.clone(name, new_name, copy_session).name}",
                   "Clone")

    def _supervised(fn) -> None:
        thread = threading.Thread(target=fn, daemon=False)
        launch_threads.append(thread)
        thread.start()

    def launch_named(name: str, extra_args=None) -> None:
        try:
            mode = store.get(name).proxy_mode
        except Exception:
            mode = "custom"
        status.set(launch_status(name, mode))
        def work():
            try:
                store.launch(name, extra_args=extra_args,
                             on_started=lambda p: (hib.register(name, p.pid), root.after(0, lambda: status.set(f'{name} running'))))
            except Exception as exc:
                schedule_error(root, messagebox.showerror, str(exc))
            finally:
                try:
                    hib.unregister(name)
                except Exception:
                    pass
                root.after(0, refresh)
        _supervised(work)

    def launch_selected(extra_args=None) -> None:
        name = selected_or_prompt("Launch")
        if name:
            launch_named(name, extra_args)

    def launch_burner() -> None:
        def work():
            try:
                store.launch_burner(proxy_mode="tor")
            except Exception as exc:
                schedule_error(root, messagebox.showerror, str(exc))
            finally:
                root.after(0, refresh)
        status.set("burner launching (fresh Tor circuit, shredded on exit)…")
        _supervised(work)

    def hibernate_selected() -> None:
        name = selected_or_prompt("Hibernate/Wake")
        if not name:
            return
        try:
            info = hib.running().get(name)
            if not info:
                messagebox.showinfo("Hibernate", f"{name!r} is not running.")
                return
            if info.get("suspended"):
                hib.resume(name)
                status.set(f"{name} resumed")
            else:
                hib.suspend(name)
                status.set(f"{name} hibernated (RAM frozen)")
        except Exception as exc:
            messagebox.showerror("Hibernate", str(exc))
        refresh()

    def test_proxy() -> None:
        name = selected_or_prompt("Test Proxy")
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
        name = selected_or_prompt("Check Leak")  # captured NOW
        if not name:
            return
        if store.get(name).proxy_mode == "none":
            messagebox.showinfo(
                "Check Leak",
                "This profile has no proxy: sites see your real IP. "
                "DNS/WebRTC are hardened in user.js, but there is no "
                "proxy to leak around.")
            return

        def run():
            try:
                info = store.test_proxy(name)
            except Exception as exc:
                schedule_error(root, messagebox.showerror, str(exc))
                return

            def offer():  # ONE popup: result + offer together
                if messagebox.askyesno(
                        "Check Leak",
                        f"Exit IP: {info['ip']} ({info['country']}, "
                        f"{info['timezone']}).\n\nDNS and WebRTC leaks can "
                        "only be fully judged inside the browser. Open a "
                        f"leak-test page in profile {name!r} now?"):
                    launch_named(name, extra_args=[LEAK_TEST_URL])
            root.after(0, offer)
        threading.Thread(target=run, daemon=True).start()

    def stealth_score() -> None:
        name = selected_or_prompt("Stealth Score")
        if not name:
            return
        status.set(f"scoring {name} ...")

        def work():
            result = store.stealth_score(name)
            lines = [f"Stealth Score: {result['score']}/{result['max']}", ""]
            for c in result["checks"]:
                lines.append(f"[{c['status']}] {c['check']}: "
                             f"{c['points']}/{c['max']} — {c['detail']}")
            lines.append("")
            lines += [f"[not scored] {n}" for n in result["not_scored"]]
            return "\n".join(lines)
        run_bg(work, f"Stealth Score — {name}")

    def unlock_vault() -> None:
        passphrase = simpledialog.askstring(
            "Vault", "Vault passphrase (verified by decrypting the vault; "
            "migrates plaintext proxy credentials):", show="*")
        if passphrase:
            try:
                migrated = verify_unlock(store, passphrase)
            except Exception as exc:
                messagebox.showerror("Vault", f"Unlock failed: {exc}")
                return
            messagebox.showinfo(
                "Vault", f"Unlocked. Migrated: {', '.join(migrated) or 'none'}")
            refresh()

    def export_pack() -> None:
        name = selected_or_prompt("Export Pack")
        if not name:
            return
        passphrase = simpledialog.askstring(
            "Export .dostpack", "Pack passphrase (only this opens the pack):",
            show="*")
        if not passphrase:
            return
        dest = filedialog.asksaveasfilename(
            title="Export .dostpack", initialfile=f"{name}.dostpack",
            defaultextension=".dostpack")
        if not dest:
            return
        from . import dostpack
        run_bg(lambda: f"exported {dostpack.export_pack(store, name, passphrase, dest)}",
               "Export pack")

    def import_pack() -> None:
        src = filedialog.askopenfilename(
            title="Import .dostpack",
            filetypes=[("Dost pack", "*.dostpack"), ("All files", "*.*")])
        if not src:
            return
        passphrase = simpledialog.askstring(
            "Import .dostpack", "Pack passphrase:", show="*")
        if not passphrase:
            return
        from . import dostpack
        run_bg(lambda: f"imported {dostpack.import_pack(store, src, passphrase).name!r}",
               "Import pack")

    def routing_editor() -> None:
        from .routing import RoutingStore
        routing = RoutingStore(store.home)
        dialog = tk.Toplevel(root)
        dialog.title("URL routing rules")
        dialog.configure(bg=DARK["bg"])
        ttk.Label(dialog, text="First match wins. Pattern: example.com, "
                               "*.example.com, or substring. "
                               "Profile: name or 'burner'.").pack(
            padx=10, pady=8, anchor="w")
        listbox = tk.Listbox(dialog, width=64, height=10, bg=DARK["panel"],
                             fg=DARK["fg"], selectbackground=DARK["accent"])
        listbox.pack(padx=10, pady=4)

        def reload_rules():
            listbox.delete(0, "end")
            data = routing.load()
            for rule in data["rules"]:
                listbox.insert("end", f"{rule['pattern']}  ->  {rule['profile']}")
            listbox.insert("end", f"(default)  ->  {data['default'] or '(none)'}")
        reload_rules()
        pattern_var, profile_var = tk.StringVar(), tk.StringVar()
        row = ttk.Frame(dialog)
        row.pack(padx=10, pady=6, fill="x")
        ttk.Entry(row, textvariable=pattern_var, width=28).pack(side="left", padx=3)
        ttk.Entry(row, textvariable=profile_var, width=20).pack(side="left", padx=3)

        def add_rule():
            if pattern_var.get().strip() and profile_var.get().strip():
                routing.add(pattern_var.get().strip(), profile_var.get().strip())
                reload_rules()

        def remove_rule():
            sel = listbox.curselection()
            data = routing.load()
            if sel and sel[0] < len(data["rules"]):
                routing.remove(data["rules"][sel[0]]["pattern"])
                reload_rules()

        def set_default():
            if profile_var.get().strip():
                routing.set_default(profile_var.get().strip())
                reload_rules()
        ttk.Button(row, text="Add rule", command=add_rule).pack(side="left", padx=3)
        ttk.Button(row, text="Remove selected", command=remove_rule).pack(side="left", padx=3)
        ttk.Button(row, text="Set as default", command=set_default).pack(side="left", padx=3)

    def settings_dialog() -> None:
        from .settings import SettingsStore
        settings = SettingsStore(store.home)
        dialog = tk.Toplevel(root)
        dialog.title("Settings — feature switches")
        dialog.configure(bg=DARK["bg"])
        ttk.Label(dialog, text="Turn features on/off. Changes save "
                               "immediately.").pack(padx=10, pady=8,
                                                     anchor="w")
        for row in settings_dialog_rows(settings.describe()):
            var = tk.BooleanVar(value=row["enabled"])

            def toggle(name=row["name"], var=var):
                settings.set(name, bool(var.get()))
                status.set(f"{name} = {'on' if var.get() else 'off'}")

            ttk.Checkbutton(dialog, text=row["label"], variable=var,
                            command=toggle).pack(padx=10, pady=(6, 0),
                                                 anchor="w")
            ttk.Label(dialog, text=row["help"],
                      style="Muted.TLabel", wraplength=520).pack(
                padx=34, pady=(0, 4), anchor="w")
        ttk.Button(dialog, text="Close",
                   command=dialog.destroy).pack(pady=10)

    def split_editor() -> None:
        name = selected_or_prompt("Split Rules")
        if not name:
            return
        from .settings import SettingsStore
        dialog = tk.Toplevel(root)
        dialog.title(f"Split tunneling — {name}")
        dialog.configure(bg=DARK["bg"])
        enabled = SettingsStore(store.home).get("split_tunneling")
        ttk.Label(dialog, text="First match wins. Pattern: example.com, "
                               "*.example.com, or substring. Route: "
                               "direct / tor / proxy. Feature is "
                               + ("ON." if enabled else
                                  "OFF — enable in Settings to apply.")
                  ).pack(padx=10, pady=8, anchor="w")
        listbox = tk.Listbox(dialog, width=64, height=10, bg=DARK["panel"],
                             fg=DARK["fg"], selectbackground=DARK["accent"])
        listbox.pack(padx=10, pady=4)

        def reload_rules():
            listbox.delete(0, "end")
            for rule in store.get(name).split_rules:
                listbox.insert("end", f"{rule['pattern']}  ->  {rule['route']}")
        reload_rules()
        pattern_var = tk.StringVar()
        route_var = tk.StringVar(value="direct")
        row = ttk.Frame(dialog)
        row.pack(padx=10, pady=6, fill="x")
        ttk.Entry(row, textvariable=pattern_var, width=28).pack(
            side="left", padx=3)
        ttk.Combobox(row, textvariable=route_var, width=10,
                     values=["direct", "tor", "proxy"],
                     state="readonly").pack(side="left", padx=3)

        def add_rule():
            pattern = pattern_var.get().strip()
            if not pattern:
                return
            rules = [r for r in store.get(name).split_rules
                     if r["pattern"] != pattern]
            rules.append({"pattern": pattern, "route": route_var.get()})
            store.update(name, split_rules=rules)
            reload_rules()

        def remove_rule():
            sel = listbox.curselection()
            rules = store.get(name).split_rules
            if sel and sel[0] < len(rules):
                del rules[sel[0]]
                store.update(name, split_rules=rules)
                reload_rules()

        def clear_rules():
            store.update(name, split_rules=[])
            reload_rules()
        ttk.Button(row, text="Add rule", command=add_rule).pack(
            side="left", padx=3)
        ttk.Button(row, text="Remove selected",
                   command=remove_rule).pack(side="left", padx=3)
        ttk.Button(row, text="Clear", command=clear_rules).pack(
            side="left", padx=3)

    def run_setup_gui() -> None:
        from .setup import run_setup
        status.set("Setup starting (engine download is large)…")
        # Worker thread -> queue -> Tk-thread polling (Tk is not
        # thread-safe; never touch widgets from the worker).
        events: queue.Queue = queue.Queue()
        progress_bar.pack(fill="x", padx=12, pady=(2, 6))
        progress_bar.configure(mode="indeterminate")
        progress_bar.start(12)

        def work():
            try:
                result = run_setup(
                    store.home, store.project_root,
                    log=lambda msg: events.put(("log", str(msg))),
                    progress=lambda done, total: events.put(
                        ("progress", done, total)))
            except Exception as exc:
                events.put(("error", str(exc)))
                return
            events.put(("done", setup_summary(result)))

        def poll():
            finished = False
            try:
                while True:
                    event = events.get_nowait()
                    if event[0] == "log":
                        status.set(event[1])
                    elif event[0] == "progress":
                        _, done, total = event
                        fraction = progress_fraction(done, total)
                        if fraction is None:
                            if str(progress_bar.cget("mode")) != "indeterminate":
                                progress_bar.configure(mode="indeterminate")
                                progress_bar.start(12)
                        else:
                            progress_bar.stop()
                            progress_bar.configure(mode="determinate",
                                                   value=fraction * 100)
                        status.set(f"Downloading… "
                                   f"{format_progress(done, total)}")
                    elif event[0] == "done":
                        progress_bar.stop()
                        progress_bar.pack_forget()
                        status.set("Setup complete.")
                        messagebox.showinfo("Setup complete", event[1])
                        refresh()
                        finished = True
                    elif event[0] == "error":
                        progress_bar.stop()
                        progress_bar.pack_forget()
                        status.set("Setup failed.")
                        messagebox.showerror("Setup failed", event[1])
                        finished = True
            except queue.Empty:
                pass
            if not finished:
                root.after(100, poll)

        threading.Thread(target=work, daemon=True).start()
        root.after(100, poll)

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
    rows = [
        [("▶ Launch", launch_selected, "Accent.TButton"),
         ("🔥 Burner", launch_burner, None),
         ("New", lambda: profile_dialog(), None),
         ("Edit", edit_profile, None), ("Clone", clone_profile, None),
         ("Delete", delete_profile, None),
         ("Hibernate/Wake", hibernate_selected, None)],
        [("Test Proxy", test_proxy, None), ("Check Leak", check_leak, None),
         ("Stealth Score", stealth_score, None),
         ("Unlock Vault", unlock_vault, None),
         ("Export Pack", export_pack, None),
         ("Import Pack", import_pack, None),
         ("URL Routing", routing_editor, None),
         ("Split Rules", split_editor, None),
         ("Settings", settings_dialog, None),
         ("Setup", run_setup_gui, None), ("Refresh", refresh, None)],
    ]
    for buttons in rows:
        bar = ttk.Frame(root)
        bar.pack(pady=3)
        for label, cmd, style_name in buttons:
            ttk.Button(bar, text=label, command=cmd,
                       style=style_name or "TButton").pack(side="left", padx=3)

    refresh()
    root.after(3000, refresh_loop)
    if not engine_mod.find_camoufox(store.project_root, home=store.home):
        if messagebox.askyesno(
                "Dost setup",
                "Camoucat engine not found. Download it now "
                "(engine + policies + Tor, checksum-verified)?"):
            run_setup_gui()
    root.mainloop()
    for thread in launch_threads:
        thread.join()
    return 0
