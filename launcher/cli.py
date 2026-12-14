"""Command-line interface: init, profile CRUD/launch, tor, doctor, gui."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from . import __version__, engine as engine_mod
from .fingerprint import generate_fingerprint
from .hibernation import HibernationManager
from .profiles import ProfileStore, data_home
from .tor_manager import TorManager
from .vault import Vault, VaultError


def _store(args) -> ProfileStore:
    return ProfileStore(home=Path(args.home) if args.home else None)


def cmd_init(args) -> int:
    store = _store(args)
    store.home.mkdir(parents=True, exist_ok=True)
    store.profiles_dir.mkdir(parents=True, exist_ok=True)
    print(f"data home: {store.home}")
    print("next: create a profile, e.g.  python3 -m launcher profile create work --proxy tor")
    return 0


def cmd_profile(args) -> int:
    store = _store(args)
    if args.action == "create":
        profile = store.create(args.name, seed=args.seed, os_name=args.os,
                               proxy_mode=args.proxy, proxy_url=args.proxy_url or "")
        print(f"created profile {profile.name!r} (proxy={profile.proxy_mode}, "
              f"dir={store.browser_dir(profile.name)})")
        if profile.proxy_mode == "custom" and "@" in profile.proxy_url:
            print("warning: proxy credentials are stored in PLAINTEXT in "
                  f"{store.index_path}. Use `dost vault export` for an "
                  "encrypted copy and protect ~/.dost with disk encryption; "
                  "anyone who can read profiles.json can read the proxy "
                  "password.", file=sys.stderr)
    elif args.action == "list":
        profiles = store.list()
        if not profiles:
            print("no profiles yet")
        for p in profiles:
            print(f"{p.name}\tproxy={p.proxy_mode}\tos={p.os_name or 'seeded'}\tseed={p.seed}")
    elif args.action == "delete":
        store.delete(args.name)
        print(f"deleted profile {args.name!r} and its browser directory")
    elif args.action == "fingerprint":
        profile = store.get(args.name)
        print(json.dumps(generate_fingerprint(profile.seed, profile.os_name,
                                              profile.firefox_version), indent=2))
    elif args.action == "launch":
        hib = HibernationManager(store.home)
        # Register from on_started, i.e. while the browser is running;
        # registering after launch() returns would be dead code in
        # foreground mode (it only returns once the browser has exited).
        proc = store.launch(args.name, extra_args=args.browser_args,
                            detach=args.detach,
                            on_started=lambda p: hib.register(args.name, p.pid))
        if not args.detach:
            hib.unregister(args.name)
            print(f"browser exited (pid {proc.pid}, code {proc.returncode})")
        else:
            print(f"browser detached (pid {proc.pid}); registered for "
                  "suspend/resume")
    elif args.action in ("suspend", "resume"):
        hib = HibernationManager(store.home)
        getattr(hib, args.action)(args.name)
        print(f"{args.action}ed profile {args.name!r}")
    return 0


def cmd_tor(args) -> int:
    store = _store(args)
    tor = TorManager(store.home, project_root=store.project_root)
    if args.action == "status":
        print(json.dumps(tor.status(), indent=2))
    elif args.action == "start":
        print(json.dumps(tor.start(), indent=2))
        print("tor is running in this process; Ctrl+C to stop")
        try:
            tor.process.wait() if tor.process else None
        except KeyboardInterrupt:
            tor.stop()
    elif args.action == "stop":
        print("stop is only available for a tor started by `profile launch`/`tor start` "
              "in the same process; kill your system tor service if you run one.")
    return 0


def cmd_doctor(args) -> int:
    store = _store(args)
    binary = engine_mod.find_camoufox(store.project_root)
    tor = TorManager(store.home, project_root=store.project_root)
    checks = {
        "version": __version__,
        "data_home": str(store.home),
        "camoufox_binary": str(binary) if binary else None,
        "tor": tor.status(),
        "profiles": [p.name for p in store.list()],
        "policies_template": str(store.project_root / "distribution" / "policies.json"),
    }
    print(json.dumps(checks, indent=2))
    if not binary:
        print("\n" + engine_mod.INSTALL_HINT, file=sys.stderr)
        return 1
    return 0


def cmd_vault(args) -> int:
    store = _store(args)
    passphrase = getpass.getpass("vault passphrase: ")
    vault = Vault(store.home / "vault.json", passphrase)
    if args.action == "export":
        data = {p.name: {"seed": p.seed, "proxy_mode": p.proxy_mode,
                         "proxy_url": p.proxy_url} for p in store.list()}
        vault.save(data)
        print(f"wrote encrypted metadata for {len(data)} profile(s) to {vault.path}")
    elif args.action == "show":
        print(json.dumps(vault.load(), indent=2))
    return 0


def cmd_gui(args) -> int:
    from .gui import run_gui
    return run_gui(_store(args))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dost",
                                     description="Daily-driver launcher for Camoufox")
    parser.add_argument("--home", help="data home (default ~/.dost or $DOST_HOME)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init").set_defaults(func=cmd_init)
    sub.add_parser("doctor").set_defaults(func=cmd_doctor)
    sub.add_parser("gui").set_defaults(func=cmd_gui)

    prof = sub.add_parser("profile")
    prof_sub = prof.add_subparsers(dest="action", required=True)
    create = prof_sub.add_parser("create")
    create.add_argument("name")
    create.add_argument("--seed", help="fingerprint seed (default: profile name)")
    create.add_argument("--os", choices=["windows", "macos", "linux"])
    create.add_argument("--proxy", choices=["none", "tor", "custom"], default="none")
    create.add_argument("--proxy-url", help="e.g. http://user:pass@host:port or socks5://user:pass@host:port")
    prof_sub.add_parser("list")
    for action in ("delete", "fingerprint", "suspend", "resume"):
        prof_sub.add_parser(action).add_argument("name")
    launch = prof_sub.add_parser("launch")
    launch.add_argument("name")
    launch.add_argument("--detach", action="store_true")
    launch.add_argument("browser_args", nargs="*", help="extra args passed to the browser")
    prof.set_defaults(func=cmd_profile)

    tor = sub.add_parser("tor")
    tor.add_argument("action", choices=["start", "stop", "status"])
    tor.set_defaults(func=cmd_tor)

    vault = sub.add_parser("vault")
    vault.add_argument("action", choices=["export", "show"])
    vault.set_defaults(func=cmd_vault)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, KeyError, RuntimeError, VaultError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
