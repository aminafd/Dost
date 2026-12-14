"""Command-line interface: init, profile CRUD/launch, tor, doctor, gui."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from . import __version__, cookies as cookies_mod, engine as engine_mod
from .fingerprint import generate_fingerprint
from .hibernation import HibernationManager
from .profiles import PROXY_MODES, ProfileStore, data_home
from .tor_manager import TorManager
from .vault import Vault, VaultError


def _store(args) -> ProfileStore:
    return ProfileStore(home=Path(args.home) if args.home else None)


def cmd_setup(args) -> int:
    from .setup import run_setup
    store = _store(args)
    result = run_setup(store.home, store.project_root,
                       with_tor=not args.no_tor)
    print(json.dumps(result, indent=2))
    return 0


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
        tags = [t.strip() for t in (args.tags or "").split(",") if t.strip()]
        profile = store.create(args.name, seed=args.seed, os_name=args.os,
                               proxy_mode=args.proxy, proxy_url=args.proxy_url or "",
                               tags=tags, notes=args.notes or "",
                               kill_switch=not args.no_kill_switch)
        print(f"created profile {profile.name!r} (proxy={profile.proxy_mode}, "
              f"dir={store.browser_dir(profile.name)})")
        if profile.proxy_credential_ref:
            print("proxy credentials encrypted in vault.json")
        elif profile.proxy_mode != "none" and "@" in profile.proxy_url:
            print("warning: proxy credentials are stored in PLAINTEXT in "
                  f"{store.index_path}. Set DOST_VAULT_PASSPHRASE and run "
                  "any dost command to migrate them into the encrypted "
                  "vault.", file=sys.stderr)
    elif args.action == "list":
        profiles = store.list()
        if not profiles:
            print("no profiles yet")
        for p in profiles:
            tags = ",".join(p.tags)
            print(f"{p.name}\tproxy={p.proxy_mode}\tos={p.os_name or 'seeded'}"
                  f"\ttags={tags}\tseed={p.seed}")
        plain = store.has_plaintext_credentials()
        if plain:
            print(f"warning: plaintext proxy credentials in profiles.json "
                  f"for: {', '.join(plain)}. Set DOST_VAULT_PASSPHRASE to "
                  "migrate them into the encrypted vault.", file=sys.stderr)
    elif args.action == "delete":
        store.delete(args.name)
        print(f"deleted profile {args.name!r} and its browser directory")
    elif args.action == "fingerprint":
        profile = store.get(args.name)
        print(json.dumps(generate_fingerprint(profile.seed, profile.os_name,
                                              profile.firefox_version), indent=2))
    elif args.action == "edit":
        tags = ([t.strip() for t in args.tags.split(",") if t.strip()]
                if args.tags is not None else None)
        ks = None
        if args.kill_switch:
            ks = True
        elif args.no_kill_switch:
            ks = False
        profile = store.update(args.name, os_name=args.os,
                               proxy_mode=args.proxy, proxy_url=args.proxy_url,
                               tags=tags, notes=args.notes, seed=args.seed,
                               kill_switch=ks)
        print(f"updated profile {profile.name!r} (proxy={profile.proxy_mode})")
    elif args.action == "clone":
        clone = store.clone(args.name, args.new_name,
                            copy_session=args.copy_session)
        print(f"cloned {args.name!r} -> {clone.name!r} (new seed {clone.seed})")
    elif args.action == "test":
        print(json.dumps(store.test_proxy(args.name), indent=2))
    elif args.action == "launch":
        hib = HibernationManager(store.home)
        # Register from on_started, i.e. while the browser is running;
        # registering after launch() returns would be dead code in
        # foreground mode (it only returns once the browser has exited).
        proc = store.launch(args.name, extra_args=args.browser_args,
                            detach=args.detach, geoip=not args.no_geoip,
                            force=args.force,
                            on_started=lambda p: hib.register(args.name, p.pid))
        if not args.detach:
            hib.unregister(args.name)
            print(f"browser exited (pid {proc.pid}, code {proc.returncode})")
        else:
            print(f"browser detached (pid {proc.pid}); registered for "
                  "suspend/resume")
    elif args.action == "score":
        result = store.stealth_score(args.name)
        print(f"Stealth Score for {args.name!r} ({result['proxy_mode']}): "
              f"{result['score']}/{result['max']}")
        for c in result["checks"]:
            print(f"  [{c['status']:>7}] {c['check']}: "
                  f"{c['points']}/{c['max']} -- {c['detail']}")
        for note in result["not_scored"]:
            print(f"  [not scored] {note}")
    elif args.action == "export-pack":
        from . import dostpack
        passphrase = args.passphrase or getpass.getpass("pack passphrase: ")
        dest = Path(args.output or f"{args.name}.dostpack")
        dostpack.export_pack(store, args.name, passphrase, dest)
        print(f"exported encrypted pack to {dest} (sync it anywhere; "
              "only the passphrase opens it)")
    elif args.action == "import-pack":
        from . import dostpack
        passphrase = args.passphrase or getpass.getpass("pack passphrase: ")
        profile = dostpack.import_pack(store, Path(args.input), passphrase,
                                       new_name=args.new_name)
        print(f"imported profile {profile.name!r} (proxy={profile.proxy_mode})")
    elif args.action == "split":
        profile = store.get(args.name)
        rules = [dict(r) for r in profile.split_rules]
        if args.split_action == "list":
            if not rules:
                print(f"no split rules for {args.name!r}")
            for rule in rules:
                print(f"{rule['pattern']}\t-> {rule['route']}")
            from .settings import SettingsStore
            enabled = SettingsStore(store.home).get("split_tunneling")
            print(f"split_tunneling feature: {'on' if enabled else 'off'}"
                  + ("" if enabled else
                     " (rules inactive until: dost settings set "
                     "split_tunneling on)"))
        elif args.split_action == "add":
            rules = [r for r in rules if r["pattern"] != args.pattern]
            rules.append({"pattern": args.pattern, "route": args.route})
            store.update(args.name, split_rules=rules)
            print(f"split rule: {args.pattern} -> {args.route} "
                  f"on {args.name!r}")
        elif args.split_action == "clear":
            store.update(args.name, split_rules=[])
            print(f"split rules cleared for {args.name!r}")
    elif args.action in ("suspend", "resume"):
        hib = HibernationManager(store.home)
        getattr(hib, args.action)(args.name)
        print(f"{args.action}ed profile {args.name!r}")
    return 0


def cmd_burner(args) -> int:
    store = _store(args)
    print("burner: fresh fingerprint + temp profile, shredded on exit")
    proc = store.launch_burner(proxy_mode=args.proxy,
                               proxy_url=args.proxy_url or "",
                               os_name=args.os,
                               extra_args=args.browser_args,
                               force=args.force)
    print(f"burner exited (code {proc.returncode}); temp profile shredded")
    return 0


def cmd_open(args) -> int:
    from .routing import BURNER, RoutingStore
    store = _store(args)
    target = RoutingStore(store.home).resolve(args.url)
    if target is None:
        print("no routing rule matched and no default set; "
              "add one with `dost route add <pattern> <profile>` "
              "or `dost route default <profile|burner>`", file=sys.stderr)
        return 1
    print(f"routing {args.url} -> {target}")
    if args.dry_run:
        return 0
    if target == BURNER:
        proc = store.launch_burner(extra_args=[args.url], force=args.force)
    else:
        hib = HibernationManager(store.home)
        proc = store.launch(target, extra_args=[args.url], force=args.force,
                            on_started=lambda p: hib.register(target, p.pid))
        hib.unregister(target)
    print(f"browser exited (code {proc.returncode})")
    return 0


def cmd_route(args) -> int:
    from .routing import RoutingStore
    store = _store(args)
    routing = RoutingStore(store.home)
    if args.action == "list":
        data = routing.load()
        for rule in data["rules"]:
            print(f"{rule['pattern']}\t-> {rule['profile']}")
        print(f"default\t-> {data['default'] or '(none)'}")
    elif args.action == "add":
        routing.add(args.pattern, args.profile)
        print(f"rule: {args.pattern} -> {args.profile}")
    elif args.action == "remove":
        routing.remove(args.pattern)
        print(f"removed rule for {args.pattern}")
    elif args.action == "default":
        routing.set_default(None if args.profile == "none" else args.profile)
        print(f"default -> {args.profile}")
    return 0


def cmd_cookies(args) -> int:
    store = _store(args)
    profile = store.get(args.name)
    browser = store.browser_dir(profile.name)
    if args.action == "export":
        cookies = cookies_mod.export_cookies(browser)
        text = (cookies_mod.format_netscape(cookies) if args.format == "netscape"
                else cookies_mod.format_json(cookies))
        if args.output:
            Path(args.output).write_text(text)
            print(f"exported {len(cookies)} cookies to {args.output}")
        else:
            print(text)
    else:
        text = Path(args.input).read_text(encoding="utf-8", errors="replace")
        cookies = cookies_mod.parse_cookies(text, args.format)
        count = cookies_mod.import_cookies(browser, cookies)
        print(f"imported {count} cookies into {profile.name!r} "
              "(browser must stay closed until import finishes)")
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
    binary = engine_mod.find_camoufox(store.project_root, home=store.home)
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
        store.vault_passphrase = passphrase
        migrated = store.migrate_plaintext_credentials()
        if migrated:
            print(f"migrated plaintext credentials to vault: {', '.join(migrated)}")
        data = store._load_secrets()
        data["profiles"] = {p.name: {"seed": p.seed, "proxy_mode": p.proxy_mode,
                                     "proxy_url": p.proxy_url,
                                     "proxy_credential_ref": p.proxy_credential_ref}
                            for p in store.list()}
        vault.save(data)
        print(f"wrote encrypted metadata for {len(data['profiles'])} profile(s) to {vault.path}")
    elif args.action == "show":
        print(json.dumps(vault.load(), indent=2))
    return 0


def cmd_settings(args) -> int:
    from .settings import SettingsStore
    store = _store(args)
    settings = SettingsStore(store.home)
    if args.action == "list":
        for item in settings.describe():
            state = "on " if item["enabled"] else "off"
            extra = " (env override)" if item["env_override"] else ""
            print(f"{item['name']:<18} {state}{extra}  {item['label']}")
            print(f"{'':<18}     {item['help']}")
    elif args.action == "get":
        print("on" if settings.get(args.key) else "off")
    elif args.action == "set":
        value = args.value.lower() in ("on", "true", "1", "yes")
        settings.set(args.key, value)
        print(f"{args.key} = {'on' if value else 'off'}")
    return 0


def cmd_receipts(args) -> int:
    from . import receipts as receipts_mod
    store = _store(args)
    if args.verify:
        result = receipts_mod.verify_chain(store.home, args.name)
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    if args.export:
        dest = receipts_mod.export_receipts(store.home, args.name,
                                            Path(args.export))
        print(f"exported receipts to {dest}")
        return 0
    entries = receipts_mod.read_entries(store.home, args.name)
    if not entries:
        print(f"no receipts for {args.name!r} "
              "(feature off, or profile never launched)")
    for entry in entries:
        print(json.dumps(entry, ensure_ascii=False))
    return 0


def cmd_serve(args) -> int:
    from .automation import serve
    return serve(_store(args), port=args.port, token=args.token or "")


def cmd_gui(args) -> int:
    from .gui import run_gui
    return run_gui(_store(args))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dost",
                                     description="Daily-driver launcher for Camoufox")
    parser.add_argument("--home", help="data home (default ~/.dost or $DOST_HOME)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init").set_defaults(func=cmd_init)
    setup = sub.add_parser("setup", help="fetch engine + policies + tor")
    setup.add_argument("--no-tor", action="store_true")
    setup.set_defaults(func=cmd_setup)
    sub.add_parser("doctor").set_defaults(func=cmd_doctor)
    sub.add_parser("gui").set_defaults(func=cmd_gui)

    prof = sub.add_parser("profile")
    prof_sub = prof.add_subparsers(dest="action", required=True)
    create = prof_sub.add_parser("create")
    create.add_argument("name")
    create.add_argument("--seed", help="fingerprint seed (default: profile name)")
    create.add_argument("--os", choices=["windows", "macos", "linux"])
    create.add_argument("--proxy", choices=list(PROXY_MODES), default="none",
                        help="none|tor|custom|tor_then_proxy (exit=custom IP, "
                             "ISP sees Tor)|proxy_then_tor (ISP sees proxy, "
                             "Tor egresses via proxy)")
    create.add_argument("--no-kill-switch", action="store_true",
                        help="disable pre-flight leak gate + mid-session block")
    create.add_argument("--proxy-url", help="http://user:pass@host:port, socks5://..., or host:port:user:pass")
    create.add_argument("--tags", help="comma-separated tags")
    create.add_argument("--notes")
    prof_sub.add_parser("list")
    for action in ("delete", "fingerprint", "suspend", "resume", "test",
                   "score"):
        prof_sub.add_parser(action).add_argument("name")
    export_pack = prof_sub.add_parser("export-pack")
    export_pack.add_argument("name")
    export_pack.add_argument("--output", help="default <name>.dostpack")
    export_pack.add_argument("--passphrase",
                             help="pack passphrase (default: prompt)")
    import_pack = prof_sub.add_parser("import-pack")
    import_pack.add_argument("input")
    import_pack.add_argument("--new-name")
    import_pack.add_argument("--passphrase",
                             help="pack passphrase (default: prompt)")
    edit = prof_sub.add_parser("edit")
    edit.add_argument("name")
    edit.add_argument("--os", choices=["windows", "macos", "linux", ""])
    edit.add_argument("--proxy", choices=list(PROXY_MODES))
    edit.add_argument("--kill-switch", action="store_true")
    edit.add_argument("--no-kill-switch", action="store_true")
    edit.add_argument("--proxy-url")
    edit.add_argument("--tags")
    edit.add_argument("--notes")
    edit.add_argument("--seed")
    clone = prof_sub.add_parser("clone")
    clone.add_argument("name")
    clone.add_argument("new_name")
    clone.add_argument("--copy-session", action="store_true",
                       help="also copy cookies/session files")
    launch = prof_sub.add_parser("launch")
    launch.add_argument("name")
    launch.add_argument("--detach", action="store_true")
    launch.add_argument("--no-geoip", action="store_true",
                        help="do not align locale/timezone with exit IP")
    launch.add_argument("--force", action="store_true",
                        help="override the kill-switch pre-flight gate")
    launch.add_argument("browser_args", nargs="*", help="extra args passed to the browser")
    split = prof_sub.add_parser(
        "split", help="per-site split tunneling rules (feature-gated)")
    split.add_argument("name")
    split_sub = split.add_subparsers(dest="split_action", required=True)
    split_sub.add_parser("list")
    split_add = split_sub.add_parser("add")
    split_add.add_argument("pattern",
                           help="example.com | *.example.com | substring")
    split_add.add_argument("route", choices=["direct", "tor", "proxy"])
    split_sub.add_parser("clear")
    prof.set_defaults(func=cmd_profile)

    tor = sub.add_parser("tor")
    tor.add_argument("action", choices=["start", "stop", "status"])
    tor.set_defaults(func=cmd_tor)

    vault = sub.add_parser("vault")
    vault.add_argument("action", choices=["export", "show"])
    vault.set_defaults(func=cmd_vault)

    burner = sub.add_parser("burner", help="ephemeral zero-trace profile")
    burner.add_argument("--proxy", choices=list(PROXY_MODES), default="tor")
    burner.add_argument("--proxy-url")
    burner.add_argument("--os", choices=["windows", "macos", "linux"])
    burner.add_argument("--force", action="store_true")
    burner.add_argument("browser_args", nargs="*")
    burner.set_defaults(func=cmd_burner)

    open_cmd = sub.add_parser("open", help="open URL in routed profile")
    open_cmd.add_argument("url")
    open_cmd.add_argument("--dry-run", action="store_true",
                          help="print the chosen profile, do not launch")
    open_cmd.add_argument("--force", action="store_true")
    open_cmd.set_defaults(func=cmd_open)

    route = sub.add_parser("route", help="URL-to-profile routing rules")
    route_sub = route.add_subparsers(dest="action", required=True)
    route_sub.add_parser("list")
    add = route_sub.add_parser("add")
    add.add_argument("pattern", help="example.com | *.example.com | substring")
    add.add_argument("profile", help="profile name or 'burner'")
    remove = route_sub.add_parser("remove")
    remove.add_argument("pattern")
    default = route_sub.add_parser("default")
    default.add_argument("profile", help="profile name, 'burner', or 'none'")
    route.set_defaults(func=cmd_route)

    cookies = sub.add_parser("cookies")
    cookies_sub = cookies.add_subparsers(dest="action", required=True)
    c_export = cookies_sub.add_parser("export")
    c_export.add_argument("name")
    c_export.add_argument("--format", choices=["auto", "json", "netscape"],
                          default="auto")
    c_export.add_argument("--output", help="export destination (default stdout)")
    c_import = cookies_sub.add_parser("import")
    c_import.add_argument("name")
    c_import.add_argument("--format", choices=["auto", "json", "netscape"],
                          default="auto")
    c_import.add_argument("--input", required=True, help="import source file")
    cookies.set_defaults(func=cmd_cookies)

    settings = sub.add_parser("settings",
                              help="user-choice feature on/off switches")
    settings_sub = settings.add_subparsers(dest="action", required=True)
    settings_sub.add_parser("list")
    s_get = settings_sub.add_parser("get")
    s_get.add_argument("key")
    s_set = settings_sub.add_parser("set")
    s_set.add_argument("key")
    s_set.add_argument("value", choices=["on", "off"])
    settings.set_defaults(func=cmd_settings)

    receipts = sub.add_parser("receipts",
                              help="tamper-evident launch receipts")
    receipts.add_argument("name")
    receipts.add_argument("--export", help="copy chain to this file")
    receipts.add_argument("--verify", action="store_true",
                          help="verify hash chain, exit 1 if broken")
    receipts.set_defaults(func=cmd_receipts)

    serve = sub.add_parser(
        "serve", help="local automation API (feature-gated, loopback)")
    serve.add_argument("--port", type=int, default=9222)
    serve.add_argument("--token", required=True,
                       help="bearer token clients must present")
    serve.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, KeyError, RuntimeError, VaultError,
            TimeoutError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
