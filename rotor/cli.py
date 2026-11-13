"""rotor: rotate secrets everywhere they live. Run `rotor <command> -h` for options."""
import argparse, fcntl, glob, json, os, re, sys
from . import config, engine, jobs, places, providers


def lock_down():
    """Everything rotor writes locally (log, caches, key) is readable only by you."""
    os.umask(0o077)
    for d in (config.state_dir(), os.path.expanduser("~/.cache/rotor")):
        if os.path.isdir(d):
            os.chmod(d, 0o700)
            for f in glob.glob(os.path.join(d, "*")) + glob.glob(os.path.join(d, ".*")):
                if os.path.isfile(f) and not os.path.islink(f):
                    os.chmod(f, 0o600)


def inbox(a):
    """`rotor inbox`: the list for a person or, with --json, for the Rotor app; or one action. An action always prints
    exactly one {"ok", "message"} object and exits 0, so the app can show the message; only a crash exits non-zero."""
    if not a.action:
        data = jobs.inbox()
        if a.json:
            print(json.dumps(data))
        else:
            jobs.show_inbox(data)
        return
    try:
        if not a.target:
            raise providers.RotorError(f"inbox {a.action} needs {'a job id' if a.action == 'apply' else 'a task id'}")
        if a.latest_download and a.action != "submit":
            raise providers.RotorError("--latest-download is only for submit")
        if a.action == "submit":
            reply = jobs.submit(a.target, None if a.latest_download else sys.stdin.read(providers.MAX_DOWNLOAD + 1), a.latest_download)
        elif a.action == "apply":
            reply = jobs.apply(a.target)
        else:
            reply = getattr(jobs, a.action)(a.target)
    except providers.RotorError as e:
        reply = {"ok": False, "message": str(e)}
    except Exception as e:  # reported by type only: a traceback must not carry anything near a key
        print(json.dumps({"ok": False, "message": f"internal error ({type(e).__name__})"}))
        sys.exit(1)
    print(json.dumps(reply))


def main(argv=None):
    lock_down()
    ap = argparse.ArgumentParser(prog="rotor", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="registered secrets, how each rotates, when rotor last rotated it")
    p = sub.add_parser("check", help="does each secret's current value still work?"); p.add_argument("ids", nargs="*")
    p = sub.add_parser("where", help="every copy of a secret, and what rotating it would touch"); p.add_argument("id")
    p.add_argument("--partial", action="store_true", help="show what was found even if a host or service couldn't be read")
    p = sub.add_parser("rotate", help="rotate one or more secrets, one deploy per service (dry run unless --go)")
    p.add_argument("ids", nargs="*", metavar="ID"); p.add_argument("--go", action="store_true")
    p.add_argument("--leaked", action="store_true", help="every registry entry marked leaked: true, in registry order")
    p.add_argument("--no-open", action="store_true", help="don't open the provider's page in the browser")
    p.add_argument("--from-clipboard", action="store_true", help="the new key is already on the clipboard")
    p.add_argument("--keep-old", action="store_true", help="don't retire the old value yet")
    p.add_argument("--confirmed", action="store_true", help="the registry's confirm: condition has been met")
    p.add_argument("--accept-suspects", action="store_true", help="retire even though same-named GitHub secrets weren't confirmed")
    p.add_argument("--accept-unverified-account", action="store_true",
                   help="take a clicked-through key even if rotor can't tell which account it belongs to")
    p.add_argument("--timeout", type=int, default=900, help="seconds to wait for a click-through step")
    p.add_argument("--reason", default="scheduled rotation")
    p.add_argument("--interactive", action="store_true",
                   help="allow click-through keys here: open their pages and watch the clipboard (otherwise use `rotor queue`)")
    p = sub.add_parser("queue", help="queue secrets as a job: click-through keys wait in the inbox, the rest deploy on the next tick")
    p.add_argument("ids", nargs="*", metavar="ID"); p.add_argument("--leaked", action="store_true", help="every registry entry marked leaked: true")
    p.add_argument("--confirmed", action="store_true", help="the registry's confirm: condition has been met")
    p.add_argument("--accept-suspects", action="store_true", help="retire even though same-named GitHub secrets weren't confirmed")
    p.add_argument("--accept-unverified-account", action="store_true",
                   help="take a clicked-through key even if rotor can't tell which account it belongs to")
    p.add_argument("--reason", default="scheduled rotation")
    p = sub.add_parser("inbox", help="what needs you (--json for the Rotor app), or act on a task: submit, done, skip, apply")
    p.add_argument("action", nargs="?", choices=["submit", "done", "skip", "apply"])
    p.add_argument("target", nargs="?", metavar="TASK_OR_JOB", help="a task id (job/secret) for submit, done and skip; a job id for apply")
    p.add_argument("--json", action="store_true"); p.add_argument("--latest-download", action="store_true")
    sub.add_parser("tick", help="deploy what is ready, confirm retired keys, prune old jobs (quietly does nothing if rotor is busy)")
    p = sub.add_parser("inventory", help="every secret-looking value, grouped by fingerprint")
    p.add_argument("--unregistered", action="store_true", help="only values the registry doesn't know")
    p = sub.add_parser("audit", help="what needs doing: refused keys, leaked keys still live, old keys")
    p.add_argument("--max-age", type=int, default=90)
    p = sub.add_parser("prune-backups", help="delete rotor's own file backups older than N days (they hold old secrets)")
    p.add_argument("--days", type=int, default=14)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "list":
            for sid, spec in sorted(engine.registry().items()):
                prov = providers.PROVIDERS.get(spec.get("provider"))
                how = "automatic" if prov and prov.automatic else "click"
                print(f"{sid:38} {spec.get('provider', '?'):15} {how:9} last rotated {engine.last_rotated(sid) or 'never (by rotor)'}")
        elif a.cmd == "check":
            engine.check(a.ids or None)
        elif a.cmd == "where":
            spec = engine.registry()[a.id]
            failed = []
            scanned = places.scan(partial=a.partial, failed=failed)
            if failed:
                print(f"WARNING: scan incomplete, couldn't read {', '.join(places.clean(f) for f in failed)}; copies there are missing below")
            pl = engine.plan(a.id, spec, scanned)
            engine.show_plan(a.id, pl, providers.make(a.id, pl["spec"]))
        elif a.cmd == "rotate":
            if bool(a.ids) == a.leaked:
                raise providers.RotorError("name the secrets to rotate, or use --leaked (not both)")
            ids = a.ids or [sid for sid, spec in engine.registry().items() if spec.get("leaked")]
            if not ids:
                raise providers.RotorError("no registry entries are marked leaked")
            if a.go and not a.interactive:
                clicks = [i for i in ids if engine.registry().get(i, {}).get("provider") == "handoff"]
                if clicks:
                    raise providers.RotorError(f"click-through keys go through `rotor queue` and the Rotor app ({', '.join(clicks)}); "
                                               "`rotor rotate --go --interactive` opens their pages and watches the clipboard here")
            os.makedirs(os.path.dirname(engine.LOG), mode=0o700, exist_ok=True)
            lock = open(os.path.join(os.path.dirname(engine.LOG), ".lock"), "w")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                lock.close()
                raise providers.RotorError("another rotation is running; wait for it to finish")
            with lock:
                results = engine.rotate_many(ids, a.go, {"open": not a.no_open, "from_clipboard": a.from_clipboard, "keep_old": a.keep_old,
                                                         "confirmed": a.confirmed, "accept_suspects": a.accept_suspects,
                                                         "accept_unverified": a.accept_unverified_account,
                                                         "timeout": a.timeout, "reason": a.reason})
            if any(str(r).startswith("skipped") for r in results.values()):
                sys.exit(1)
        elif a.cmd == "queue":
            if bool(a.ids) == a.leaked:
                raise providers.RotorError("name the secrets to queue, or use --leaked (not both)")
            ids = a.ids or [sid for sid, spec in engine.registry().items() if spec.get("leaked")]
            if not ids:
                raise providers.RotorError("no registry entries are marked leaked")
            job = jobs.queue(ids, {"confirmed": a.confirmed, "accept_suspects": a.accept_suspects,
                                   "accept_unverified": a.accept_unverified_account, "reason": a.reason})
            if job is None:
                sys.exit(1)
        elif a.cmd == "inbox":
            inbox(a)
        elif a.cmd == "tick":
            jobs.tick(lambda line: print(line, flush=True))
        elif a.cmd == "inventory":
            scanned, groups, registered = engine.inventory()
            for fp, pls in sorted(groups.items(), key=lambda g: str(g[1][0])):
                if a.unregistered and fp in registered:
                    continue
                print(f"{engine.short(fp)}  {registered.get(fp, '(not registered)')}")
                for pl in pls:
                    print(f"    {pl}")
        elif a.cmd == "audit":
            actions, _ = engine.audit(a.max_age)
            sys.exit(1 if actions else 0)
        elif a.cmd == "prune-backups":
            for host in places.file_kinds():
                n = places.run_agent(host, [["prune_backups", {"globs": config.scan_globs(host), "days": a.days}]])[0]
                print(f"{host}: {n if isinstance(n, int) else n['error']} backup(s) removed")
    except providers.RotorError as e:
        sys.exit(f"rotor: {e}")
    except KeyboardInterrupt:
        sys.exit("rotor: stopped")


if __name__ == "__main__":
    main()
