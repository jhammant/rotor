"""Asynchronous rotation: a job is a list of secrets, each waiting for a person, ready to deploy, or finished.

`rotor queue` plans once and writes a job file; nothing opens a page or creates a value. A person supplies each
click-through key whenever they are free (`rotor inbox submit`, or the Rotor menu bar app), and `rotor tick`
deploys what is ready: one scan, one GitHub listing and one places.apply for the job, the same safety rules as
engine.rotate_many. A click-through key's old value is retired by the person (`inbox done`, or tick notices the
provider now refuses it).

A key whose provider works through an admin credential that isn't stored yet (admin.py) waits too, on one 'setup'
task shared by every such key: task id setup/<credential name>. Once the credential is supplied they are automatic.

Job files (<state>/jobs/<id>.json) hold stages and messages, never values. A job item's secret values live in the
macOS Keychain as one JSON line under rotor/pending/<job>/<secret>: the new key from submit until it is deployed,
then the old key until its retirement is confirmed. Both are deleted when the item reaches a final stage.
"""
import base64, contextlib, datetime, fcntl, glob, json, os, re, stat, subprocess, sys, time
from . import admin, agent, config, engine, places, providers
from .places import clean
from .providers import RotorError

FINAL = ("done", "kept", "skipped", "failed")
STAGES = ("waiting", "ready", "applying", "retire") + FINAL
ID = re.compile(r"[A-Za-z0-9._-]+")
TASK_ID = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")
SETUP = "setup"  # where a job id would be in a setup task's id; job ids all start "j-", so it can't be one
KEEP_DAYS = 30
MAX_ROUNDS = 10  # a tick keeps going while there is work (a submit during a long deploy), but never forever
RESULT = {"done": "rotated", "kept": "rotated, old kept", "skipped": "skipped", "failed": "failed"}
TOO_NEW = "If you just created it, wait a minute and try again."


def state_dir():
    return config.state_dir()


def now_z():
    return engine.now_iso() + "Z"


def _private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def jobs_dir():
    return _private_dir(os.path.join(state_dir(), "jobs"))


def _path(jid, ext=".json"):
    if not ID.fullmatch(jid):
        raise RotorError("that isn't a job id")
    return os.path.join(jobs_dir(), jid + ext)


def _write(path, text):
    """Atomic: a reader sees the old file or the new one, never half of it."""
    tmp = f"{path}.{os.getpid()}-{os.urandom(3).hex()}.tmp"
    agent.write_private(tmp, text)
    os.replace(tmp, path)


@contextlib.contextmanager
def _locked(jid):
    """The job's own lock, held only while its file is read-changed-written, never across a deploy."""
    fd = os.open(_path(jid, ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def load(jid):
    """The job, or None if it is missing or didn't survive (a bad file must not break the inbox)."""
    try:
        with open(_path(jid)) as f:
            job = json.load(f)
    except (OSError, ValueError, RotorError):
        return None
    return job if isinstance(job, dict) and isinstance(job.get("items"), dict) else None


def _save(job):
    job["touched"] = time.time()
    _write(_path(job["id"]), json.dumps(job, indent=1))


def update(jid, fn):
    """Apply fn to the freshly loaded job under its lock and save it; returns fn's result."""
    with _locked(jid):
        job = load(jid)
        if job is None:
            raise RotorError(f"no job {jid}")
        result = fn(job)
        _save(job)
        return result


def all_jobs():
    """Every readable job, oldest first."""
    jobs = [load(os.path.basename(p)[:-5]) for p in glob.glob(os.path.join(jobs_dir(), "*.json"))]
    return sorted((j for j in jobs if j), key=lambda j: (j.get("made", 0), j["id"]))


# ---- the values: Keychain, or a temp dir under test ------------------------------------------------

def _service(jid, sid):
    return f"rotor/pending/{jid}/{sid}"


def _test_store():
    # Tests only: ROTOR_TEST_STORE keeps these values as 0600 files in that directory instead of the real Keychain.
    return os.environ.get("ROTOR_TEST_STORE")


def _store_path(jid, sid):
    return os.path.join(_private_dir(_test_store()), f"{jid}--{sid}.json")


def put_secret(jid, sid, data):
    """Keep `data` (a dict of values) as one JSON line. json.dumps escapes newlines, so any value fits on the line."""
    line = json.dumps(data)
    if _test_store():
        _write(_store_path(jid, sid), line)
    else:
        places.keychain_set(_service(jid, sid), line)


def get_secret(jid, sid):
    """The stored dict, or None. The value is captured, never printed."""
    if _test_store():
        try:
            with open(_store_path(jid, sid)) as f:
                data = json.load(f)
        except (OSError, ValueError):
            return None
    else:
        r = subprocess.run(["security", "find-generic-password", "-s", _service(jid, sid), "-w"], capture_output=True, text=True)
        if r.returncode:
            return None
        try:
            data = json.loads(r.stdout.strip())
        except ValueError:
            return None
    return data if isinstance(data, dict) else None


def drop_secret(jid, sid):
    if _test_store():
        with contextlib.suppress(FileNotFoundError):
            os.remove(_store_path(jid, sid))
    else:
        subprocess.run(["security", "delete-generic-password", "-s", _service(jid, sid)], capture_output=True)


# ---- reading a job -----------------------------------------------------------------------------------

def counts(job):
    c = dict.fromkeys(STAGES, 0)
    for item in job["items"].values():
        c[item["stage"]] += 1
    return c


def status(c):
    return ("deploying" if c["applying"] else "waiting for you" if c["waiting"] else "ready to deploy" if c["ready"]
            else "retiring" if c["retire"] else "finished")


def summary(c):
    """One line for the app, e.g. "3 keys need you, 2 ready to deploy"."""
    def plural(k, one, many):
        return f"{c[k]} {one if c[k] == 1 else many}"
    parts = [("waiting", plural("waiting", "key needs you", "keys need you")), ("ready", f"{c['ready']} ready to deploy"),
             ("applying", f"{c['applying']} deploying"), ("retire", plural("retire", "old key to delete", "old keys to delete")),
             ("done", f"{c['done']} done"), ("kept", f"{c['kept']} deployed with problems (old key kept)"),
             ("skipped", f"{c['skipped']} skipped"), ("failed", f"{c['failed']} failed")]
    return ", ".join(text for k, text in parts if c[k]) or "nothing queued"


def _title(sid, spec, kind):
    if spec.get("title"):
        return f"{spec['title']}: " + {"value": "new key", "download": "new key file", "retire": "delete the old key"}[kind]
    return f"{sid}: " + {"value": "create a new key", "download": "create a new key file", "retire": "delete the old key"}[kind]


def _https(url):
    return url if isinstance(url, str) and url.startswith("https://") else ""  # the app opens this, so only ever https


def _provider_class(spec):
    return providers.PROVIDERS.get((spec or {}).get("provider"))


def _has_check(spec):
    """Can rotor ask the provider whether this entry's key still works? (The entry's check:, or the provider's own.)"""
    return bool(spec and (spec.get("check") or getattr(_provider_class(spec), "default_check", None)))


def _needs(item):
    """The admin credential a waiting item is waiting for, or None."""
    return item.get("needs") if item["stage"] == "waiting" and item.get("kind") == "setup" else None


def _waiting_on(name):
    """[(job id, secret id)] for every item, in any job, waiting for that admin credential; newest job first."""
    return [(j["id"], sid) for j in reversed(all_jobs()) for sid in j["order"] if _needs(j["items"][sid]) == name]


def _setup_task(name, waiting):
    """The one task for an admin credential, however many keys wait for it."""
    cred = admin.CREDENTIALS[name]
    sids = [sid for _, sid in waiting]
    shown = ", ".join(sids[:5]) + (f" and {len(sids) - 5} more" if len(sids) > 5 else "")
    job = load(waiting[0][0])
    return {"id": f"{SETUP}/{name}", "job": waiting[0][0], "secret": name, "kind": "setup", "title": f"One-time: {cred['title']}",
            "url": _https(cred["url"]), "steps": f"{cred['steps']} After that rotor rotates {shown} with no clicks, now and every time.",
            "prefix": cred["prefix"], "message": job["items"][waiting[0][1]].get("message", "") if job else ""}


def _task(job, sid, item, spec):
    kind = "retire" if item["stage"] == "retire" else item.get("kind", "value")
    if kind == "retire":
        cls = _provider_class(spec)
        url = spec.get("retire_url", spec.get("url")) or getattr(cls, "retire_url", None)
        steps = spec.get("retire") or getattr(cls, "retire_steps", None) or "Delete the old key."
    else:
        url, steps = spec.get("url"), spec.get("steps", "Create a new key and copy it.")
    return {"id": f"{job['id']}/{sid}", "job": job["id"], "secret": sid, "kind": kind, "title": _title(sid, spec, kind),
            "url": _https(url), "steps": str(steps), "prefix": str(spec.get("prefix", "")), "message": item.get("message", "")}


def inbox():
    """The contract with the Rotor app: every job, and the tasks that need a person. Reads files only, so it is instant."""
    try:
        reg = engine.registry()
    except Exception:
        reg = {}
    out_jobs, tasks, setups = [], [], set()
    for job in reversed(all_jobs()):
        c = counts(job)
        st = status(c)
        out_jobs.append({"id": job["id"], "created": job["created"], "reason": job.get("reason", ""), "status": st,
                         "counts": c, "can_apply": bool(c["ready"] and not c["applying"]),
                         "summary": summary(c)})
        for sid in job["order"]:
            item = job["items"][sid]
            need = _needs(item)
            if need:
                if need not in setups and need in admin.CREDENTIALS:
                    setups.add(need)
                    tasks.append(_setup_task(need, _waiting_on(need)))
            elif item["stage"] in ("waiting", "retire") and TASK_ID.fullmatch(f"{job['id']}/{sid}"):
                tasks.append(_task(job, sid, item, reg.get(sid, {})))
    return {"version": 1, "jobs": out_jobs, "tasks": tasks}


def show_inbox(data, log=print):
    if not data["jobs"]:
        log("inbox is empty")
    for j in data["jobs"]:
        log(f"{j['id']}  {j['status']}: {j['summary']}  ({j['reason']})")
        for t in data["tasks"]:
            if t["job"] == j["id"]:
                log(f"  [{t['kind']}] {t['title']}  ({t['id']})")
                if t["url"]:
                    log(f"      page:  {t['url']}")
                log(f"      steps: {t['steps']}")
                if t["message"]:
                    log(f"      last problem: {t['message']}")


# ---- queue ---------------------------------------------------------------------------------------------

def _scan():
    kinds = os.environ.get("ROTOR_SCAN_KINDS")  # tests only: scan just these place kinds
    return places.scan(kinds=tuple(k for k in kinds.split(",") if k)) if kinds else places.scan()


def _github():
    # Tests only: ROTOR_NO_GITHUB=1 skips the GitHub listing, which would need the network and a login.
    return {} if os.environ.get("ROTOR_NO_GITHUB") == "1" else engine.github_secret_names()


def _why(e):
    return clean(str(e)) if isinstance(e, RotorError) else type(e).__name__


def _active():
    """{secret id: job id} for every secret still being worked on, so one isn't queued twice."""
    return {sid: j["id"] for j in all_jobs() for sid, it in j["items"].items() if it["stage"] not in FINAL}


def new_job_id():
    return f"j-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{os.urandom(2).hex()}"


def _item(stage, message="", kind=None, needs=None):
    item = {"stage": stage, "message": message, "since": time.time()}
    if kind:
        item["kind"] = kind
    if needs:
        item["needs"] = needs
    return item


def queue(ids, opts=None, log=print):
    """Plan every secret once and write the job. An unknown or confirm-gated entry is skipped with its reason. A click-
    through entry waits for a person; an automatic one is ready, and gets its new value only when it is deployed.
    Returns the job, or None if nothing could be queued."""
    opts = opts or {}
    reg = engine.registry()
    ids = list(dict.fromkeys(ids))
    items, order, planned = {}, list(ids), []
    busy = _active()
    for sid in ids:
        spec = reg.get(sid)
        if spec is None:
            why = "not in the registry"
        elif not ID.fullmatch(sid):
            why = "its id has characters a task id can't carry"
        elif sid in busy:
            why = f"already queued in {busy[sid]}"
        elif spec.get("confirm") and not opts.get("confirmed"):
            why = f"{spec['confirm']} Rerun with --confirmed once that's done."
        elif spec.get("provider") == "handoff" and not _https(spec.get("url")):
            why = f"refusing to open a non-https page: {spec.get('url')}"
        else:
            planned.append(sid)
            continue
        items[sid] = _item("skipped", why)
        log(f"{sid}: skipped: {why}")
    popts = {"open": False, "accept_unverified": opts.get("accept_unverified"), "reason": opts.get("reason", "scheduled rotation")}
    if planned:
        log(f"looking for every copy of {len(planned)} secret(s) (Railway, this machine, your hosts, Claude MCP config)...")
        scanned, gh = _scan(), _github()
        for sid in list(planned):
            try:
                p = engine.plan(sid, reg[sid], scanned, log, gh)
                prov = providers.make(sid, p["spec"], popts, log)
                engine.show_plan(sid, p, prov, log)
                if not prov.automatic and not reg[sid].get("file_glob"):
                    prov.require_anchor(p["old"])  # a doomed task is better refused now than after a person did the clicking
                need = prov.needs_setup()
                if need:  # automatic, but only once a person has supplied the admin credential it works through
                    items[sid] = _item("waiting", kind="setup", needs=need)
                else:
                    items[sid] = _item("ready" if prov.automatic else "waiting",
                                       kind=None if prov.automatic else "download" if reg[sid].get("file_glob") else "value")
            except Exception as e:
                planned.remove(sid)
                items[sid] = _item("skipped", _why(e))
                log(f"{sid}: skipped: {_why(e)}")
    for sid, item in items.items():
        if item["stage"] == "skipped":
            engine.log_event({"secret": sid, "result": "skipped", "reason": item["message"]})
    if not planned:
        log("nothing to queue")
        return None
    job = {"version": 1, "id": new_job_id(), "created": now_z(), "made": time.time(), "reason": popts["reason"], "order": order, "items": items,
           "options": {k: bool(opts.get(k)) for k in ("confirmed", "accept_suspects", "accept_unverified")}, "apply_requested": False}
    with _locked(job["id"]):
        _save(job)
    c = counts(job)
    log(f"queued {job['id']}: {summary(c)}")
    for name in sorted({n for n in map(_needs, items.values()) if n}):
        n = sum(1 for it in items.values() if _needs(it) == name)
        log(f"  one-time setup: {n} key{'s wait' if n != 1 else ' waits'} for the {admin.CREDENTIALS[name]['title']}. Supply it "
            f"in the Rotor app (or `rotor setup {name}`, which reads it from stdin); after that they are automatic")
    if any(it["stage"] == "waiting" and not _needs(it) for it in items.values()):
        log("  click-through keys wait in the Rotor app (or `rotor inbox`); each is deployed once you've supplied them all, "
            "or when you press Deploy now")
    if c["ready"]:
        log("  `rotor tick` deploys what is ready (the app runs it for you)")
    return job


# ---- finishing an item ---------------------------------------------------------------------------------

def _settle(jid, sid, stage, message, event=None, keep_secret=False):
    """Move an item to a final stage: record why, log it, and drop its stored values. `event` False means the engine
    already logged it."""
    message = clean(message)[:600]

    def go(job):
        job["items"][sid].update(stage=stage, message=message, updated=now_z())
        job["items"][sid].pop("event", None)
    update(jid, go)
    if not keep_secret:
        drop_secret(jid, sid)
    if event is not False:
        engine.log_event({**(event or {"secret": sid, "result": RESULT[stage], "reason": message}), "job": jid})


def _note(jid, sid, message):
    """Remember the last problem on a task so the app can show it; returns the action's reply."""
    def go(job):
        if sid in job["items"] and job["items"][sid]["stage"] in ("waiting", "retire"):
            job["items"][sid]["message"] = clean(message)[:600]
    update(jid, go)
    return {"ok": False, "message": message}


def spawn_tick():
    """Start `rotor tick` detached, in its own session with output to tick.log, so deploying begins at once and
    carries on after this command returns."""
    log = os.path.join(_private_dir(state_dir()), "tick.log")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | (os.O_TRUNC if os.path.exists(log) and os.path.getsize(log) > 1 << 20 else 0)
    fd = os.open(log, flags, 0o600)
    try:
        subprocess.Popen([sys.executable, "-m", "rotor", "tick"], cwd=engine.ROOT, stdin=subprocess.DEVNULL, stdout=fd, stderr=fd,
                         start_new_session=True, close_fds=True)
    finally:
        os.close(fd)


def _start_tick():
    try:
        spawn_tick()
        return True
    except OSError:
        return False  # the next scheduled tick does the same work


# ---- the actions -----------------------------------------------------------------------------------------

def _task_parts(task_id):
    if not isinstance(task_id, str) or not TASK_ID.fullmatch(task_id):
        raise RotorError("that isn't a task id")
    return task_id.split("/", 1)


def _find(task_id, stages):
    jid, sid = _task_parts(task_id)
    job = load(jid)
    item = job and job["items"].get(sid)
    if not item:
        raise RotorError("no such task (it may have been finished already)")
    if item["stage"] not in stages:
        raise RotorError(f"that key is {item['stage']}, so there is nothing to do here")
    return jid, sid, job, item


def _provider(sid, job):
    reg = engine.registry()
    if sid not in reg:
        raise RotorError(f"{sid} is no longer in the registry")
    try:
        spec = engine.resolve_config(reg[sid])
    except Exception as e:
        raise RotorError(f"couldn't read {sid}'s settings ({type(e).__name__}); try again")
    return reg[sid], providers.make(sid, spec, {"open": False, "accept_unverified": job["options"].get("accept_unverified"),
                                                 "reason": job.get("reason", "")})


def _newest_download(spec, since):
    """(path, folder): the newest regular file matching the entry's file_glob that was modified after `since` (path is
    None if there is none). Symlinks, other folders and oversized files are never considered."""
    pattern = os.path.expanduser(spec["file_glob"])
    folder = os.path.realpath(os.path.dirname(pattern))
    best = None
    for path in glob.glob(pattern):
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if (stat.S_ISREG(st.st_mode) and st.st_mtime > since and st.st_size <= providers.MAX_DOWNLOAD
                and os.path.dirname(os.path.realpath(path)) == folder and (best is None or st.st_mtime > best[0])):
            best = (st.st_mtime, path)
    return best[1] if best else None, folder


def release(name):
    """The admin credential `name` is stored now, so every key that waited for it is ready, like any automatic key.
    Returns how many."""
    n = 0
    for jid, sid in _waiting_on(name):
        def go(job, sid=sid):
            item = job["items"][sid]
            if _needs(item) != name:
                return 0
            item.update(stage="ready", message="", updated=now_z())
            del item["kind"], item["needs"]
            return 1
        n += update(jid, go)
    return n


def supply(name, text):
    """Take an admin credential (admin.setup checks it with the provider and stores it in Keychain), then start
    deploying the queued keys that waited for it. Returns (reply, how many keys it freed)."""
    reply = admin.setup(name, text)
    n = release(name) if reply["ok"] else 0
    if n:
        _start_tick()
    return reply, n


def _submit_setup(name, text, latest_download):
    waiting = _waiting_on(name)
    if name not in admin.CREDENTIALS or not waiting:
        raise RotorError("no such task (it may have been finished already)")
    if latest_download:
        return {"ok": False, "message": "this key is pasted, not downloaded"}
    reply, n = supply(name, text)
    if not reply["ok"]:
        for jid, sid in waiting:
            _note(jid, sid, reply["message"])
        return reply
    return {"ok": True, "message": f"Stored in Keychain. {n} key{'s' if n != 1 else ''} will now rotate with no clicks from you."}


def _skip_setup(name):
    waiting = _waiting_on(name)
    if name not in admin.CREDENTIALS or not waiting:
        raise RotorError("no such task (it may have been finished already)")
    for jid, sid in waiting:
        _settle(jid, sid, "skipped", f"skipped by you: it needs the one-time {admin.CREDENTIALS[name]['title']}")
    for jid in dict.fromkeys(j for j, _ in waiting):
        job = load(jid)
        if job and not counts(job)["waiting"] and counts(job)["ready"]:
            _start_tick()
    return {"ok": True, "message": f"Skipped {len(waiting)} key{'s' if len(waiting) != 1 else ''}."}


def submit(task_id, text=None, latest_download=False):
    """Take a click-through key from stdin text, or from the newest download, and check it exactly as the clipboard path
    did: its shape, the provider's own check, and that it belongs to the same account as the key it replaces. A setup
    task takes an admin credential the same way."""
    if _task_parts(task_id)[0] == SETUP:
        return _submit_setup(_task_parts(task_id)[1], text, latest_download)
    jid, sid, job, item = _find(task_id, ("waiting",))
    kind = item.get("kind", "value")
    spec, prov = _provider(sid, job)
    if not isinstance(prov, providers.Handoff):
        raise RotorError("that secret no longer needs a key from you")
    path = None
    if latest_download:
        if kind != "download":
            return _note(jid, sid, "this key is copied from the page, not downloaded")
        path, folder = _newest_download(spec, item["since"])
        if not path:
            return _note(jid, sid, f"no new file matching {os.path.basename(spec['file_glob'])} has appeared in "
                                   f"{os.path.dirname(spec['file_glob'])} since this task was made")
        v = prov._read_download(path, folder)
        if v is None:
            return _note(jid, sid, "that file is still being written or can't be used; try again in a moment")
        if path.endswith(".json"):
            try:
                json.loads(v)
            except ValueError:
                return _note(jid, sid, f"{os.path.basename(path)} isn't valid JSON")
        if prov.cfg.get("encode") == "base64":
            v = base64.b64encode(v.encode()).decode()
    else:
        if kind == "download":
            return _note(jid, sid, "this key arrives as a downloaded file; use the download button instead of pasting")
        v = (text or "").strip()
        if not v:
            return _note(jid, sid, "nothing was pasted")
        if "\n" in v or not prov._plausible(v):
            return _note(jid, sid, "that doesn't look like this key" + (f" (it starts with {spec['prefix']})" if spec.get("prefix") else ""))
    new = {"value": v}
    if prov.check(new) is False:
        return _note(jid, sid, f"{spec.get('check')} refuses that key. {TOO_NEW}")
    if kind == "value" and prov._identity_fn():
        try:
            old = {f: places.read(pl) for f, pl in engine.sources(spec).items()}
            if not all(old.values()):
                raise RotorError("the current key couldn't be read")
            problem = prov.account_problem(old, new, prov.require_anchor(old))
        except RotorError as e:
            problem = str(e)
        except Exception as e:
            problem = f"the current key couldn't be read to compare accounts ({type(e).__name__})"
        if problem:
            return _note(jid, sid, f"not used: {problem}. Copy the key from the right account")
    # A key with no check, prefix or pattern would have asked for its fingerprint to be confirmed on a terminal; here the
    # person pasting it or choosing its file is that confirmation.
    try:
        put_secret(jid, sid, {"new": new})
    except Exception:
        return _note(jid, sid, "couldn't keep the key safely in Keychain, so nothing was saved; try again")

    def go(j):
        it = j["items"][sid]
        if it["stage"] != "waiting":
            return None
        it.update(stage="ready", message="", updated=now_z())
        return sum(1 for i in j["items"].values() if i["stage"] == "waiting")
    left = update(jid, go)
    if left is None:
        drop_secret(jid, sid)
        return {"ok": False, "message": "that key is no longer waiting"}
    if path:
        with contextlib.suppress(OSError):
            os.remove(path)
    if left:
        return {"ok": True, "message": f"Got it. {left} more {'key needs' if left == 1 else 'keys need'} you before everything deploys together."}
    return {"ok": True, "message": "Got it. Deploying now." if _start_tick() else "Got it. The next tick will deploy it."}


def _old_status(jid, sid, spec):
    """Does the old key still work (True), is it now refused (False), or can't rotor tell (None)?"""
    data = get_secret(jid, sid)
    old = data.get("old") if data else None
    if not old or not _has_check(spec):
        return None
    try:
        return providers.make(sid, engine.resolve_config(spec), {"open": False}).check(old)
    except Exception:
        return None


def _retired(jid, sid, item):
    _settle(jid, sid, "done", "the old key is gone", event={**item.get("event", {"secret": sid}), "result": "rotated"})


def done(task_id):
    """The person says they deleted the old key; rotor believes it only once the provider refuses it (or, for a provider
    with no check, takes their word)."""
    if _task_parts(task_id)[0] == SETUP:
        raise RotorError("that is a one-time setup: paste the admin key, or skip it")
    jid, sid, job, item = _find(task_id, ("retire",))
    spec = engine.registry().get(sid, {})
    live = _old_status(jid, sid, spec)
    if live is False or (live is None and not _has_check(spec)):
        _retired(jid, sid, item)
        return {"ok": True, "message": "The old key is refused now. All done." if live is False
                else "Marked done. (There is no way to check this key from here.)"}
    if live:
        return _note(jid, sid, "the old key still works. Delete it at the provider, then press Done again")
    return _note(jid, sid, "couldn't tell whether the old key is gone (the provider didn't answer). Try again in a minute")


def skip(task_id):
    if _task_parts(task_id)[0] == SETUP:
        return _skip_setup(_task_parts(task_id)[1])
    jid, sid, job, item = _find(task_id, ("waiting", "ready", "retire"))
    if item["stage"] == "retire":
        _settle(jid, sid, "kept", "you left the old key working; delete it at the provider when you can",
                event={**item.get("event", {"secret": sid}), "result": "rotated, old kept"})
    else:
        _settle(jid, sid, "skipped", "skipped by you" + ("; the key you created is unused, delete it at the provider"
                                                        if item["stage"] == "ready" and item.get("kind") else ""))
        job = load(jid)
        if job and not counts(job)["waiting"] and counts(job)["ready"]:
            _start_tick()
    return {"ok": True, "message": "Skipped."}


def apply(jid):
    """Deploy what is ready now, without waiting for the rest; the work happens in a detached tick."""
    if not isinstance(jid, str) or not ID.fullmatch(jid):
        raise RotorError("that isn't a job id")

    def go(job):
        c = counts(job)
        if c["applying"]:
            raise RotorError("it is already deploying")
        if not c["ready"]:
            raise RotorError("nothing is ready to deploy yet")
        job["apply_requested"] = True
        return c["ready"]
    n = update(jid, go)
    if not _start_tick():
        return {"ok": True, "message": f"Queued {n}; the next tick will deploy it."}
    return {"ok": True, "message": f"{n} ready key{'s' if n != 1 else ''}: deploying in the background."}


# ---- tick ---------------------------------------------------------------------------------------------------

def take_lock():
    """The lock `rotor rotate` also holds, taken without waiting: its fd, or None if a rotation or tick is running."""
    os.makedirs(os.path.dirname(engine.LOG), mode=0o700, exist_ok=True)
    path = os.path.join(os.path.dirname(engine.LOG), ".lock")
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def tick(log=print):
    """One pass over every job: confirm retirements, deploy what is ready, prune old jobs. Quiet if another run holds
    the lock. Returns False in that case."""
    fd = take_lock()
    if fd is None:
        return False
    try:
        _prune()
        _recover(log)
        for _ in range(MAX_ROUNDS):
            worked = False
            for job in all_jobs():
                try:
                    worked |= _work(job["id"], log)
                except Exception as e:  # one job's trouble mustn't stop the others; only the type is logged
                    log(f"{job['id']}: tick failed ({type(e).__name__})")
            if not worked:
                break
    finally:
        os.close(fd)
    return True


def _prune():
    cutoff = time.time() - KEEP_DAYS * 86400
    for job in all_jobs():
        if status(counts(job)) == "finished" and job.get("touched", time.time()) < cutoff:
            for ext in (".json", ".lock"):
                with contextlib.suppress(OSError):
                    os.remove(_path(job["id"], ext))


def _recover(log):
    """An item still 'applying' when no tick holds the lock was cut off (a crash, a reboot) mid-deploy. What was written
    is unknown, so it isn't retried or retired: the new value stays where it was saved and a person checks."""
    for job in all_jobs():
        for sid in [s for s in job["order"] if job["items"][s]["stage"] == "applying"]:
            _settle(job["id"], sid, "failed", "deploying was cut off partway, so nothing was retired and the old key still works. "
                    f"The new value is kept (Keychain item {_service(job['id'], sid)}, or {engine.pending_dir()}); "
                    f"run `rotor where {sid}` to see which copies changed",
                    event={"secret": sid, "result": "unfinished, old kept"}, keep_secret=True)
            log(f"{job['id']}/{sid}: a deploy was cut off earlier; marked failed")


def _work(jid, log):
    worked = False
    job = load(jid)
    if job is None:
        return False
    # A credential supplied since the last tick (in the app, or by `rotor setup`) frees the keys that waited for it.
    for name in sorted({n for n in map(_needs, job["items"].values()) if n}):
        if admin.have(name) and release(name):
            log(f"{jid}: the {admin.CREDENTIALS[name]['title'] if name in admin.CREDENTIALS else name} is set up; its keys are automatic now")
            worked = True
    reg = engine.registry() if any(i["stage"] == "retire" for i in job["items"].values()) else {}
    for sid in job["order"]:
        item = job["items"][sid]
        if item["stage"] == "retire" and _old_status(jid, sid, reg.get(sid)) is False:
            _retired(jid, sid, item)
            log(f"{jid}/{sid}: the old key is refused now; done")
            worked = True
    job = load(jid)
    c = counts(job)
    if c["ready"] and (not c["waiting"] or job.get("apply_requested")):
        _apply(jid, log)
        worked = True
    return worked


def _apply(jid, log):
    """Deploy every ready item of one job together: ONE scan, ONE GitHub listing, ONE places.apply. Automatic providers
    create their new value here; click-through keys use the one a person submitted."""
    ready = []

    def claim(job):
        job["apply_requested"] = False
        for sid in job["order"]:
            if job["items"][sid]["stage"] == "ready":
                job["items"][sid].update(stage="applying", message="", updated=now_z())
                ready.append(sid)
    update(jid, claim)
    if not ready:
        return
    job = load(jid)
    o = job["options"]
    opts = {"open": False, "reason": job.get("reason", "scheduled rotation"), "confirmed": o.get("confirmed"),
            "accept_suspects": o.get("accept_suspects"), "accept_unverified": o.get("accept_unverified")}
    reg = engine.registry()
    closed, collected = set(), []

    def fail(sid, why, c=None):
        closed.add(sid)
        if c and c.get("saved") and os.path.exists(c["saved"]):
            why += f". The new value is saved under {engine.pending_dir()} (0600)"
        log(f"{jid}/{sid}: failed: {why}")
        _settle(jid, sid, "failed", why)

    try:
        try:
            scanned, gh = _scan(), _github()
        except Exception as e:
            for sid in ready:
                fail(sid, f"{_why(e)}. Nothing was changed")
            return
        planned = {}
        for sid in ready:
            try:
                if sid not in reg:
                    raise RotorError("it is no longer in the registry")
                if reg[sid].get("confirm") and not opts["confirmed"]:
                    raise RotorError(f"{reg[sid]['confirm']} Queue it again with --confirmed once that's done")
                p = engine.plan(sid, reg[sid], scanned, log, gh)
                prov = providers.make(sid, p["spec"], opts, log)
                need = prov.needs_setup()
                if need:  # the admin credential was removed after this was queued: back to waiting for it
                    closed.add(sid)
                    update(jid, lambda job, sid=sid, need=need: job["items"][sid].update(
                        stage="waiting", kind="setup", needs=need, message="", updated=now_z()))
                    log(f"{jid}/{sid}: waiting for the one-time setup {need}")
                    continue
                planned[sid] = (p, prov)
            except Exception as e:
                fail(sid, f"{_why(e)}; the old key is untouched")
        # An expiring provider goes last so its clock isn't running while the rest are still being created.
        for sid, (p, prov) in sorted(planned.items(), key=lambda kv: bool(kv[1][1].grace)):
            c = {"sid": sid, "p": p, "prov": prov, "spec": reg[sid], "new": None, "saved": None, "job": jid}
            try:
                if prov.automatic:
                    log(f"{sid}: creating the new value")
                    c["new"] = prov.create(p["old"])
                else:
                    stored = (get_secret(jid, sid) or {}).get("new")
                    if not isinstance(stored, dict) or not all(isinstance(stored.get(f), str) for f in prov.fields):
                        raise RotorError("the key you supplied is no longer in Keychain; queue it again")
                    c["new"] = stored
                c["saved"] = engine.save_pending(sid, c["new"])
                engine.vet(c)
                collected.append(c)
            except Exception as e:
                engine._abandon(c, log)
                fail(sid, f"{_why(e)}; the old key is untouched", c)
        if not collected:
            return
        engine._write_all(collected, log)
        applied = engine._deploy(collected, log)
        for c in collected:
            engine._verify(c, applied, opts, log)
        for c in collected:
            closed.add(c["sid"])
            _conclude(jid, c, log)
    except BaseException as e:
        for sid in ready:
            if sid not in closed:
                saved = next((c["saved"] for c in collected if c["sid"] == sid and c["saved"]), None)
                _settle(jid, sid, "failed", f"deploying stopped partway ({type(e).__name__}); nothing was retired and the old key "
                        f"still works. The new value is kept (Keychain item {_service(jid, sid)}"
                        + (f", or {saved}" if saved else "") + f"); run `rotor where {sid}` to see which copies changed",
                        event={"secret": sid, "result": "unfinished, old kept", "saved": saved}, keep_secret=True)
        raise
    finally:
        for c in collected:
            c["prov"].finish()


def _conclude(jid, c, log):
    """One verified (or not) item's outcome. Nothing is retired while any problem stands."""
    sid, p, prov = c["sid"], c["p"], c["prov"]
    if c["dropped"]:  # _write_all rolled it back and engine._skip has already logged it
        _settle(jid, sid, "failed", str(c.get("result", "")).replace("skipped: ", "", 1), event=False)
        return
    if c["problems"]:
        why = "deployed, but the old key is left working because of: " + "; ".join(c["problems"])
        if c["saved"]:
            why += f". The new value is saved under {engine.pending_dir()} (0600)"
        log(f"{jid}/{sid}: {why}")
        _settle(jid, sid, "kept", why, event=engine.final_event(c, "rotated, old kept"))
    elif prov.automatic:
        try:
            msg = prov.retire(p["old"], c["new"])
            log(f"{jid}/{sid}: {msg}")
            _settle(jid, sid, "done", msg, event=engine.final_event(c, "rotated"))
        except providers.RetireByHand as e:
            _await_retire(jid, c, f"rotor left the old key for you: {e}", log)
        except Exception as e:
            why = f"deployed and verified, but retiring the old value failed ({type(e).__name__}); retire it by hand"
            _settle(jid, sid, "kept", why, event=engine.final_event(c, "rotated, old kept"))
    elif c["spec"].get("retire"):
        _await_retire(jid, c, "", log)
    else:
        _settle(jid, sid, "done", "deployed and verified", event=engine.final_event(c, "rotated"))


def _await_retire(jid, c, message, log):
    """Deployed and verified, and the old key is the person's to delete: keep it (to ask the provider whether it is
    gone yet) and show a retire task. `message` says why, when an automatic provider would normally have done it."""
    sid = c["sid"]
    try:
        put_secret(jid, sid, {"old": c["p"]["old"]})  # replaces the new value; only the old one is needed from here
    except Exception:
        _settle(jid, sid, "kept", "deployed and verified, but the old key couldn't be kept to confirm its retirement; "
                "delete it at the provider yourself", event=engine.final_event(c, "rotated, old kept"))
        return

    def go(job):
        job["items"][sid].update(stage="retire", message=clean(message)[:600], updated=now_z(), event=engine.final_event(c, "rotated"))
    update(jid, go)
    log(f"{jid}/{sid}: deployed and verified; waiting for you to delete the old key" + (f" ({clean(message)})" if message else ""))
