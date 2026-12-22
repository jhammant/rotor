"""A guided sitting: replace the leaked keys the last audit listed, one at a time, in the order config.yaml gives.

`rotor sitting` adds no new way to rotate. For each key it queues an ordinary job (jobs.py), takes the new value at a
hidden prompt, waits for the deploy, runs the app's own check, and only then asks for the old key to be deleted. The
check runs again once the old key is gone. The first failure stops the sitting.

A key is only ever started if `sitting: order:` in config.yaml names it. Entries under needs_decision, or with a
confirm: condition in the registry, are listed and never started.

Where a key stands is read from what is in use, not only from its job. While its source holds the leaked value the key
still has to be changed, whatever an earlier job did. Once it holds another value there is one way to finish, _finish(),
and nobody is told to retire the leaked value until the app is well and no copy of that value is left.

A key is done only once the leaked value is known to be dead: the provider refuses it, or, where rotor has no way to
ask, a person says so. Until then the next sitting takes it first, whatever a newer audit says.

Progress is in <state>/sitting.json: job ids, times and short fingerprints, never values. The leaked value itself is kept
in Keychain (rotor/pending/sitting/<secret>) while its key is unfinished, to ask the provider about it.
"""
import datetime, getpass, json, os, re, sys, time
import yaml
from . import agent, checks, config, engine, jobs, places, providers
from .places import clean
from .providers import RotorError

LEAKED = re.compile(r"^  (\S+): leaked value (?:still works|has no live check): rotate it$")
UNKNOWN = re.compile(r"^  unregistered Railway secret: (\S+) on (.+?) \(register it")
HOURS = re.compile(r"([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)")
CARRY_ON = "Run `rotor sitting` again to carry on from here"
HELD = "sitting"  # where a job id would be in the leaked value's Keychain name; job ids all start "j-"
GONE = "the old key is gone"  # jobs.py's message on a job that saw the old key retired
COMPLETE = "more unregistered values live only on"  # in the last line `rotor audit` prints; without it the audit was cut off
UNDEPLOYED = ("waiting", "ready", "applying")
TICK_EVERY = 60  # while waiting for a deploy: start a tick this often, in case the last one lost the lock or died


class _Later(Exception):
    """This key's hours have closed; the sitting goes on to the next one."""


# ---- the audit, the settings and what is already done ------------------------------------------------------

def _audit(path=None):
    """(the audit's lines, when it was written)."""
    path = path or os.path.join(config.state_dir(), "audit-latest.txt")
    try:
        with open(path) as f:
            lines, when = f.read().splitlines(), datetime.datetime.fromtimestamp(os.path.getmtime(path))
    except (OSError, UnicodeDecodeError):
        raise RotorError(f"can't read an audit at {path}: run bin/audit-job.sh, or save `rotor audit` to a file and pass --audit FILE")
    if not any(COMPLETE in line for line in lines):
        raise RotorError(f"the audit at {path} didn't finish, so it may be missing leaked keys: read it, then run bin/audit-job.sh again")
    return lines, when


def _bad(why):
    return RotorError(f"{config.path()}: sitting: {why}")


def _keys(what, given, allowed):
    if not isinstance(given, dict):
        raise _bad(f"{what} should be a mapping")
    extra = sorted(str(k) for k in set(given) - set(allowed))
    if extra:
        raise _bad(f"{what} has {', '.join(extra)}, which isn't one of {', '.join(allowed)}")


def settings():
    """The sitting: section of config.yaml, checked before anything is touched: {"checks", "order", "needs_decision"}."""
    s = config.load().get("sitting") or {}
    _keys("the section", s, ("checks", "order", "needs_decision"))
    known, order, decide = s.get("checks") or {}, [], s.get("needs_decision") or []
    if not isinstance(known, dict):
        raise _bad("checks should be a mapping of names to checks")
    for name, c in known.items():
        _keys(f"check {name}", c, ("url", "status", "contains"))
        if not str(c.get("url", "")).startswith("https://"):
            raise _bad(f"check {name} needs an https url")
        if type(c.get("status", 200)) is not int or not isinstance(c.get("contains", ""), str):
            raise _bad(f"check {name}: status is a number and contains is text")
    if not isinstance(s.get("order") or [], list) or not isinstance(decide, list):
        raise _bad("order and needs_decision should be lists")
    reg = engine.registry()
    for step in s.get("order") or []:
        step = {"id": step} if isinstance(step, str) else step
        _keys("an order entry", step, ("id", "check", "hours"))
        sid = step.get("id")
        if sid not in reg:
            raise _bad(f"order names {sid}, which isn't in the registry")
        if sid in [s["id"] for s in order]:
            raise _bad(f"order names {sid} twice")
        if "check" in step and step["check"] not in known:
            raise _bad(f"{sid} uses the check {step['check']}, which isn't under checks:")
        if "hours" in step and not HOURS.fullmatch(str(step["hours"])):
            raise _bad(f"{sid}: hours looks like \"21:00-07:00\"")
        order.append(step)
    return {"checks": known, "order": order, "needs_decision": decide}


def _progress_file():
    return os.path.join(config.state_dir(), "sitting.json")


def _progress():
    """{secret id: {"job", "old", "done"}}. An unreadable file is an error: guessing "nothing done" would rotate again."""
    try:
        with open(_progress_file()) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise RotorError(f"can't read {_progress_file()}, so what is already done is unknown; fix or remove it")


def _remember(sid, **what):
    data = _progress()
    data.setdefault(sid, {}).update(what)
    os.makedirs(config.state_dir(), mode=0o700, exist_ok=True)
    jobs._write(_progress_file(), json.dumps(data, indent=1))


def _stage(jid, sid):
    """Where the key's job stands, or None without one (it may have been pruned)."""
    job = jobs.load(jid) if jid else None
    return job["items"].get(sid, {}).get("stage") if job else None


def _rotated_since(when):
    """Every secret given a new value after that time, by anything."""
    after = when.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return {e.get("secret") for e in engine.history() if e.get("new") and e["ts"] > after}


def plan(audit=None):
    """What a sitting would do: {"when", "todo": [order entries], "done": {id: time}, "decide": {id: why}, "unplaced": [ids],
    "unfinished": [ids], "gaps": [what the audit couldn't read]}. A key an earlier sitting started and didn't finish comes
    first, even if the audit no longer calls it leaked: its new value may be the one that is refused now. One that is ready
    to deploy comes before those, because any deploy takes it along."""
    lines, when = _audit(audit)
    leaked = [m[1] for m in map(LEAKED.match, lines) if m]
    cfg, reg, progress = settings(), engine.registry(), _progress()
    unfinished = [sid for sid, seen in progress.items() if not seen.get("done")]
    done = {sid: progress[sid]["done"] for sid in leaked if progress.get(sid, {}).get("done")}
    listed = unfinished + [sid for sid in leaked if sid not in unfinished]
    decide, since = {}, _rotated_since(when)
    for sid in listed:
        confirm = reg.get(sid, {}).get("confirm")
        if sid not in done and (confirm or sid in cfg["needs_decision"]):
            decide[sid] = str(confirm or "listed under needs_decision in config.yaml")
        elif sid not in progress and sid in since:  # the value in use isn't the leaked one, so replacing it proves nothing
            decide[sid] = "rotated after this audit, outside a sitting: make sure the leaked value is dead, then take leaked: true off it"
    todo = [{**s, "check_name": s.get("check"), "check": cfg["checks"].get(s.get("check"))} for s in cfg["order"]
            if s["id"] in listed and s["id"] not in done and s["id"] not in decide]
    todo.sort(key=lambda s: (_stage(progress.get(s["id"], {}).get("job"), s["id"]) != "ready", s["id"] not in unfinished))
    placed = {s["id"] for s in todo} | set(done) | set(decide)
    return {"when": when, "todo": todo, "done": done, "decide": decide, "unfinished": unfinished,
            "unplaced": [s for s in listed if s not in placed], "gaps": [x.strip() for x in lines if x.startswith("  scan incomplete")]}


def _name(sid):
    title = engine.registry().get(sid, {}).get("title")
    return f"{sid} ({title})" if title else sid


def show(p, log=print):
    def started(sid):
        return " [started, not finished]" if sid in p["unfinished"] else ""
    log(f"from the audit of {p['when']:%Y-%m-%d %H:%M}: {len(p['todo'])} to replace, {len(p['done'])} already done")
    for gap in p["gaps"]:
        log(f"  the audit had gaps: {clean(gap)}")
    for n, s in enumerate(p["todo"], 1):
        log(f"{n:3}. {_name(s['id'])}{started(s['id'])}")
        log(f"       check: {_describe(s)}" + (f"; only {s['hours']}" if s.get("hours") else ""))
    if p["done"]:
        log(f"already done (if one has leaked again since, remove it from {_progress_file()}):")
        for sid, when in p["done"].items():
            log(f"  {sid}: {when}")
    if p["decide"]:
        log("needs a decision (a sitting never starts these):")
        for sid, why in p["decide"].items():
            log(f"  {sid}: {why}{started(sid)}")
    if p["unplaced"]:
        log("not in the order yet (a sitting never starts these; add each to order: or needs_decision: in config.yaml):")
        for sid in p["unplaced"]:
            log(f"  {sid}{started(sid)}")


# ---- one key ------------------------------------------------------------------------------------------------

def _ask(prompt):
    """Every prompt is hidden, not only the one for the key: a key pasted at the wrong moment must not show on screen."""
    try:
        return getpass.getpass(prompt).strip()
    except EOFError:
        raise KeyboardInterrupt


def _yes(prompt):
    return _ask(f"  {prompt} Type y if so, or Enter to stop here: ").lower() in ("y", "yes")


def _describe(step):
    c = step["check"]
    if not c:
        return "none set, so you'll be asked to look at the app yourself"
    return (f"{step['check_name']}, {c['url']} answers {c.get('status', 200)}"
            + (" with the expected text" if c.get("contains") else ""))


def _check(step, when, advice, tries=3, log=print):
    """Is the app well? Raises, which stops the sitting, if it isn't. An app can need a moment after a restart."""
    if not step["check"]:
        if not _yes(f"No check is set for {step['id']}. Open the app: does it work {when}?"):
            raise RotorError(f"{step['id']}: the app isn't confirmed working {when}. {advice}")
        return
    for left in reversed(range(tries)):
        ok, saw = checks.app_answers(step["check"])
        if ok:
            log(f"  check {step['check_name']}: ok {when} ({saw})")
            return
        if left:
            time.sleep(10)
    raise RotorError(f"{step['id']}: the check {step['check_name']} failed {when}: {step['check']['url']} {saw}. {advice}")


def _current(sid):
    """The value in use now, by field."""
    try:
        values = {f: places.read(pl) for f, pl in engine.sources(engine.registry()[sid]).items()}
    except Exception as e:
        raise RotorError(f"{sid}: couldn't read the current value ({type(e).__name__}). {CARRY_ON}")
    if not all(values.values()):
        raise RotorError(f"{sid}: there is no current value at its source. Fix that first. {CARRY_ON}")
    return values


def _fingerprint(values):
    """Short fingerprint, to tell whether the value in use is still the leaked one."""
    return "+".join(engine.short(agent.fingerprint(v)) for v in values.values())


def _hold(sid, values):
    """Keep the leaked value until it is known to be dead (run() drops it then)."""
    try:
        jobs.put_secret(HELD, sid, {"old": values})
    except Exception as e:
        raise RotorError(f"{sid}: couldn't keep the leaked value in Keychain to check it later ({type(e).__name__}); nothing was changed")


def _adopt(sid):
    """The unfinished job already holding this key (an earlier sitting, `rotor queue` or the app), or None. A job shared
    with other keys isn't taken over: deploying it would deploy those too."""
    jid = jobs._active().get(sid)
    job = jobs.load(jid) if jid else None
    if not job:
        return None
    others = [s for s, item in job["items"].items() if s != sid and item["stage"] not in jobs.FINAL]
    if others:
        raise RotorError(f"{sid} is already queued in {jid} with {', '.join(others)}; finish or skip that job in `rotor inbox` first")
    return jid


def _queue(step, log):
    """Queue one key. jobs.queue prints every place the new value goes; its closing advice is for the app, so not shown."""
    sid, lines = step["id"], []

    def show_plan(line):
        lines.append(line)
        if not any(x.startswith("queued ") for x in lines):
            log(line)
    job = jobs.queue([sid], {"reason": "leaked (sitting)"}, show_plan)
    if job is None:
        raise RotorError(f"{sid} can't be rotated yet (the reason is above). If it needs one of `rotor queue`'s options, queue "
                         "it yourself with that option; the next sitting picks the job up")
    try:
        if any(x.startswith("  ? ") for x in lines):
            if not _yes("The ? lines are GitHub secrets with the same name. Have you checked that none of them holds this key?"):
                raise RotorError(f"{sid}: add the GitHub secrets that hold it under also: in the registry first. Nothing was changed")
            jobs.update(job["id"], lambda j: j["options"].update(accept_suspects=True))
        _in_hours(step)  # looking for every copy can take minutes, and so can the question
    except (KeyboardInterrupt, RotorError, _Later):
        jobs.skip(f"{job['id']}/{sid}")  # not left for a tick to deploy
        raise
    return job["id"]


def _task(jid, sid, item):
    wanted = f"{jobs.SETUP}/{item['needs']}" if item.get("kind") == "setup" else f"{jid}/{sid}"
    task = next((t for t in jobs.inbox()["tasks"] if t["id"] == wanted), None)
    if not task:
        raise RotorError(f"{sid}: its task has gone from the inbox. {CARRY_ON}")
    return task


def _in_hours(step):
    if not _open_now(step.get("hours")):
        raise _Later


def _before(step, log):
    """What has to be true before a key is changed, whether it is new to the sitting or picked up from an earlier one."""
    _in_hours(step)
    _check(step, "before anything changes", "Nothing was changed; get the app working first", tries=1, log=log)
    _in_hours(step)  # again: without a check that was a question, and it can be left open all night


def _supply(jid, step, item, log):
    """Show what to click and take the new value at the hidden prompt until rotor accepts it. Accepting it starts the
    deploy, so the hours are looked at again then: a prompt can be left open all night."""
    sid = step["id"]
    _in_hours(step)
    task = _task(jid, sid, item)
    log(f"  page: {task['url']}\n  do this: {task['steps']}")
    while True:
        download = task["kind"] == "download"
        text = _ask("  Press Enter once the file has downloaded: " if download else "  Paste it here (it isn't shown): ")
        if not _open_now(step.get("hours")):
            log("  too late: its hours have closed, so the new key wasn't used or saved. You'll be asked for it again")
            raise _Later
        reply = jobs.submit(task["id"], latest_download=True) if download else jobs.submit(task["id"], text)
        log(f"  {clean(reply['message'])}")
        if reply["ok"]:
            return


def _wait(jid, sid, log):
    """Wait for the deploy, which runs in a separate `rotor tick`, so stopping here doesn't cut it off."""
    log("  deploying; a hosted build can take 15 minutes (Ctrl-C leaves it running)")
    started = None
    while jobs.load(jid)["items"][sid]["stage"] in ("ready", "applying"):
        if started is None or time.time() - started > TICK_EVERY:
            jobs._start_tick()
            started = time.time()
            continue
        time.sleep(3)


def _provider(sid):
    try:
        return providers.make(sid, engine.resolve_config(engine.registry()[sid]), {"open": False})
    except Exception as e:
        raise RotorError(f"{sid}: couldn't read its settings ({type(e).__name__}). {CARRY_ON}")


def _own_secret(prov):
    """The app's own secret (random): no provider holds the old one, so it is dead once every copy is replaced."""
    return type(prov).retire is providers.Provider.retire


def _can_ask(sid):
    """Can rotor ask the provider about the leaked value? It needs a check (named, or the provider's own) and the value."""
    prov = _provider(sid)
    own = prov.default_check or type(prov).check is not providers.Provider.check
    return bool(prov.spec.get("check") or own) and jobs.get_secret(HELD, sid) is not None


def _refused(sid, tries=1):
    """True only when the provider says no to the leaked value. "It still works" and "can't tell" are both False: neither
    is a reason to call a key done. A provider can need a moment after a key is switched off, hence the tries."""
    for left in reversed(range(tries)):
        try:
            live = _provider(sid).check(jobs.get_secret(HELD, sid)["old"])
        except Exception:
            live = None
        if live is False:
            return True
        if left:
            time.sleep(10)
    return False


def _event(jid, sid, item):
    """What the job deployed, by fingerprint and place: kept on the job until its old key is gone, and in the log after."""
    return item.get("event") or next((e for e in reversed(engine.history()) if e.get("job") == jid and e.get("secret") == sid), {})


def _seen_dead(jid, sid, item):
    """For a job that ended as done: is the leaked value known to be dead, or does someone still have to make sure? The job
    speaks only for the value it replaced, which isn't the leaked one if the source was changed just before the deploy."""
    prov = _provider(sid)
    same = _event(jid, sid, item).get("old") == _progress()[sid]["old"].split("+")
    if same and prov.automatic and (prov.grace or _own_secret(prov)):
        return True  # it expires on a clock the provider has already started, or there is nothing left that accepts it
    if _can_ask(sid):
        return _refused(sid, tries=3 if prov.automatic else 1)
    return same and item["message"] == GONE  # a person has just said so, or the job itself saw it refused


def _confirm_dead(sid, log):
    """Don't go on until the leaked value is dead. The provider's answer counts where rotor can ask; a person's word
    only where it can't."""
    spec = engine.registry()[sid]
    where = f" at {spec['url']}" if spec.get("url") else " in the app itself" if _own_secret(_provider(sid)) else " at the provider"
    while _can_ask(sid):
        if _refused(sid):
            log("  the provider refuses the leaked key now")
            return
        log(f"  the provider still accepts the leaked key, or didn't give a clear answer. Retire it{where}: "
            + spec.get("retire", "delete it, or wait for it to expire."))
        _ask("  Press Enter to ask the provider again (Ctrl-C to leave it for later): ")
    if not _yes(f"rotor can't ask the provider about the leaked key. Have you made sure{where} that it no longer works?"):
        raise RotorError(f"{sid} isn't finished: the leaked key may still work. {CARRY_ON}")


def _copies(sid, leaked):
    """Every place rotor can read that still holds the leaked value (given as its fingerprint). The variable an entry's
    previous: names is left out: it is meant to hold it for a while."""
    spec, prints = engine.registry()[sid], leaked.split("+")
    named = list(engine.sources(spec).values()) + [pl for pls in engine.extra_places(spec).values() for pl in pls]
    held = {pl for pl, fp in jobs._scan() if engine.short(fp) in prints}
    for pl in named:
        if pl.readable and not (pl.kind == "mcp" and "@" in pl.where):  # as places.verify does
            value = places.read(pl)
            if not value:  # a file that can't be opened reads as nothing, which isn't the same as not holding it
                raise RotorError(f"nothing could be read at {clean(str(pl))}")
            if engine.short(agent.fingerprint(value)) in prints:
                held.add(pl)
    return sorted(clean(str(pl)) for pl in held if pl.key != (spec.get("previous") or {}).get("var"))


def _not_in_use(sid, log):
    """Raises, which stops the sitting, unless the leaked value is out of use everywhere rotor can look."""
    log("  looking for copies of the leaked value...")
    try:
        left = _copies(sid, _progress()[sid]["old"])
    except Exception as e:
        raise RotorError(f"{sid}: couldn't look at every copy ({jobs._why(e)}), so don't delete the old key yet. {CARRY_ON}")
    if left:
        raise RotorError(f"{sid}: the leaked value is still in use, so don't delete it: {', '.join(left)}. Put the new value there "
                         f"(`rotor where {sid}` shows who has it) and redeploy. {CARRY_ON}")


def _why_kept(item):
    """Why a job ended as it did, without its advice to retire the old key: that waits until the app has been checked."""
    return re.sub(r"; (retire|delete) it .*", "", clean(item.get("message", "")))


def _unrestarted(jid, sid, item):
    """The places the job wrote that no restart is known for. rotor redeploys Railway services (not dormant ones) and
    recreates the compose services that use the value; whatever reads any other copy may keep the leaked value until it is started again."""
    prints, left = [agent.fingerprint(v) for v in _current(sid).values()], []
    for name in _event(jid, sid, item).get("places") or ["any copy of it"]:  # nothing recorded: nothing is known
        try:
            pl = places.Place.parse(name)
            redeployed = pl.kind == "railway" and pl.where not in config.railway_dormant()
            if redeployed or any(places.plan_restarts([pl], fp)[0] for fp in prints):
                continue
        except Exception:
            pass  # can't tell, so it's asked about
        left.append(name)
    return left


def _finish(step, jid, log, deployed_now):
    """The only way a deployed key gets finished, however its job ended. The order matters: every app runs on the new value
    and is well, then no copy of the leaked value is left, and only then is anyone told to retire it.

    An app that wasn't restarted still runs on the leaked value and passes its check, whatever is stored. Only a deploy
    rotor has just confirmed rules that out, and only where rotor restarts things. For anything else the person has to say:
    for a deploy that wasn't confirmed, for a copy nothing was restarted for, and for a key a sitting comes back to, because
    copies may have been changed by hand in between."""
    sid = step["id"]
    item = (jobs.load(jid) or {"items": {}})["items"].get(sid, {}) if jid else {}
    stage, dead = item.get("stage"), False
    if stage == "done":
        if item["message"] != GONE:
            log(f"  {clean(item['message'])}")
        dead = _seen_dead(jid, sid, item)
    elif stage != "retire":
        log("  the new value is stored, but its deploy wasn't confirmed, so an app may still run on the leaked one"
            + (f": {_why_kept(item)}" if item else ""))
    keep = "" if dead else "The old key may still work, so don't delete it yet. "
    if not deployed_now or stage not in ("done", "retire"):
        if not _yes(f"`rotor where {sid}` shows the copies rotor can read. Does every other copy, such as a GitHub secret, hold the new value?"):
            raise RotorError(f"{sid} isn't finished. {keep}Put the new value there first. {CARRY_ON}")
        readers = "every app that uses this key"
    else:
        left = _unrestarted(jid, sid, item)
        if left:
            log("  the new value was written here, but rotor didn't restart anything that reads it: " + clean(", ".join(left)))
        readers = "everything that keeps running and reads those copies" if left else ""
    if readers and not _yes(f"Has {readers} been redeployed or restarted since the new value went in, and did that succeed?"):
        raise RotorError(f"{sid} isn't finished. {keep}Redeploy or restart {readers} first. {CARRY_ON}")
    _check(step, "after the change", f"{keep}Fix the app first. {CARRY_ON}", log=log)
    _not_in_use(sid, log)
    if not dead:
        if stage == "retire":
            _delete_old(jid, sid, item, log)
            dead = _seen_dead(jid, sid, jobs.load(jid)["items"][sid])
        if not dead:
            _confirm_dead(sid, log)
        _check(step, "with the old key gone", f"Fix the app first. {CARRY_ON}", log=log)
        _not_in_use(sid, log)
    previous = engine.registry()[sid].get("previous")
    if previous:
        log(f"  the app still accepts the leaked value as {previous['var']}, for {previous.get('hours', 4)}h from the deploy. "
            f"rotor doesn't remove {previous['var']}: take it out after that")


def _delete_old(jid, sid, item, log):
    task = _task(jid, sid, item)
    log(f"  now delete the old key at {task['url'] or 'the provider'}\n  do this: {task['steps']}")
    while _stage(jid, sid) == "retire":
        _ask("  Press Enter once it's deleted (Ctrl-C to leave it for later): ")
        if _stage(jid, sid) == "retire":  # a tick may have noticed it already
            log(f"  {clean(jobs.done(f'{jid}/{sid}')['message'])}")
    if _stage(jid, sid) != "done":  # skipped in the Rotor app or `rotor inbox`: nobody has seen the old key go
        raise RotorError(f"{sid} isn't finished: its retire step was skipped, so the leaked key may still work. {CARRY_ON}")


def _begin(sid, jid, old):
    """From here on the sitting knows which value is the leaked one, and which job is replacing it."""
    _hold(sid, old)
    _remember(sid, job=jid, old=_fingerprint(old))


def _pick_up(step, jid, log):
    """Take over a job that hasn't been deployed yet, or that waits for its old key to be deleted."""
    sid, stage, seen = step["id"], _stage(jid, step["id"]), _progress().get(step["id"], {})
    log(f"  carrying on with {jid}")
    if stage == "retire" and not seen.get("old"):  # deployed outside a sitting: the job still has the old value
        old = (jobs.get_secret(jid, sid) or {}).get("old")
        if not old:
            raise RotorError(f"{sid}: {jid} no longer has the old key in Keychain; finish it in `rotor inbox`")
        _begin(sid, jid, old)
    if stage not in ("waiting", "ready"):
        return
    old = _current(sid)
    if seen.get("old", _fingerprint(old)) != _fingerprint(old):
        raise RotorError(f"{sid} already has a new value from an earlier sitting, and {jid} would replace that one. Skip "
                         f"{jid} in `rotor inbox`, then run `rotor sitting` again to finish with the leaked value")
    _begin(sid, jid, old)
    try:
        _before(step, log)
    except (_Later, RotorError) as e:
        if stage == "waiting":
            raise
        log(f"  {jid} is ready, so the Rotor app or a scheduled `rotor tick` can still deploy it; `rotor inbox skip {jid}/{sid}` stops that")
        if isinstance(e, _Later):  # the next key's deploy would take this one along
            raise RotorError(f"{sid} is ready to deploy, but only {step['hours']}. Going on to the next key would deploy it now. "
                             "Come back then, or skip it as above")
        raise


def _start(step, jid, log):
    """Queue a key whose source holds the leaked value. jid: the job that replaced it before, if it has been put back."""
    sid, leaked = step["id"], _progress().get(step["id"], {}).get("old")
    if _stage(jid, sid) in ("retire", "done", "kept"):
        log("  the leaked value is back in use, so don't delete it at the provider. This key starts again, with another new value")
    _before(step, log)
    _ask("  Press Enter to start this key (Ctrl-C to stop here): ")
    _in_hours(step)
    old = _current(sid)
    if leaked and _fingerprint(old) != leaked:
        raise RotorError(f"{sid}: the value in use has just changed; nothing was changed here. {CARRY_ON}")
    if _stage(jid, sid) == "retire":
        jobs.skip(f"{jid}/{sid}")  # its task is to delete the key that is in use
    _hold(sid, old)
    try:
        new = _queue(step, log)
    except BaseException:
        if not leaked:  # a key that was started before stays unfinished, and its leaked value is still to be asked about
            jobs.drop_secret(HELD, sid)
        raise
    _remember(sid, job=new, old=_fingerprint(old))
    return new


def replace(step, log=print):
    """Take one key from wherever it stands to done, or raise. Safe to call again after any interruption."""
    sid = step["id"]
    jid = _adopt(sid)
    if jid:
        _pick_up(step, jid, log)
    seen = _progress().get(sid, {})
    jid = seen.get("job")
    if _stage(jid, sid) not in UNDEPLOYED and (not seen.get("old") or _fingerprint(_current(sid)) == seen["old"]):
        jid = _start(step, jid, log)
    deployed_now = _stage(jid, sid) in UNDEPLOYED
    while _stage(jid, sid) in UNDEPLOYED:
        item = jobs.load(jid)["items"][sid]
        if item["stage"] == "waiting":
            _supply(jid, step, item, log)
        else:
            _wait(jid, sid, log)
    if _fingerprint(_current(sid)) == _progress()[sid]["old"]:
        item = jobs.load(jid)["items"][sid]
        raise RotorError(f"{sid}: the leaked value is still in use, so don't delete it ({item['stage']}: {_why_kept(item)}). {CARRY_ON}")
    _finish(step, jid, log, deployed_now)


# ---- the sitting --------------------------------------------------------------------------------------------

def _open_now(hours, now=None):
    """Is it inside "21:00-07:00" (local time, and it may run past midnight)? No hours means any time."""
    if not hours:
        return True
    start, end = hours.split("-")
    now = (now or datetime.datetime.now()).strftime("%H:%M")
    return start <= now < end if start <= end else now >= start or now < end


def _nothing_queued_elsewhere(todo):
    """A key that something else made ready goes out with the first deploy, before its turn, its hours and its check."""
    active, progress = jobs._active(), _progress()
    for sid in [s["id"] for s in todo]:
        jid = active.get(sid)
        if jid and jid != progress.get(sid, {}).get("job") and _stage(jid, sid) in ("ready", "applying"):
            raise RotorError(f"{sid} was queued outside this sitting and is {_stage(jid, sid)} in {jid}, so it would be deployed without "
                             f"its check. `rotor inbox skip {jid}/{sid}` leaves it to the sitting; if it is deploying, wait for that. "
                             "Then run `rotor sitting` again")


def run(audit=None, log=print):
    if not sys.stdin.isatty():
        raise RotorError("a sitting needs you at a terminal, because you paste each new key in yourself; "
                         "`rotor sitting --plan` only prints the order")
    p = plan(audit)
    show(p, log)
    _nothing_queued_elsewhere(p["todo"])
    finished, later = [], []
    try:
        for n, step in enumerate(p["todo"], 1):
            log(f"\n{n} of {len(p['todo'])}: {_name(step['id'])}")
            try:
                replace(step, log)
            except _Later:
                log(f"  left for later: only {step['hours']}")
                later.append(step["id"])
                continue
            _remember(step["id"], done=engine.now_iso() + "Z")
            jobs.drop_secret(HELD, step["id"])
            finished.append(step["id"])
            log(f"  {step['id']} is done")
    finally:
        log(f"\n{len(finished)} done in this sitting, {len(p['todo']) - len(finished)} left"
            + (f" ({', '.join(later)} only at the hours set)" if later else ""))
        if finished:
            log(f"take leaked: true off {', '.join(finished)} in the registry, or the audit keeps listing them")


# ---- entries for secrets the registry doesn't know -----------------------------------------------------------

GUESSABLE = ("openrouter", "stripe", "anthropic", "openai", "perplexity", "resend", "sendgrid", "turnstile")


def _new_id(label, var, taken):
    """project-var, e.g. shop-smtp-password, without saying the project twice and never an id already in use."""
    project, _, rest = label.partition("/")
    env = rest.rpartition("/")[2]
    words = [project] + ([env] if env not in ("", "production") else [])
    base = var if not var.lower().replace("_", "-").startswith(project.lower() + "-") else var[len(project) + 1:]
    sid = re.sub(r"[^a-z0-9.]+", "-", "-".join(words + [base]).lower()).strip("-")
    n = 2
    unique = sid
    while unique in taken:
        unique, n = f"{sid}-{n}", n + 1
    taken.add(unique)
    return unique


def propose(audit=None, log=print):
    """Draft registry entries for the Railway secrets the audit didn't recognise, from their names alone. Nothing is read,
    rotated or saved. FILL_IN isn't a page rotor will open, so an entry pasted in unfinished can't be queued. A check guessed
    from the name is only a comment: `rotor check` would send the value to whichever provider it names."""
    found = {}  # (first service, variable) -> every service holding it
    for m in filter(None, map(UNKNOWN.match, _audit(audit)[0])):
        labels = m[2].split(", ")
        found[labels[0], m[1]] = labels
    if not found:
        log("# the audit lists no unregistered Railway secrets")
        return
    taken = set(engine.registry())
    log("# drafts from names only: check each one, then move it under secrets: in the registry")
    for (label, var), labels in found.items():
        check = None
        aws = {"AWS", "SES"} & set(var.split("_"))  # other companies' storage uses the same two variable names
        partner = var.replace("ACCESS_KEY_ID", "SECRET_ACCESS_KEY") if aws else var
        if aws and var.endswith("SECRET_ACCESS_KEY") and (label, var.replace("SECRET_ACCESS_KEY", "ACCESS_KEY_ID")) in found:
            continue  # drafted with its id
        if partner != var and (label, partner) in found:
            note = "an AWS key pair: it needs an IAM user that rotor's AWS profile can manage"
            sid = _new_id(label, var.replace("_ACCESS_KEY_ID", ""), taken)
            entry = {"provider": "aws_access_key", "check": "aws",
                     "source": {"id": f"railway:{label}:{var}", "secret": f"railway:{label}:{partner}"}}
        else:
            note = "if the app makes this value up itself, use only provider: random and the source"
            sid = _new_id(label, var, taken)
            entry = {"provider": "handoff", "source": f"railway:{label}:{var}", "url": "FILL_IN",
                     "steps": "FILL_IN", "retire": "FILL_IN"}
            check = next((c for c in GUESSABLE if c.upper() in var and "WEBHOOK" not in var), None)
        log(f"  # {note}" + (f"; the same value is also on {', '.join(clean(x) for x in labels[1:])}" if labels[1:] else ""))
        for line in yaml.safe_dump({sid: entry}, sort_keys=False, width=1000).splitlines():
            log(f"  {line}")
        if check:
            log(f"    # check: {check}  (a guess from the name; it sends the value to {check}, so uncomment it only if that's whose key it is)")
