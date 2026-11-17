"""Plan and run rotations, check keys, and audit the whole estate. Values are never printed; fingerprints are."""
import datetime, json, os, re, subprocess, time
from concurrent.futures import ThreadPoolExecutor
import yaml
from . import admin, agent, config, places, providers
from .checks import http
from .places import Place, clean
from .providers import RotorError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGISTRY = config.registry_path()
LOG = os.environ.get("ROTOR_LOG", os.path.join(config.state_dir(), "log.jsonl"))
GH_CACHE = os.path.expanduser("~/.cache/rotor/github-secrets.json")
GH_CACHE_VERSION = 2


def _load():
    if not os.path.exists(REGISTRY):
        raise RotorError(f"no registry at {REGISTRY}: copy registry.example.yaml there (or set ROTOR_REGISTRY) and describe your secrets")
    with open(REGISTRY) as f:
        return yaml.safe_load(f)


def registry():
    return _load()["secrets"]


def known_decision(place):
    """The registry's ignore/deferred decision covering this place, if any."""
    for k in _load().get("known", []):
        if place.key == k["var"] and k.get("on", "") in place.where:
            return k
    return None


def sources(spec):
    src = spec["source"]
    return {"value": Place.parse(src)} if isinstance(src, str) else {f: Place.parse(p) for f, p in src.items()}


def resolve_config(spec):
    """Config keys ending in _from name a place to read the setting from (e.g. client_id_from)."""
    cfg = dict(spec.get("config", {}))
    for k in [k for k in cfg if k.endswith("_from")]:
        cfg[k[:-5]] = places.read(Place.parse(cfg.pop(k)))
    return {**spec, "config": cfg}


def extra_places(spec):
    also = spec.get("also", [])
    if isinstance(also, list):
        return {"value": [Place.parse(p) for p in also]}
    return {f: [Place.parse(p) for p in ps] for f, ps in also.items()}


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def short(fp):
    return fp[:8]


def log_event(event):
    os.makedirs(os.path.dirname(LOG), mode=0o700, exist_ok=True)
    with open(LOG, "a") as f:
        f.write(json.dumps({"ts": now_iso(), **event}) + "\n")


def history():
    """Every log entry, skipping a line that didn't survive (a crash mid-write must not break list and audit)."""
    if not os.path.exists(LOG):
        return []
    out = []
    with open(LOG) as f:
        for line in f:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def last_rotated(sid):
    done = [e["ts"] for e in history() if e.get("secret") == sid and e.get("result") == "rotated"]
    return max(done) if done else None


def _gh(args):
    """Run gh and return its stdout; a missing binary, a timeout or a non-zero exit is an error, never an empty answer."""
    try:
        r = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        raise RotorError("gh isn't installed, so GitHub Actions secrets can't be listed")
    except subprocess.TimeoutExpired:
        raise RotorError("gh timed out listing GitHub Actions secrets")
    if r.returncode:
        raise RotorError(f"gh {' '.join(args[:2])} failed (exit {r.returncode}); log in with `gh auth login` or wait out a rate limit")
    return r.stdout


def _gh_ready():
    try:
        return subprocess.run(["gh", "auth", "status"], capture_output=True, timeout=30).returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def github_secret_names(refresh=False):
    """{repo: [secret names]} for every repo you own, cached for a day. GitHub never shows values, so this only
    flags secrets whose NAME matches; rotor asks rather than guessing. A listing that failed in any part raises
    and is never cached: an empty answer would read as "no copies" and let the old key be retired."""
    mode = config.github_mode()
    if mode is False:
        return {}
    if mode == "auto" and not _gh_ready():
        print("  (GitHub Actions secrets not checked: the gh CLI isn't installed or logged in; set github: true in config.yaml to require it)")
        return {}
    if not refresh and os.path.exists(GH_CACHE) and time.time() - os.path.getmtime(GH_CACHE) < 86400:
        try:
            with open(GH_CACHE) as f:
                cached = json.load(f)
            # Only listings written by this fail-closed code carry a version; older ones may be silently incomplete.
            if isinstance(cached, dict) and cached.get("version") == GH_CACHE_VERSION:
                return cached["repos"]
        except (OSError, ValueError, KeyError):
            pass  # an unreadable or old cache is just a miss
    try:
        # Archived repos can't run Actions, and gh can't list their secrets, so leave them out.
        repos = json.loads(_gh(["repo", "list", "--limit", "300", "--no-archived", "--json", "nameWithOwner"]) or "[]")
    except ValueError:
        raise RotorError("gh repo list returned something unreadable")
    failed = []

    def names(r):
        repo = r["nameWithOwner"]
        try:
            return repo, [s["name"] for s in json.loads(_gh(["secret", "list", "-R", repo, "--json", "name"]) or "[]")]
        except (RotorError, ValueError, KeyError, TypeError):
            failed.append(repo)
            return repo, []

    with ThreadPoolExecutor(8) as pool:
        listed = list(pool.map(names, repos))
    if failed:
        shown = ", ".join(clean(r) for r in sorted(failed)[:10]) + (f" and {len(failed) - 10} more" if len(failed) > 10 else "")
        raise RotorError(f"couldn't list GitHub Actions secrets for {shown}; a copy there could be missed. Nothing was changed; try again")
    result = {r: n for r, n in listed if n}
    os.makedirs(os.path.dirname(GH_CACHE), mode=0o700, exist_ok=True)
    tmp = f"{GH_CACHE}.{os.getpid()}.tmp"
    with open(tmp, "w") as f:
        json.dump({"version": GH_CACHE_VERSION, "repos": result}, f, indent=1)
    os.replace(tmp, GH_CACHE)
    return result


# ---- plan ---------------------------------------------------------------------------------------

def plan(sid, spec, scanned=None, log=print, gh=None):
    """What rotating `sid` would touch. `scanned` and `gh` (GitHub secret names) can be passed in so a batch reads
    them once for every secret."""
    spec = resolve_config(spec)
    src = sources(spec)
    old = {f: places.read(p) for f, p in src.items()}
    missing = [f for f, v in old.items() if not v]
    if missing:
        raise RotorError(f"{sid}: can't read the current {', '.join(missing)} from {', '.join(str(src[f]) for f in missing)}")
    old_fp = {f: agent.fingerprint(v) for f, v in old.items()}
    if scanned is None:
        log("  looking for every copy (Railway, this machine, your hosts, Claude MCP config)...")
        scanned = places.scan()
    extra = extra_places(spec)
    where = {f: sorted(set(places.locate(old_fp[f], scanned)) | {src[f]} | set(extra.get(f, [])), key=str) for f in src}
    known = {(p.where, p.key) for ps in where.values() for p in ps if p.kind == "github"}
    keys = {p.key for ps in where.values() for p in ps}
    suspects = sorted(f"github:{r}:{n}" for r, ns in (github_secret_names() if gh is None else gh).items()
                      for n in ns if n in keys and (r, n) not in known)
    restarts, idle, unmanaged = {}, {}, []
    for f, ps in where.items():
        r, i, u = places.plan_restarts(ps, old_fp[f])
        restarts.update(r)
        for d, svcs in i.items():
            idle[d] = sorted(set(idle.get(d, [])) | set(svcs))
        unmanaged += u
    # A pair (AWS id and secret) is only safe if every file holding one half holds the other: otherwise one half is
    # replaced and the other isn't, and that file's credentials stop working together.
    if len(where) > 1:
        homes = {f: {(pl.kind, pl.where) for pl in ps if pl.kind in places.file_kinds() + ("railway",)} for f, ps in where.items()}
        shared = set.intersection(*homes.values())
        for f, h in homes.items():
            if h - shared:
                lonely = ", ".join(sorted(clean(f"{k}:{w}") for k, w in h - shared))
                raise RotorError(f"{sid}: {lonely} holds only the {f}, so rotating would leave a mismatched pair there; fix it by hand first")
    return {"spec": spec, "old": old, "old_fp": old_fp, "where": where, "restarts": restarts, "idle": idle,
            "unmanaged": unmanaged, "suspects": suspects}


def show_plan(sid, p, prov, log=print):
    live = prov.check(p["old"])
    need = prov.needs_setup()
    log(f"{sid}: {prov.__class__.__name__.lower()} "
        f"({'automatic after a one-time setup' if need else 'automatic' if prov.automatic else 'needs a click'}); "
        f"current value {', '.join(short(v) for v in p['old_fp'].values())} "
        f"{'still works' if live else 'is already refused' if live is False else '(no live check)'}")
    for f, ps in p["where"].items():
        label = f" [{f}]" if len(p["where"]) > 1 else ""
        for pl in ps:
            log(f"  writes{label} {pl}")
    for (d, var), svcs in p["restarts"].items():
        log(f"  restarts {clean(d)}: {clean(', '.join(svcs))}")
    for d, svcs in p.get("idle", {}).items():
        log(f"  {clean(d)}: {clean(', '.join(svcs))} not restarted (stopped, or a one-shot job with no restart policy); picks the new value up on its next run")
    for pl in p.get("unmanaged", []):
        log(f"  {pl}: no compose project above it, so nothing restarts (fine for cron or jobs that read it each run)")
    for s in p["suspects"]:
        log(f"  ? {s} has the same name; GitHub hides values, so add it under also: if it holds this secret")
    if need:
        log(f"  one-time setup needed first: `rotor setup {need}` ({admin.CREDENTIALS[need]['title']}), or queue it and "
            "supply it in the Rotor app")
    if prov.spec.get("upgrade") and not prov.automatic:
        log(f"  to make this automatic: {prov.spec['upgrade']}")
    for note in ([prov.spec["notes"]] if isinstance(prov.spec.get("notes"), str) else prov.spec.get("notes", [])):
        log(f"  note: {note}")
    if prov.spec.get("confirm"):
        log(f"  needs --confirmed: {prov.spec['confirm']}")
    return live


# ---- rotate -------------------------------------------------------------------------------------

FOLLOWS = "references another service; follows it"
APPLIED_OK = ("SUCCESS", "recreated", "dormant, not redeployed")


def _written_ok(v):
    """A place counts as written only when it changed (a count of 1 or more) or is a reference that follows its source."""
    return (isinstance(v, int) and v >= 1) or v == FOLLOWS


def _errored(results):
    return any(isinstance(v, str) and v.startswith("error") for v in results.values())


def _incomplete(results):
    """True if any place was not confirmed written: an error, or a 0 because the file changed since the scan."""
    return any(not _written_ok(v) for v in results.values())


def pending_dir():
    return os.path.join(os.path.dirname(LOG), "pending")


def save_pending(sid, new):
    """The new value exists only in memory between create() and the writes, and a provider may have started killing
    the old one. Keep a private copy (0600, never overwritten) until every place is verified."""
    d = pending_dir()
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    path = os.path.join(d, f"{re.sub(r'[^A-Za-z0-9._-]', '_', sid)}-{now_iso()}-{os.urandom(2).hex()}.json")
    agent.write_private(path, json.dumps({"secret": sid, "values": new}))
    return path


def _skip(sid, reason, go, log):
    log(f"{sid}: skipped: {reason}")
    if go:
        log_event({"secret": sid, "result": "skipped", "reason": reason})
    return f"skipped: {reason}"


def _abandon(c, log):
    """Drop a freshly created value that was never written anywhere. A provider that can undo create() does; for one
    that can't (Clerk's old key expires on its own), the saved copy is kept so the value isn't lost."""
    msg = c["prov"].discard(c["new"]) if c.get("new") else None
    if msg:
        log(f"  {msg}")
    if c.get("saved"):
        if msg:
            os.remove(c["saved"])
        elif c["prov"].grace:
            log(f"  the new value is saved at {c['saved']} (0600). The old one is NOT untouched: the provider already "
                f"started its {c['prov'].grace}h clock on it, so deploy the saved value before then or the app breaks")
        else:
            log(f"  the new value is saved at {c['saved']} (0600); the old one is untouched")
    if c.get("saved") or not c.get("new"):
        c["prov"].finish()  # a downloaded key file is only safe to delete once its value is saved or dropped


def vet(c):
    """Fingerprint a new value and refuse one that is the old value, doesn't work, or belongs to another account."""
    p, prov, new = c["p"], c["prov"], c["new"]
    c["new_fp"] = {f: agent.fingerprint(v) for f, v in new.items()}
    if any(c["new_fp"][f] == p["old_fp"][f] for f in c["new_fp"] if f in p["old_fp"]):
        raise RotorError("the provider returned the old value; nothing written")
    if prov.check(new) is False:
        raise RotorError("the new value doesn't work; nothing written")
    problem = prov.account_problem(p["old"], new)
    if problem:
        raise RotorError(f"{problem}; nothing written")


def rotate(sid, go=False, opts=None, log=print):
    """One secret: a thin wrapper over rotate_many that raises where a batch would only skip."""
    result = rotate_many([sid], go, opts, log)[sid]
    if isinstance(result, str) and result.startswith("skipped: "):
        raise RotorError(result[len("skipped: "):])
    return result


def rotate_many(ids, go=False, opts=None, log=print):
    """Rotate several secrets in one run: scan once, collect every new value, write them all, redeploy each Railway
    service ONCE, verify each, and only then retire old values one at a time. Returns {id: result}; a secret that
    can't be rotated is skipped with a reason rather than stopping the others. Without `go` it stops after the plans."""
    opts = opts or {}
    reg = registry()
    ids = list(dict.fromkeys(ids))
    unknown = [i for i in ids if i not in reg]
    if unknown:
        raise RotorError(f"not in the registry: {', '.join(unknown)}")
    results, planned = {}, {}
    log(f"looking for every copy of {len(ids)} secret(s) (Railway, this machine, your hosts, Claude MCP config)...")
    scanned = places.scan()
    gh = github_secret_names()
    for sid in ids:
        try:
            p = plan(sid, reg[sid], scanned, log, gh)
            prov = providers.make(sid, p["spec"], opts, log)
            show_plan(sid, p, prov, log)
            planned[sid] = (p, prov)
        except Exception as e:
            results[sid] = _skip(sid, str(e) if isinstance(e, RotorError) else type(e).__name__, go, log)
    if not go:
        log("dry run: nothing changed (add --go to rotate)")
        return {sid: results.get(sid) for sid in ids}

    # collect: create every new value and vet it before anything is written. A provider that starts expiring the old
    # value at create() goes last, so that clock isn't running while slower handoffs wait on a person.
    expiring = [sid for sid, (_, prov) in planned.items() if prov.grace]
    if expiring and len(planned) > 1:
        log("note: " + ", ".join(f"{sid} (old value expires {planned[sid][1].grace}h after it is created)" for sid in expiring)
            + "; created last, so write and verify promptly")
    collected, interrupts = [], 0
    for sid, (p, prov) in sorted(planned.items(), key=lambda kv: bool(kv[1][1].grace)):
        spec = reg[sid]
        if spec.get("confirm") and not opts.get("confirmed"):
            results[sid] = _skip(sid, f"{spec['confirm']} Rerun with --confirmed once that's done.", go, log)
            continue
        if interrupts >= 2:
            results[sid] = _skip(sid, "stopped", go, log)
            continue
        c = {"sid": sid, "p": p, "prov": prov, "spec": spec, "new": None, "saved": None}
        try:
            log(f"{sid}: creating the new value")
            c["new"] = prov.create(p["old"])
            c["saved"] = save_pending(sid, c["new"])
            vet(c)
            collected.append(c)
        except (Exception, KeyboardInterrupt) as e:
            _abandon(c, log)
            if isinstance(e, KeyboardInterrupt):
                interrupts += 1
                reason = "interrupted"
                if interrupts >= 2:
                    log("stopped collecting; finishing the secrets already created")
            else:
                reason = str(e) if isinstance(e, RotorError) else type(e).__name__
            results[sid] = _skip(sid, reason, go, log)

    logged, state = set(), {"interrupts": 0}
    try:
        _write_all(collected, log)
        applied = _deploy(collected, log)
        for c in collected:
            _verify(c, applied, opts, log)
        for c in collected:
            _retire(c, opts, log, state)
            logged.add(c["sid"])
            results[c["sid"]] = c["result"]
        if state["interrupts"] >= 2:
            raise KeyboardInterrupt
    except BaseException:
        for c in collected:
            if c["sid"] not in logged:
                log_event({"secret": c["sid"], "result": "unfinished, old kept", "saved": c["saved"]})
        if collected:
            log(f"stopped partway. New values are saved under {pending_dir()} (0600) until verified; old values were not "
                "retired, so anything not yet switched still works")
        raise
    finally:
        for c in collected:
            c["prov"].finish()
    return {sid: results.get(sid) for sid in ids}


def _write_all(collected, log):
    """Write each secret's places. The old value goes into its PREVIOUS variable first, so the grace value is there
    before the new one is; a multi-field secret whose write fails is put back so no file holds a mixed pair."""
    for c in collected:
        sid, p = c["sid"], c["p"]
        c.update(written={}, problems=[], dropped=False, prev_until=None)
        try:
            if c["spec"].get("previous"):
                prev, c["prev_until"] = previous(p, c["spec"], log)
                c["written"].update(prev)
            for f, ps in p["where"].items():
                c["written"].update(places.write(ps, c["new"][f], p["old_fp"][f]))
            if _incomplete(c["written"]) and len(p["where"]) > 1:
                log(f"{sid}: a write failed or changed nothing; putting the old values back so no file holds a mixed pair")
                undone = {}
                for f, ps in p["where"].items():
                    undone.update(places.write(ps, p["old"][f], c["new_fp"][f]))
                c["dropped"] = True
                if not _errored(undone):
                    c["result"] = _skip(sid, "a write failed and was rolled back; the old values are untouched", True, log)
                    _abandon(c, log)
                else:
                    # Some file may hold the new value, so the new key must stay alive: don't discard it, don't deploy
                    # the mixed pair, don't retire the old one. The saved copy is all that is left to finish by hand.
                    bad = ", ".join(clean(k) for k, v in undone.items() if isinstance(v, str) and v.startswith("error"))
                    c["result"] = _skip(sid, f"a write failed and the rollback failed too ({bad}); nothing was deployed or retired, "
                                             f"and those places may hold a mixed pair. The new value is saved at {c['saved']} (0600)", True, log)
                    c["prov"].finish()
        except ValueError as e:  # the old value can't be kept in an env file; nothing has been written yet
            c["dropped"] = True
            c["result"] = _skip(sid, f"nothing written: {e}", True, log)
            _abandon(c, log)
        except Exception as e:
            c["problems"].append(f"writing failed ({type(e).__name__})")


def _deploy(collected, log):
    """ONE apply over every secret's places and restarts, so a Railway service shared by several redeploys once."""
    live = [c for c in collected if not c["dropped"]]
    if not live:
        return {}
    every = [pl for c in live for ps in c["p"]["where"].values() for pl in ps]
    restarts = {}
    for c in live:
        for k, svcs in c["p"]["restarts"].items():
            restarts[k] = sorted(set(restarts.get(k, [])) | set(svcs))
    try:
        return places.apply(every, restarts, now_iso(), log)
    except Exception as e:
        log(f"  deploy failed ({type(e).__name__}); old values stay valid, nothing is retired")
        for c in live:
            c["problems"].append(f"deploy failed ({type(e).__name__})")
        return {}


def _verify(c, applied, opts, log):
    """Read every place back and run the health checks; fills c["problems"] with anything short of confirmed."""
    if c["dropped"]:
        return
    sid, p, spec, new = c["sid"], c["p"], c["spec"], c["new"]
    verified = {}
    for f, ps in p["where"].items():
        keys = {pl.key for pl in ps}
        verified.update(places.verify(ps, {k: v for k, v in p["restarts"].items() if k[1] in keys}, c["new_fp"][f]))
    health = {}  # description -> passed?
    for h in spec.get("health", []):
        if isinstance(h, str):
            code = _status(h)
            health[f"{h} answers {code}"] = code == 200
        elif "value" not in new:
            health[f"{h['url']}: an authenticated check needs a single-value secret"] = False
        else:  # authenticated: the new value must be accepted and the old one refused
            fmt = h.get("format", "{}")
            new_code = _status(h["url"], {h["header"]: fmt.format(new["value"])})
            old_code = _status(h["url"], {h["header"]: fmt.format(p["old"]["value"])})
            health[f"{h['url']}: new value accepted ({new_code})"] = new_code == 200
            health[f"{h['url']}: old value refused ({old_code})"] = old_code in (401, 403)
    labels = {f"railway:{pl.where}" for ps in p["where"].values() for pl in ps if pl.kind == "railway"}
    dirs = {d for d, _ in p["restarts"]}
    mine = {k: v for k, v in applied.items() if k in labels or any(k.startswith(f"{d} (") for d in dirs)}
    # Anything short of confirmed counts: a place that didn't change, a build that never finished, a failed read-back.
    problems = c["problems"]
    problems += [k for k, v in c["written"].items() if not _written_ok(v)]
    problems += [k for k, v in verified.items() if not v]
    problems += [k for k, v in mine.items() if v not in APPLIED_OK]
    problems += [k for k, ok in health.items() if not ok]
    if p["suspects"] and not opts.get("accept_suspects"):
        problems.append(f"{len(p['suspects'])} GitHub secret(s) with the same name (check the ? lines, then --accept-suspects)")
    log(f"{sid}:")
    for k, v in {**c["written"], **mine}.items():
        log(f"  {k}: {v}")
    log(f"  verified: {sum(1 for v in verified.values() if v)}/{len(verified)} places hold the new value")
    for k, ok in health.items():
        log(f"  {'ok' if ok else 'FAILED'}: {k}")
    if not problems and c["saved"]:
        os.remove(c["saved"])
        c["saved"] = None


def _retire(c, opts, log, state):
    """Retire one secret's old value if all is well, then clean up and log it. The first Ctrl-C leaves this retirement
    for later; a second sets state["interrupts"] to 2, which stops the run once everything is logged."""
    sid, p, prov = c["sid"], c["p"], c["prov"]
    if c["dropped"]:
        return
    problems, result = c["problems"], "rotated, old kept"
    try:
        if state["interrupts"] >= 2 or problems or opts.get("keep_old"):
            why = f" because of: {', '.join(problems)}" if problems else " (--keep-old)" if opts.get("keep_old") else " (stopped)"
            log(f"{sid}: old value left working{why}. Fix that, then retire the old value at the provider (the registry's "
                "retire: steps; for AWS, aws iam update-access-key --status Inactive on the old key id logged here)")
        else:
            try:
                log(f"{sid}: {prov.retire(p['old'], c['new'])}")
                result = "rotated"
            except KeyboardInterrupt:
                state["interrupts"] += 1
                log(f"{sid}: retire interrupted; old value left working. Retire it by hand")
            except providers.RetireByHand as e:
                log(f"{sid}: old value left working: {clean(e)}. Retire it by hand")
            except Exception as e:
                log(f"{sid}: retire failed ({type(e).__name__}); old value left working. Retire it by hand")
    finally:
        prov.finish()
        log_event(final_event(c, result))
    c["result"] = result


def final_event(c, result):
    """The log entry for one secret's rotation: fingerprints and place names only."""
    p = c["p"]
    event = {"secret": c["sid"], "result": result, "old": [short(v) for v in p["old_fp"].values()],
             "new": [short(v) for v in c["new_fp"].values()], "places": [str(pl) for ps in p["where"].values() for pl in ps],
             "problems": c["problems"]}
    if c.get("job"):
        event["job"] = c["job"]
    if c["prev_until"]:
        event["previous"] = {"var": c["spec"]["previous"]["var"], "until": c["prev_until"]}
    if c["saved"]:
        event["saved"] = c["saved"]
    return event


def _status(url, headers=None):
    """HTTP status of a GET, or an error name. Credentials only go over https and are never forwarded on a redirect."""
    if headers and not url.startswith("https://"):
        return "NotHttps"
    code, body = http(url, headers, timeout=30)
    return code if code is not None else body


def previous(p, spec, log):
    """For apps that accept the old value for a while (e.g. SIGNUP_TOKEN_SECRET_PREVIOUS): write it alongside, before
    the new value goes in. Returns ({label: result}, until) so the caller checks every write. Raises ValueError, with
    nothing written, if the old value can't be kept in an env file."""
    prev = spec["previous"]
    old = p["old"]["value"]
    agent.safe_value(old, "'")
    until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=prev.get("hours", 4))).strftime("%Y-%m-%dT%H:%M:%SZ")
    pairs = [(prev["var"], old)] + ([(prev["until_var"], until)] if prev.get("until_var") else [])
    targets = [pl for pl in p["where"]["value"] if pl.kind in ("railway",) + places.file_kinds()]
    out, refs, ops = {}, {}, {}
    for pl in targets:
        for key, val in pairs:
            label = f"previous {Place(pl.kind, pl.where, key)}"
            if pl.kind == "railway":
                try:
                    if pl.where not in refs:
                        refs[pl.where] = places.railway.references(pl.where)
                    if key in refs[pl.where]:  # a reference stays a reference; upserting would detach it
                        out[label] = FOLLOWS
                        continue
                    places.railway.upsert(pl.where, key, val)
                    out[label] = 1
                except Exception as e:
                    out[label] = f"error: {type(e).__name__}"
            else:
                ops.setdefault(pl.kind, []).append((label, ["write", {"path": pl.where, "key": key, "value": val, "add_missing": True}]))
    for host, labelled in ops.items():
        try:
            results = places.run_agent(host, [op for _, op in labelled])
        except Exception as e:
            results = [{"error": type(e).__name__}] * len(labelled)
        for (label, _), r in zip(labelled, results):
            out[label] = r if not isinstance(r, dict) else f"error: {clean(r['error'])[:80]}"
    log(f"  old value kept as {prev['var']} until {until} on {len(targets)} place(s)")
    return out, until


# ---- check, inventory, audit -----------------------------------------------------------------

def check(sids=None, log=print):
    reg = registry()
    out = {}
    for sid in sids or sorted(reg):
        spec = reg[sid]
        try:
            spec = resolve_config(spec)
            prov = providers.make(sid, spec)
            vals = {f: places.read(p) for f, p in sources(spec).items()}
            out[sid] = None if not all(vals.values()) else prov.check(vals)
        except Exception as e:
            out[sid] = f"error: {type(e).__name__}"
        log(f"{sid:38} {_word(out[sid])}")
    return out


def _word(v):
    return {True: "works", False: "REFUSED", None: "no check"}.get(v, v) if not isinstance(v, str) else v


SECRETY = ("KEY", "SECRET", "TOKEN", "PASSWORD", "PASS", "WEBHOOK", "DSN", "PRIVATE", "CREDENTIAL", "AUTH")


def inventory(log=print, failed=None, warn=print):
    """Every secret-looking value, grouped by fingerprint, marked registered or not. A partial scan is tolerated here
    (nothing is written), but loudly: `failed` collects what couldn't be read."""
    log("scanning Railway, this machine, your hosts and the Claude MCP config...")
    failed = [] if failed is None else failed
    scanned = places.scan(partial=True, failed=failed, log=warn)
    if failed:
        warn(f"WARNING: scan incomplete, couldn't read {', '.join(clean(f) for f in failed)}; what follows may be missing copies")
    reg = registry()
    registered = {}
    for sid, spec in reg.items():
        try:
            for f, src in sources(spec).items():
                hits = [fp for pl, fp in scanned if pl == src]
                if hits:
                    registered[hits[0]] = sid
        except Exception:
            pass
    groups = {}
    for pl, fp in scanned:
        if any(w in pl.key.upper() for w in SECRETY) and "PUBLIC" not in pl.key.upper() and "PUBLISHABLE" not in pl.key.upper():
            groups.setdefault(fp, []).append(pl)
    return scanned, groups, registered


def audit(max_age_days=90, log=print):
    reg = registry()
    log("checking every registered secret...")
    status = check(log=lambda *_: None)
    failed = []
    _, groups, registered = inventory(log=lambda *_: None, failed=failed, warn=log)
    actions = [f"scan incomplete, couldn't read {', '.join(clean(f) for f in failed)}: the lists below may be missing copies"] if failed else []
    for sid, st in sorted(status.items()):
        age = last_rotated(sid)
        days = (datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(age + "+00:00")).days if age else None
        if st is False:
            actions.append(f"{sid}: the app's current value is REFUSED by the provider (app is broken or the key is dead)")
        elif reg[sid].get("leaked"):
            actions.append(f"{sid}: leaked value {'still works' if st is True else 'has no live check'}: rotate it")
        elif days is None or days > max_age_days:
            actions.append(f"{sid}: {'never rotated by rotor' if days is None else f'{days} days old'}")
    unknown, deferred, elsewhere = [], {}, 0
    for fp, pls in groups.items():
        if fp in registered:
            continue
        rail = [p for p in pls if p.kind == "railway"]
        if not rail:
            elsewhere += 1
            continue
        decisions = [known_decision(p) for p in rail]
        uncovered = [p for p, dcs in zip(rail, decisions) if not dcs]
        if not uncovered:
            for dcs in decisions:
                if dcs["status"] == "deferred":
                    deferred[dcs["var"]] = dcs["reason"]
        else:
            unknown.append(f"{uncovered[0].key} on {', '.join(sorted({p.where for p in uncovered}))}")
    actions += [f"unregistered Railway secret: {u} (register it, or record a decision under known:)" for u in unknown]
    for line in actions:
        log("  " + line)
    for var, reason in sorted(deferred.items()):
        log(f"  deferred {var}: {reason}")
    log(f"{elsewhere} more unregistered values live only on your hosts or this machine (never on Railway): rotor inventory --unregistered")
    return actions, unknown
