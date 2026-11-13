"""Where secrets live, and reading, finding, writing and restarting them.

A place is written as a string:
  railway:<project>/<service>/<env>:<VAR>      a Railway service variable
  local:<path>:<KEY>                           an env file (KEY=VALUE) or a JSON file (dotted.key) on this machine
  <host>:<path>:<KEY>                          the same on a remote host from config.yaml, reached over ssh (as root
                                               with sudo: true, inside its container when it has one)
  github:<owner>/<repo>:<NAME>                 a GitHub Actions secret (write-only)
  keychain:<service name>                      a macOS Keychain password for a human to use
  mcp:<server>:<ENV_VAR>                       a user-scope MCP server env var in ~/.claude.json
"""
import base64, json, os, re, subprocess
from collections import defaultdict
from dataclasses import dataclass
from . import agent, config, railway
from .providers import RotorError

KEY_FILE = os.environ.get("ROTOR_KEY_FILE") or os.path.join(config.state_dir(), "fingerprint.key")
LOCAL_BACKUPS = os.environ.get("ROTOR_BACKUP_DIR") or os.path.join(config.state_dir(), "backups")
REMOTE_BACKUPS = "~/.rotor-backups"  # expanded on the host, so root's home when the agent runs with sudo


def clean(text):
    """Printable form of text that came from a remote host or a file: control characters can't repaint the terminal."""
    return re.sub(r"[\x00-\x1f\x7f]", "?", str(text))


def _fingerprint_key():
    """A random local key for keyed fingerprints, created on first use and readable only by you. It's written to a
    temp file and linked into place, so a crash can't leave an empty key file that quietly degrades to plain SHA-256."""
    if not os.path.exists(KEY_FILE):
        os.makedirs(os.path.dirname(KEY_FILE), mode=0o700, exist_ok=True)
        tmp = f"{KEY_FILE}.new-{os.getpid()}"
        agent.write_private(tmp, base64.b64encode(os.urandom(32)).decode())
        try:
            os.link(tmp, KEY_FILE)  # fails if another process won the race, which is fine
        except FileExistsError:
            pass
        finally:
            os.remove(tmp)
    with open(KEY_FILE) as f:
        key = base64.b64decode(f.read().strip())
    if len(key) < 32:
        raise RotorError(f"{KEY_FILE} holds a short or empty key; fingerprints would be guessable. Delete it to make a new one")
    return key


agent.KEY = _fingerprint_key()
agent.BACKUP_DIR = LOCAL_BACKUPS


def file_kinds():
    """Place kinds that are files: this machine plus every host in config.yaml."""
    return ("local",) + tuple(config.hosts())


def readable_kinds():
    return ("railway",) + file_kinds() + ("mcp",)


@dataclass(frozen=True)
class Place:
    kind: str
    where: str
    key: str = ""

    @classmethod
    def parse(cls, text):
        kind, _, rest = text.partition(":")
        if kind == "keychain":
            return cls(kind, rest)
        where, _, key = rest.rpartition(":")
        if kind not in readable_kinds() + ("github",) or not where or not key:
            raise ValueError(f"bad place {text!r}")
        return cls(kind, os.path.expanduser(where) if kind == "local" else where, key)

    def __str__(self):
        where = self.where.replace(os.path.expanduser("~"), "~") if self.kind == "local" else self.where
        return clean(f"{self.kind}:{where}" + (f":{self.key}" if self.key else ""))

    @property
    def readable(self):
        return self.kind in readable_kinds()


# ---- file hosts -------------------------------------------------------------------------------

def run_agent(host, ops, timeout=240):
    if host == "local":
        return agent.run(ops)
    payload = base64.b64encode(json.dumps({"key": base64.b64encode(agent.KEY).decode(), "backups": REMOTE_BACKUPS,
                                           "ops": ops}).encode()).decode()
    with open(agent.__file__) as f:
        script = f.read() + f"\nremote_main({payload!r})\n"
    r = subprocess.run(config.remote_command(host), input=script, capture_output=True, text=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(f"{host}: {r.stderr.strip()[-300:]}")
    out = json.loads(r.stdout.strip().splitlines()[-1])
    if not isinstance(out, list):
        raise RuntimeError(f"{host}: unexpected reply from the agent")
    return out


# ---- reading and finding ----------------------------------------------------------------------

def read(place):
    if place.kind == "railway":
        return railway.variables(place.where).get(place.key)
    if place.kind in file_kinds():
        v = run_agent(place.kind, [["read", {"path": place.where, "key": place.key}]])[0]
        return None if isinstance(v, dict) else v
    if place.kind == "mcp":
        return _mcp_user()[place.where].get("env", {}).get(place.key)
    raise ValueError(f"{place} can't be read back")


def _claude_json():
    with open(os.path.expanduser("~/.claude.json")) as f:
        return json.load(f)


def _mcp_user():
    return _claude_json().get("mcpServers", {})


def scan(kinds=None, partial=False, failed=None, log=print):
    """Every readable value as (Place, fingerprint). Hashes only; values never leave the agent.

    A host, Railway service, config or file that couldn't be read is a hole in the picture: a copy there would be left
    holding a dead key after a rotation. So unless `partial` is set this raises, naming everything it couldn't read.
    `failed` (a list) collects those names for callers, like inventory, that can live with a partial answer."""
    failed = [] if failed is None else failed
    kinds = readable_kinds() if kinds is None else kinds
    found = []
    if "railway" in kinds and railway.available():
        try:
            labels = sorted(railway.services(refresh=True))  # a service made in the last day isn't in the cached list
            for label, vs in railway.all_variables(labels, failed).items():
                found += [(Place("railway", label, k), agent.fingerprint(v)) for k, v in vs.items() if v and not k.startswith("RAILWAY_")]
        except Exception as e:
            failed.append(f"railway ({type(e).__name__})")
    for host in file_kinds():
        if host in kinds:
            try:
                rows = run_agent(host, [["scan", {"globs": config.scan_globs(host)}]], timeout=600)[0]
                if not isinstance(rows, list):
                    raise RuntimeError(rows.get("error", "bad reply") if isinstance(rows, dict) else "bad reply")
                for p, k, fp in rows:
                    if fp is None:  # a copy in a file we couldn't read would be left holding a dead key
                        log(f"  (couldn't read {host}:{clean(p)})")
                        failed.append(f"{host}:{p}")
                    else:
                        found.append((Place(host, p, k), fp))
            except Exception as e:
                log(f"  (couldn't scan {host}: {clean(e)[:200]})")
                failed.append(host)
    if "mcp" in kinds and os.path.exists(os.path.expanduser("~/.claude.json")):  # only if Claude Code is used here
        try:
            for server, cfg in _mcp_user().items():
                found += [(Place("mcp", server, k), agent.fingerprint(v)) for k, v in cfg.get("env", {}).items() if v]
            for proj, pcfg in _claude_json().get("projects", {}).items():
                for server, cfg in pcfg.get("mcpServers", {}).items():
                    found += [(Place("mcp", f"{server}@{proj}", k), agent.fingerprint(v)) for k, v in cfg.get("env", {}).items() if v]
        except Exception as e:
            failed.append(f"mcp config ({type(e).__name__})")
    if failed and not partial:
        raise RotorError("couldn't read everything, so some copy of the secret might be missed and left holding a dead key: "
                         + ", ".join(clean(f) for f in failed) + ". Nothing was changed; try again")
    return found


def locate(fp, scanned):
    return [p for p, f in scanned if f == fp]


# ---- writing ----------------------------------------------------------------------------------

def write(places, value, old_fp=None):
    """Stage `value` everywhere. Railway writes skip deploys; files change only where the old value sits.
    Returns {str(place): count or error}. A failing place or host is reported, never allowed to abort the rest."""
    out, by_host, refs = {}, defaultdict(list), {}
    for p in places:
        try:
            if p.kind == "railway":
                if p.where not in refs:
                    refs[p.where] = railway.references(p.where)
                if p.key in refs[p.where]:
                    out[str(p)] = "references another service; follows it"
                    continue
                railway.upsert(p.where, p.key, value)
                out[str(p)] = 1
            elif p.kind in file_kinds():
                by_host[p.kind].append(p)
            elif p.kind == "github":
                subprocess.run(["gh", "secret", "set", p.key, "-R", p.where], input=value, text=True, check=True, capture_output=True)
                out[str(p)] = 1
            elif p.kind == "keychain":
                keychain_set(p.where, value)
                out[str(p)] = 1
            elif p.kind == "mcp":
                if "@" in p.where:
                    out[str(p)] = "project-scoped MCP entry: update by hand"
                    continue
                mcp_set(p.where, p.key, value)
                out[str(p)] = 1
        except Exception as e:
            out[str(p)] = f"error: {type(e).__name__}"
    for host, ps in by_host.items():
        ops = [["write", {"path": p.where, "key": p.key, "value": value, "only_if": old_fp}] for p in ps]
        try:
            results = run_agent(host, ops)
        except Exception as e:
            results = [{"error": f"{host} {type(e).__name__}"}] * len(ps)
        for p, r in zip(ps, results):
            out[str(p)] = r if not isinstance(r, dict) else f"error: {clean(r['error'])[:80]}"
    return out


def _quote(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def keychain_set(service, value):
    """Store a Keychain password without putting it on a command line: `security -i` reads the command from stdin,
    where other processes can't see it."""
    if any(c in value for c in "\n\r"):
        raise ValueError("can't store a multi-line value in Keychain this way")
    account = os.environ.get("USER", "rotor")
    cmd = f"add-generic-password -U -a {_quote(account)} -s {_quote(service)} -l {_quote(service)} -w {_quote(value)}\n"
    r = subprocess.run(["security", "-i"], input=cmd, capture_output=True, text=True)
    if r.returncode or "error" in r.stderr.lower():
        raise RuntimeError("Keychain refused the write")


def mcp_set(server, var, value):
    """Set an env var of a user-scope MCP server by editing ~/.claude.json directly (atomically, mode kept), rather
    than `claude mcp add-json`, which would put the value on a command line. Claude Code rewrites that file all the
    time, so a copy goes to the private backup store first and the edit is redone if the file changed under it."""
    path = os.path.realpath(os.path.expanduser("~/.claude.json"))
    for _ in range(5):
        before = os.stat(path)
        with open(path) as f:
            text = f.read()
        data = json.loads(text)
        data["mcpServers"][server].setdefault("env", {})[var] = value
        agent.backup_file(path, text)
        after = os.stat(path)
        if (before.st_mtime_ns, before.st_size) == (after.st_mtime_ns, after.st_size):
            agent.replace_file(path, json.dumps(data, indent=2))
            return
    raise RuntimeError("~/.claude.json kept changing while it was being edited")


def plan_restarts(places, old_fp):
    """Before writing: which docker compose services run with the old value, found by fingerprint, on every host that
    runs compose. Returns (restarts, idle, unmanaged): {("<host>:<project dir>", var): [services]},
    {"<host>:<project dir>": [services not running now]}, and the places with no compose project above them (cron jobs
    and scripts that read the file each run need no restart). Raises if docker compose can't say, because a service
    left on the old value breaks once that value is retired."""
    plan, idle, unmanaged = {}, {}, []
    for host in [h for h in config.hosts() if config.runs_compose(h)]:
        mine = [p for p in places if p.kind == host]
        if not mine:
            continue
        root = config.compose_root(host)
        found = run_agent(host, [["compose_users", {"path": p.where, "var": p.key, "fp": old_fp, "root": root}] for p in mine])
        for p, r in zip(mine, found):
            if isinstance(r, dict):
                raise RotorError(f"docker compose couldn't resolve the project for {p}: {clean(r.get('error', ''))[:120]}")
            if r[0]:
                d = f"{host}:{r[0]}"
                if r[1]:
                    plan.setdefault((d, p.key), set()).update(r[1])
                if r[2]:
                    idle.setdefault(d, set()).update(r[2])
            else:
                unmanaged.append(p)
    return ({k: sorted(v) for k, v in plan.items()}, {d: sorted(v) for d, v in idle.items()}, unmanaged)


def _split(d):
    host, _, project = d.partition(":")
    return host, project


def apply(places, restarts, since, log=print):
    """Make running software pick the new value up: redeploy Railway services and wait for them, then recreate the
    compose services that use the value. Railway goes first because its builds take minutes and a compose restart
    takes seconds, so the two sides disagree only briefly."""
    result = {}
    dormant = config.railway_dormant()
    labels = sorted({p.where for p in places if p.kind == "railway"})
    live = [l for l in labels if l not in dormant]
    for l in labels:
        if l in dormant:
            result[f"railway:{l}"] = "dormant, not redeployed"
    before = railway.deploy_ids(live) if live else {}
    for l in live:
        railway.redeploy(l)
    if live:
        log(f"  redeploying {len(live)} Railway service(s); builds can queue for a while")
        for l, status in railway.wait(live, since, before=before).items():
            result[f"railway:{l}"] = status
    by_dir = {}
    for (d, _var), svcs in restarts.items():
        by_dir.setdefault(d, set()).update(svcs)
    by_host = defaultdict(list)
    for d, svcs in by_dir.items():
        by_host[_split(d)[0]].append((d, svcs))
    for host, items in by_host.items():
        ops = [["compose_recreate", {"project_dir": _split(d)[1], "services": sorted(s)}] for d, s in items]
        for (d, s), r in zip(items, run_agent(host, ops)):
            result[f"{d} ({', '.join(sorted(s))})"] = "recreated" if r == "ok" else r
    return result


def verify(places, restarts, fp):
    """Read every readable place back and compare fingerprints; check each restarted container's environment too."""
    out, by_host = {}, defaultdict(list)
    for p in places:
        if not p.readable or (p.kind == "mcp" and "@" in p.where):
            continue
        if p.kind in file_kinds():
            by_host[p.kind].append(p)
        else:
            try:
                out[str(p)] = agent.fingerprint(read(p) or "") == fp
            except Exception:
                out[str(p)] = None
    for host, ps in by_host.items():
        try:
            vals = run_agent(host, [["read", {"path": p.where, "key": p.key}] for p in ps])
        except Exception:
            vals = [None] * len(ps)  # unreadable counts as not confirmed
        for p, v in zip(ps, vals):
            out[str(p)] = isinstance(v, str) and agent.fingerprint(v) == fp
    checks = defaultdict(list)
    for (d, var), svcs in restarts.items():
        for svc in svcs:
            checks[_split(d)[0]].append((d, var, svc))
    for host, items in checks.items():
        try:
            vals = run_agent(host, [["compose_container_env", {"project_dir": _split(d)[1], "service": s, "var": v}] for d, v, s in items])
        except Exception:
            vals = [None] * len(items)
        for (d, v, s), r in zip(items, vals):
            out[f"container {clean(s)} in {clean(d)}"] = r == fp
    return out
