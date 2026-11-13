"""File operations that run wherever the secrets live: this machine, a remote host, or a container on one.

Standard library only and Python 3.11-safe, because rotor ships this file's source to remote hosts over ssh and runs it
there with `python3 -`. Values only ever leave as hashes, except `read`, whose output rotor captures and never prints.
"""
import base64, glob, hashlib, hmac, json, os, string, subprocess, time

SKIP_PARTS = (".before-", ".bak", ".orig", ".tmp", ".example", ".sample", ".template", ".dist")
MAX_BYTES = 256 * 1024
# Fingerprints are keyed (HMAC), so a fingerprint in a log or on screen can't be used to test guesses of a weak
# password offline. rotor sends its local key along with each batch of operations.
DEFAULT_KEY = b"rotor-default-key"
KEY = DEFAULT_KEY
# Backups of edited files live here, never beside the originals, where git, rsync and docker build contexts would
# sweep them up. rotor overrides this per host (this machine: ~/.local/state/rotor/backups; remote hosts: ~/.rotor-backups).
BACKUP_DIR = os.environ.get("ROTOR_BACKUP_DIR") or os.path.expanduser("~/.rotor-backups")
# Characters that are inert in an unquoted env value, even if the file is sourced by a shell or interpolated by compose.
SAFE_UNQUOTED = frozenset(string.ascii_letters + string.digits + "_.+/=:@-")


def fingerprint(value):
    if KEY == DEFAULT_KEY:
        raise RuntimeError("fingerprint key not set; refusing to hash with the public default")
    return hmac.new(KEY, value.encode("utf8", "surrogatepass"), hashlib.sha256).hexdigest()[:16]


def file_format(path):
    return "json" if path.endswith(".json") else "env"


def parse_env(text):
    """Yield (key, value, line_index, quote) for each KEY=VALUE line; `export ` and comments are handled."""
    for i, line in enumerate(text.split("\n")):
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        key, _, raw = s.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[7:].strip()
        if not key.replace("_", "").isalnum():
            continue
        raw = raw.strip()
        quote = raw[:1] if raw[:1] in ("'", '"') and raw.endswith(raw[:1]) and len(raw) > 1 else ""
        yield key, raw[1:-1] if quote else raw, i, quote


def flatten_json(obj, prefix="", depth=0):
    if isinstance(obj, dict) and depth < 4:
        for k, v in obj.items():
            yield from flatten_json(v, f"{prefix}.{k}" if prefix else str(k), depth + 1)
    elif isinstance(obj, str):
        yield prefix, obj


def read_text(path):
    with open(path, encoding="utf8", errors="replace") as f:
        return f.read()


def entries(path):
    text = read_text(path)
    if file_format(path) == "json":
        try:
            return [(k, v) for k, v in flatten_json(json.loads(text))]
        except ValueError:
            return []
    return [(k, v) for k, v, _, _ in parse_env(text)]


def skipped(path):
    name = os.path.basename(path)
    return any(p in name for p in SKIP_PARTS) or name.endswith("~")


def plain(text):
    """No control characters: a path or key with an ESC in it could rewrite what rotor prints."""
    return not any(ord(c) < 32 or ord(c) == 127 for c in text)


def op_scan(globs):
    """[[path, key, fingerprint], ...]. A file that can't be read or parsed comes back as [path, None, None] so the
    caller can say it was skipped instead of losing the whole scan."""
    out, seen = [], set()
    for pattern in globs:
        for path in sorted(glob.glob(os.path.expanduser(pattern))):
            if path in seen or skipped(path) or not plain(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
                continue
            seen.add(path)
            try:
                out += [[path, k, fingerprint(v)] for k, v in entries(path) if v and plain(k)]
            except Exception:  # lone surrogates, absurd nesting, a vanished file: one bad file mustn't sink the host
                out.append([path, None, None])
    return out


def op_read(path, key):
    for k, v in entries(os.path.expanduser(path)):
        if k == key:
            return v
    return None


def set_json(obj, dotted, value):
    keys = dotted.split(".")
    for k in keys[:-1]:
        obj = obj[k]
    obj[keys[-1]] = value


def safe_value(value, quote):
    """Refuse values that would break out of their line or be interpreted where the file is read: a newline would add
    a new KEY=VALUE, a matching quote would end the string early, $ ` and \\ run or expand in a shell or in a
    double-quoted compose value, and anything but plain characters is unsafe in an unquoted value."""
    if any(c in value for c in "\n\r\x00"):
        raise ValueError("value contains a line break or NUL")
    if quote and quote in value:
        raise ValueError("value contains the quote character its line uses")
    if quote == '"' and any(c in value for c in "$`\\"):
        raise ValueError("value has $, ` or a backslash, which a shell or compose expands inside double quotes")
    if not quote and not set(value) <= SAFE_UNQUOTED:
        raise ValueError("value needs quoting but its line is unquoted")


def write_private(path, data):
    """Create a new file only rotor can read, refusing to follow or reuse anything already at that path."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf8") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def backup_file(path, text):
    """Keep `text` (a file's content before an edit) in the private backup store: one 0700 directory per file, one
    uniquely named 0600 file per edit, so two edits in the same second can't collide."""
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    d = os.path.join(BACKUP_DIR, hashlib.sha256(path.encode("utf8", "surrogatepass")).hexdigest()[:16])
    os.makedirs(d, mode=0o700, exist_ok=True)
    for private in (BACKUP_DIR, d):
        os.chmod(private, 0o700)
    name = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{os.getpid()}-{os.urandom(3).hex()}"
    write_private(os.path.join(d, name), text)


def replace_file(path, new_text):
    """Atomically swap in new_text, keeping the original owner and mode. Only when the temp file can't even be created
    (a read-only directory) is the file rewritten in place; a failed chown, chmod or replace is an error, not a reason
    to risk a half-written file."""
    st = os.stat(path)
    tmp = f"{path}.rotor-tmp-{os.getpid()}"
    try:
        write_private(tmp, new_text)
    except PermissionError:
        with open(path, "r+", encoding="utf8") as f:
            f.seek(0)
            f.write(new_text)
            f.truncate()
            f.flush()
            os.fsync(f.fileno())
        return
    try:
        if (st.st_uid, st.st_gid) != (os.getuid(), os.getgid()):
            os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, path)
    except OSError:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def op_write(path, key, value, only_if=None, add_missing=False):
    """Replace KEY's value (only where it currently hashes to only_if, when given). Backs the file up first (in the
    private backup store) and swaps the new content in atomically, keeping owner and mode."""
    path = os.path.realpath(os.path.expanduser(path))
    text = read_text(path)
    if file_format(path) == "json":
        data = json.loads(text)
        current = dict(flatten_json(data)).get(key)
        if current is None or (only_if and fingerprint(current) != only_if):
            return 0
        set_json(data, key, value)
        new_text = json.dumps(data, indent=2) + "\n"
        count = 1
    else:
        lines, count = text.split("\n"), 0
        for k, v, i, quote in list(parse_env(text)):
            if k == key and (not only_if or fingerprint(v) == only_if):
                safe_value(value, quote)
                prefix = lines[i][: lines[i].index("=") + 1]
                lines[i] = f"{prefix}{quote}{value}{quote}"
                count += 1
        if not count and add_missing:
            quote = "" if set(value) <= SAFE_UNQUOTED else "'"
            safe_value(value, quote)
            if lines and lines[-1] == "":
                lines.pop()
            lines += [f"{key}={quote}{value}{quote}", ""]
            count = 1
        new_text = "\n".join(lines)
    if not count:
        return 0
    backup_file(path, text)
    replace_file(path, new_text)
    return count


def op_prune_backups(globs, days):
    """Delete rotor's own backups older than `days`: the private store, and any left beside files by older versions.
    They hold old values, which are dead once retired, but also every other secret that was in the file."""
    cutoff, removed = time.time() - days * 86400, 0
    for root, dirs, files in os.walk(BACKUP_DIR, topdown=False):
        for name in files:
            p = os.path.join(root, name)
            if os.path.isfile(p) and not os.path.islink(p) and os.path.getmtime(p) < cutoff:
                os.remove(p)
                removed += 1
        if root != BACKUP_DIR and not os.listdir(root):
            os.rmdir(root)
    legacy = {os.path.dirname(p) for g in globs for p in glob.glob(os.path.expanduser(g))}
    for d in legacy:  # listdir, not glob: "*" doesn't match the leading dot of ".env.before-rotor-..."
        for p in (os.path.join(d, n) for n in os.listdir(d) if ".before-rotor-" in n):
            if os.path.isfile(p) and not os.path.islink(p) and os.path.getmtime(p) < cutoff:
                os.remove(p)
                removed += 1
    return removed


def op_container_env(container, var):
    r = subprocess.run(["docker", "exec", container, "printenv", var], capture_output=True, text=True)
    return fingerprint(r.stdout.rstrip("\n")) if r.returncode == 0 else None


COMPOSE_FILES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")


def op_compose_users(path, var, fp, root=None):
    """The compose project above `path`, and its services whose resolved environment has VAR = the fingerprinted
    value. `docker compose config` folds env files and ${VAR} interpolation in, so this finds users either way.
    The search goes up from the file to `root` (exclusive) when given, otherwise at most three directories."""
    d, levels = os.path.dirname(path), 0
    while d not in ("/", "") and (d != root.rstrip("/") if root else levels <= 3) and (not root or d.startswith(root.rstrip("/") + "/")):
        levels += 1
        if any(os.path.exists(os.path.join(d, f)) for f in COMPOSE_FILES):
            r = subprocess.run(["docker", "compose", "config", "--format", "json"], cwd=d, capture_output=True, text=True)
            if r.returncode:
                return {"error": r.stderr.strip()[-160:]}
            services = json.loads(r.stdout).get("services", {})
            users = [name for name, s in services.items()
                     if isinstance(s.get("environment"), dict) and fingerprint(str(s["environment"].get(var) or "")) == fp]
            ps = subprocess.run(["docker", "compose", "ps", "--status", "running", "--status", "restarting", "--services"],
                                cwd=d, capture_output=True, text=True)
            running = set(ps.stdout.split())
            # Only running services with a restart policy get recreated. A one-shot job (no restart policy, run on a
            # schedule) reads the new value on its next run: starting it would trigger an unscheduled run, and
            # recreating it while it runs would kill that run.
            long_running = {u for u in users if u in running and services[u].get("restart") not in (None, "", "no")}
            return [d, sorted(long_running), sorted(u for u in users if u not in long_running)]
        d = os.path.dirname(d)
    return [None, [], []]


def op_compose_container_env(project_dir, service, var):
    r = subprocess.run(["docker", "compose", "ps", "-q", service], cwd=project_dir, capture_output=True, text=True)
    cid = r.stdout.strip().split("\n")[0]
    return op_container_env(cid, var) if cid else None


def op_compose_recreate(project_dir, services):
    r = subprocess.run(["docker", "compose", "up", "-d", "--no-deps", "--force-recreate"] + services,
                       cwd=project_dir, capture_output=True, text=True)
    return "ok" if r.returncode == 0 else r.stderr.strip()[-200:]


OPS = {"scan": op_scan, "read": op_read, "write": op_write, "container_env": op_container_env, "prune_backups": op_prune_backups,
       "compose_users": op_compose_users, "compose_container_env": op_compose_container_env, "compose_recreate": op_compose_recreate}


def run(ops):
    """ops: [[name, kwargs], ...] -> [result or {"error": str}, ...]"""
    results = []
    for name, kwargs in ops:
        try:
            results.append(OPS[name](**kwargs))
        except Exception as e:  # reported per op so one unreadable file doesn't sink the batch
            results.append({"error": f"{type(e).__name__}: {e}"})
    return results


def remote_main(payload_b64):
    global KEY, BACKUP_DIR
    payload = json.loads(base64.b64decode(payload_b64))
    KEY = base64.b64decode(payload["key"])
    BACKUP_DIR = os.path.expanduser(payload.get("backups", BACKUP_DIR))
    print(json.dumps(run(payload["ops"])))
