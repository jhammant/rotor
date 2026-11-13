"""Your machine-specific settings, from ~/.config/rotor/config.yaml (ROTOR_CONFIG moves it). See config.example.yaml.

Remote hosts become place kinds: a host named `web1` gives places like `web1:/srv/app/.env:API_KEY`.
"""
import os
import yaml

BUILTIN_KINDS = ("railway", "local", "github", "keychain", "mcp")
DEFAULT_LOCAL_SCAN = ["~/.env", "~/dev/*/.env*", "~/dev/*/*/.env*", "~/code/*/.env*", "~/src/*/.env*", "~/projects/*/.env*"]
SSH_OPTIONS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
_cache = {}


def state_dir():
    """Where rotor keeps its log, jobs and saved values. ROTOR_STATE moves it (tests point it at a temp dir)."""
    return os.environ.get("ROTOR_STATE") or os.path.expanduser("~/.local/state/rotor")


def config_dir():
    return os.path.expanduser("~/.config/rotor")


def path():
    return os.environ.get("ROTOR_CONFIG") or os.path.join(config_dir(), "config.yaml")


def load():
    """The parsed config ({} when there is none: rotor then scans only this machine and every Railway workspace)."""
    p = path()
    if p not in _cache:
        data = {}
        if os.path.exists(p):
            with open(p) as f:
                data = yaml.safe_load(f) or {}
        bad = [h for h in (data.get("hosts") or {}) if h in BUILTIN_KINDS or not h.replace("-", "").replace("_", "").isalnum()]
        if bad:
            raise ValueError(f"{p}: host names can't be {', '.join(bad)} (built-in place kinds, or not a plain name)")
        _cache[p] = data
    return _cache[p]


def registry_path():
    return (os.environ.get("ROTOR_REGISTRY") or os.path.expanduser(load().get("registry") or "")
            or os.path.join(config_dir(), "registry.yaml"))


def hosts():
    """{name: settings} for the remote machines rotor reaches over ssh."""
    return load().get("hosts") or {}


def remote_command(host):
    """The ssh command that runs `python3 -` on a host, as root when it has sudo: true, inside its container if it has one.
    The script and its data go over stdin, so no value is ever on a command line."""
    h = hosts()[host]
    inner = "python3 -"
    container = h.get("container") or {}
    if container.get("incus"):
        inner = f"incus exec {container['incus']} -- python3 -"
    elif container.get("docker"):
        inner = f"docker exec -i {container['docker']} python3 -"
    if h.get("sudo"):
        inner = f"sudo -n {inner}"
    return ["ssh", *SSH_OPTIONS, h.get("ssh", host), inner]


def runs_compose(host):
    """Hosts whose secrets are used by docker compose services that rotor may restart (not ones inside a container)."""
    h = hosts().get(host, {})
    return h.get("compose", not h.get("container"))


def compose_root(host):
    return hosts().get(host, {}).get("compose_root")


def scan_globs(kind):
    if kind == "local":
        return (load().get("local") or {}).get("scan", DEFAULT_LOCAL_SCAN)
    return hosts().get(kind, {}).get("scan", [])


def github_mode():
    """GitHub Actions secrets: true (always list them; a failure stops a rotation), false (never), or auto (default:
    list them when the gh CLI is installed and logged in, otherwise skip with a note)."""
    v = load().get("github", "auto")
    return v if v in (True, False) else "auto"


def railway_workspaces():
    """Workspace ids to read; empty means every workspace your Railway login can see."""
    return (load().get("railway") or {}).get("workspaces") or []


def railway_dormant():
    """Railway services with no deployable source: their variables are written but they aren't redeployed."""
    return set((load().get("railway") or {}).get("dormant") or [])
