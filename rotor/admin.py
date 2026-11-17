"""One-time setup: admin credentials that let rotor rotate a provider's keys with no clicks.

Some providers only make and delete keys through an admin API (OpenAI's Admin API does it for project keys). A person
creates that admin credential once. rotor keeps it ONLY in the macOS Keychain, as service rotor/admin/<name>, and
uses it from this module alone: a provider class asks for a request to be made and never holds the credential, so it
can't reach a log, a job file or the registry, and it is only ever sent to the API it belongs to.
"""
import json, os, re, subprocess
from . import agent, checks

SHAPE = re.compile(r"[A-Za-z0-9_.+/=:@-]{12,}")  # one line of key-like text; anything else pasted is never sent anywhere

# name -> what the person is asked for, and the API the credential is for. `probe` is a read-only call that only an
# admin credential may make: 200 means it is one.
CREDENTIALS = {
    "openai-admin": {
        "title": "OpenAI admin key",
        "provider": "OpenAI",
        "url": "https://platform.openai.com/settings/organization/admin-keys",
        "steps": "Organization settings > Admin keys > Create new admin key (you must be an organization owner). It "
                 "needs to manage project service accounts and API keys. Copy it and paste it here; rotor keeps it "
                 "only in your Keychain.",
        "prefix": "sk-admin-",
        "api": "https://api.openai.com/v1",
        "auth": checks.bearer,
        "probe": "/organization/projects?limit=1",
    },
}


class Missing(Exception):
    """The named admin credential hasn't been set up (or was removed from Keychain)."""


def service(name):
    return f"rotor/admin/{name}"


def _test_path(name):
    # Tests only: ROTOR_TEST_STORE keeps the credential as a 0600 file in that directory instead of the real Keychain.
    d = os.environ.get("ROTOR_TEST_STORE")
    if not d:
        return None
    os.makedirs(d, mode=0o700, exist_ok=True)
    return os.path.join(d, f"admin--{name}")


def have(name):
    """Is the credential stored? Asks Keychain for the item only, never its value."""
    path = _test_path(name)
    if path:
        return os.path.exists(path)
    return subprocess.run(["security", "find-generic-password", "-s", service(name)], capture_output=True).returncode == 0


def _get(name):
    """The credential, or None. Captured, never printed; only request() below uses it."""
    path = _test_path(name)
    if path:
        try:
            with open(path) as f:
                return f.read().strip() or None
        except OSError:
            return None
    r = subprocess.run(["security", "find-generic-password", "-s", service(name), "-w"], capture_output=True, text=True)
    return None if r.returncode else r.stdout.strip() or None


def _put(name, value):
    path = _test_path(name)
    if path:
        tmp = f"{path}.{os.getpid()}-{os.urandom(3).hex()}.tmp"
        agent.write_private(tmp, value)
        os.replace(tmp, path)
    else:
        from . import places  # imported here: places imports providers, which imports this module
        places.keychain_set(service(name), value)


def valid(name, value):
    """Does the provider accept `value` as this admin credential? True, False, or None when it didn't answer."""
    cred = CREDENTIALS[name]
    code, _ = checks.http(cred["api"] + cred["probe"], cred["auth"](value))
    return True if code == 200 else False if code in (401, 403) else None


def setup(name, text):
    """Take a pasted admin credential: check it with the provider (a read-only call) and store it only if it is
    accepted. Returns {"ok", "message"}; the message never contains the value."""
    cred = CREDENTIALS.get(name)
    if not cred:
        return {"ok": False, "message": "rotor knows no admin credential by that name (see `rotor setup --list`)"}
    value = (text or "").strip()
    if not value:
        return {"ok": False, "message": "nothing was pasted"}
    if not SHAPE.fullmatch(value):
        return {"ok": False, "message": f"that doesn't look like a key (it starts with {cred['prefix']})"}
    accepted = valid(name, value)
    if accepted is False:
        return {"ok": False, "message": f"{cred['provider']} refuses that as an admin key (an admin key starts with "
                                        f"{cred['prefix']}; an ordinary API key won't do). Nothing was stored"}
    if accepted is None:
        return {"ok": False, "message": f"couldn't reach {cred['provider']} to check it, so nothing was stored; try again"}
    try:
        _put(name, value)
    except Exception:
        return {"ok": False, "message": "couldn't keep it in Keychain, so nothing was stored; try again"}
    return {"ok": True, "message": f"{cred['title']} checked and stored in Keychain"}


def request(name, path, body=None, method=None):
    """Call the credential's own API with it: (status, parsed JSON object or None). The URL is always that API's base
    plus `path`, so the credential can't be sent anywhere else. Raises Missing when it isn't set up."""
    cred = CREDENTIALS[name]
    key = _get(name)
    if not key:
        raise Missing(name)
    headers, data = cred["auth"](key), None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    code, text = checks.http(cred["api"] + path, headers, data, method)
    try:
        parsed = json.loads(text) if code is not None else None
    except ValueError:
        parsed = None
    return code, parsed if isinstance(parsed, dict) else None
