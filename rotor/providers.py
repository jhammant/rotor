"""How each kind of credential is replaced. A provider creates the new value, tests it, and retires the old one.

Automatic providers use the provider's own API. `handoff` is for providers with no API for keys: rotor opens the
page, a person clicks Create and Copy, and rotor takes the value from the clipboard (or a downloaded file) and does
everything else. Each handoff spec can name the API provider that would replace it (`upgrade:`).
"""
import base64, datetime, glob, hmac, hashlib, json, os, re, secrets, stat, subprocess, time, urllib.parse
from . import admin, agent
from .checks import CHECKS, IDENTITY, http


class RotorError(Exception):
    pass


class RetireByHand(RotorError):
    """An automatic provider wouldn't delete the old value itself, and the message says why. The new value is already
    deployed and verified, so a person retires the old one and rotor waits until the provider refuses it."""


def pbpaste():
    return subprocess.run(["pbpaste"], capture_output=True, text=True).stdout.strip()


def pbclear():
    subprocess.run(["pbcopy"], input="", text=True)


class Provider:
    fields = ("value",)
    automatic = True
    grace = None  # hours the old value keeps working once create() has run, for a provider that can't undo create()
    admin = None  # the one-time admin credential (admin.py) this provider works through, if it needs one
    default_check = None  # the check used when the registry entry names none
    retire_url = retire_steps = None  # the page and steps for a person, should retire() have to leave the old key to them

    def __init__(self, sid, spec, opts=None, log=print):
        self.sid, self.spec, self.cfg, self.opts, self.log = sid, spec, spec.get("config", {}), opts or {}, log

    def needs_setup(self):
        """The name of the admin credential this provider needs and doesn't have yet, or None."""
        return self.admin if self.admin and not admin.have(self.admin) else None

    def check(self, values):
        name = self.spec.get("check") or self.default_check
        return CHECKS[name](values, self.cfg) if name else None

    def _identity_fn(self):
        return IDENTITY.get(self.spec.get("check", "aws" if isinstance(self, AwsAccessKey) else ""))

    def identity(self, values):
        """Which account the credential belongs to, or None if the provider can't say."""
        fn = self._identity_fn()
        try:
            return fn(values, self.cfg) if fn else None
        except Exception:
            return None

    def anchor(self, old):
        """The account every new key must belong to: pinned in the registry (account:), else read from the old key."""
        return self.spec.get("account") or self.identity(old)

    def account_problem(self, old, new, anchor=None):
        """Why `new` can't be trusted to come from the same account as `old`, or None. A key from a different account is
        always refused. For a handoff, where a person supplies the key, "can't tell" is refused too (restricted keys
        often can't say whose they are, which is exactly what a planted key would look like) unless
        --accept-unverified-account was given."""
        if not self._identity_fn():
            return None
        anchor = anchor or self.anchor(old)
        new_id = self.identity(new)
        if anchor and new_id and anchor != new_id:
            return "it belongs to a different account from the old one"
        if self.automatic or self.opts.get("accept_unverified"):
            return None
        if new_id is None:
            return "the provider won't say which account it belongs to (a restricted key?)"
        if anchor is None:
            return "the old key's account is unknown (revoked or restricted), so there is nothing to compare with"
        return None

    def create(self, old):
        raise NotImplementedError

    def retire(self, old, new):
        return "nothing to retire"

    def discard(self, new):
        """Undo create() while nothing has been written, so a key nobody holds isn't left live. Returns a message."""
        return None

    def finish(self):
        """Clean-up once the new value is safely stored (e.g. delete a downloaded key file). Safe to call twice."""


class Random(Provider):
    """A secret the app itself defines (signing keys, shared tokens): just a new random value."""

    def create(self, old):
        return {"value": secrets.token_urlsafe(int(self.cfg.get("bytes", 48)))}


MAX_DOWNLOAD = 64 * 1024
DEFAULT_SHAPE = r"[A-Za-z0-9_.+/=:@-]{12,}"  # what an API key looks like; a spec's `pattern:` replaces it


class Handoff(Provider):
    automatic = False

    def _plausible(self, v):
        """Does the text have the shape of this key? Whatever else lands on the clipboard (a URL, a command, a
        clipboard-hijacker's payload) is ignored."""
        return (len(v) >= 12 and v.startswith(self.spec.get("prefix", ""))
                and re.fullmatch(self.spec.get("pattern", DEFAULT_SHAPE), v) is not None)

    def _confirm(self, v):
        """With no check, prefix or pattern in the registry nothing says what this key should look like, so a person
        confirms it by fingerprint. Without a terminal that means no."""
        if self.spec.get("check") or self.spec.get("prefix") or self.spec.get("pattern"):
            return True
        try:
            ans = input(f"  got {len(v)} characters (fingerprint {agent.fingerprint(v)[:8]}); Enter to use it, n to ignore it: ")
        except EOFError:
            return False
        return ans.strip().lower() not in ("n", "no")

    def require_anchor(self, old):
        """The account a new key must belong to; refuses up front when there is one to check but none to compare with."""
        anchor = self.anchor(old)
        if self._identity_fn() and anchor is None and not self.opts.get("accept_unverified"):
            raise RotorError("can't tell which account the old key belongs to (it is revoked or restricted), so a key from "
                             "another account couldn't be spotted. Pin the account as account: in the registry, or pass "
                             "--accept-unverified-account; nothing was changed")
        return anchor

    def _wait_clipboard(self, old):
        start = "" if self.opts.get("from_clipboard") else pbpaste()
        refused = set()
        anchor = self.require_anchor(old)
        deadline = time.time() + int(self.opts.get("timeout", 900))
        # Some providers take a minute or two before a brand-new key works (Google OAuth secrets), so a refused value is
        # re-tested every 20 s for up to settle_seconds before it's given up on.
        settle, first_refusal, retry_at = int(self.spec.get("settle_seconds", 180)), {}, {}
        self.log("  watching the clipboard for the new key (Ctrl-C to stop)")
        while time.time() < deadline:
            v = pbpaste()
            if (v and v != start and v != old.get("value") and v not in refused and "\n" not in v and self._plausible(v)
                    and time.time() >= retry_at.get(v, 0)):
                ok = self.check({"value": v})
                if ok is False:
                    first = first_refusal.setdefault(v, time.time())
                    if time.time() - first >= settle:
                        self.log(f"  the copied value is still refused by {self.spec.get('check')}; copy the new key again")
                        refused.add(v)
                    else:
                        if v not in retry_at:
                            self.log(f"  {self.spec.get('check')} doesn't accept it yet; new keys can take a minute, retrying")
                        retry_at[v] = time.time() + 20
                    continue
                problem = self.account_problem(old, {"value": v}, anchor)
                if problem:
                    self.log(f"  ignored the copied key: {problem}. Copy the key from the right account")
                    refused.add(v)
                    continue
                if not self._confirm(v):
                    refused.add(v)
                    continue
                pbclear()
                self.log("  got it" + (f"; {self.spec['check']} accepts it" if ok else ""))
                return v
            time.sleep(1.5)
        raise RotorError("timed out waiting for the clipboard; nothing was changed")

    def _read_download(self, path, folder):
        """The text of a finished download, or None while it is still growing or isn't an acceptable file. Only a regular
        file directly in the download folder is read (a symlink to ~/.ssh/id_rsa is not), capped in size, and its
        mode is tightened to 0600."""
        if os.path.islink(path) or os.path.dirname(os.path.realpath(path)) != folder:
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding="utf8", errors="replace") as f:
            first = os.fstat(f.fileno())
            if not stat.S_ISREG(first.st_mode) or first.st_size > MAX_DOWNLOAD:
                return None
            time.sleep(2)
            second = os.fstat(f.fileno())
            if (first.st_size, first.st_mtime_ns) != (second.st_size, second.st_mtime_ns):
                return None  # still being written
            os.fchmod(f.fileno(), 0o600)
            return f.read(MAX_DOWNLOAD + 1)

    def _wait_file(self, old):
        pattern = os.path.expanduser(self.spec["file_glob"])
        folder = os.path.realpath(os.path.dirname(pattern))
        before = {p: os.path.getmtime(p) for p in glob.glob(pattern)}
        deadline = time.time() + int(self.opts.get("timeout", 900))
        self.log(f"  waiting for a new download matching {self.spec['file_glob']}")
        while time.time() < deadline:
            for p in glob.glob(pattern):
                if before.get(p) == os.path.getmtime(p):
                    continue
                v = self._read_download(p, folder)
                if v is None:
                    continue
                if p.endswith(".json"):
                    try:
                        json.loads(v)
                    except ValueError:
                        raise RotorError(f"{os.path.basename(p)} isn't valid JSON; nothing was changed")
                if self.cfg.get("encode") == "base64":
                    v = base64.b64encode(v.encode()).decode()
                if self.check({"value": v}) is False:
                    raise RotorError(f"{p} was refused by {self.spec.get('check')}; nothing was changed")
                if not self._confirm(v):
                    raise RotorError(f"{os.path.basename(p)} wasn't confirmed; nothing was changed")
                self._file = p
                self.log(f"  got {os.path.basename(p)}")
                return v
            time.sleep(1.5)
        raise RotorError("timed out waiting for the download; nothing was changed")

    def create(self, old):
        url = self.spec["url"]
        if not url.startswith("https://"):
            raise RotorError(f"refusing to open a non-https page: {url}")
        self.log(f"  page: {url}\n  do this: {self.spec.get('steps', 'Create a new key and copy it.')}")
        if self.opts.get("open", True):
            subprocess.run(["open", url])
        return {"value": self._wait_file(old) if self.spec.get("file_glob") else self._wait_clipboard(old)}

    def retire(self, old, new):
        steps = self.spec.get("retire")
        if not steps:
            return "nothing to retire"
        url = self.spec.get("retire_url", self.spec["url"])
        self.log(f"  now retire the old key at {url}\n  do this: {steps}")
        if self.opts.get("open", True) and url.startswith("https://"):
            subprocess.run(["open", url])
        if not self.spec.get("check"):
            return "retire by hand (no way to confirm it from here)"
        deadline = time.time() + int(self.opts.get("timeout", 900))
        self.log("  waiting until the old key is refused (Ctrl-C to leave it for later)")
        while time.time() < deadline:
            if self.check(old) is False:
                return "old key now refused by the provider"
            time.sleep(5)
        return "old key still works: retire it by hand"

    def finish(self):
        path, self._file = getattr(self, "_file", None), None
        if path:
            try:
                os.remove(path)
                self.log(f"  deleted the downloaded {os.path.basename(path)}")
            except FileNotFoundError:
                pass


class AwsAccessKey(Provider):
    """An IAM user's access key pair. Uses the admin profile in ~/.aws/credentials."""
    fields = ("id", "secret")

    def _iam(self):
        import boto3
        return boto3.client("iam")

    def _new_key(self, old):
        iam = self._iam()
        self.user = iam.get_access_key_last_used(AccessKeyId=old["id"])["UserName"]
        others = [k for k in iam.list_access_keys(UserName=self.user)["AccessKeyMetadata"] if k["AccessKeyId"] != old["id"]]
        if others:
            o = others[0]
            raise RotorError(f"{self.user} already has a second key {o['AccessKeyId']} ({o['Status']}); AWS allows two. "
                             f"Delete it first: aws iam delete-access-key --user-name {self.user} --access-key-id {o['AccessKeyId']}")
        return iam.create_access_key(UserName=self.user)["AccessKey"]

    def _settle(self, new):
        for _ in range(20):  # new IAM keys take a few seconds to work everywhere
            if self.check(new):
                return new
            time.sleep(5)
        raise RotorError("AWS created the key but it never started working; the old key is untouched")

    def _drop(self, key_id):
        try:
            self._iam().delete_access_key(UserName=self.user, AccessKeyId=key_id)
            return True
        except Exception:
            return False

    def _settled(self, key_id, new):
        """Wait for the new key to work. If that fails, nobody holds its secret, so delete it: AWS allows two keys per
        user and an orphan would block the next rotation."""
        try:
            return self._settle(new)
        except BaseException:
            if not self._drop(key_id):
                self.log(f"  couldn't delete the unused new key {key_id}; delete it before the next rotation: "
                         f"aws iam delete-access-key --user-name {self.user} --access-key-id {key_id}")
            raise

    def discard(self, new):
        if self._drop(new["id"]):
            return f"deleted the unused new key {new['id']}; the old key is untouched"
        return (f"couldn't delete the unused new key {new['id']}; delete it before the next rotation: "
                f"aws iam delete-access-key --user-name {self.user} --access-key-id {new['id']}")

    def create(self, old):
        k = self._new_key(old)
        return self._settled(k["AccessKeyId"], {"id": k["AccessKeyId"], "secret": k["SecretAccessKey"]})

    def check(self, values):
        return CHECKS[self.spec.get("check", "aws")](values, self.cfg)

    def retire(self, old, new):
        self._iam().update_access_key(UserName=self.user, AccessKeyId=old["id"], Status="Inactive")
        return (f"old key {old['id']} switched off (not deleted). After a quiet week: "
                f"aws iam delete-access-key --user-name {self.user} --access-key-id {old['id']}")


class AwsSesSmtp(AwsAccessKey):
    """SES SMTP login: an IAM key whose secret is turned into an SMTP password."""
    fields = ("id", "password")

    def check(self, values):
        return CHECKS["ses_smtp"](values, self.cfg)

    def create(self, old):
        k = self._new_key(old)
        sig = ("AWS4" + k["SecretAccessKey"]).encode()
        for msg in ("11111111", self.cfg.get("region", "eu-west-2"), "ses", "aws4_request", "SendRawEmail"):
            sig = hmac.new(sig, msg.encode(), hashlib.sha256).digest()
        return self._settled(k["AccessKeyId"], {"id": k["AccessKeyId"], "password": base64.b64encode(b"\x04" + sig).decode()})


class Twilio(Provider):
    """Auth token: create a secondary, deploy it, then promote it (which deletes the old primary)."""

    def _call(self, path, token):
        auth = base64.b64encode(f"{self.cfg['account_sid']}:{token}".encode()).decode()
        return http(f"https://accounts.twilio.com/v1/AuthTokens/{path}", {"Authorization": f"Basic {auth}"}, b"", "POST")

    def create(self, old):
        code, body = self._call("Secondary", old["value"])
        if code not in (200, 201):
            raise RotorError(f"Twilio refused to create a secondary token ({code})")
        return {"value": json.loads(body)["secondary_auth_token"]}

    def retire(self, old, new):
        code, _ = self._call("Promote", new["value"])
        return "new token promoted; the old one is gone" if code in (200, 201) else f"promote failed ({code}): run it again"


class Clerk(Provider):
    """Instance secret key, via the Platform API. Clerk keeps the old key working for grace_hours, then deletes it.
    The Clerk CLI must be logged in to the account that owns the app (`clerk whoami`)."""

    @property
    def grace(self):
        return int(self.cfg.get("grace_hours", 2))

    def check(self, values):
        return CHECKS["clerk"](values, self.cfg)

    def create(self, old):
        body = {"delay_old_secrets_expiration_hours": int(self.cfg.get("grace_hours", 2)), "reason": self.opts.get("reason", "scheduled rotation")}
        r = subprocess.run(["clerk", "api", "--platform", f"/platform/applications/{self.cfg['app']}/instances/{self.cfg['instance']}/rotate_secret_keys",
                            "-X", "POST", "-d", json.dumps(body), "--yes"], capture_output=True, text=True)
        if r.returncode:
            raise RotorError(f"Clerk refused ({r.stderr.strip()[:160]}). Is the CLI logged in to the account that owns {self.cfg['app']}?")
        insts = json.loads(r.stdout)["instances"]
        inst = next(i for i in insts if self.cfg["instance"] in (i["instance_id"], i["environment_type"]))
        return {"value": inst["secret_key"]}

    def retire(self, old, new):
        return f"Clerk deletes the old key {self.cfg.get('grace_hours', 2)}h after the rotation"


class ClerkWebhook(Provider):
    """A Clerk webhook's signing secret, rotated in Svix using the instance's own secret key.
    Svix keeps signing with the old secret too for 24 hours, so there's no gap."""
    grace = 24

    def _svix(self):
        from .places import Place, read
        sk = read(Place.parse(self.cfg["clerk_key"]))
        code, body = http("https://api.clerk.com/v1/webhooks/svix_url", {"Authorization": f"Bearer {sk}", "Content-Type": "application/json"}, b"{}", "POST")
        if code >= 300:
            raise RotorError(f"Clerk wouldn't open Svix ({code})")
        frag = json.loads(body)["svix_url"].split("#key=", 1)[1]
        info = json.loads(base64.b64decode(frag + "=" * (-len(frag) % 4)))
        api = f"https://api.{info.get('region', 'us')}.svix.com"
        token = info.get("token")
        if not token:
            code, tok = http(f"{api}/api/v1/auth/one-time-token/", {"Content-Type": "application/json"},
                             json.dumps({"oneTimeToken": info["oneTimeToken"]}).encode(), "POST")
            token = json.loads(tok)["token"]
        return api, info["appId"], {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def create(self, old):
        api, app, h = self._svix()
        eps = json.loads(http(f"{api}/api/v1/app/{app}/endpoint/", h)[1])["data"]
        ep = next((e for e in eps if e["url"] == self.cfg["endpoint_url"]), None)
        if not ep:
            raise RotorError(f"no Clerk webhook endpoint at {self.cfg['endpoint_url']}")
        code, _ = http(f"{api}/api/v1/app/{app}/endpoint/{ep['id']}/secret/rotate/", h, b"{}", "POST")
        if code >= 300:
            raise RotorError(f"Svix refused the rotation ({code})")
        return {"value": json.loads(http(f"{api}/api/v1/app/{app}/endpoint/{ep['id']}/secret/", h)[1])["key"]}

    def retire(self, old, new):
        return "Svix stops signing with the old secret after 24 hours"


class OpenAI(Provider):
    """A project API key, made and deleted through OpenAI's Admin API (one-time setup: `rotor setup openai-admin`).
    The new key belongs to a service account rotor creates in the old key's project. config: project (an OpenAI
    project id); without it the project is found by matching the old key against each project's key list.

    OpenAI lists keys only in redacted form, so "which key is this" always means: exactly one listed key has the same
    start and the same ending. None, or more than one, and rotor stops or hands over to a person; it never guesses."""
    admin = "openai-admin"
    default_check = "openai"
    retire_url = "https://platform.openai.com/api-keys"
    retire_steps = "Open the old key's project, delete the old key on its API keys page, then press Done."
    REDACTED = re.compile(r"([A-Za-z0-9_-]+?)(?:\.{3,}|\*{3,}|\u2026)([A-Za-z0-9_-]{4,})")  # e.g. sk-abc...wxyz
    ID = re.compile(r"[A-Za-z0-9_-]{1,200}")
    PAGES = 50  # of 100; a longer list is treated as unreadable rather than cut short
    TRIES = 12  # 5 s apart: how long a new key may take to work, and a deleted one to stop

    def _api(self, path, body=None, method=None):
        try:
            return admin.request(self.admin, path, body, method)
        except admin.Missing:
            raise RotorError("OpenAI keys rotate through an admin key that isn't set up yet: run `rotor setup openai-admin`, "
                             "or queue this secret and supply the admin key in the Rotor app")

    def _refusal(self, what, code, d):
        """Why a call failed: the status and OpenAI's short error code. Never its message, which can quote a key."""
        err = (d or {}).get("error")
        word = err.get("code") if isinstance(err, dict) else None
        word = f", {word}" if isinstance(word, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,60}", word) else ""
        why = f"OpenAI {what} ({code if code is not None else 'no answer'}{word})"
        return why + ("; it refuses the stored admin key, so run `rotor setup openai-admin` again" if code == 401 else "")

    def _id(self, value):
        if not isinstance(value, str) or not self.ID.fullmatch(value):
            raise RotorError("OpenAI returned (or the registry holds) an id rotor won't put in a URL")
        return value

    def _list(self, path, what):
        """Every object of a paged list. Anything short of the whole list raises: a key that wasn't seen can't be ruled
        out, so a partial list would turn "exactly one match" into a guess."""
        out, after = [], None
        for _ in range(self.PAGES):
            sep = "&" if "?" in path else "?"
            code, d = self._api(f"{path}{sep}limit=100" + (f"&after={urllib.parse.quote(after, safe='')}" if after else ""))
            if code != 200 or not isinstance((d or {}).get("data"), list):
                raise RotorError(self._refusal(f"wouldn't list {what}", code, d))
            out += [o for o in d["data"] if isinstance(o, dict)]
            if not d.get("has_more"):
                return out
            after = d.get("last_id") or (out[-1].get("id") if out else None)
            if not isinstance(after, str) or not after:
                break
        raise RotorError(f"OpenAI's list of {what} never ended, so it can't be searched")

    def _keys(self, project):
        # owner_project_access=any: without it OpenAI may leave out working keys whose owner has since left the project
        return self._list(f"/organization/projects/{self._id(project)}/api_keys?owner_project_access=any", "the project's API keys")

    @classmethod
    def looks_like(cls, redacted, value):
        """Is `redacted` (as OpenAI lists a key: its start, a mask, its last 4 or more characters) this key?"""
        m = cls.REDACTED.fullmatch(redacted) if isinstance(redacted, str) else None
        return bool(m) and len(value) > len(m[1]) + len(m[2]) and value.startswith(m[1]) and value.endswith(m[2])

    def _matching(self, keys, value):
        return [k for k in keys if self.looks_like(k.get("redacted_value"), value)]

    def _holders(self, value):
        """[project id] once for every listed key, in any active project, that looks like `value`."""
        projects = self._list("/organization/projects", "projects")
        return [self._id(p.get("id")) for p in projects for _ in self._matching(self._keys(p.get("id")), value)]

    def _project(self, old):
        """The project the new key must be made in: config.project, else the one project holding the old key. A pinned
        project is still compared with where the old key really is, so a wrong pin can't move a key between projects."""
        if getattr(self, "_proj", None):
            return self._proj
        pinned, value = self.cfg.get("project"), old["value"]
        if pinned:
            pinned = self._id(str(pinned))
            if not self._matching(self._keys(pinned), value):
                elsewhere = sorted(set(self._holders(value)) - {pinned})
                if elsewhere:
                    raise RotorError(f"the registry's config.project is {pinned}, but the current key is in another project "
                                     f"({', '.join(elsewhere)}); nothing was created. Correct config.project")
            self._proj = pinned
            return pinned
        holders = self._holders(value)
        if not holders:
            raise RotorError("no key in any OpenAI project looks like the current one (it may already be deleted, or be a "
                             "legacy key that belongs to no project), so rotor can't tell where the new key goes. Set "
                             "config.project on this registry entry")
        if len(holders) > 1:
            raise RotorError(f"{len(holders)} OpenAI keys in {len(set(holders))} project(s) look like the current one, so "
                             "rotor won't guess which it is. Set config.project on this registry entry")
        self._proj = holders[0]
        return self._proj

    def _drop(self, made):
        """Delete a service account rotor made, and with it its key: (deleted?, why not). Deleted only if OpenAI says so."""
        try:
            code, d = self._api(f"/organization/projects/{self._id(made.get('project'))}/service_accounts/"
                                f"{self._id(made.get('service_account'))}", method="DELETE")
        except RotorError:
            return False, "the admin key or an id was missing"
        return (True, "") if code == 200 and (d or {}).get("deleted") is True else (False, self._refusal("wouldn't delete it", code, d))

    def create(self, old):
        from . import engine  # imported here: engine imports this module
        project, self._made = self._project(old), None
        name = f"rotor-{self.sid}-{datetime.datetime.now(datetime.timezone.utc):%Y%m%d}"
        code, d = self._api(f"/organization/projects/{project}/service_accounts", {"name": name}, "POST")
        d = d or {}
        key = d.get("api_key") if isinstance(d.get("api_key"), dict) else {}
        value = key.get("value")
        if code in (200, 201) and isinstance(d.get("id"), str):
            self._made = {"provider": "openai", "project": project, "service_account": d["id"], "name": name}
        if not self._made or not isinstance(value, str) or not value:
            left = self.discard(None)
            raise RotorError(self._refusal("didn't return a new key for a new service account", code, d)
                             + (f"; {left}" if left else "; the old key is untouched"))
        # What rotor made, by fingerprint and ids (never the value), so the rotation after this one can delete it.
        self._made.update(key_id=key.get("id") if isinstance(key.get("id"), str) else None,
                          key_name=str(key.get("name") or "")[:80], fp=agent.fingerprint(value))
        engine.log_event({"secret": self.sid, "result": "created", "made": self._made})
        new = {"value": value}
        for _ in range(self.TRIES):  # a brand-new key can take a few seconds to be accepted
            if self.check(new) is not False:
                return new
            time.sleep(5)
        raise RotorError(f"OpenAI created the key but it never started working; {self.discard(new)}")

    def discard(self, new):
        made = getattr(self, "_made", None)
        if not made:
            return None
        ok, why = self._drop(made)
        if ok:
            self._made = None
            return f"deleted the unused service account {made['name']}; the old key is untouched"
        return (f"couldn't delete the unused service account {made['name']} ({why}); delete it in project "
                f"{made['project']} at {self.retire_url}. The old key is untouched")

    def account_problem(self, old, new, anchor=None):
        """OpenAI's same-account rule is the project: the new key must be listed, as the key create() was handed, in
        the old key's project. "Can't tell" is a refusal here too."""
        made = getattr(self, "_made", None) or {}
        try:
            project = self._project(old)
            for _ in range(3):  # the key list can trail a new key by a moment
                hits = self._matching(self._keys(project), new["value"])
                if hits:
                    break
                time.sleep(3)
        except RotorError as e:
            return f"its project couldn't be confirmed ({e})"
        same_key = not made.get("key_id") or hits[0].get("id") == made["key_id"] if hits else False
        if len(hits) == 1 and made.get("project") == project and same_key:
            return None
        return "OpenAI doesn't list it, once, in the old key's project"

    def _made_by_rotor(self, old):
        """The log's record of the service account rotor made for this exact value, if it did."""
        from . import engine
        fp = agent.fingerprint(old["value"])
        for e in reversed(engine.history()):
            m = e.get("made")
            if isinstance(m, dict) and m.get("provider") == "openai" and m.get("fp") == fp:
                return m
        return None

    def _delete_old(self, old):
        project = self._project(old)
        keys = self._keys(project)
        made = self._made_by_rotor(old)
        if made and made.get("project") == project:
            owned = [k for k in keys if ((k.get("owner") or {}).get("service_account") or {}).get("id") == made.get("service_account")]
            # Only if the account still holds just this key: one a person has since added to it isn't rotor's to delete.
            if len(owned) == 1 and self.looks_like(owned[0].get("redacted_value"), old["value"]):
                ok, why = self._drop(made)
                if not ok:
                    raise RetireByHand(f"the old key's service account {made.get('name')} is still there ({why})")
                return f"deleted the old key's service account {made.get('name')}"
        hits = self._matching(keys, old["value"])
        if len(hits) != 1:
            raise RetireByHand(("no key" if not hits else f"{len(hits)} keys") + f" in project {project} "
                               + ("looks" if not hits else "look") + " like the old one, so rotor deleted nothing rather than guess")
        code, d = self._api(f"/organization/projects/{project}/api_keys/{self._id(hits[0].get('id'))}", method="DELETE")
        if code != 200 or (d or {}).get("deleted") is not True:
            raise RetireByHand(self._refusal("wouldn't delete the old key", code, d))
        label = re.sub(r"[^A-Za-z0-9 _.@-]", "?", str(hits[0].get("name") or hits[0]["id"]))[:60]
        return f"deleted the old key ({label})"

    def retire(self, old, new):
        """Delete the old key: the whole service account if rotor made it, else the one key that matches it. Anything
        unsure (no match, several, an API error) deletes nothing and raises RetireByHand with the reason. A deletion
        only counts once OpenAI refuses the old key."""
        try:
            what = self._delete_old(old)
        except RetireByHand:
            raise
        except RotorError as e:
            raise RetireByHand(str(e))
        for _ in range(self.TRIES):
            if self.check(old) is False:
                return f"{what}; OpenAI refuses the old key now"
            time.sleep(5)
        raise RetireByHand(f"rotor {what}, but OpenAI hasn't started refusing the old key yet")


PROVIDERS = {"random": Random, "handoff": Handoff, "aws_access_key": AwsAccessKey, "aws_ses_smtp": AwsSesSmtp,
             "twilio": Twilio, "clerk": Clerk, "clerk_webhook": ClerkWebhook, "openai": OpenAI}


def make(sid, spec, opts=None, log=print):
    kind = spec.get("provider")
    if kind not in PROVIDERS:
        raise RotorError(f"{sid}: unknown provider {kind!r}")
    return PROVIDERS[kind](sid, spec, opts, log)
