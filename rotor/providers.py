"""How each kind of credential is replaced. A provider creates the new value, tests it, and retires the old one.

Automatic providers use the provider's own API. `handoff` is for providers with no API for keys: rotor opens the
page, a person clicks Create and Copy, and rotor takes the value from the clipboard (or a downloaded file) and does
everything else. Each handoff spec can name the API provider that would replace it (`upgrade:`).
"""
import base64, glob, hmac, hashlib, json, os, re, secrets, stat, subprocess, time, urllib.parse
from . import agent
from .checks import CHECKS, IDENTITY, http


class RotorError(Exception):
    pass


def pbpaste():
    return subprocess.run(["pbpaste"], capture_output=True, text=True).stdout.strip()


def pbclear():
    subprocess.run(["pbcopy"], input="", text=True)


class Provider:
    fields = ("value",)
    automatic = True
    grace = None  # hours the old value keeps working once create() has run, for a provider that can't undo create()

    def __init__(self, sid, spec, opts=None, log=print):
        self.sid, self.spec, self.cfg, self.opts, self.log = sid, spec, spec.get("config", {}), opts or {}, log

    def check(self, values):
        name = self.spec.get("check")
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


PROVIDERS = {"random": Random, "handoff": Handoff, "aws_access_key": AwsAccessKey, "aws_ses_smtp": AwsSesSmtp,
             "twilio": Twilio, "clerk": Clerk, "clerk_webhook": ClerkWebhook}


def make(sid, spec, opts=None, log=print):
    kind = spec.get("provider")
    if kind not in PROVIDERS:
        raise RotorError(f"{sid}: unknown provider {kind!r}")
    return PROVIDERS[kind](sid, spec, opts, log)
