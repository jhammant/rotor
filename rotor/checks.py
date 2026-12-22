"""Does this credential work? Each check takes (values, cfg) and returns True, False, or None when it can't tell.

Checks use read-only or deliberately invalid requests, so testing a key never changes anything at the provider.
A permission error from a scoped key still proves the key itself is valid.
"""
import base64, json, smtplib, ssl, time, urllib.error, urllib.parse, urllib.request

UA = "DiscordBot (rotor, 1.0)"  # Discord refuses requests without a bot-style User-Agent; others don't mind


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib copies every header, Authorization included, onto a redirect, so a 3xx could carry a key to another host
    or down to http. A redirect is reported as the status it is instead."""
    def redirect_request(self, *a, **kw):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def http(url, headers=None, data=None, method=None, timeout=20):
    """(status, body). Only https, and never follows redirects, because these requests carry credentials."""
    if not url.startswith("https://"):
        return None, "NotHttps"
    req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": UA, **(headers or {})})
    try:
        with OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read(262144).decode("utf8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(4000).decode("utf8", "replace")
    except Exception as e:
        return None, type(e).__name__


def bearer(k):
    return {"Authorization": f"Bearer {k}"}


def form(d):
    return urllib.parse.urlencode(d).encode()


def _ok_unless(code, live, dead):
    return True if code in live else False if code in dead else None


def openrouter(v, c): return _ok_unless(http("https://openrouter.ai/api/v1/key", bearer(v["value"]))[0], (200,), (401, 403))
def stripe(v, c): return _ok_unless(http("https://api.stripe.com/v1/balance", bearer(v["value"]))[0], (200,), (401,))
def clerk(v, c): return _ok_unless(http("https://api.clerk.com/v1/users?limit=1", bearer(v["value"]))[0], (200,), (401, 403))
def openai(v, c): return _ok_unless(http("https://api.openai.com/v1/models", bearer(v["value"]))[0], (200, 403), (401,))
def anthropic(v, c):
    return _ok_unless(http("https://api.anthropic.com/v1/models", {"x-api-key": v["value"], "anthropic-version": "2023-06-01"})[0], (200,), (401, 403))
def perplexity(v, c):
    code, _ = http("https://api.perplexity.ai/chat/completions", {**bearer(v["value"]), "Content-Type": "application/json"}, b"{}")
    return _ok_unless(code, (400, 422), (401,))
def sendgrid(v, c): return _ok_unless(http("https://api.sendgrid.com/v3/scopes", bearer(v["value"]))[0], (200,), (401, 403))
def awin(v, c): return _ok_unless(http("https://api.awin.com/accounts", bearer(v["value"]))[0], (200,), (401, 403))
def football_data(v, c): return _ok_unless(http("https://api.football-data.org/v4/competitions/PL", {"X-Auth-Token": v["value"]})[0], (200,), (400, 401, 403))


def discord(v, c):
    url = v["value"]
    if not url.startswith("https://discord.com/api/webhooks/"):
        return False
    return _ok_unless(http(url)[0], (200,), (401, 404))


def elevenlabs(v, c):
    code, body = http("https://api.elevenlabs.io/v1/user", {"xi-api-key": v["value"]})
    return True if code == 200 or "missing_permissions" in body else False if code == 401 else None


def resend(v, c):
    code, body = http("https://api.resend.com/domains", bearer(v["value"]))
    return True if code == 200 or "restricted_api_key" in body else False if "invalid" in body.lower() else None


def posthog(v, c):
    host = c.get("host", "https://eu.posthog.com")
    return _ok_unless(http(f"{host}/api/users/@me/", bearer(v["value"]))[0], (200, 403), (401,))


def smtp(v, c):
    """cfg: host, user, port (465 = implicit TLS, otherwise STARTTLS)."""
    port = int(c.get("port", 465))
    ctx = ssl.create_default_context()  # the password goes over this connection, so the certificate must be verified
    try:
        s = smtplib.SMTP_SSL(c["host"], port, timeout=20, context=ctx) if port == 465 else smtplib.SMTP(c["host"], port, timeout=20)
        with s:
            if port != 465:
                s.starttls(context=ctx)
            s.login(v.get("id") or c["user"], v.get("password") or v["value"])
        return True
    except smtplib.SMTPAuthenticationError:
        return False
    except Exception:
        return None


def aws(v, c):
    import boto3, botocore
    sts = boto3.client("sts", aws_access_key_id=v["id"], aws_secret_access_key=v["secret"], region_name="eu-west-2")
    try:
        sts.get_caller_identity()
        return True
    except botocore.exceptions.ClientError:
        return False
    except botocore.exceptions.BotoCoreError:
        return None  # no network, not a refusal


def ses_smtp(v, c):
    return smtp(v, {"host": f"email-smtp.{c.get('region', 'eu-west-2')}.amazonaws.com", "port": 587})


def twilio(v, c):
    sid = c["account_sid"]
    auth = base64.b64encode(f"{sid}:{v['value']}".encode()).decode()
    return _ok_unless(http(f"https://api.twilio.com/2010-04-01/Accounts/{sid}.json", {"Authorization": f"Basic {auth}"})[0], (200,), (401,))


def google_oauth_client(v, c):
    """cfg: client_id. A dummy auth code gets invalid_grant from a valid secret and invalid_client from a wrong one."""
    code, body = http("https://oauth2.googleapis.com/token", {"Content-Type": "application/x-www-form-urlencoded"},
                      form({"client_id": c["client_id"], "client_secret": v["value"], "code": "4/x",
                            "grant_type": "authorization_code", "redirect_uri": "http://localhost"}))
    err = (json.loads(body).get("error") if body.startswith("{") else "") or ""
    return True if err == "invalid_grant" else False if err in ("invalid_client", "unauthorized_client") else None


def github_oauth_client(v, c):
    code, body = http("https://github.com/login/oauth/access_token", {"Accept": "application/json"},
                      form({"client_id": c["client_id"], "client_secret": v["value"], "code": "x"}))
    err = json.loads(body).get("error") if code == 200 and body.startswith("{") else None
    return True if err == "bad_verification_code" else False if err == "incorrect_client_credentials" else None


def github_app_key(v, c):
    """cfg: app_id. The value may be a PEM or a base64-encoded PEM."""
    import jwt
    pem = v["value"]
    try:
        if "BEGIN" not in pem:
            pem = base64.b64decode(pem).decode()
        now = int(time.time())
        token = jwt.encode({"iat": now - 60, "exp": now + 300, "iss": str(c["app_id"])}, pem, algorithm="RS256")
    except (ValueError, UnicodeDecodeError, jwt.exceptions.PyJWTError):
        return False  # not a usable private key at all
    return _ok_unless(http("https://api.github.com/app", {**bearer(token), "Accept": "application/vnd.github+json"})[0], (200,), (401,))


def turnstile(v, c):
    code, body = http("https://challenges.cloudflare.com/turnstile/v0/siteverify", {"Content-Type": "application/x-www-form-urlencoded"},
                      form({"secret": v["value"], "response": "dummy"}))
    errs = json.loads(body).get("error-codes", []) if body.startswith("{") else []
    return False if "invalid-input-secret" in errs else True if errs else None


def http_bearer(v, c):
    """cfg: url (expects 200 with the key, 401/403 without)."""
    return _ok_unless(http(c["url"], bearer(v["value"]))[0], (200,), (401, 403))


CHECKS = {name: fn for name, fn in globals().items()
          if callable(fn) and not name.startswith("_") and name not in ("http", "bearer", "form", "OPENER")}


# ---- is the app well? ---------------------------------------------------------------------------

def app_answers(c):
    """Does an app's page answer as config.yaml says it must? c: url, status (default 200), contains (text the page must
    have). Returns (ok, what it did); the page itself is never repeated, in case it says too much."""
    code, body = http(c["url"], {"User-Agent": "rotor"})
    if code != c.get("status", 200):
        return False, f"answered {body if code is None else code}, not {c.get('status', 200)}"
    if c.get("contains", "") not in body:
        return False, f"answered {code} without the expected text"
    return True, f"answered {code}"


# ---- whose key is it? ---------------------------------------------------------------------------
# A new key must belong to the same account as the old one. Otherwise anything that put a valid key from someone
# else's account on the clipboard during a handoff would get deployed (for Stripe, payments would go to them).
# Each returns an account identifier, or None when the key can't say (scoped keys often can't).

def _json(code_body):
    code, body = code_body
    try:
        return json.loads(body) if code == 200 else None
    except ValueError:
        return None


def id_stripe(v, c):
    d = _json(http("https://api.stripe.com/v1/account", bearer(v["value"])))
    return d and d.get("id")


def id_clerk(v, c):
    d = _json(http("https://api.clerk.com/v1/jwks", bearer(v["value"])))
    return d and ",".join(sorted(k.get("kid", "") for k in d.get("keys", [])))


def id_discord(v, c):
    if not v["value"].startswith("https://discord.com/api/webhooks/"):
        return None
    d = _json(http(v["value"]))
    return d and d.get("channel_id")


def id_aws(v, c):
    import boto3, botocore
    try:
        return boto3.client("sts", aws_access_key_id=v["id"], aws_secret_access_key=v.get("secret") or "",
                            region_name="eu-west-2").get_caller_identity()["Arn"]
    except (botocore.exceptions.ClientError, KeyError):
        return None


def id_elevenlabs(v, c):
    d = _json(http("https://api.elevenlabs.io/v1/user", {"xi-api-key": v["value"]}))
    return d and d.get("user_id")


def id_posthog(v, c):
    d = _json(http(f"{c.get('host', 'https://eu.posthog.com')}/api/users/@me/", bearer(v["value"])))
    return d and d.get("uuid")


IDENTITY = {"stripe": id_stripe, "clerk": id_clerk, "discord": id_discord, "aws": id_aws,
            "elevenlabs": id_elevenlabs, "posthog": id_posthog}
