"""Railway GraphQL: services by label (project/service/environment), variables, staged writes, redeploys."""
import glob, json, os, shutil, subprocess, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from . import config

CACHE = os.path.expanduser("~/.cache/rotor/railway-services.json")
TOKEN_FILE = os.path.expanduser("~/.railway/config.json")
TERMINAL = ("SUCCESS", "FAILED", "CRASHED", "REMOVED", "SKIPPED")


def available():
    """Railway is in play when the Railway CLI is logged in here (its token is what rotor uses)."""
    return os.path.exists(TOKEN_FILE)


def _cli():
    """The Railway CLI and the folder to put on PATH for it. A background job's PATH has neither asdf (so its shim
    fails) nor node (which the npm-installed CLI needs), so look in asdf's node installs too."""
    found = shutil.which("railway")
    if found and "/.asdf/shims/" not in found:
        return found, None
    for bin_dir in sorted(glob.glob(os.path.expanduser("~/.asdf/installs/nodejs/*/bin")), reverse=True):
        if os.path.exists(os.path.join(bin_dir, "railway")):
            return os.path.join(bin_dir, "railway"), bin_dir
    return found or "railway", None


def _refresh():
    """The Railway CLI's access token lasts about a day and the CLI renews it whenever it runs. rotor only reads the
    token, so an expired one ("Not Authorized") is renewed by letting the CLI run a read-only command."""
    cli, bin_dir = _cli()
    env = dict(os.environ, PATH=bin_dir + os.pathsep + os.environ.get("PATH", "")) if bin_dir else None
    try:
        subprocess.run([cli, "whoami"], capture_output=True, timeout=60, check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        pass


def _token():
    with open(TOKEN_FILE) as f:
        user = json.load(f)["user"]
    expires = user.get("tokenExpiresAt")
    if isinstance(expires, (int, float)) and expires < time.time() + 120:
        _refresh()
        with open(TOKEN_FILE) as f:
            user = json.load(f)["user"]
    return user.get("accessToken") or user.get("token")


def gql(query, variables=None, _retried=False):
    req = urllib.request.Request("https://backboard.railway.com/graphql/v2",
                                 data=json.dumps({"query": query, "variables": variables or {}}).encode(),
                                 headers={"Authorization": f"Bearer {_token()}", "Content-Type": "application/json",
                                          "User-Agent": "rotor"})
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.load(r)
    if d.get("errors"):
        message = d["errors"][0].get("message")
        if message == "Not Authorized" and not _retried:
            _refresh()
            return gql(query, variables, _retried=True)
        raise RuntimeError(message)
    return d["data"]


def services(refresh=False):
    """{label: [projectId, environmentId, serviceId]} for every service instance in your workspaces (config.yaml's
    railway.workspaces, or every one your login can see). Cached for a day."""
    if not refresh and os.path.exists(CACHE) and time.time() - os.path.getmtime(CACHE) < 86400:
        with open(CACHE) as f:
            return json.load(f)
    workspaces = config.railway_workspaces() or [w["id"] for w in gql("query { me { workspaces { id } } }")["me"]["workspaces"]]
    projects = []
    for w in workspaces:
        d = gql("""query($w:String){ projects(workspaceId:$w) { edges { node { id name
            environments { edges { node { id name } } }
            services { edges { node { id name serviceInstances { edges { node { environmentId } } } } } } } } } }""", {"w": w})
        projects += [e["node"] for e in d["projects"]["edges"]]
    out = {}
    for p in projects:
        envs = {e["node"]["id"]: e["node"]["name"] for e in p["environments"]["edges"]}
        for s in (e["node"] for e in p["services"]["edges"]):
            for inst in s["serviceInstances"]["edges"]:
                eid = inst["node"]["environmentId"]
                if eid in envs:
                    out[f"{p['name']}/{s['name']}/{envs[eid]}"] = [p["id"], eid, s["id"]]
    os.makedirs(os.path.dirname(CACHE), mode=0o700, exist_ok=True)
    with open(CACHE, "w") as f:
        json.dump(out, f, indent=1)
    return out


def ids(label):
    svc = services()
    if label not in svc:
        svc = services(refresh=True)
    if label not in svc:
        raise KeyError(f"no Railway service {label}")
    return svc[label]


def variables(label):
    p, e, s = ids(label)
    return gql("query($p:String!,$e:String!,$s:String){ variables(projectId:$p, environmentId:$e, serviceId:$s) }",
               {"p": p, "e": e, "s": s})["variables"]


def references(label):
    """Variables whose stored form is a reference like ${{other.VAR}}; they follow their source automatically."""
    p, e, s = ids(label)
    raw = gql("query($p:String!,$e:String!,$s:String){ variables(projectId:$p, environmentId:$e, serviceId:$s, unrendered:true) }",
              {"p": p, "e": e, "s": s})["variables"]
    return {k for k, v in raw.items() if "${{" in str(v)}


def all_variables(labels=None, failed=None):
    """{label: variables}. A service that couldn't be read comes back empty and its label is appended to `failed`, so
    the caller can tell "has no variables" from "unknown"."""
    labels = labels or sorted(services())
    def one(label):
        try:
            return variables(label)
        except Exception:
            if failed is not None:
                failed.append(f"railway:{label}")
            return {}
    with ThreadPoolExecutor(8) as pool:
        return dict(zip(labels, pool.map(one, labels)))


def upsert(label, name, value, deploy=False):
    p, e, s = ids(label)
    gql("mutation($i:VariableUpsertInput!){ variableUpsert(input:$i) }",
        {"i": {"projectId": p, "environmentId": e, "serviceId": s, "name": name, "value": value, "skipDeploys": not deploy}})


def redeploy(label):
    p, e, s = ids(label)
    gql("mutation($e:String!,$s:String!){ serviceInstanceRedeploy(environmentId:$e, serviceId:$s) }", {"e": e, "s": s})


def latest_deploy(label):
    p, e, s = ids(label)
    d = gql("""query($p:String!,$e:String!,$s:String!){ deployments(first:1, input:{projectId:$p, environmentId:$e, serviceId:$s})
               { edges { node { id status createdAt } } } }""", {"p": p, "e": e, "s": s})
    edges = d["deployments"]["edges"]
    return edges[0]["node"] if edges else None


def deploy_ids(labels):
    """{label: id of the newest deployment now}, taken just before a redeploy so wait() can tell the new one apart."""
    return {l: (latest_deploy(l) or {}).get("id") for l in labels}


def wait(labels, since, timeout=1800, log=print, before=None, settle=75):
    """Wait for each service's new deploy (created after `since` and not one of the `before` ids) to finish. Hobby-plan
    builds can queue for 15 minutes, so the default timeout is generous. A deploy that reaches SUCCESS is polled again
    after `settle` seconds, because a crash-loop on the new value only shows up as CRASHED a little later."""
    before = before or {}
    def fresh(l, d):
        return d.get("createdAt", "") >= since and d.get("id") != before.get(l)
    deadline, last = time.time() + timeout, {}
    time.sleep(20)
    while time.time() < deadline:
        last = {l: latest_deploy(l) or {} for l in labels}
        if all(fresh(l, d) and d.get("status") in TERMINAL for l, d in last.items()):
            break
        time.sleep(15)
    if settle and any(d.get("status") == "SUCCESS" and fresh(l, d) for l, d in last.items()):
        time.sleep(settle)
        for l, d in last.items():
            if d.get("status") == "SUCCESS" and fresh(l, d):
                last[l] = latest_deploy(l) or d
    return {l: (d.get("status", "?") if fresh(l, d) else "NOT STARTED") for l, d in last.items()}
