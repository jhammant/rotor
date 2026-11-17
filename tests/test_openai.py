"""OpenAI through its Admin API: the one-time admin key (a 'setup' task), and the provider's project, create and
retire rules. No network: FakeOpenAI stands in for api.openai.com behind checks.http, and Keychain is the test store."""
import contextlib, datetime, io, json, os, sys, unittest, urllib.parse
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: F401  (must come before rotor)
from _isolate import get, put
from rotor import admin, checks, cli, engine, jobs, places, providers
from test_jobs import JobsBase

ADMIN = "sk-admin-fake0000000000000000adm1"
OLD_A, OLD_B, OLD_C = "sk-proj-aaaa0000000000000000aaa1", "sk-proj-bbbb0000000000000000bbb2", "sk-proj-cccc0000000000000000ccc3"
OTHER = "sk-proj-zzzz0000000000000000zzz9"
TWIN_B = "sk-proj-bbbb1111111111111111bbb2"  # a different key that OpenAI would list exactly as it lists OLD_B
TODAY = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")
ADMIN_TASK = "setup/openai-admin"


class FakeOpenAI:
    """An in-memory api.openai.com: /v1/models for the liveness check, and the Admin API's projects, project API keys
    and service accounts, shaped as the API reference describes them. A request to any other host fails the test."""

    def __init__(self):
        self.admins = {ADMIN}
        self.projects = {}   # project id -> [{"id", "name", "value", "sa"}]
        self.live = set()    # values /models accepts although no project lists them (a legacy key)
        self.calls = []      # (method, path), for admin calls only
        self.urls = []
        self.broken = {}     # (method, path prefix) -> status to answer with instead
        self.misplace = None  # put new service accounts in this project, whatever was asked
        self.page = 100      # the most objects a list page holds
        self.minted = []     # every key value this fake ever made
        self.n = 0

    def add(self, project, name, value, sa=None):
        self.n += 1
        self.projects.setdefault(project, []).append({"id": f"key_{self.n}", "name": name, "value": value, "sa": sa})

    def values(self, project):
        return [k["value"] for k in self.projects[project]]

    def accounts(self, project):
        return sorted({k["sa"] for k in self.projects[project] if k["sa"]})

    def deletes(self):
        return [path for method, path in self.calls if method == "DELETE"]

    @staticmethod
    def _error(status, token):
        # Like the real API, the message quotes the key it was given: rotor must never repeat it.
        return status, json.dumps({"error": {"message": f"Incorrect API key provided: {token}", "type": "invalid_request_error", "code": "nope"}})

    def _page(self, items, q):
        limit = min(int(q.get("limit", ["20"])[0]), self.page)
        ids = [i["id"] for i in items]
        start = ids.index(q["after"][0]) + 1 if "after" in q else 0
        chunk = items[start:start + limit]
        return 200, json.dumps({"object": "list", "data": chunk, "first_id": chunk[0]["id"] if chunk else None,
                                "last_id": chunk[-1]["id"] if chunk else None, "has_more": start + limit < len(items)})

    def http(self, url, headers=None, data=None, method=None, timeout=20):
        if not url.startswith("https://api.openai.com/v1/"):
            raise AssertionError(f"a request left for {url}")
        u = urllib.parse.urlsplit(url)
        path, q = u.path[len("/v1"):], urllib.parse.parse_qs(u.query)
        method = method or ("POST" if data is not None else "GET")
        token = (headers or {}).get("Authorization", "")[len("Bearer "):]
        if path == "/models":
            ok = token in self.live or any(token in self.values(p) for p in self.projects)
            return (200, "{}") if ok else self._error(401, token)
        self.calls.append((method, path))
        self.urls.append(url)
        for (m, prefix), status in self.broken.items():
            if m == method and path.startswith(prefix):
                return self._error(status, token)
        if token not in self.admins:
            return self._error(401, token)
        parts = path.strip("/").split("/")
        if (method, parts) == ("GET", ["organization", "projects"]):
            return self._page([{"id": p, "object": "organization.project", "name": p, "status": "active"} for p in self.projects], q)
        project, kind = parts[2], parts[3]
        if project not in self.projects:
            return self._error(404, token)
        keys = self.projects[project]
        if (method, kind, len(parts)) == ("GET", "api_keys", 4):
            assert q.get("owner_project_access") == ["any"], "every enabled key must be asked for"
            return self._page([{"object": "organization.project.api_key", "id": k["id"], "name": k["name"],
                                "redacted_value": f"{k['value'][:8]}...{k['value'][-4:]}",
                                "owner": ({"type": "service_account", "service_account": {"id": k["sa"], "name": k["name"]}} if k["sa"]
                                          else {"type": "user", "user": {"id": "user_1", "name": "A Person"}})} for k in keys], q)
        if (method, kind, len(parts)) == ("POST", "service_accounts", 4):
            self.n += 1
            sa, value = f"svc_acct_{self.n}", f"sk-svcacct-new{self.n:04d}00000000000000n{self.n:03d}"
            self.minted.append(value)
            name = json.loads(data)["name"]
            self.projects[self.misplace or project].append({"id": f"key_{self.n}", "name": name, "value": value, "sa": sa})
            return 200, json.dumps({"object": "organization.project.service_account", "id": sa, "name": name, "role": "member",
                                    "api_key": {"object": "organization.project.service_account.api_key", "value": value,
                                                "name": "Secret Key", "id": f"key_{self.n}"}})
        if (method, kind, len(parts)) == ("DELETE", "service_accounts", 5):
            keys[:] = [k for k in keys if k["sa"] != parts[4]]
            return 200, json.dumps({"object": "organization.project.service_account.deleted", "id": parts[4], "deleted": True})
        if (method, kind, len(parts)) == ("DELETE", "api_keys", 5):
            if not any(k["id"] == parts[4] for k in keys):
                return self._error(404, token)
            keys[:] = [k for k in keys if k["id"] != parts[4]]
            return 200, json.dumps({"object": "organization.project.api_key.deleted", "id": parts[4], "deleted": True})
        return self._error(404, token)


class OpenAIBase(JobsBase):
    def setUp(self):
        super().setUp()
        self.api = FakeOpenAI()
        self.api.add("proj_shop", "shop web", OLD_A)
        self.api.add("proj_shop", "someone's laptop", OTHER)
        self.api.add("proj_blog", "blog", OLD_B)
        self.api.live.add(OLD_C)
        put(self.env, f"OPENAI_A={OLD_A}\nOPENAI_B={OLD_B}\nOPENAI_C={OLD_C}\nKEY_F=old-f-0000000000\n")
        put(self.reg, f"""secrets:
  oa-a:
    provider: openai
    title: OpenAI (shop)
    source: local:{self.env}:OPENAI_A
  oa-b:
    provider: openai
    source: local:{self.env}:OPENAI_B
    config: {{project: proj_blog}}
  oa-c:
    provider: openai
    source: local:{self.env}:OPENAI_C
    config: {{project: proj_blog}}
  sec-f:
    provider: fake
    source: local:{self.env}:KEY_F
""")
        p = mock.patch.object(checks, "http", self.api.http)
        p.start()
        self.addCleanup(p.stop)

    def store_admin(self):
        admin._put("openai-admin", ADMIN)

    def tick(self, apply=None, **kw):
        apply = apply or mock.Mock(return_value={})
        with mock.patch.object(places, "apply", apply):
            jobs.tick(self.outputs.append)
        return apply

    def provider(self, sid):
        self.lines = []
        return providers.make(sid, engine.resolve_config(engine.registry()[sid]), {"open": False}, self.lines.append)

    def rotated(self, *sids):
        """Queue and deploy with the admin key in place; returns the job."""
        self.store_admin()
        self.queue(*sids)
        self.tick()
        return self.job()

    def made(self):
        return [e["made"] for e in engine.history() if "made" in e]

    def assertNoSecrets(self):
        """Neither the admin key nor any key value, old or new, in anything printed, or in any file rotor wrote other
        than the env file itself, its private backups and the stand-in for Keychain."""
        texts = [str(o) for o in self.outputs] + [str(line) for line in getattr(self, "lines", [])]
        for root, dirs, files in os.walk(self.dir):
            dirs[:] = [d for d in dirs if os.path.join(root, d) not in (self.store, os.path.join(self.dir, "backups"))]
            texts += [get(os.path.join(root, f)) for f in files if os.path.join(root, f) != self.env]
        self.assertTrue(any("oa-" in t for t in texts), "nothing was looked at")
        for text in texts:
            for secret in (ADMIN, OLD_A, OLD_B, OLD_C, OTHER, TWIN_B, *self.api.minted):
                self.assertNotIn(secret, text)


class Setup(OpenAIBase):
    def test_setup_checks_the_key_read_only_and_keeps_it_only_in_the_store(self):
        # Act
        out, code = self.cli("setup", "openai-admin", stdin=ADMIN + "\n")
        # Assert
        self.assertEqual((out.strip(), code), ("ok: OpenAI admin key checked and stored in Keychain", 0))
        self.assertEqual(self.api.urls, ["https://api.openai.com/v1/organization/projects?limit=1"])
        self.assertEqual(os.listdir(self.store), ["admin--openai-admin"])
        self.assertEqual(get(os.path.join(self.store, "admin--openai-admin")), ADMIN)
        self.assertEqual(os.stat(os.path.join(self.store, "admin--openai-admin")).st_mode & 0o777, 0o600)
        self.assertNotIn(ADMIN, out)

    def test_a_refused_unreachable_or_shapeless_key_is_not_stored(self):
        # Arrange: an ordinary project key, then OpenAI not answering, then things that aren't keys
        for text, broken, expect in ((OLD_A, {}, "refuses that as an admin key"), (ADMIN, {("GET", "/organization"): 500}, "couldn't reach OpenAI"),
                                     ("", {}, "nothing was pasted"), ("two words here ok", {}, "doesn't look like a key"),
                                     (ADMIN + "\nsecond-line-000000", {}, "doesn't look like a key")):
            with self.subTest(expect=expect):
                self.api.broken = broken
                # Act
                out, code = self.cli("setup", "openai-admin", stdin=text)
                # Assert
                self.assertEqual(code, 1)
                self.assertTrue(out.startswith("failed: "), out)
                self.assertIn(expect, out)
                self.assertFalse(admin.have("openai-admin"))
                self.assertNotIn(ADMIN, out)
                self.assertNotIn(OLD_A, out)

    def test_the_key_is_never_taken_from_the_command_line(self):
        # Act: argparse refuses the extra argument
        with contextlib.redirect_stderr(io.StringIO()):
            out, code = self.cli("setup", "openai-admin", ADMIN)
        # Assert
        self.assertNotEqual(code, 0)
        self.assertFalse(admin.have("openai-admin"))
        self.assertEqual(self.api.calls, [])

    def test_list_shows_names_and_whether_each_is_stored(self):
        # Act
        before, _ = self.cli("setup", "--list")
        self.store_admin()
        after, _ = self.cli("setup", "--list")
        # Assert
        self.assertEqual(before.split()[:2], ["openai-admin", "missing"])
        self.assertEqual(after.split()[:2], ["openai-admin", "stored"])
        self.assertNotIn(ADMIN, after)
        self.assertEqual(self.api.calls, [], "listing asks Keychain, not OpenAI")

    def test_an_unknown_name_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for args in (("setup",), ("setup", "nope-admin")):
                self.assertEqual(self.cli(*args, stdin=ADMIN)[1], 1, args)
        self.assertEqual(os.listdir(self.store) if os.path.isdir(self.store) else [], [])

    def test_rotor_list_says_setup_until_the_key_is_there(self):
        # Act
        before, _ = self.cli("list")
        self.store_admin()
        after, _ = self.cli("list")
        # Assert
        self.assertRegex(before, r"oa-a\s+openai\s+setup")
        self.assertRegex(after, r"oa-a\s+openai\s+automatic")


class SetupTask(OpenAIBase):
    def test_a_missing_admin_key_is_one_setup_task_for_several_keys(self):
        # Act
        out, code = self.queue("oa-a", "oa-b", "sec-f")
        data = self.inbox()
        # Assert
        self.assertEqual(code, 0)
        self.assertIn("one-time setup: 2 keys wait for the OpenAI admin key", out)
        (task,) = data["tasks"]
        self.assertEqual({k: task[k] for k in ("id", "job", "secret", "kind", "title", "url", "prefix", "message")},
                         {"id": ADMIN_TASK, "job": data["jobs"][0]["id"], "secret": "openai-admin", "kind": "setup",
                          "title": "One-time: OpenAI admin key", "url": "https://platform.openai.com/settings/organization/admin-keys",
                          "prefix": "sk-admin-", "message": ""})
        self.assertIn("Create new admin key", task["steps"])
        self.assertIn("oa-a, oa-b", task["steps"])
        self.assertRegex(task["id"], jobs.TASK_ID)
        self.assertEqual({k: v for k, v in data["jobs"][0]["counts"].items() if v}, {"waiting": 2, "ready": 1})
        self.assertEqual(self.api.calls, [], "nothing is asked of the Admin API without an admin key")
        # a tick deploys nothing while the setup is outstanding
        self.assertEqual(self.tick().call_count, 0)
        self.assertEqual(self.value("OPENAI_A"), OLD_A)

    def test_keys_in_two_jobs_share_the_one_task(self):
        # Arrange / Act
        self.queue("oa-a")
        self.queue("oa-b")
        # Assert
        (task,) = self.inbox()["tasks"]
        self.assertEqual(task["id"], ADMIN_TASK)
        self.assertEqual(len(jobs.all_jobs()), 2)
        self.assertTrue(self.reply("inbox", "submit", ADMIN_TASK, stdin=ADMIN)["ok"])
        self.assertEqual([j["items"][s]["stage"] for j in jobs.all_jobs() for s in j["items"]], ["ready", "ready"])

    def test_supplying_the_admin_key_makes_them_automatic_and_they_deploy(self):
        # Arrange
        self.queue("oa-a", "oa-b")
        # Act: a key that isn't an admin key is refused and says so on the task
        reply = self.reply("inbox", "submit", ADMIN_TASK, stdin=OLD_A)
        self.assertFalse(reply["ok"])
        self.assertIn("refuses that as an admin key", self.inbox()["tasks"][0]["message"])
        self.assertFalse(admin.have("openai-admin"))
        self.assertFalse(self.reply("inbox", "submit", ADMIN_TASK, "--latest-download")["ok"])
        self.assertFalse(self.reply("inbox", "done", ADMIN_TASK)["ok"])
        # Act: the admin key itself, on stdin
        reply = self.reply("inbox", "submit", ADMIN_TASK, stdin=ADMIN + "\n")
        # Assert: stored, the keys are ordinary ready items, and a tick was started
        self.assertEqual(reply, {"ok": True, "message": "Stored in Keychain. 2 keys will now rotate with no clicks from you."})
        self.assertTrue(admin.have("openai-admin"))
        self.assertEqual(self.inbox()["tasks"], [])
        self.assertEqual([{k: v for k, v in it.items() if k in ("stage", "kind", "needs")} for it in self.job()["items"].values()],
                         [{"stage": "ready"}, {"stage": "ready"}])
        self.assertEqual(self.spawn.call_count, 1)
        self.assertFalse(self.reply("inbox", "submit", ADMIN_TASK, stdin=ADMIN)["ok"], "the task is gone")
        # Act: the tick creates, deploys, verifies and retires with no one clicking
        apply = self.tick()
        # Assert
        self.assertEqual(apply.call_count, 1)
        new_a, new_b = self.value("OPENAI_A"), self.value("OPENAI_B")
        self.assertEqual(sorted(self.api.minted), sorted([new_a, new_b]))
        self.assertEqual(self.api.values("proj_shop"), [OTHER, new_a], "the old key is deleted, a bystander is not")
        self.assertEqual(self.api.values("proj_blog"), [new_b])
        self.assertEqual({k["name"] for p in self.api.projects.values() for k in p if k["sa"]}, {f"rotor-oa-a-{TODAY}", f"rotor-oa-b-{TODAY}"})
        data = self.inbox()
        self.assertEqual((data["jobs"][0]["status"], data["tasks"]), ("finished", []))
        self.assertEqual({k: v for k, v in data["jobs"][0]["counts"].items() if v}, {"done": 2})
        self.assertEqual(sorted(e["secret"] for e in engine.history() if e.get("result") == "rotated"), ["oa-a", "oa-b"])
        self.assertNoSecrets()

    def test_rotor_setup_frees_queued_keys_and_starts_a_tick(self):
        # Arrange
        self.queue("oa-a")
        # Act
        out, code = self.cli("setup", "openai-admin", stdin=ADMIN)
        # Assert
        self.assertEqual(code, 0)
        self.assertIn("1 queued key will now rotate with no clicks", out)
        self.assertEqual(self.job()["items"]["oa-a"]["stage"], "ready")
        self.assertEqual(self.spawn.call_count, 1)

    def test_a_tick_notices_a_key_stored_some_other_way(self):
        # Arrange: queued without it, then it appears in the store
        self.queue("oa-a")
        self.store_admin()
        # Act
        self.tick()
        # Assert: freed and deployed in the same tick
        self.assertEqual(self.job()["items"]["oa-a"]["stage"], "done")
        self.assertIn(self.value("OPENAI_A"), self.api.minted)

    def test_skipping_the_setup_skips_its_keys_and_lets_the_rest_deploy(self):
        # Arrange
        self.queue("oa-a", "oa-b", "sec-f")
        # Act
        reply = self.reply("inbox", "skip", ADMIN_TASK)
        # Assert
        self.assertEqual(reply, {"ok": True, "message": "Skipped 2 keys."})
        self.assertEqual([it["stage"] for it in self.job()["items"].values()], ["skipped", "skipped", "ready"])
        self.assertIn("one-time OpenAI admin key", self.job()["items"]["oa-a"]["message"])
        self.assertEqual(self.spawn.call_count, 1)
        self.assertEqual(self.inbox()["tasks"], [])

    def test_a_key_removed_from_keychain_after_queueing_goes_back_to_the_setup_task(self):
        # Arrange: queued as automatic, then the admin key disappears
        self.store_admin()
        self.queue("oa-a")
        self.assertEqual(self.job()["items"]["oa-a"]["stage"], "ready")
        os.remove(os.path.join(self.store, "admin--openai-admin"))
        # Act
        self.tick()
        # Assert
        self.assertEqual({k: self.job()["items"]["oa-a"].get(k) for k in ("stage", "kind", "needs")},
                         {"stage": "waiting", "kind": "setup", "needs": "openai-admin"})
        self.assertEqual([t["id"] for t in self.inbox()["tasks"]], [ADMIN_TASK])
        self.assertEqual(self.value("OPENAI_A"), OLD_A)

    def test_a_dry_run_says_the_setup_is_needed(self):
        with mock.patch.object(engine, "github_secret_names", return_value={}):
            out, code = self.cli("rotate", "oa-a")
        self.assertEqual(code, 0)
        self.assertIn("automatic after a one-time setup", out)
        self.assertIn("rotor setup openai-admin", out)


class Create(OpenAIBase):
    def test_create_returns_the_key_and_logs_ids_and_names_but_not_the_value(self):
        # Arrange
        self.store_admin()
        prov = self.provider("oa-b")
        # Act
        new = prov.create({"value": OLD_B})
        # Assert
        self.assertEqual([new["value"]], self.api.minted)
        self.assertIn(("POST", "/organization/projects/proj_blog/service_accounts"), self.api.calls)
        (made,) = self.made()
        self.assertEqual({k: made[k] for k in ("provider", "project", "service_account", "name", "key_name", "key_id")},
                         {"provider": "openai", "project": "proj_blog", "service_account": self.api.accounts("proj_blog")[0],
                          "name": f"rotor-oa-b-{TODAY}", "key_name": "Secret Key", "key_id": self.api.projects["proj_blog"][-1]["id"]})
        self.assertEqual(made["fp"], providers.agent.fingerprint(new["value"]))
        self.assertIsNone(prov.account_problem({"value": OLD_B}, new))
        self.outputs.append(get(engine.LOG))
        self.assertNoSecrets()

    def test_without_the_admin_key_create_says_how_to_set_it_up(self):
        with self.assertRaisesRegex(providers.RotorError, "rotor setup openai-admin"):
            self.provider("oa-b").create({"value": OLD_B})
        self.assertEqual(self.api.calls, [])

    def test_the_project_is_found_by_the_old_keys_redacted_form(self):
        # Arrange: enough projects and keys that every list takes several pages
        self.store_admin()
        self.api.page = 1
        for i in range(3):
            self.api.add(f"proj_extra{i}", "x", f"sk-proj-xxxx{i}000000000000000xxx{i}")
        # Act
        self.provider("oa-a").create({"value": OLD_A})
        # Assert
        self.assertEqual(self.made()[0]["project"], "proj_shop")
        self.assertGreater(sum(1 for u in self.api.urls if "after=" in u), 3)

    def test_no_project_holding_the_old_key_stops_before_creating(self):
        # Arrange: the old key is listed nowhere
        self.store_admin()
        self.api.projects["proj_shop"].pop(0)
        self.api.live.add(OLD_A)
        # Act / Assert
        with self.assertRaisesRegex(providers.RotorError, "no key in any OpenAI project looks like the current one.*config.project"):
            self.provider("oa-a").create({"value": OLD_A})
        self.assertNotIn("POST", [m for m, _ in self.api.calls])

    def test_two_keys_that_look_like_the_old_one_stop_before_creating(self):
        for where in ("proj_blog", "proj_shop"):  # the look-alike in another project, then in the same one
            with self.subTest(where=where):
                # Arrange
                self.store_admin()
                self.api.projects[where].append({"id": "key_twin", "name": "twin", "value": OLD_A[:8] + "9" * 20 + OLD_A[-4:], "sa": None})
                # Act / Assert
                with self.assertRaisesRegex(providers.RotorError, "2 OpenAI keys in [12] project.s. look like the current one.*won't guess"):
                    self.provider("oa-a").create({"value": OLD_A})
                self.assertNotIn("POST", [m for m, _ in self.api.calls])
                self.api.projects[where].pop()

    def test_a_pinned_project_that_is_not_the_old_keys_project_is_refused(self):
        # Arrange: the registry says proj_blog, but the key really lives in proj_shop
        self.store_admin()
        self.api.projects["proj_shop"].append(self.api.projects["proj_blog"].pop())
        # Act / Assert
        with self.assertRaisesRegex(providers.RotorError, "config.project is proj_blog, but the current key is in another project .proj_shop."):
            self.provider("oa-b").create({"value": OLD_B})
        self.assertNotIn("POST", [m for m, _ in self.api.calls])
        self.assertEqual(self.api.minted, [])

    def test_a_new_key_that_is_not_in_the_old_keys_project_is_refused_and_removed(self):
        # Arrange: OpenAI puts the new service account somewhere else
        self.store_admin()
        self.api.misplace = "proj_shop"
        self.queue("oa-b")
        # Act
        self.tick()
        # Assert: nothing written, the stray account deleted, the old key untouched
        item = self.job()["items"]["oa-b"]
        self.assertEqual(item["stage"], "failed")
        self.assertIn("OpenAI doesn't list it, once, in the old key's project", item["message"])
        self.assertEqual(self.value("OPENAI_B"), OLD_B)
        self.assertEqual(len(self.api.deletes()), 1)
        self.assertRegex(self.api.deletes()[0], r"^/organization/projects/proj_blog/service_accounts/svc_acct_\d+$")
        self.assertEqual(self.api.values("proj_blog"), [OLD_B])
        self.assertNoSecrets()

    def test_a_key_that_never_starts_working_is_deleted_again(self):
        # Arrange: /models refuses whatever the new service account is given
        self.store_admin()
        real = self.api.http
        with mock.patch.object(checks, "http", lambda url, *a, **kw: (401, "{}") if url.endswith("/models") else real(url, *a, **kw)):
            # Act / Assert
            with self.assertRaisesRegex(providers.RotorError, "never started working; deleted the unused service account"):
                self.provider("oa-b").create({"value": OLD_B})
        self.assertEqual(self.api.values("proj_blog"), [OLD_B])

    def test_a_refused_admin_key_fails_the_item_and_says_to_set_it_up_again(self):
        # Arrange: stored, then revoked at OpenAI
        self.store_admin()
        self.queue("oa-b")
        self.api.admins.clear()
        # Act
        self.tick()
        # Assert
        item = self.job()["items"]["oa-b"]
        self.assertEqual(item["stage"], "failed")
        self.assertIn("(401, nope)", item["message"])
        self.assertIn("run `rotor setup openai-admin` again", item["message"])
        self.assertEqual(self.value("OPENAI_B"), OLD_B)
        self.assertNoSecrets()

    def test_rotate_go_runs_the_same_rotation_in_one_command(self):
        # Arrange
        self.store_admin()
        # Act
        with mock.patch.object(engine, "github_secret_names", return_value={}), mock.patch.object(places, "apply", return_value={}):
            out, code = self.cli("rotate", "oa-a", "--go")
        # Assert
        self.assertEqual(code, 0, out)
        self.assertEqual([self.value("OPENAI_A")], self.api.minted)
        self.assertEqual(self.api.values("proj_shop"), [OTHER, self.api.minted[0]])
        self.assertIn("OpenAI refuses the old key now", out)
        self.assertNoSecrets()


class Retire(OpenAIBase):
    def test_a_key_a_person_made_is_deleted_by_its_unique_redacted_match(self):
        # Act
        job = self.rotated("oa-a")
        # Assert: the one matching user key is deleted by id, nothing else
        self.assertEqual(job["items"]["oa-a"]["stage"], "done")
        self.assertEqual(self.api.deletes(), ["/organization/projects/proj_shop/api_keys/key_1"])
        self.assertIn("deleted the old key (shop web); OpenAI refuses the old key now", job["items"]["oa-a"]["message"])
        self.assertEqual(self.api.values("proj_shop"), [OTHER, self.value("OPENAI_A")])
        self.assertNoSecrets()

    def test_a_key_rotor_made_is_retired_by_deleting_its_service_account(self):
        # Arrange: a first rotation, so the current key is one rotor made
        self.rotated("oa-a")
        first = self.made()[0]["service_account"]
        self.api.calls.clear()
        # Act: rotate it again
        self.queue("oa-a")
        self.tick()
        # Assert
        self.assertEqual(self.job()["items"]["oa-a"]["stage"], "done")
        self.assertEqual(self.api.deletes(), [f"/organization/projects/proj_shop/service_accounts/{first}"])
        self.assertIn(f"deleted the old key's service account rotor-oa-a-{TODAY}", self.job()["items"]["oa-a"]["message"])
        self.assertEqual(self.api.values("proj_shop"), [OTHER, self.value("OPENAI_A")])
        self.assertEqual(len(self.api.accounts("proj_shop")), 1)
        self.assertNoSecrets()

    def test_an_account_someone_added_a_key_to_is_kept_and_only_the_old_key_deleted(self):
        # Arrange: rotor's service account has gained a second key since
        self.rotated("oa-a")
        first = self.made()[0]["service_account"]
        self.api.add("proj_shop", "added by hand", "sk-svcacct-hand0000000000000000h001", sa=first)
        self.api.calls.clear()
        # Act
        self.queue("oa-a")
        self.tick()
        # Assert
        self.assertEqual(self.job()["items"]["oa-a"]["stage"], "done")
        (deleted,) = self.api.deletes()
        self.assertRegex(deleted, r"^/organization/projects/proj_shop/api_keys/key_\d+$")
        self.assertIn("sk-svcacct-hand0000000000000000h001", self.api.values("proj_shop"))

    def test_an_ambiguous_match_deletes_nothing_and_leaves_a_retire_task(self):
        # Arrange: a second key OpenAI lists exactly like the old one
        self.api.add("proj_blog", "look-alike", TWIN_B)
        # Act
        job = self.rotated("oa-b")
        # Assert: deployed and verified, nothing deleted, and the person is told why
        self.assertEqual(job["items"]["oa-b"]["stage"], "retire")
        self.assertEqual(self.api.deletes(), [])
        self.assertIn(self.value("OPENAI_B"), self.api.minted)
        (task,) = self.inbox()["tasks"]
        self.assertEqual((task["kind"], task["url"], task["title"]), ("retire", "https://platform.openai.com/api-keys", "oa-b: delete the old key"))
        self.assertIn("2 keys in project proj_blog look like the old one, so rotor deleted nothing rather than guess", task["message"])
        self.assertIn("delete the old key", task["steps"])
        # Act / Assert: Done is believed only once OpenAI refuses the old key; then a tick finishes it by itself
        self.assertFalse(self.reply("inbox", "done", task["id"])["ok"])
        self.api.projects["proj_blog"][:] = [k for k in self.api.projects["proj_blog"] if k["value"] != OLD_B]
        self.tick()
        self.assertEqual(self.job()["items"]["oa-b"]["stage"], "done")
        self.assertEqual(sorted(self.api.values("proj_blog")), sorted([TWIN_B, self.value("OPENAI_B")]))
        self.assertNoSecrets()

    def test_no_match_deletes_nothing_and_leaves_a_retire_task(self):
        # Arrange: oa-c's key works but no project lists it
        job = self.rotated("oa-c")
        # Assert
        self.assertEqual(job["items"]["oa-c"]["stage"], "retire")
        self.assertEqual(self.api.deletes(), [])
        self.assertIn("no key in project proj_blog looks like the old one", self.inbox()["tasks"][0]["message"])
        self.assertEqual(jobs.get_secret(job["id"], "oa-c"), {"old": {"value": OLD_C}})
        # Act / Assert
        self.api.live.discard(OLD_C)
        self.assertTrue(self.reply("inbox", "done", self.inbox()["tasks"][0]["id"])["ok"])
        self.assertIsNone(jobs.get_secret(job["id"], "oa-c"))
        self.assertNoSecrets()

    def test_an_api_error_deletes_nothing_and_leaves_a_retire_task(self):
        # Arrange: OpenAI won't delete
        self.api.broken = {("DELETE", "/organization"): 500}
        # Act
        job = self.rotated("oa-a")
        # Assert
        self.assertEqual(job["items"]["oa-a"]["stage"], "retire")
        self.assertIn("OpenAI wouldn't delete the old key (500, nope)", self.inbox()["tasks"][0]["message"])
        self.assertEqual(self.api.values("proj_shop"), [OLD_A, OTHER, self.value("OPENAI_A")])
        self.assertNoSecrets()

    def test_a_deleted_key_openai_still_accepts_stays_a_retire_task_until_it_is_refused(self):
        # Arrange: deletion goes through but the old key keeps working for a while
        self.api.live.add(OLD_A)
        # Act
        job = self.rotated("oa-a")
        # Assert
        self.assertEqual(job["items"]["oa-a"]["stage"], "retire")
        self.assertIn("hasn't started refusing the old key yet", self.inbox()["tasks"][0]["message"])
        self.api.live.discard(OLD_A)
        self.tick()
        self.assertEqual(self.job()["items"]["oa-a"]["stage"], "done")

    def test_rotate_go_reports_a_key_it_would_not_delete(self):
        # Arrange
        self.store_admin()
        self.api.add("proj_blog", "look-alike", TWIN_B)
        # Act
        with mock.patch.object(engine, "github_secret_names", return_value={}), mock.patch.object(places, "apply", return_value={}):
            out, code = self.cli("rotate", "oa-b", "--go")
        # Assert
        self.assertIn("old value left working: 2 keys in project proj_blog look like the old one", out)
        self.assertEqual(self.api.deletes(), [])
        self.assertEqual([e["result"] for e in engine.history() if e["secret"] == "oa-b" and "made" not in e], ["rotated, old kept"])
        self.assertNoSecrets()


class Redacted(unittest.TestCase):
    def test_a_key_matches_only_its_own_start_and_ending(self):
        key = "sk-proj-abcd0000000000000000wxyz"
        for redacted, expect in (("sk-proj-...wxyz", True), ("sk-...wxyz", True), ("sk-proj-abcd...0wxyz", True), ("sk-proj-****wxyz", True),
                                 ("sk-proj-…wxyz", True), ("sk-proj-...wxyq", False), ("sk-live-...wxyz", False),
                                 ("sk-proj-...xyz", False), ("...wxyz", False), ("sk-proj-", False), (key, False), ("", False), (None, False),
                                 ("sk-proj-abcd0000000000000000...wxyz0000", False)):
            with self.subTest(redacted=redacted):
                self.assertIs(providers.OpenAI.looks_like(redacted, key), expect)
        self.assertFalse(providers.OpenAI.looks_like("sk-pro...oj-x", "sk-proj-x"), "the shown parts may not overlap")


if __name__ == "__main__":
    unittest.main()
