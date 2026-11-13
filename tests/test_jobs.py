"""Asynchronous rotation: queue, inbox, submit, tick. Everything external is mocked and every path is a temp dir."""
import base64, contextlib, fcntl, io, json, os, sys, tempfile, time, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: F401  (must come before rotor)
from _isolate import put
from rotor import agent, cli, engine, jobs, places, providers

EVENTS = []
OLD_H, NEW_H = "old-h-0000000000", "new-h-1111111111"
SECRETS = (OLD_H, NEW_H, "old-a-0000000000", "new-sec-a-123456789", "old-i-0000000000", "new-i-ours-11111111", "new-i-theirs-0000")


class Fake(providers.Provider):
    """An automatic provider that records what the engine asks of it."""

    def create(self, old):
        EVENTS.append(("create", self.sid))
        return {"value": f"new-{self.sid}-123456789"}

    def retire(self, old, new):
        EVENTS.append(("retire", self.sid))
        return "old value retired"


class JobsBase(unittest.TestCase):
    def setUp(self):
        EVENTS.clear()
        self.outputs = []  # everything the CLI printed, checked for secrets at the end
        self.dir = tempfile.mkdtemp()
        self.dl = os.path.join(self.dir, "downloads")
        os.mkdir(self.dl)
        self.env = os.path.join(self.dir, ".env")
        put(self.env, f"KEY_H={OLD_H}\nKEY_A=old-a-0000000000\nKEY_C=old-c-0000000000\nKEY_I=old-i-0000000000\nKEY_D=old-d-0000000000\n")
        self.reg = os.path.join(self.dir, "registry.yaml")
        handoff = "    provider: handoff\n    url: https://example.invalid/keys\n    steps: Click Create, copy the key.\n"
        put(self.reg, f"""secrets:
  sec-h:
{handoff}    check: fakekey
    prefix: new-
    source: local:{self.env}:KEY_H
    retire: Delete the old key.
  sec-a:
    provider: fake
    source: local:{self.env}:KEY_A
  sec-c:
    provider: fake
    source: local:{self.env}:KEY_C
    confirm: Tell the partner first.
  sec-i:
{handoff}    check: fakeid
    prefix: new-
    source: local:{self.env}:KEY_I
  sec-d:
{handoff}    check: fakekey
    source: local:{self.env}:KEY_D
    file_glob: {self.dl}/key*.json
    config: {{encode: base64}}
    retire: Delete the old file's key.
""")
        self.live = {OLD_H, NEW_H}  # what the fake provider accepts
        self.accounts = {"old-i-0000000000": "acct_ours", "new-i-ours-11111111": "acct_ours", "new-i-theirs-0000": "acct_theirs"}
        self.scan_calls = []
        self.spawn = mock.Mock()
        self.state = os.path.join(self.dir, "state")
        self.store = os.path.join(self.dir, "store")
        patches = [
            mock.patch.dict(os.environ, {"ROTOR_STATE": self.state, "ROTOR_TEST_STORE": self.store, "ROTOR_NO_GITHUB": "1"}),
            mock.patch.object(engine, "REGISTRY", self.reg), mock.patch.object(engine, "LOG", os.path.join(self.state, "log.jsonl")),
            mock.patch.dict(providers.PROVIDERS, {"fake": Fake}),
            mock.patch.dict(providers.CHECKS, {"fakekey": lambda v, c: v["value"] in self.live, "fakeid": lambda v, c: True}),
            mock.patch.dict(providers.IDENTITY, {"fakeid": lambda v, c: self.accounts.get(v["value"])}),
            mock.patch.object(agent, "BACKUP_DIR", os.path.join(self.dir, "backups")),
            mock.patch.object(places, "scan", self.fake_scan), mock.patch.object(jobs, "spawn_tick", self.spawn),
            mock.patch.object(cli, "lock_down"), mock.patch.object(providers.time, "sleep")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def fake_scan(self, kinds=None):
        self.scan_calls.append(kinds)
        return [(places.Place("local", p, k), fp) for p, k, fp in agent.op_scan([self.env])]

    def cli(self, *args, stdin=""):
        """Run the CLI; returns (stdout, exit code)."""
        out, code = io.StringIO(), 0
        with contextlib.redirect_stdout(out), mock.patch.object(sys, "stdin", io.StringIO(stdin)):
            try:
                cli.main(list(args))
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else 1
        self.outputs.append(out.getvalue())
        return out.getvalue(), code

    def reply(self, *args, **kw):
        out, code = self.cli(*args, **kw)
        self.assertEqual(code, 0, out)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 1, "an action prints exactly one object")
        return json.loads(lines[0])

    def inbox(self):
        return json.loads(self.cli("inbox", "--json")[0])

    def queue(self, *ids):
        out, code = self.cli("queue", *ids)
        self.outputs.append("")
        return out, code

    def job(self):
        return jobs.all_jobs()[-1]

    def tick(self, apply=None, **kw):
        apply = apply or mock.Mock(return_value={})
        with mock.patch.object(places, "apply", apply):
            jobs.tick(lambda *_: None)
        return apply

    def value(self, key):
        return agent.op_read(self.env, key)

    def assertNoSecrets(self):
        texts = list(self.outputs)
        for d in (os.path.join(self.state, "jobs"),):
            for name in os.listdir(d):
                with open(os.path.join(d, name)) as f:
                    texts.append(f.read())
        with open(engine.LOG) as f:
            texts.append(f.read())
        for text in texts:
            for secret in SECRETS:
                self.assertNotIn(secret, text)


class Flow(JobsBase):
    def test_queue_submit_tick_retire_done(self):
        # Arrange / Act: queue one click-through key and one automatic one
        out, code = self.queue("sec-h", "sec-a")
        # Assert: nothing was created or opened, and the inbox lists one value task
        self.assertEqual(code, 0)
        self.assertEqual(EVENTS, [])
        data = self.inbox()
        self.assertEqual(data["version"], 1)
        (job,) = data["jobs"]
        self.assertEqual(job["status"], "waiting for you")
        self.assertEqual({k: v for k, v in job["counts"].items() if v}, {"waiting": 1, "ready": 1})
        self.assertEqual(job["summary"], "1 key needs you, 1 ready to deploy")
        self.assertTrue(job["can_apply"])
        self.assertRegex(job["id"], r"^j-\d{8}T\d{6}Z-[0-9a-f]{4}$")
        (task,) = data["tasks"]
        self.assertEqual({k: task[k] for k in ("id", "job", "secret", "kind", "url", "steps", "prefix", "message")},
                         {"id": f"{job['id']}/sec-h", "job": job["id"], "secret": "sec-h", "kind": "value", "url": "https://example.invalid/keys",
                          "steps": "Click Create, copy the key.", "prefix": "new-", "message": ""})
        self.assertEqual(task["title"], "sec-h: create a new key")
        # a tick now does nothing: one key is still outstanding
        apply = self.tick()
        self.assertEqual(apply.call_count, 0)
        self.assertEqual(EVENTS, [])
        # Act: submit the key on stdin
        reply = self.reply("inbox", "submit", task["id"], stdin=NEW_H + "\n")
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(self.spawn.call_count, 1, "no waiting items left, so a tick starts at once")
        self.assertEqual(self.inbox()["tasks"], [])
        # Act: the tick deploys both together
        scans_before = len(self.scan_calls)
        apply = self.tick()
        # Assert
        self.assertEqual(apply.call_count, 1)
        self.assertEqual(len(self.scan_calls) - scans_before, 1, "one scan for the job")
        touched = {str(p) for p in apply.call_args[0][0]}
        self.assertEqual(len(touched), 2)
        self.assertEqual(self.value("KEY_H"), NEW_H)
        self.assertEqual(self.value("KEY_A"), "new-sec-a-123456789")
        self.assertEqual(EVENTS, [("create", "sec-a"), ("retire", "sec-a")])
        data = self.inbox()
        self.assertEqual(data["jobs"][0]["status"], "retiring")
        self.assertEqual({k: v for k, v in data["jobs"][0]["counts"].items() if v}, {"retire": 1, "done": 1})
        (retire,) = data["tasks"]
        self.assertEqual((retire["kind"], retire["steps"], retire["url"]), ("retire", "Delete the old key.", "https://example.invalid/keys"))
        self.assertEqual(jobs.get_secret(job["id"], "sec-h"), {"old": {"value": OLD_H}})
        # Act: the old key is still live, so a tick leaves it; once refused, the next tick finishes it
        self.tick()
        self.assertEqual(self.inbox()["jobs"][0]["status"], "retiring")
        self.live.discard(OLD_H)
        self.tick()
        data = self.inbox()
        self.assertEqual((data["jobs"][0]["status"], data["tasks"]), ("finished", []))
        self.assertEqual({k: v for k, v in data["jobs"][0]["counts"].items() if v}, {"done": 2})
        self.assertIsNone(jobs.get_secret(job["id"], "sec-h"), "stored values are deleted at a final stage")
        log = [e for e in engine.history() if e.get("result") == "rotated"]
        self.assertEqual(sorted(e["secret"] for e in log), ["sec-a", "sec-h"])
        self.assertTrue(all(e["job"] == job["id"] for e in log))
        self.assertNoSecrets()

    def test_done_checks_that_the_old_key_is_refused(self):
        # Arrange
        self.queue("sec-h")
        task = self.inbox()["tasks"][0]["id"]
        self.assertTrue(self.reply("inbox", "submit", task, stdin=NEW_H)["ok"])
        self.tick()
        retire = self.inbox()["tasks"][0]["id"]
        # Act / Assert: still live
        reply = self.reply("inbox", "done", retire)
        self.assertFalse(reply["ok"])
        self.assertIn("still works", reply["message"])
        self.assertIn("still works", self.inbox()["tasks"][0]["message"])
        self.live.discard(OLD_H)
        self.assertTrue(self.reply("inbox", "done", retire)["ok"])
        self.assertEqual(self.inbox()["jobs"][0]["status"], "finished")
        self.assertFalse(self.reply("inbox", "done", retire)["ok"], "nothing left to do on a finished task")

    def test_a_refused_key_is_not_stored_and_says_to_wait(self):
        # Arrange
        self.queue("sec-h")
        task = self.inbox()["tasks"][0]["id"]
        self.live.discard(NEW_H)
        # Act
        reply = self.reply("inbox", "submit", task, stdin=NEW_H)
        # Assert
        self.assertFalse(reply["ok"])
        self.assertIn("if you just created it, wait a minute and try again", reply["message"].lower())
        self.assertIsNone(jobs.get_secret(self.job()["id"], "sec-h"))
        self.assertEqual(self.inbox()["tasks"][0]["message"], reply["message"])
        self.assertEqual(self.spawn.call_count, 0)
        self.live.add(NEW_H)
        self.assertTrue(self.reply("inbox", "submit", task, stdin=NEW_H)["ok"])
        self.assertEqual(self.inbox()["tasks"], [])

    def test_text_that_is_not_a_key_is_ignored(self):
        self.queue("sec-h")
        task = self.inbox()["tasks"][0]["id"]
        for junk in ("", "https://evil.example/x?y=1", "wrong-prefix-value-123", "new-h-1111111111\nsecond line"):
            self.assertFalse(self.reply("inbox", "submit", task, stdin=junk)["ok"], junk)
        self.assertEqual(self.job()["items"]["sec-h"]["stage"], "waiting")

    def test_bad_ids_and_wrong_stages_are_replies_not_crashes(self):
        for args in (("submit", "nope"), ("submit", "../x/y"), ("submit", "j-1/sec-h"), ("done", "j-1/x"), ("apply", "../x"), ("skip",)):
            reply = self.reply("inbox", *args)
            self.assertFalse(reply["ok"], args)
        self.queue("sec-a")
        task = f"{self.job()['id']}/sec-a"
        self.assertFalse(self.reply("inbox", "submit", task, stdin=NEW_H)["ok"], "an automatic key waits for no one")

    def test_a_key_from_another_account_is_refused(self):
        # Arrange
        self.queue("sec-i")
        task = self.inbox()["tasks"][0]["id"]
        # Act / Assert: another account's key, then one that can't say whose it is, then ours
        reply = self.reply("inbox", "submit", task, stdin="new-i-theirs-0000")
        self.assertFalse(reply["ok"])
        self.assertIn("different account", reply["message"])
        reply = self.reply("inbox", "submit", task, stdin="new-i-unknown-0000")
        self.assertFalse(reply["ok"])
        self.assertIn("won't say which account", reply["message"])
        self.assertIsNone(jobs.get_secret(self.job()["id"], "sec-i"))
        self.assertTrue(self.reply("inbox", "submit", task, stdin="new-i-ours-11111111")["ok"])
        self.tick()
        self.assertEqual(self.value("KEY_I"), "new-i-ours-11111111")
        self.assertEqual(self.job()["items"]["sec-i"]["stage"], "done", "no retire steps, so it is done once verified")
        self.assertNoSecrets()

    def test_an_old_key_with_no_account_to_compare_is_refused_when_queued(self):
        self.accounts.pop("old-i-0000000000")
        out, code = self.queue("sec-i")
        self.assertEqual(code, 1)
        self.assertIn("can't tell which account", out)
        self.assertEqual(jobs.all_jobs(), [])

    def test_confirm_gated_unknown_and_duplicate_entries_are_skipped_with_reasons(self):
        # Act
        out, code = self.queue("sec-c", "nope", "sec-a")
        # Assert
        self.assertEqual(code, 0)
        self.assertIn("Tell the partner first", out)
        self.assertIn("nope: skipped: not in the registry", out)
        counts = self.job()["items"]
        self.assertEqual({sid: it["stage"] for sid, it in counts.items()}, {"sec-c": "skipped", "nope": "skipped", "sec-a": "ready"})
        self.assertEqual(self.inbox()["jobs"][0]["counts"]["skipped"], 2)
        self.assertEqual(self.reply("inbox", "skip", f"{self.job()['id']}/sec-a")["ok"], True)
        self.tick()
        self.assertNotIn(("create", "sec-c"), EVENTS)
        self.assertEqual(self.value("KEY_C"), "old-c-0000000000")
        # a second queue refuses what is already in flight, and nothing queued means no job and exit 1
        self.queue("sec-h")
        out, code = self.queue("sec-h")
        self.assertEqual(code, 1)
        self.assertIn("already queued in j-", out)
        self.assertEqual(len(jobs.all_jobs()), 2)
        # with --confirmed the gated entry goes ahead
        self.assertEqual(self.cli("queue", "sec-c", "--confirmed")[1], 0)
        self.assertEqual(self.job()["items"]["sec-c"]["stage"], "ready")

    def test_queue_honours_the_scan_hook_and_never_opens_pages_or_creates_values(self):
        with mock.patch.dict(os.environ, {"ROTOR_SCAN_KINDS": "local,mcp"}), mock.patch.object(providers.subprocess, "run") as run:
            self.queue("sec-h", "sec-a")
        self.assertEqual(self.scan_calls, [("local", "mcp")])
        self.assertEqual(run.call_count, 0)
        self.assertEqual(EVENTS, [])

    def test_apply_deploys_what_is_ready_without_waiting_for_the_rest(self):
        # Arrange
        self.queue("sec-h", "sec-a")
        jid = self.job()["id"]
        self.tick()
        self.assertEqual(EVENTS, [])
        # Act
        reply = self.reply("inbox", "apply", jid)
        # Assert
        self.assertTrue(reply["ok"])
        self.assertIn("deploying in the background", reply["message"])
        self.assertEqual(self.spawn.call_count, 1)
        apply = self.tick()
        self.assertEqual(apply.call_count, 1)
        self.assertEqual(EVENTS, [("create", "sec-a"), ("retire", "sec-a")])
        job = self.inbox()["jobs"][0]
        self.assertEqual(({k: v for k, v in job["counts"].items() if v}, job["status"]), ({"waiting": 1, "done": 1}, "waiting for you"))
        self.assertFalse(self.reply("inbox", "apply", jid)["ok"], "nothing is ready any more")
        self.assertEqual(self.value("KEY_H"), OLD_H)

    def test_skip_closes_a_task_and_a_skipped_last_wait_lets_the_rest_deploy(self):
        self.queue("sec-h", "sec-a")
        task = self.inbox()["tasks"][0]["id"]
        self.assertTrue(self.reply("inbox", "skip", task)["ok"])
        self.assertEqual(self.spawn.call_count, 1)
        self.tick()
        self.assertEqual(self.job()["items"]["sec-h"]["stage"], "skipped")
        self.assertEqual(self.job()["items"]["sec-a"]["stage"], "done")
        self.assertEqual(self.inbox()["jobs"][0]["status"], "finished")

    def test_problems_keep_the_old_value_and_say_why(self):
        # Arrange
        self.queue("sec-a")
        # Act: the read-back says a place doesn't hold the new value
        with mock.patch.object(places, "verify", return_value={"local:x": False}):
            self.tick()
        # Assert
        item = self.job()["items"]["sec-a"]
        self.assertEqual(item["stage"], "kept")
        self.assertIn("left working because of: local:x", item["message"])
        self.assertNotIn(("retire", "sec-a"), EVENTS)
        self.assertEqual([e["result"] for e in engine.history()], ["rotated, old kept"])
        self.assertEqual(self.inbox()["jobs"][0]["counts"]["kept"], 1)

    def test_a_deploy_that_was_cut_off_is_marked_failed_and_nothing_is_retired(self):
        # Arrange: a tick died while an item was applying
        self.queue("sec-a")
        jid = self.job()["id"]
        jobs.update(jid, lambda j: j["items"]["sec-a"].update(stage="applying"))
        # Act
        apply = self.tick()
        # Assert
        self.assertEqual(apply.call_count, 0)
        item = self.job()["items"]["sec-a"]
        self.assertEqual(item["stage"], "failed")
        self.assertIn("cut off", item["message"])
        self.assertEqual(EVENTS, [])

    def test_a_scan_that_fails_fails_the_items_and_changes_nothing(self):
        self.queue("sec-a")
        with mock.patch.object(places, "scan", side_effect=providers.RotorError("couldn't read everything")):
            self.tick()
        self.assertEqual(self.job()["items"]["sec-a"]["stage"], "failed")
        self.assertEqual(EVENTS, [])
        self.assertEqual(self.value("KEY_A"), "old-a-0000000000")

    def test_old_finished_jobs_are_pruned_after_30_days(self):
        self.queue("sec-a")
        self.tick()
        old = self.job()["id"]
        jobs.update(old, lambda j: None)
        path = os.path.join(self.state, "jobs", f"{old}.json")
        with open(path) as f:
            data = json.load(f)
        data["touched"] = time.time() - 31 * 86400
        put(path, json.dumps(data))
        self.queue("sec-h")
        fresh = self.job()["id"]
        self.assertNotEqual(old, fresh)
        self.tick()
        self.assertEqual([j["id"] for j in jobs.all_jobs()], [fresh])


    def test_a_write_that_cannot_be_made_fails_the_item_and_leaves_the_old_value(self):
        self.queue("sec-a")
        with mock.patch.object(places, "write", side_effect=ValueError("no")):
            self.tick()
        item = self.job()["items"]["sec-a"]
        self.assertEqual(item["stage"], "failed")
        self.assertIn("nothing written", item["message"])
        self.assertNotIn(("retire", "sec-a"), EVENTS)
        self.assertEqual(self.value("KEY_A"), "old-a-0000000000")


class Files(JobsBase):
    def setUp(self):
        super().setUp()
        self.queue("sec-d")
        self.since = self.job()["items"]["sec-d"]["since"]
        self.task = self.inbox()["tasks"][0]["id"]

    def make(self, name, text='{"k": "v"}', age=10):
        path = os.path.join(self.dl, name)
        put(path, text)
        os.utime(path, (self.since + age, self.since + age))
        return path

    def test_the_task_is_a_download(self):
        self.assertEqual(self.inbox()["tasks"][0]["kind"], "download")
        self.assertFalse(self.reply("inbox", "submit", self.task, stdin="pasted-text-123456")["ok"])

    def test_only_the_newest_regular_matching_file_made_since_the_task_is_read(self):
        # Arrange: decoys that must never be read, and the right file
        elsewhere = os.path.join(self.dir, "elsewhere.json")
        put(elsewhere, '{"private": "do-not-read"}')
        os.symlink(elsewhere, os.path.join(self.dl, "key-link.json"))
        self.make("key-before.json", age=-1000)
        self.make("other.json", '{"decoy": 1}')
        self.make("key-big.json", "x" * (providers.MAX_DOWNLOAD + 1))
        os.mkdir(os.path.join(self.dl, "key-dir.json"))
        old = self.make("key-older.json", '{"k": "older"}', age=5)
        right = self.make("key-right.json", '{"k": "right"}', age=20)
        want = base64.b64encode(b'{"k": "right"}').decode()
        self.live.add(want)
        # Act
        reply = self.reply("inbox", "submit", self.task, "--latest-download")
        # Assert
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(jobs.get_secret(self.job()["id"], "sec-d"), {"new": {"value": want}}, "base64-encoded as the entry asks")
        self.assertFalse(os.path.exists(right), "the file is deleted once stored")
        self.assertTrue(os.path.exists(old))
        for kept in ("key-before.json", "other.json", "key-big.json", "key-dir.json", "key-link.json"):
            self.assertTrue(os.path.lexists(os.path.join(self.dl, kept)), kept)
        self.assertEqual(self.spawn.call_count, 1)

    def test_with_no_acceptable_new_file_nothing_is_taken(self):
        elsewhere = os.path.join(self.dir, "elsewhere.json")
        put(elsewhere, '{"private": "do-not-read"}')
        os.symlink(elsewhere, os.path.join(self.dl, "key-link.json"))
        self.make("key-before.json", age=-1000)
        reply = self.reply("inbox", "submit", self.task, "--latest-download")
        self.assertFalse(reply["ok"])
        self.assertIn("no new file", reply["message"])
        self.assertIsNone(jobs.get_secret(self.job()["id"], "sec-d"))
        self.assertTrue(os.path.lexists(os.path.join(self.dl, "key-link.json")))

    def test_a_file_that_is_refused_or_not_json_is_kept_and_not_stored(self):
        path = self.make("key-bad.json", "not json at all")
        self.assertIn("valid JSON", self.reply("inbox", "submit", self.task, "--latest-download")["message"])
        put(path, '{"k": "v"}')
        os.utime(path, (self.since + 10, self.since + 10))
        reply = self.reply("inbox", "submit", self.task, "--latest-download")  # not in self.live
        self.assertFalse(reply["ok"])
        self.assertIn("wait a minute", reply["message"])
        self.assertTrue(os.path.exists(path))
        self.assertIsNone(jobs.get_secret(self.job()["id"], "sec-d"))


class Keychain(unittest.TestCase):
    def test_values_go_in_on_stdin_and_come_out_captured_never_on_a_command_line(self):
        # Arrange: the real Keychain path (no test store), with every call mocked
        secret = "line1\nline2-SECRET"
        service = "rotor/pending/j-1/sec-a"
        with mock.patch.dict(os.environ), mock.patch.object(places, "keychain_set") as put, \
             mock.patch.object(jobs.subprocess, "run") as run:
            os.environ.pop("ROTOR_TEST_STORE")
            # Act
            jobs.put_secret("j-1", "sec-a", {"new": {"value": secret}})
            line = put.call_args[0][1]
            run.return_value = mock.Mock(returncode=0, stdout=line + "\n")
            got = jobs.get_secret("j-1", "sec-a")
            jobs.drop_secret("j-1", "sec-a")
        # Assert
        self.assertEqual(put.call_args[0][0], service)
        self.assertNotIn("\n", line, "one JSON line, whatever the value holds")
        self.assertEqual(got, {"new": {"value": secret}})
        read, delete = run.call_args_list[0], run.call_args_list[1]
        self.assertEqual(read[0][0], ["security", "find-generic-password", "-s", service, "-w"])
        self.assertTrue(read[1]["capture_output"])
        self.assertEqual(delete[0][0], ["security", "delete-generic-password", "-s", service])
        self.assertFalse(any("SECRET" in part for c in run.call_args_list for part in c[0][0]))


class Locking(JobsBase):
    def hold(self):
        os.makedirs(os.path.dirname(engine.LOG), exist_ok=True)
        fd = os.open(os.path.join(os.path.dirname(engine.LOG), ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.addCleanup(os.close, fd)
        return fd

    def test_a_busy_tick_does_nothing_quietly_and_exits_zero(self):
        # Arrange
        self.queue("sec-a")
        fd = self.hold()
        # Act
        with mock.patch.object(places, "apply") as apply:
            out, code = self.cli("tick")
        # Assert
        self.assertEqual((out, code), ("", 0))
        self.assertEqual(apply.call_count, 0)
        self.assertEqual(EVENTS, [])
        fcntl.flock(fd, fcntl.LOCK_UN)
        self.tick()
        self.assertEqual(self.job()["items"]["sec-a"]["stage"], "done")

    def test_a_running_rotation_blocks_a_tick_and_vice_versa(self):
        self.queue("sec-a")
        fd = jobs.take_lock()
        self.assertIsNotNone(fd)
        try:
            self.assertIsNone(jobs.take_lock())
        finally:
            os.close(fd)


class RotateRefusesClicks(JobsBase):
    def test_click_through_keys_need_interactive_to_rotate(self):
        with mock.patch.object(engine, "rotate_many", return_value={"sec-h": "rotated"}) as rotate, self.assertRaises(SystemExit) as e:
            cli.main(["rotate", "sec-h", "sec-a", "--go"])
        self.assertIn("rotor queue", str(e.exception.code))
        self.assertIn("sec-h", str(e.exception.code))
        self.assertEqual(rotate.call_count, 0)
        with mock.patch.object(engine, "rotate_many", return_value={"sec-h": "rotated"}) as rotate:
            cli.main(["rotate", "sec-h", "--go", "--interactive"])
            cli.main(["rotate", "sec-a", "--go"])
            cli.main(["rotate", "sec-h"])
        self.assertEqual(rotate.call_count, 3)


if __name__ == "__main__":
    unittest.main()
