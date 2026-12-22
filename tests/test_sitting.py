"""The guided sitting: the order, stopping on a failed check, picking up where it stopped, and never showing a value.
Every name is invented; the providers, the apps and the terminal are stand-ins."""
import contextlib, datetime, io, json, os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: F401  (must come before rotor)
from _isolate import get, put
import yaml
from rotor import checks, cli, config, engine, jobs, places, providers, sitting
from test_jobs import EVENTS, JobsBase, NEW_H, OLD_H

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUDIT = """checking every registered secret...
  sec-a: leaked value has no live check: rotate it
  sec-c: leaked value still works: rotate it
  sec-d: leaked value still works: rotate it
  sec-h: leaked value still works: rotate it
  sec-i: leaked value still works: rotate it
  sec-old: 120 days old
  unregistered Railway secret: MAILER_AWS_ACCESS_KEY_ID on shop/web/production (register it, or record a decision under known:)
  unregistered Railway secret: MAILER_AWS_SECRET_ACCESS_KEY on shop/web/production (register it, or record a decision under known:)
  unregistered Railway secret: SHOP_STRIPE_KEY on shop/web/production, shop/worker/staging (register it, or record a decision under known:)
checked 2026-01-01T08:00Z
"""


class SittingBase(JobsBase):
    def setUp(self):
        super().setUp()
        self.config = os.path.join(self.dir, "config.yaml")
        self.sitting = {"checks": {"app": {"url": "https://app.example.invalid/health", "contains": "fine"}},
                        "order": [{"id": "sec-h", "check": "app"}, {"id": "sec-a", "check": "app"}], "needs_decision": ["sec-i"]}
        self.edit("sec-a", check="fakekey")  # so rotor can ask whether the old one is dead; it is, unless a test revives it
        self.live.add("new-sec-a-123456789")
        self.audit = os.path.join(self.state, "audit-latest.txt")
        os.makedirs(self.state)
        put(self.audit, AUDIT)
        self.pages, self.down = [], []  # what the app was asked for, and which of those answers are failures (by number)
        self.answers = []  # what the person types, in order; a callable runs first and returns the text
        self.spawn.side_effect = lambda: jobs.tick(lambda *_: None)
        tty = mock.Mock(isatty=lambda: True)
        for p in (mock.patch.dict(os.environ, {"ROTOR_CONFIG": self.config}), mock.patch.object(places, "apply", return_value={}),
                  mock.patch.object(checks, "http", self.http), mock.patch.object(sitting.getpass, "getpass", self.typed)):
            p.start()
            self.addCleanup(p.stop)
        self.tty = tty

    def edit(self, sid, **fields):
        """Change a registry entry; None removes a field."""
        reg = yaml.safe_load(get(self.reg))
        reg["secrets"][sid].update(fields)
        put(self.reg, yaml.safe_dump({"secrets": {s: {k: v for k, v in e.items() if v} for s, e in reg["secrets"].items()}}))

    def http(self, url, headers=None, **kw):
        self.pages.append(url)
        return (500, "down") if len(self.pages) in self.down else (200, "all fine")

    def typed(self, prompt=""):
        self.outputs.append(prompt)
        self.prompts.append(prompt)
        if not self.answers:
            raise KeyboardInterrupt
        a = self.answers.pop(0)
        return a() if callable(a) else a

    def rotor(self, *args):
        """(everything printed, exit message or None)."""
        put(self.config, yaml.safe_dump({"github": False, "sitting": self.sitting}))
        config._cache.pop(self.config, None)
        self.prompts = []
        out, end = io.StringIO(), None
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch.object(sys, "stdin", self.tty):
            try:
                cli.main(list(args))
            except SystemExit as e:
                end = str(e.code)
        self.outputs += [out.getvalue(), end or ""]
        return out.getvalue(), end

    def delete_old(self):
        """The person deletes the old key at the provider, then presses Enter."""
        self.live.discard(OLD_H)
        return ""


class Plan(SittingBase):
    def test_the_order_comes_from_the_config_and_nothing_is_touched(self):
        out, end = self.rotor("sitting", "--plan")
        self.assertIsNone(end)
        self.assertLess(out.index("1. sec-h"), out.index("2. sec-a"))
        self.assertIn("app, https://app.example.invalid/health answers 200", out)
        self.assertEqual((self.scan_calls, self.pages, self.prompts, jobs.all_jobs()), ([], [], [], []))

    def test_undecided_keys_are_only_under_needs_a_decision(self):
        self.sitting["order"] += ["sec-i", "sec-c"]  # sec-c has confirm: in the registry; naming them here doesn't help
        out, _ = self.rotor("sitting", "--plan")
        head, _, rest = out.partition("needs a decision")
        decided = rest.partition("not in the order yet")[0]
        for sid in ("sec-i", "sec-c"):
            self.assertNotIn(sid, head)
            self.assertIn(sid, decided)
        self.assertIn("Tell the partner first.", decided)
        self.assertEqual([s["id"] for s in sitting.plan()["todo"]], ["sec-h", "sec-a"])

    def test_a_key_nobody_placed_is_listed_and_never_started(self):
        out, _ = self.rotor("sitting", "--plan")
        self.assertIn("sec-d", out.partition("not in the order yet")[2])
        self.sitting = {}
        out, end = self.rotor("sitting")
        self.assertIsNone(end)
        self.assertEqual((jobs.all_jobs(), self.prompts), ([], []))

    def test_the_example_config_and_registry_give_an_order(self):
        put(self.audit, "".join(f"  {s}: leaked value still works: rotate it\n" for s in ("stripe", "openai", "partner-api-key")))
        self.sitting = yaml.safe_load(get(os.path.join(ROOT, "config.example.yaml")))["sitting"]
        with mock.patch.object(engine, "REGISTRY", os.path.join(ROOT, "registry.example.yaml")):
            out, end = self.rotor("sitting", "--plan")
        self.assertIsNone(end)
        self.assertLess(out.index("1. openai"), out.index("2. stripe"))
        self.assertIn("partner-api-key", out.partition("needs a decision")[2])

    def test_a_mistake_in_the_config_is_named(self):
        for change, word in (({"order": ["nope"]}, "nope"), ({"order": [{"id": "sec-h", "check": "gone"}]}, "gone"),
                             ({"order": [{"id": "sec-h", "hours": "9-5"}]}, "hours"), ({"order": ["sec-h", "sec-h"]}, "twice"),
                             ({"checks": {"app": {"url": "http://app.example.invalid"}}, "order": []}, "https"),
                             ({"ordr": []}, "ordr")):
            with self.subTest(word):
                self.sitting = change
                self.assertIn(word, self.rotor("sitting", "--plan")[1])

    def test_no_audit_says_how_to_make_one(self):
        os.remove(self.audit)
        self.assertIn("audit-job.sh", self.rotor("sitting", "--plan")[1])


class Run(SittingBase):
    def test_a_whole_sitting_then_nothing_left(self):
        self.answers = ["", NEW_H, self.delete_old, ""]
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertEqual(self.value("KEY_H"), NEW_H)
        self.assertEqual(self.value("KEY_A"), "new-sec-a-123456789")
        self.assertIn("https://example.invalid/keys", out)
        self.assertIn("Click Create, copy the key.", out)
        self.assertIn(f"writes local:{self.env}:KEY_H", out)
        self.assertIn("2 done in this sitting, 0 left", out)
        self.assertEqual(len(self.pages), 5, "sec-h: before, on the new key, old key gone; sec-a: before, after")
        self.assertEqual(self.value("KEY_I"), "old-i-0000000000", "a key that needs a decision is untouched")
        out, _ = self.rotor("sitting")
        self.assertIn("0 to replace, 2 already done", out)
        self.assertEqual(self.prompts, [])

    def test_a_failing_check_stops_the_run_before_the_old_key_is_deleted(self):
        self.down = [2, 3, 4]  # well before the change, down after it, every time it is asked
        self.answers = ["", NEW_H, self.delete_old, ""]
        out, end = self.rotor("sitting")
        self.assertIn("the check app failed on the new key", end)
        self.assertIn("don't delete it yet", end)
        self.assertNotIn("now delete the old key", out)
        self.assertNotIn(("create", "sec-a"), EVENTS, "the next key isn't started")
        self.assertEqual(self.value("KEY_A"), "old-a-0000000000")
        # Once the app is well again the same key carries on without a second new value.
        self.answers = [self.delete_old, ""]
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertEqual(len(jobs.all_jobs()), 2)

    def test_an_app_that_was_already_broken_is_not_touched(self):
        self.down = [1]
        self.answers = [""]
        _, end = self.rotor("sitting")
        self.assertIn("Nothing was changed", end)
        self.assertEqual((self.prompts, jobs.all_jobs()), ([], []))

    def test_a_check_that_fails_once_the_old_key_is_gone_keeps_the_key_unfinished(self):
        self.down = [3, 4, 5]
        self.answers = ["", NEW_H, self.delete_old]
        self.assertIn("failed after the change", self.rotor("sitting")[1])
        self.assertIn("1. sec-h", self.rotor("sitting", "--plan")[0])
        out, _ = self.rotor("sitting")  # nothing typed: it stops at the next key
        self.assertIn("sec-h is done", out)
        self.assertEqual(len(jobs.all_jobs()), 1)

    def test_a_resumed_sitting_skips_finished_keys(self):
        self.answers = ["", NEW_H, self.delete_old]  # then Ctrl-C at the second key
        out, end = self.rotor("sitting")
        self.assertEqual(end, "rotor: stopped")
        self.assertIn("1 done in this sitting, 1 left", out)
        self.answers = [""]
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertNotIn("sec-h (", out)
        self.assertIn("1 of 1: sec-a", out)
        self.assertEqual([len(j["order"]) for j in jobs.all_jobs()], [1, 1])

    def test_stopping_at_the_paste_picks_up_the_same_job(self):
        self.answers = [""]
        self.rotor("sitting")
        self.answers = ["not it", "new-refused-0000000", NEW_H, self.delete_old, ""]
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn("doesn't look like this key", out)
        self.assertIn("refuses that key", out)
        self.assertEqual(len(jobs.all_jobs()), 2)

    def test_an_old_key_that_still_works_is_not_called_deleted(self):
        self.answers = ["", NEW_H, "", self.delete_old, ""]
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn("the old key still works", out)

    def test_a_deploy_that_keeps_the_old_key_is_finished_by_hand_not_rotated_again(self):
        self.answers = ["", NEW_H]
        with mock.patch.object(places, "verify", return_value={"local:x": False}):
            _, end = self.rotor("sitting")
        self.assertIn("sec-h: kept", end)
        self.answers = ["n"]
        out, end = self.rotor("sitting")
        self.assertIn("the leaked one was never confirmed dead", out)
        self.assertIn("isn't finished", end)
        self.answers = ["y", "", self.delete_old, ""]  # saying so isn't enough while the provider still accepts it
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn("the provider still accepts the leaked key", out)
        self.assertEqual(len([j for j in jobs.all_jobs() if "sec-h" in j["items"]]), 1, "the good new key wasn't replaced")

    def test_a_key_queued_with_others_is_not_taken_over(self):
        with mock.patch.object(sys, "stdin", self.tty), contextlib.redirect_stdout(io.StringIO()):
            jobs.queue(["sec-h", "sec-i"])
        _, end = self.rotor("sitting")
        self.assertIn("with sec-i", end)
        self.assertEqual(self.value("KEY_H"), OLD_H)

    def test_same_named_github_secrets_are_asked_about_before_any_clicking(self):
        with mock.patch.object(jobs, "_github", return_value={"me/app": ["KEY_H"]}):
            self.answers = ["", "n"]
            out, end = self.rotor("sitting")
            self.assertIn("? github:me/app:KEY_H", out)
            self.assertIn("also:", end)
            self.assertEqual(jobs._active(), {})
            self.answers = ["", "y", NEW_H, self.delete_old]
            self.assertIn("sec-h is done", self.rotor("sitting")[0])

    def test_a_key_with_hours_waits_for_them_and_the_rest_go_on(self):
        self.sitting["order"][0]["hours"] = "21:00-07:00"
        self.answers = [""]
        with mock.patch.object(sitting, "_open_now", side_effect=lambda h: not h):
            out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn("left for later: only 21:00-07:00", out)
        self.assertIn("sec-a is done", out)
        self.assertEqual(self.value("KEY_H"), OLD_H)

    def test_a_key_pasted_after_the_hours_closed_is_not_used(self):
        self.sitting["order"] = [{"id": "sec-h", "check": "app", "hours": "21:00-07:00"}, {"id": "sec-a", "check": "app"}]
        self.open = True

        def slow():
            self.open = False
            return NEW_H
        self.answers = ["", slow, ""]
        with mock.patch.object(sitting, "_open_now", side_effect=lambda h: not h or self.open):
            out, end = self.rotor("sitting")
            self.assertIsNone(end, out)
            self.assertIn("wasn't used or saved", out)
            self.assertEqual(self.value("KEY_H"), OLD_H)
            self.assertIn("sec-a is done", out)
            self.rotor("sitting")  # still closed: the waiting job isn't asked about
            self.assertEqual(self.prompts, [])
            self.open = True
            self.answers = [NEW_H, self.delete_old]
            self.assertIn("sec-h is done", self.rotor("sitting")[0])

    def test_a_deployed_key_is_finished_off_whatever_the_hour(self):
        self.sitting["order"] = [{"id": "sec-h", "check": "app", "hours": "21:00-07:00"}]
        self.answers = ["", NEW_H]
        with mock.patch.object(sitting, "_open_now", return_value=True):
            self.rotor("sitting")
        self.answers = [self.delete_old]
        with mock.patch.object(sitting, "_open_now", return_value=False):
            self.assertIn("sec-h is done", self.rotor("sitting")[0])

    def test_resuming_at_the_paste_checks_the_app_first(self):
        self.answers = [""]
        self.rotor("sitting")
        self.down = [2]
        self.answers = [NEW_H]
        _, end = self.rotor("sitting")
        self.assertIn("Nothing was changed", end)
        self.assertEqual((self.prompts, self.value("KEY_H")), ([], OLD_H))

    def test_a_ready_job_is_held_to_the_same_checks_as_a_new_key(self):
        self.sitting["order"] = [{"id": "sec-a", "check": "app", "hours": "21:00-07:00"}]
        with contextlib.redirect_stdout(io.StringIO()):
            jobs.queue(["sec-a"])
        with mock.patch.object(sitting, "_open_now", return_value=False):
            out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn("left for later", out)
        self.assertIn("rotor inbox skip", out)
        self.down = [1]
        with mock.patch.object(sitting, "_open_now", return_value=True):
            _, end = self.rotor("sitting")
        self.assertIn("failed before anything changes", end)
        self.assertEqual((EVENTS, self.value("KEY_A")), ([], "old-a-0000000000"))

    def test_finishing_by_hand_checks_the_app_before_the_old_key_goes(self):
        self.answers = ["", NEW_H]
        with mock.patch.object(places, "verify", return_value={"local:x": False}):
            self.rotor("sitting")
        self.down = [2, 3, 4]
        self.answers = ["y", self.delete_old]
        out, end = self.rotor("sitting")
        self.assertIn("the check app failed on the new key", end)
        self.assertEqual(len(self.prompts), 1, "nobody is asked to delete the old key")
        self.assertIn(OLD_H, self.live)

    def test_an_unfinished_key_comes_first_whatever_a_newer_audit_says(self):
        self.sitting["order"].reverse()
        self.answers = ["", "", NEW_H]
        self.down = [4, 5, 6]  # sec-a is done; sec-h is deployed and its app is down
        self.assertIn("failed on the new key", self.rotor("sitting")[1])
        progress = json.loads(get(os.path.join(self.state, "sitting.json")))
        del progress["sec-a"]
        put(os.path.join(self.state, "sitting.json"), json.dumps(progress))
        put(self.audit, AUDIT.replace("sec-h: leaked value still works: rotate it", "sec-h: the app's current value is REFUSED by the provider"))
        out, _ = self.rotor("sitting", "--plan")
        self.assertLess(out.index("1. sec-h [started, not finished]"), out.index("2. sec-a"))
        self.down = [7, 8, 9]
        self.answers = ["", ""]
        _, end = self.rotor("sitting")
        self.assertIn("sec-h: the check app failed", end)
        self.assertEqual((self.prompts, EVENTS.count(("create", "sec-a"))), ([], 1), "the next key isn't started")
        for change in ({"order": ["sec-a"]}, {"needs_decision": ["sec-h"]}):
            self.sitting = {**self.sitting, "needs_decision": [], **change}
            self.assertIn("[started, not finished]", self.rotor("sitting", "--plan")[0], "never dropped without a word")

    def test_hours_can_run_past_midnight(self):
        at = lambda h: datetime.datetime(2026, 1, 1, h, 30)  # noqa: E731
        self.assertEqual([sitting._open_now("21:00-07:00", at(h)) for h in (6, 7, 20, 21, 23)], [True, False, False, True, True])
        self.assertEqual([sitting._open_now("09:00-17:00", at(h)) for h in (8, 9, 16, 17)], [False, True, True, False])

    def test_without_a_check_the_person_has_to_say_the_app_works(self):
        self.sitting["order"] = ["sec-a"]
        self.answers = [""]
        _, end = self.rotor("sitting")
        self.assertIn("isn't confirmed working before anything changes", end)
        self.assertEqual(jobs.all_jobs(), [], "asked before the change, not only after it")
        self.answers = ["y", "", ""]
        _, end = self.rotor("sitting")
        self.assertIn("isn't confirmed working after the change", end)
        self.answers = ["y"]
        self.assertIn("sec-a is done", self.rotor("sitting")[0])
        self.assertEqual(EVENTS.count(("create", "sec-a")), 1)

    def test_it_refuses_to_run_without_a_terminal(self):
        self.tty = mock.Mock(isatty=lambda: False)
        self.assertIn("terminal", self.rotor("sitting")[1])
        self.assertEqual(jobs.all_jobs(), [])


class LeakedValueIsDead(SittingBase):
    """A key is never done while the leaked value may still work."""

    def held(self, sid="sec-h"):
        return jobs.get_secret(sitting.HELD, sid)

    def test_without_retire_steps_the_provider_is_asked(self):
        self.edit("sec-h", retire=None)
        self.sitting["order"] = [{"id": "sec-h", "check": "app"}]
        self.answers = ["", NEW_H, ""]  # Enter, but the old key was never deleted; then Ctrl-C
        out, end = self.rotor("sitting")
        self.assertEqual(end, "rotor: stopped")
        self.assertIn("the provider still accepts the leaked key", out)
        self.assertIn("0 done in this sitting, 1 left", out)
        self.assertNotIn("take leaked: true off", out)
        self.assertIsNotNone(self.held())
        self.edit("sec-h", retire="Delete it.")  # added later: the finished job still never saw the old key go
        self.answers = [self.delete_old]
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn("the provider refuses the leaked key now", out)
        self.assertIn("ok with the old key gone", out)
        self.assertEqual((len(jobs.all_jobs()), self.held()), (1, None))
        self.assertNoSecrets()

    def test_without_retire_steps_or_a_check_a_person_has_to_say_so(self):
        self.edit("sec-h", retire=None, check=None)
        self.sitting["order"] = [{"id": "sec-h", "check": "app"}]
        self.answers = ["", NEW_H, ""]
        out, end = self.rotor("sitting")
        self.assertIn("the leaked key may still work", end)
        self.assertNotIn("sec-h is done", out)
        self.answers = ["y"]
        self.assertIn("sec-h is done", self.rotor("sitting")[0])

    def test_a_provider_that_does_not_answer_is_not_a_yes(self):
        self.edit("sec-h", retire=None)
        self.sitting["order"] = [{"id": "sec-h", "check": "app"}]
        self.answers = ["", NEW_H, "y"]
        with mock.patch.dict(providers.CHECKS, {"fakekey": lambda v, c: None if v["value"] == OLD_H else True}):
            out, end = self.rotor("sitting")
        self.assertIn("didn't give a clear answer", out)
        self.assertEqual(end, "rotor: stopped")

    def test_an_automatic_key_that_was_not_really_retired_is_not_done(self):
        self.live.add("old-a-0000000000")
        self.sitting["order"] = [{"id": "sec-a", "check": "app"}]
        self.answers = [""]
        out, end = self.rotor("sitting")
        self.assertIn("the provider still accepts the leaked key", out)
        self.assertEqual(end, "rotor: stopped")
        self.live.discard("old-a-0000000000")
        self.assertIn("sec-a is done", self.rotor("sitting")[0])

    def test_cannot_tell_is_not_dead_for_an_automatic_key_either(self):
        self.sitting["order"] = [{"id": "sec-a", "check": "app"}]
        for check, asked in ((lambda v, c: None if v["value"].startswith("old") else True, "didn't give a clear answer"), (None, "rotor can't ask")):
            with self.subTest(asked):
                self.edit("sec-a", check="fakekey" if check else None)
                self.answers = [""] if not jobs.all_jobs() else []
                with mock.patch.dict(providers.CHECKS, {"fakekey": check} if check else {}):
                    out, end = self.rotor("sitting")
                self.assertIn(asked, out + "".join(self.prompts))
                self.assertEqual(end, "rotor: stopped")
                self.assertNotIn("sec-a is done", out)
                self.assertIsNotNone(self.held("sec-a"))
        self.answers = ["y"]
        self.assertIn("sec-a is done", self.rotor("sitting")[0])

    def test_an_app_secret_has_no_provider_to_ask(self):
        self.edit("sec-a", provider="random", check=None)
        self.sitting["order"] = [{"id": "sec-a", "check": "app"}]
        self.answers = [""]
        self.assertIn("sec-a is done", self.rotor("sitting")[0])

    def test_a_provider_with_its_own_check_is_asked_without_one_in_the_registry(self):
        self.edit("sec-a", provider="aws_ses_smtp", check=None)
        sitting._hold("sec-a", {"id": "x", "password": "y"})
        with mock.patch.dict(providers.CHECKS, {"ses_smtp": lambda v, c: False}):
            self.assertTrue(sitting._seen_dead("sec-a", {"message": "old key switched off"}))
        with mock.patch.dict(providers.CHECKS, {"ses_smtp": lambda v, c: None}):
            self.assertFalse(sitting._seen_dead("sec-a", {"message": "old key switched off"}))

    def test_an_automatic_key_with_a_grace_period_may_outlive_the_sitting(self):
        self.live.add("old-a-0000000000")
        self.sitting["order"] = [{"id": "sec-a", "check": "app"}]
        self.answers = [""]
        with mock.patch.object(providers.PROVIDERS["fake"], "grace", 2):
            self.assertIn("sec-a is done", self.rotor("sitting")[0])

    def test_a_second_job_does_not_make_the_sitting_forget_the_leaked_value(self):
        self.answers = ["", NEW_H]
        with mock.patch.object(places, "verify", return_value={"local:x": False}):
            self.rotor("sitting")
        with contextlib.redirect_stdout(io.StringIO()):
            jobs.queue(["sec-h"])
        _, end = self.rotor("sitting")
        self.assertIn("already has a new value from an earlier sitting", end)
        self.assertEqual(self.held(), {"old": {"value": OLD_H}})

    def test_the_leaked_value_is_not_kept_when_nothing_was_queued(self):
        with mock.patch.object(jobs, "queue", return_value=None):
            self.answers = [""]
            self.assertIn("can't be rotated yet", self.rotor("sitting")[1])
        self.assertIsNone(self.held())


class NoValues(SittingBase):
    def test_no_value_reaches_the_screen_the_prompts_the_log_or_any_file(self):
        self.answers = [NEW_H, "new-refused-0000000", NEW_H, NEW_H, self.delete_old, ""]  # pasted too early and too late as well
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.rotor("sitting", "--plan")
        self.rotor("propose")
        self.assertNoSecrets()
        saved = get(os.path.join(self.state, "sitting.json"))
        self.assertEqual(set(json.loads(saved)), {"sec-h", "sec-a"})
        for root, _, names in os.walk(self.state):
            for name in names:
                text = get(os.path.join(root, name))
                for secret in (OLD_H, NEW_H, "new-refused-0000000", "old-a-0000000000", "new-sec-a-123456789"):
                    self.assertNotIn(secret, text, name)


class Propose(SittingBase):
    def test_unknown_secrets_become_drafts_from_their_names(self):
        out, end = self.rotor("propose")
        self.assertIsNone(end)
        drafts = yaml.safe_load(out)
        self.assertEqual(drafts["shop-mailer-aws"], {"provider": "aws_access_key", "check": "aws", "source": {
            "id": "railway:shop/web/production:MAILER_AWS_ACCESS_KEY_ID", "secret": "railway:shop/web/production:MAILER_AWS_SECRET_ACCESS_KEY"}})
        self.assertEqual(drafts["shop-stripe-key"]["source"], "railway:shop/web/production:SHOP_STRIPE_KEY")
        self.assertEqual(drafts["shop-stripe-key"]["check"], "stripe")
        self.assertIn("also on shop/worker/staging", out)
        self.assertEqual((len(drafts), self.scan_calls), (2, []))

    def test_an_unfinished_draft_is_refused(self):
        with open(self.reg, "a") as f:
            f.write(self.rotor("propose")[0])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertIsNone(jobs.queue(["shop-stripe-key"]))
        self.assertIn("FILL_IN", out.getvalue())


class AppAnswers(unittest.TestCase):
    def test_status_and_text_must_both_match_and_the_page_is_not_repeated(self):
        for reply, want, ok in (((200, "fine"), {}, True), ((503, "secret page"), {}, False), ((None, "URLError"), {}, False),
                                ((200, "secret page"), {"contains": "fine"}, False), ((401, ""), {"status": 401}, True)):
            with self.subTest(reply=reply), mock.patch.object(checks, "http", return_value=reply):
                got, saw = checks.app_answers({"url": "https://app.example.invalid", **want})
                self.assertIs(got, ok)
                self.assertNotIn("secret page", saw)

    def test_it_is_not_a_key_check(self):
        self.assertNotIn("app_answers", checks.CHECKS)


if __name__ == "__main__":
    unittest.main()
