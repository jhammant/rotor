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
4 more unregistered values live only on your hosts or this machine (never on Railway): rotor inventory --unregistered
checked 2026-01-01T08:00Z
"""


CLOSING = AUDIT.splitlines(True)[-2]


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
        self.restarted = "y"  # what the person says when asked about copies and restarts; None: it comes from answers
        self.spawn.side_effect = lambda: jobs.tick(lambda *_: None)
        tty = mock.Mock(isatty=lambda: True)
        self.real_apply = places.apply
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
        if self.restarted and ("hold the new value?" in prompt or "redeployed or restarted" in prompt):
            return self.restarted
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
        put(self.audit, "".join(f"  {s}: leaked value still works: rotate it\n" for s in ("stripe", "openai", "partner-api-key")) + CLOSING)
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

    def test_an_audit_that_did_not_finish_is_refused(self):
        put(self.audit, "checking every registered secret...\nTraceback (most recent call last):\nchecked 2026-01-01T08:00Z\n")
        for command in (("sitting", "--plan"), ("propose",)):
            self.assertIn("didn't finish", self.rotor(*command)[1])

    def test_a_gap_in_the_audit_is_repeated(self):
        put(self.audit, AUDIT + "  scan incomplete, couldn't read host-x: the lists below may be missing copies\n")
        self.assertIn("couldn't read host-x", self.rotor("sitting", "--plan")[0])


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
        self.assertIn("the check app failed after the change", end)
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
        self.assertIn("failed with the old key gone", self.rotor("sitting")[1])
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
        self.restarted = None
        self.answers = ["", NEW_H, "n"]
        with mock.patch.object(places, "verify", return_value={"local:x": False}):
            out, end = self.rotor("sitting")
        self.assertIn("its deploy wasn't confirmed", out)
        self.assertIn("isn't finished", end)
        self.answers = ["y", "y", "", self.delete_old, "", "y"]  # saying so isn't enough while the provider still accepts it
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

    def ready_in_the_sitting(self, **step):
        """sec-a queued by a sitting that was stopped before anything deployed it."""
        self.sitting["order"] = [{"id": "sec-a", "check": "app", **step}]
        self.spawn.side_effect = KeyboardInterrupt
        self.answers = [""]
        with mock.patch.object(sitting, "_open_now", return_value=True):
            self.rotor("sitting")
        self.assertEqual(self.job()["items"]["sec-a"]["stage"], "ready")
        self.spawn.side_effect = lambda: jobs.tick(lambda *_: None)

    def test_a_ready_job_is_held_to_the_same_checks_as_a_new_key(self):
        self.ready_in_the_sitting()
        self.down = [2]
        out, end = self.rotor("sitting")
        self.assertIn("failed before anything changes", end)
        self.assertIn("rotor inbox skip", out)
        self.assertEqual((EVENTS, self.value("KEY_A")), ([], "old-a-0000000000"))

    def test_a_ready_job_outside_its_hours_stops_the_sitting_so_no_other_deploy_takes_it_along(self):
        self.ready_in_the_sitting(hours="21:00-07:00")
        self.sitting["order"].insert(0, {"id": "sec-h", "check": "app"})
        self.answers = ["", NEW_H, self.delete_old]
        with mock.patch.object(sitting, "_open_now", side_effect=lambda h: not h):
            _, end = self.rotor("sitting")
        self.assertIn("would deploy it now", end)
        self.assertEqual((EVENTS, self.value("KEY_A"), self.value("KEY_H")), ([], "old-a-0000000000", OLD_H))

    def test_a_ready_job_is_taken_before_another_unfinished_key(self):
        self.sitting["order"][0]["hours"], self.sitting["order"][1]["hours"] = "09:00-17:00", "21:00-07:00"
        self.answers = [""]
        with mock.patch.object(sitting, "_open_now", return_value=True):
            self.rotor("sitting")  # sec-h waits for its paste
        self.spawn.side_effect = KeyboardInterrupt
        self.answers = [""]
        with mock.patch.object(sitting, "_open_now", side_effect=lambda h: h != "09:00-17:00"):
            self.rotor("sitting")  # sec-a is ready, not deployed
        self.spawn.side_effect = lambda: jobs.tick(lambda *_: None)
        self.answers = [NEW_H, self.delete_old]
        with mock.patch.object(sitting, "_open_now", side_effect=lambda h: h != "21:00-07:00"):
            _, end = self.rotor("sitting")
        self.assertIn("sec-a is ready to deploy, but only 21:00-07:00", end)
        self.assertEqual((EVENTS, self.value("KEY_H")), ([], OLD_H))

    def test_a_key_made_ready_outside_the_sitting_stops_it_before_any_deploy(self):
        with contextlib.redirect_stdout(io.StringIO()):
            jobs.queue(["sec-a"])
        self.answers = ["", NEW_H, self.delete_old]
        _, end = self.rotor("sitting")
        self.assertIn(f"rotor inbox skip {self.job()['id']}/sec-a", end)
        self.assertEqual((EVENTS, self.value("KEY_H"), self.prompts), ([], OLD_H, []))
        jobs.skip(f"{self.job()['id']}/sec-a")
        self.answers.append("")
        self.assertIn("2 done in this sitting", self.rotor("sitting")[0])

    def test_a_key_rotated_after_the_audit_is_not_rotated_again(self):
        past = datetime.datetime.now().timestamp() - 3600
        os.utime(self.audit, (past, past))
        with contextlib.redirect_stdout(io.StringIO()):
            jobs.queue(["sec-a"])
        jobs.tick(lambda *_: None)
        out, _ = self.rotor("sitting", "--plan")
        self.assertIn("sec-a: rotated after this audit", out.partition("needs a decision")[2])
        self.assertNotIn("sec-a", out.partition("needs a decision")[0])

    def test_hours_that_close_during_a_question_stop_the_change(self):
        self.open = True

        def slow():
            self.open = False
            return "y"
        with mock.patch.object(sitting, "_open_now", side_effect=lambda h: not h or self.open):
            self.ready_in_the_sitting(hours="21:00-07:00")
            del self.sitting["order"][0]["check"]
            self.answers = [slow]
            self.rotor("sitting")
            self.assertEqual((EVENTS, self.value("KEY_A")), ([], "old-a-0000000000"))
            jobs.skip(f"{self.job()['id']}/sec-a")
            self.sitting["order"][0]["check"], self.open = "app", True
            self.answers = ["", slow]  # the same at the question about GitHub secrets
            with mock.patch.object(jobs, "_github", return_value={"me/app": ["KEY_A"]}):
                out, _ = self.rotor("sitting")
        self.assertIn("left for later", out)
        self.assertEqual((EVENTS, jobs._active()), ([], {}))

    def test_finishing_by_hand_says_nothing_about_deleting_until_the_app_is_well(self):
        self.restarted = None
        self.answers = ["", NEW_H]
        with mock.patch.object(places, "verify", return_value={"local:x": False}):
            self.rotor("sitting")
        self.pages, self.down = [], [1, 2, 3]
        self.answers = ["y", "y", self.delete_old]
        out, end = self.rotor("sitting")
        self.assertIn("the check app failed after the change", end)
        self.assertEqual(len(self.prompts), 2)
        self.assertNotIn("Delete the old key", out)
        self.assertNotIn("etire", out + end)
        self.assertIn(OLD_H, self.live)

    def deploy_fails(self, reason, **apply):
        """The new key is stored but the app still runs on the old one, so its check passes."""
        self.restarted = None
        self.answers = ["", NEW_H, "y", "n"]
        with mock.patch.object(places, "apply", **apply), \
                mock.patch.object(places, "plan_restarts", return_value=({(self.dir, "KEY_H"): ["web"]}, {}, [])):
            out, end = self.rotor("sitting")
        self.assertEqual(self.value("KEY_H"), NEW_H)
        self.assertIn("an app may still run on the leaked one", out)
        self.assertIn(reason, out)
        self.assertIn("redeployed or restarted", self.prompts[-1])
        self.assertIn("don't delete it yet. Redeploy or restart every app that uses this key first", end)
        self.assertNotIn("etire", out + end)
        self.assertNotIn("Delete the old key", out + end)
        self.answers = ["y", "y", self.delete_old, ""]
        self.assertIn("sec-h is done", self.rotor("sitting")[0])

    def test_after_a_failed_build_the_person_is_asked_about_redeploying(self):
        self.deploy_fails("(web)", return_value={f"{self.dir} (web)": "FAILED"})

    def test_after_a_deploy_that_broke_off_the_person_is_asked_about_redeploying(self):
        self.deploy_fails("deploy failed (OSError)", side_effect=OSError("build"))

    def test_a_kept_job_does_not_pass_on_its_advice_to_retire(self):
        for message in ("deployed and verified, but retiring the old value failed (X); retire it by hand",
                        "deployed and verified, but the old key couldn't be kept to confirm its retirement; delete it at the provider yourself"):
            self.assertNotRegex(sitting._why_kept({"message": message}), "by hand|yourself")

    def test_an_unfinished_key_comes_first_whatever_a_newer_audit_says(self):
        self.sitting["order"].reverse()
        self.answers = ["", "", NEW_H]
        self.down = [4, 5, 6]  # sec-a is done; sec-h is deployed and its app is down
        self.assertIn("failed after the change", self.rotor("sitting")[1])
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

    def test_hours_that_close_while_looking_for_copies_stop_the_change(self):
        self.sitting["order"] = [{"id": "sec-a", "check": "app", "hours": "21:00-07:00"}]
        self.answers = [""]
        with mock.patch.object(sitting, "_open_now", side_effect=lambda h: not self.scan_calls):
            out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn("left for later", out)
        self.assertEqual((EVENTS, jobs._active(), self.value("KEY_A")), ([], {}, "old-a-0000000000"))

    def test_a_retire_step_skipped_elsewhere_is_not_a_deleted_key(self):
        def skipped():
            jobs.skip(f"{self.job()['id']}/sec-h")
            return ""
        self.answers = ["", NEW_H, skipped]
        out, end = self.rotor("sitting")
        self.assertIn("isn't finished: its retire step was skipped", end)
        self.assertNotIn("sec-h is done", out)
        self.assertEqual(jobs.get_secret(sitting.HELD, "sec-h"), {"old": {"value": OLD_H}})
        self.answers = [self.delete_old, ""]
        self.assertIn("sec-h is done", self.rotor("sitting")[0])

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
        sitting._begin("sec-a", "j-x", {"id": "x", "password": "y"})
        with mock.patch.dict(providers.CHECKS, {"ses_smtp": lambda v, c: False}):
            self.assertTrue(sitting._seen_dead("j-x", "sec-a", {"message": "old key switched off"}))
        with mock.patch.dict(providers.CHECKS, {"ses_smtp": lambda v, c: None}):
            self.assertFalse(sitting._seen_dead("j-x", "sec-a", {"message": "old key switched off"}))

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


class LeakedValueIsBack(SittingBase):
    """The person puts the old value back to get the app going: nobody may be told to delete it, or that the key is done."""

    def put_back(self, key="KEY_H", value=OLD_H):
        put(self.env, "".join(f"{key}={value}\n" if x.startswith(key + "=") else x for x in get(self.env).splitlines(True)))

    def deployed_then_put_back(self, sid, **fields):
        self.edit(sid, **fields)
        self.sitting["order"] = [{"id": sid, "check": "app"}]
        self.down = [2, 3, 4]
        self.answers = ["", NEW_H] if sid == "sec-h" else [""]
        self.assertIn("failed after the change", self.rotor("sitting")[1])
        self.put_back(*(("KEY_H", OLD_H) if sid == "sec-h" else ("KEY_A", "old-a-0000000000")))
        out, end = self.rotor("sitting")  # nothing typed: it stops at the first question
        self.assertEqual((end, len(self.prompts)), ("rotor: stopped", 1))
        self.assertIn("the leaked value is back in use, so don't delete it", out)
        self.assertNotIn("now delete the old key", out)
        self.assertNotIn(f"{sid} is done", out)

    def finish(self, sid, answers):
        self.answers = answers
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn(f"{sid} is done", out)
        self.assertEqual([len(jobs.all_jobs()), jobs._active()], [2, {}], "a second job replaced it")

    def test_while_its_old_key_waits_to_be_deleted(self):
        self.deployed_then_put_back("sec-h")
        self.finish("sec-h", ["", NEW_H, self.delete_old])
        self.assertEqual(self.value("KEY_H"), NEW_H)

    def test_after_a_job_without_retire_steps(self):
        self.deployed_then_put_back("sec-h", retire=None)
        self.finish("sec-h", ["", NEW_H, self.delete_old, ""])

    def test_after_an_app_secret_was_replaced(self):
        self.deployed_then_put_back("sec-a", provider="random", check=None)
        self.finish("sec-a", [""])
        self.assertNotEqual(self.value("KEY_A"), "old-a-0000000000")

    def test_in_a_copy_that_is_not_the_source(self):
        copy = os.path.join(self.dir, "copy.env")
        put(copy, f"APP_KEY={OLD_H}\n")
        for listed in (False, True):  # found by the scan, or only named under also:
            with self.subTest(also=listed):
                if listed:
                    self.edit("sec-h", also=[f"local:{copy}:APP_KEY"])
                found = [] if listed else [(places.Place("local", copy, "APP_KEY"), sitting.agent.fingerprint(OLD_H))]
                self.answers = [] if jobs.all_jobs() else ["", NEW_H]
                with mock.patch.object(sitting.jobs, "_scan", side_effect=lambda: self.fake_scan() + (found if self.value("KEY_H") == NEW_H else [])):
                    out, end = self.rotor("sitting")
                self.assertIn(f"the leaked value is still in use, so don't delete it: local:{copy}:APP_KEY", end)
                self.assertNotIn("Delete the old key", out)

    def test_a_key_come_back_to_is_asked_about_restarts(self):
        self.restarted = None
        self.down = [2, 3, 4]
        self.answers = ["", NEW_H, "y"]
        self.assertIn("failed after the change", self.rotor("sitting")[1])
        self.put_back()  # the app works again; later the new value goes back in, but the app isn't restarted
        self.put_back(value=NEW_H)
        self.answers = ["y", "n"]
        out, end = self.rotor("sitting")
        self.assertIn("Redeploy or restart every app that uses this key first", end)
        self.assertNotIn("Delete the old key", out)
        self.answers = ["y", "y", self.delete_old]
        self.assertIn("sec-h is done", self.rotor("sitting")[0])

    def test_a_named_copy_that_cannot_be_read_is_not_a_clean_one(self):
        copy = os.path.join(self.dir, "copy.env")
        put(copy, f"APP_KEY={OLD_H}\n")
        self.edit("sec-h", also=[f"local:{copy}:APP_KEY"])
        self.down = [2, 3, 4]
        self.answers = ["", NEW_H]
        self.rotor("sitting")
        put(copy, f"APP_KEY={OLD_H}\n")
        os.chmod(copy, 0)
        out, end = self.rotor("sitting")
        self.assertIn(f"couldn't look at every copy (nothing could be read at local:{copy}:APP_KEY), so don't delete", end)
        self.assertNotIn("Delete the old key", out)

    def test_while_the_person_is_asked_whether_the_app_works(self):
        def fix_it():
            self.put_back()
            return "y"
        self.sitting["order"] = ["sec-h"]
        self.answers = ["y", "", NEW_H, fix_it]
        out, end = self.rotor("sitting")
        self.assertIn("the leaked value is still in use, so don't delete it", end)
        self.assertNotIn("Delete the old key", out)

    def test_a_scan_that_fails_is_not_a_clean_one(self):
        self.down = [2, 3, 4]
        self.answers = ["", NEW_H]
        self.rotor("sitting")
        with mock.patch.object(jobs, "_scan", side_effect=providers.RotorError("couldn't read host-x")):
            out, end = self.rotor("sitting")
        self.assertIn("couldn't look at every copy (couldn't read host-x), so don't delete the old key yet", end)
        self.assertNotIn("Delete the old key", out)

    def test_a_job_deployed_outside_the_sitting_is_finished_from_its_own_old_value(self):
        with contextlib.redirect_stdout(io.StringIO()):
            jobs.queue(["sec-h"])
        jobs.submit(f"{self.job()['id']}/sec-h", NEW_H)
        self.assertEqual(self.job()["items"]["sec-h"]["stage"], "retire")
        self.sitting["order"] = [{"id": "sec-h", "check": "app"}]
        self.answers = [self.delete_old]
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn("sec-h is done", out)
        self.assertEqual(len(jobs.all_jobs()), 1)

    def test_a_previous_variable_may_hold_it_and_is_mentioned(self):
        self.edit("sec-a", provider="random", check=None, previous={"var": "KEY_A_PREVIOUS", "hours": 6})
        self.sitting["order"] = [{"id": "sec-a", "check": "app"}]
        self.answers = [""]
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertEqual(self.value("KEY_A_PREVIOUS"), "old-a-0000000000")
        self.assertIn("still accepts the leaked value as KEY_A_PREVIOUS, for 6h", out)
        self.assertIn("sec-a is done", out)


class Restarts(SittingBase):
    """The real places.apply: nothing restarts what reads a plain file, so its app keeps the key it started with."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(places, "apply", self.real_apply)
        p.start()
        self.addCleanup(p.stop)
        self.restarted = None

    def test_a_copy_nothing_was_restarted_for_is_asked_about_before_the_old_key_goes(self):
        self.answers = ["", NEW_H, ""]
        out, end = self.rotor("sitting")
        self.assertIn(f"didn't restart anything that reads it: local:{self.env}:KEY_H", out)
        self.assertIn("don't delete it yet. Redeploy or restart everything that keeps running", end)
        self.assertNotIn("Delete the old key", out + end)
        self.assertEqual(len(self.pages), 1, "the check would pass on the old key, so it isn't run yet")
        self.answers = ["y", "y", self.delete_old]
        self.assertIn("sec-h is done", self.rotor("sitting")[0])

    def test_a_confirmed_restart_answers_the_question_for_one_sitting(self):
        self.answers = ["", NEW_H, "y", self.delete_old, "", "y"]
        out, end = self.rotor("sitting")
        self.assertIsNone(end, out)
        self.assertIn("2 done in this sitting", out)

    def test_an_app_secret_is_not_dead_while_an_app_may_still_run_on_it(self):
        self.edit("sec-a", provider="random", check=None)
        self.sitting["order"] = [{"id": "sec-a", "check": "app"}]
        self.answers = ["", "n"]
        out, end = self.rotor("sitting")
        self.assertIn("sec-a isn't finished", end)
        self.assertNotIn("don't delete", end)
        self.assertNotIn("sec-a is done", out)

    def test_only_places_with_a_known_restart_are_left_out(self):
        env = f"local:{self.env}:KEY_H"
        spots = ["railway:shop/web/production:KEY_H", "web1:/srv/app/.env:KEY_H", "web1:/etc/job.env:KEY_H", env,
                 "github:me/app:KEY_H", "mcp:tool:KEY_H", "keychain:tool key", "railway:shop/old/production:KEY_H"]

        def users(host, ops):
            self.assertEqual((host, ops[0][1]["fp"]), ("web1", sitting.agent.fingerprint(OLD_H)))
            path = ops[0][1]["path"]
            return [["/srv/app", ["web"], []] if path.startswith("/srv") else [None, [], []]]
        with mock.patch.object(config, "hosts", return_value={"web1": {}}), mock.patch.object(config, "runs_compose", return_value=True), \
                mock.patch.object(config, "compose_root", return_value="/srv"), mock.patch.object(places, "run_agent", users), \
                mock.patch.object(config, "railway_dormant", return_value={"shop/old/production"}), \
                mock.patch.object(sitting, "_current", return_value={"value": OLD_H}):
            self.assertEqual(sitting._unrestarted("j-x", "sec-h", {"event": {"places": spots}}), spots[2:])
            self.assertEqual(sitting._unrestarted("j-x", "sec-h", {}), ["any copy of it"], "nothing recorded isn't nothing to restart")
            with mock.patch.object(places, "run_agent", side_effect=OSError):
                self.assertEqual(sitting._unrestarted("j-x", "sec-h", {"event": {"places": spots[:2]}}), spots[1:2])


class SourceChangedAtThePaste(SittingBase):
    """The job then replaced some other value, and seeing that one die says nothing about the leaked one."""
    OTHER = "new-other-222222222"

    def paste(self):
        put(self.env, get(self.env).replace(OLD_H, self.OTHER))
        return NEW_H

    def delete_other(self):
        self.live.discard(self.OTHER)
        return ""

    def test_the_leaked_value_is_still_asked_about(self):
        self.live.add(self.OTHER)
        self.sitting["order"] = [{"id": "sec-h", "check": "app"}]
        self.answers = ["", self.paste, self.delete_other]
        out, end = self.rotor("sitting")
        self.assertIn("the provider still accepts the leaked key", out)
        self.assertNotIn("sec-h is done", out)
        self.answers = [self.delete_old]
        self.assertIn("sec-h is done", self.rotor("sitting")[0])

    def test_without_a_check_the_person_is_asked(self):
        self.edit("sec-h", check=None)
        self.sitting["order"] = [{"id": "sec-h", "check": "app"}]
        self.answers = ["", self.paste, "", ""]
        out, end = self.rotor("sitting")
        self.assertIn("the leaked key may still work", end)
        self.assertNotIn("sec-h is done", out)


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
        self.assertNotIn("check", drafts["shop-stripe-key"], "a guess isn't active: rotor check would send the value there")
        self.assertIn("# check: stripe", out)
        self.assertIn("also on shop/worker/staging", out)
        self.assertEqual((len(drafts), self.scan_calls), (2, []))

    def test_a_pair_is_only_an_aws_one_if_it_says_so(self):
        put(self.audit, AUDIT.replace("MAILER_AWS_", "STORE_"))
        drafts = yaml.safe_load(self.rotor("propose")[0])
        self.assertEqual([drafts[k]["provider"] for k in ("shop-store-access-key-id", "shop-store-secret-access-key")], ["handoff"] * 2)
        put(self.audit, AUDIT.replace("MAILER_AWS_", "MAILER_SES_"))
        self.assertEqual(yaml.safe_load(self.rotor("propose")[0])["shop-mailer-ses"]["provider"], "aws_access_key")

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
