"""Batch rotation: one scan, one deploy per service, retire only after verify, and one secret's failure never stops the rest."""
import os, sys, tempfile, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: F401  (must come before rotor)
from _isolate import put
from rotor import agent, cli, engine, places, providers

EVENTS = []


class Fake(providers.Provider):
    """An automatic provider that records what the engine asks of it, in order."""

    def create(self, old):
        if self.cfg.get("mode") == "interrupt":
            raise KeyboardInterrupt
        EVENTS.append(("create", self.sid))
        return {"value": f"new-{self.sid}-123456789"}

    def retire(self, old, new):
        EVENTS.append(("retire", self.sid))
        return "old value retired"

    def discard(self, new):
        EVENTS.append(("discard", self.sid))
        return "dropped"

    def finish(self):
        EVENTS.append(("finish", self.sid))


class BatchBase(unittest.TestCase):
    SECRETS = ("sec-a", "sec-b")

    def setUp(self):
        EVENTS.clear()
        self.dir = tempfile.mkdtemp()
        self.env = os.path.join(self.dir, ".env")
        put(self.env, "KEY_A=old-a-0000000000\nKEY_B=old-b-0000000000\nKEY_C=old-c-0000000000\n")
        self.reg = os.path.join(self.dir, "registry.yaml")
        entries = "".join(f"  sec-{n}:\n    provider: fake\n    source: local:{self.env}:KEY_{n.upper()}\n" for n in "abc")
        put(self.reg, "secrets:\n" + entries)
        self.scan_calls = []
        self.railway = {}  # (label, var) -> value, standing in for Railway
        self.patches = [
            mock.patch.object(engine, "REGISTRY", self.reg), mock.patch.object(engine, "LOG", os.path.join(self.dir, "log.jsonl")),
            mock.patch.object(engine, "github_secret_names", return_value={}),
            mock.patch.dict(providers.PROVIDERS, {"fake": Fake}),
            mock.patch.object(agent, "BACKUP_DIR", os.path.join(self.dir, "store")),
            mock.patch.object(places, "scan", self.fake_scan)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def fake_scan(self, kinds=None):
        self.scan_calls.append(kinds)
        return [(places.Place("local", p, k), fp) for p, k, fp in agent.op_scan([self.env])]

    def rotate(self, ids, **opts):
        return engine.rotate_many(ids, True, {"open": False, **opts}, log=lambda *_: None)

    def value(self, key):
        return agent.op_read(self.env, key)


class RotateMany(BatchBase):
    def test_two_secrets_sharing_a_place_deploy_through_one_apply(self):
        # Arrange
        with mock.patch.object(places, "apply", return_value={}) as apply:
            # Act
            results = self.rotate(["sec-a", "sec-b"])
        # Assert
        self.assertEqual(results, {"sec-a": "rotated", "sec-b": "rotated"})
        self.assertEqual(apply.call_count, 1)
        touched = {str(p) for p in apply.call_args[0][0]}
        self.assertEqual(touched, {f"local:{self.env}:KEY_A".replace(os.path.expanduser("~"), "~"),
                                   f"local:{self.env}:KEY_B".replace(os.path.expanduser("~"), "~")})
        self.assertEqual(len(self.scan_calls), 1, "one scan for the whole batch")
        self.assertEqual(self.value("KEY_A"), "new-sec-a-123456789")
        self.assertEqual(self.value("KEY_B"), "new-sec-b-123456789")

    def test_a_shared_railway_service_is_redeployed_once(self):
        # Arrange: both secrets also live on the same Railway service
        label = "proj/svc/production"
        def scan(kinds=None):
            local = [(places.Place("local", p, k), fp) for p, k, fp in agent.op_scan([self.env])]
            rail = [(places.Place("railway", label, k), agent.fingerprint(v)) for k, v in
                    (("KEY_A", "old-a-0000000000"), ("KEY_B", "old-b-0000000000"))]
            return local + rail
        for k, v in (("KEY_A", "old-a-0000000000"), ("KEY_B", "old-b-0000000000")):
            self.railway[(label, k)] = v
        rw = places.railway
        with mock.patch.object(places, "scan", scan), \
             mock.patch.object(rw, "references", return_value=set()), \
             mock.patch.object(rw, "upsert", lambda l, name, value, deploy=False: self.railway.update({(l, name): value})), \
             mock.patch.object(rw, "variables", lambda l: {k: v for (lab, k), v in self.railway.items() if lab == l}), \
             mock.patch.object(rw, "deploy_ids", return_value={}), mock.patch.object(rw, "redeploy") as redeploy, \
             mock.patch.object(rw, "wait", return_value={label: "SUCCESS"}) as wait:
            # Act
            results = self.rotate(["sec-a", "sec-b"])
        # Assert
        self.assertEqual(results, {"sec-a": "rotated", "sec-b": "rotated"})
        self.assertEqual(redeploy.call_count, 1)
        self.assertEqual(wait.call_count, 1)
        self.assertEqual(self.railway[(label, "KEY_A")], "new-sec-a-123456789")

    def test_an_expiring_provider_is_created_last_and_a_dropped_one_is_not_called_untouched(self):
        # Arrange: the first secret's provider starts a grace clock on create() and can't undo it
        class Graced(Fake):
            grace = 2
            def discard(self, new):
                return None
        put(self.reg, f"secrets:\n  sec-a:\n    provider: graced\n    source: local:{self.env}:KEY_A\n"
                      f"  sec-b:\n    provider: fake\n    source: local:{self.env}:KEY_B\n")
        logs = []
        with mock.patch.dict(providers.PROVIDERS, {"graced": Graced}), mock.patch.object(places, "apply", return_value={}), \
             mock.patch.object(places, "verify", return_value={"x": False}), mock.patch.object(places, "write", side_effect=ValueError("no")):
            # Act
            engine.rotate_many(["sec-a", "sec-b"], True, {"open": False}, log=logs.append)
        # Assert
        creates = [sid for kind, sid in EVENTS if kind == "create"]
        self.assertEqual(creates, ["sec-b", "sec-a"])
        text = "\n".join(logs)
        self.assertIn("created last", text)
        self.assertNotIn("the old one is untouched", text)
        self.assertIn("NOT untouched", text)

    def test_a_handoff_that_times_out_is_skipped_and_the_other_still_rotates(self):
        # Arrange
        put(self.reg, f"""secrets:
  sec-h:
    provider: handoff
    source: local:{self.env}:KEY_C
    url: https://example.invalid/keys
    prefix: new-
  sec-a:
    provider: fake
    source: local:{self.env}:KEY_A
""")
        with mock.patch.object(providers, "pbpaste", return_value=""):
            # Act: a zero timeout means the clipboard is never given a chance
            results = self.rotate(["sec-h", "sec-a"], timeout=0)
        # Assert
        self.assertTrue(results["sec-h"].startswith("skipped: timed out"))
        self.assertEqual(results["sec-a"], "rotated")
        self.assertEqual(self.value("KEY_C"), "old-c-0000000000")
        self.assertEqual(self.value("KEY_A"), "new-sec-a-123456789")

    def test_retire_runs_only_after_every_secret_is_verified(self):
        # Arrange
        real_verify = places.verify
        def verify(*a, **kw):
            EVENTS.append(("verify", None))
            return real_verify(*a, **kw)
        with mock.patch.object(places, "verify", verify), mock.patch.object(places, "apply", side_effect=lambda *a, **kw: EVENTS.append(("apply", None)) or {}):
            # Act
            self.rotate(["sec-a", "sec-b"])
        # Assert
        names = [e[0] for e in EVENTS if e[0] in ("create", "apply", "verify", "retire")]
        self.assertEqual(names, ["create", "create", "apply", "verify", "verify", "retire", "retire"])

    def test_a_confirm_gated_entry_is_skipped_without_confirmed(self):
        # Arrange
        put(self.reg, f"""secrets:
  sec-a:
    provider: fake
    source: local:{self.env}:KEY_A
    confirm: Tell the partner first.
  sec-b:
    provider: fake
    source: local:{self.env}:KEY_B
""")
        # Act
        results = self.rotate(["sec-a", "sec-b"])
        # Assert
        self.assertIn("Tell the partner first", results["sec-a"])
        self.assertTrue(results["sec-a"].startswith("skipped"))
        self.assertEqual(results["sec-b"], "rotated")
        self.assertEqual(self.value("KEY_A"), "old-a-0000000000")
        self.assertNotIn(("create", "sec-a"), EVENTS)
        # and with --confirmed it goes ahead
        self.assertEqual(self.rotate(["sec-a"], confirmed=True), {"sec-a": "rotated"})

    def test_dry_run_prints_every_plan_and_changes_nothing(self):
        lines = []
        results = engine.rotate_many(["sec-a", "sec-b"], False, {}, log=lines.append)
        self.assertEqual(results, {"sec-a": None, "sec-b": None})
        self.assertTrue(any(l.startswith("sec-a:") for l in lines) and any(l.startswith("sec-b:") for l in lines))
        self.assertEqual(self.value("KEY_A"), "old-a-0000000000")
        self.assertEqual(EVENTS, [])

    def test_ctrl_c_skips_one_secret_and_a_second_stops_collecting(self):
        # Arrange: the first two creates are interrupted, the third never starts
        put(self.reg, "secrets:\n" + "".join(
            f"  sec-{n}:\n    provider: fake\n    source: local:{self.env}:KEY_{n.upper()}\n    config: {{mode: interrupt}}\n" for n in "ab")
            + f"  sec-c:\n    provider: fake\n    source: local:{self.env}:KEY_C\n")
        # Act
        results = self.rotate(["sec-a", "sec-b", "sec-c"])
        # Assert
        self.assertEqual(results["sec-a"], "skipped: interrupted")
        self.assertEqual(results["sec-b"], "skipped: interrupted")
        self.assertEqual(results["sec-c"], "skipped: stopped")

    def test_rotate_is_a_wrapper_that_raises_where_a_batch_skips(self):
        put(self.reg, f"secrets:\n  sec-a:\n    provider: fake\n    source: local:{self.env}:KEY_A\n    confirm: Ask first.\n")
        with self.assertRaises(providers.RotorError):
            engine.rotate("sec-a", go=True, log=lambda *_: None)
        self.assertEqual(engine.rotate("sec-a", go=False, log=lambda *_: None), None)

    def test_unknown_id_is_refused_before_anything_runs(self):
        with self.assertRaises(providers.RotorError):
            self.rotate(["sec-a", "nope"])
        self.assertEqual(self.scan_calls, [])


class Cli(unittest.TestCase):
    def test_leaked_selects_leaked_entries_in_registry_order(self):
        # Arrange
        reg = {"one": {"leaked": True}, "two": {}, "three": {"leaked": True}}
        seen = {}
        def fake(ids, go, opts):
            seen.update(ids=ids, go=go, opts=opts)
            return {i: "rotated" for i in ids}
        with mock.patch.object(cli.engine, "registry", return_value=reg), mock.patch.object(cli.engine, "rotate_many", fake), \
             mock.patch.object(cli.engine, "LOG", os.path.join(tempfile.mkdtemp(), "log.jsonl")):
            # Act
            cli.main(["rotate", "--leaked", "--confirmed"])
        # Assert
        self.assertEqual(seen["ids"], ["one", "three"])
        self.assertFalse(seen["go"])
        self.assertTrue(seen["opts"]["confirmed"])

    def test_ids_and_leaked_are_exclusive(self):
        with mock.patch.object(cli.engine, "registry", return_value={}), self.assertRaises(SystemExit):
            cli.main(["rotate", "a", "--leaked"])


if __name__ == "__main__":
    unittest.main()
