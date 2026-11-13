"""A full rotation through the engine, against a throwaway local file: handoff (simulated clipboard) and random."""
import os, sys, tempfile, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: F401  (must come before rotor)
from _isolate import get, put
from rotor import agent, engine, places, providers


class RotateFlow(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.env = os.path.join(self.dir, ".env")
        self.copy = os.path.join(self.dir, "other.env")
        put(self.env, "API_KEY=old-key-0000000000\nOTHER=x\n")
        put(self.copy, "UPSTREAM_KEY=old-key-0000000000\n")
        reg = os.path.join(self.dir, "registry.yaml")
        put(reg, f"""secrets:
  test-handoff:
    provider: handoff
    source: local:{self.env}:API_KEY
    url: https://example.invalid/keys
    prefix: new-
  test-random:
    provider: random
    source: local:{self.env}:API_KEY
""")
        self.patches = [mock.patch.object(engine, "REGISTRY", reg), mock.patch.object(engine, "LOG", os.path.join(self.dir, "log.jsonl")),
                        mock.patch.object(engine, "github_secret_names", return_value={}),
                        # the scan finds both files by value, as it would on a real machine
                        mock.patch.object(places, "scan", lambda kinds=None: [(places.Place("local", p, k), fp)
                                                                              for p, k, fp in agent.op_scan([self.env, self.copy])])]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_handoff_takes_the_new_clipboard_value_and_writes_every_copy(self):
        # Arrange: the clipboard holds something unrelated, then a wrong-prefix value, then the new key
        clip = iter(["unrelated text", "wrong-prefix-value-123", "new-key-1111111111"] + ["new-key-1111111111"] * 5)
        with mock.patch.object(providers, "pbpaste", lambda: next(clip)), mock.patch.object(providers, "pbclear"), \
             mock.patch.object(providers.time, "sleep"), mock.patch.object(providers.subprocess, "run"):
            # Act
            result = engine.rotate("test-handoff", go=True, opts={"open": False}, log=lambda *_: None)
        # Assert
        self.assertEqual(result, "rotated")
        self.assertIn("API_KEY=new-key-1111111111", get(self.env))
        self.assertIn("UPSTREAM_KEY=new-key-1111111111", get(self.copy))
        self.assertIn("OTHER=x", get(self.env))

    def test_random_rotation_logs_fingerprints_only(self):
        engine.rotate("test-random", go=True, log=lambda *_: None)
        new = agent.op_read(self.env, "API_KEY")
        self.assertNotEqual(new, "old-key-0000000000")
        self.assertEqual(agent.op_read(self.copy, "UPSTREAM_KEY"), new)
        with open(engine.LOG) as f:
            log = f.read()
        self.assertNotIn(new, log)
        self.assertIn(agent.fingerprint(new)[:8], log)

    def test_dry_run_changes_nothing(self):
        engine.rotate("test-random", go=False, log=lambda *_: None)
        self.assertIn("API_KEY=old-key-0000000000", get(self.env))


if __name__ == "__main__":
    unittest.main()
