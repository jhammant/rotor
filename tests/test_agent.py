"""File edits must change only the targeted value, keep quoting, owner and mode, and leave a backup in the private store."""
import hashlib, json, os, stat, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: F401  (must come before rotor)
from _isolate import get, put
from unittest import mock
from rotor import agent

agent.KEY = b"test-fingerprint-key"  # normally set by rotor.places on import; these tests use the agent alone


def backups_of(path):
    """Contents of every backup the private store holds for `path`."""
    d = os.path.join(agent.BACKUP_DIR, hashlib.sha256(os.path.realpath(path).encode()).hexdigest()[:16])
    return [get(os.path.join(d, f)) for f in sorted(os.listdir(d))] if os.path.isdir(d) else []


class AgentFiles(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        patch = mock.patch.object(agent, "BACKUP_DIR", os.path.join(self.dir, "store"))
        patch.start()
        self.addCleanup(patch.stop)

    def make(self, name, text, mode=0o640):
        p = os.path.join(self.dir, name)
        put(p, text)
        os.chmod(p, mode)
        return p

    def test_env_replace_keeps_quotes_and_other_lines(self):
        # Arrange
        p = self.make(".env", '# comment\nexport A="old"\nB=keep\nA2=old\n')
        # Act
        n = agent.op_write(p, "A", "new", only_if=agent.fingerprint("old"))
        # Assert
        self.assertEqual(n, 1)
        self.assertEqual(get(p), '# comment\nexport A="new"\nB=keep\nA2=old\n')
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o640)
        self.assertEqual(backups_of(p), ['# comment\nexport A="old"\nB=keep\nA2=old\n'])
        self.assertFalse([f for f in os.listdir(self.dir) if "before-rotor" in f], "no backup beside the original")

    def test_only_if_protects_a_different_value(self):
        p = self.make(".env", "A=someone-elses\n")
        self.assertEqual(agent.op_write(p, "A", "new", only_if=agent.fingerprint("old")), 0)
        self.assertEqual(get(p), "A=someone-elses\n")
        self.assertEqual(backups_of(p), [])

    def test_json_dotted_key(self):
        p = self.make("cfg.json", json.dumps({"api": {"token": "old"}, "x": 1}))
        self.assertEqual(agent.op_write(p, "api.token", "new", only_if=agent.fingerprint("old")), 1)
        self.assertEqual(json.loads(get(p)), {"api": {"token": "new"}, "x": 1})

    def test_add_missing(self):
        p = self.make(".env", "A=1\n")
        agent.op_write(p, "B_UNTIL", "2026", add_missing=True)
        self.assertEqual(get(p), "A=1\nB_UNTIL=2026\n")

    def test_scan_returns_hashes_and_skips_backups(self):
        self.make(".env", "TOKEN=secret-value\n")
        self.make(".env.before-rotor-x", "TOKEN=old\n")
        rows = agent.op_scan([os.path.join(self.dir, ".env*")])
        self.assertEqual(rows, [[os.path.join(self.dir, ".env"), "TOKEN", agent.fingerprint("secret-value")]])
        self.assertNotIn("secret-value", json.dumps(rows))


if __name__ == "__main__":
    unittest.main()
