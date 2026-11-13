"""The protections that keep secrets from leaking or being swapped for someone else's."""
import os, stat, sys, tempfile, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: F401  (must come before rotor)
from _isolate import get
from rotor import agent, engine, providers


class FileSafety(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.env = os.path.join(self.dir, ".env")
        with open(self.env, "w") as f:
            f.write('A=old\nB="old"\n')
        patch = mock.patch.object(agent, "BACKUP_DIR", os.path.join(self.dir, "store"))
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_newline_cannot_inject_a_second_variable(self):
        with self.assertRaises(ValueError):
            agent.op_write(self.env, "A", "new\nEVIL=1", only_if=agent.fingerprint("old"))
        self.assertNotIn("EVIL", get(self.env))

    def test_a_quote_cannot_end_a_quoted_value_early(self):
        with self.assertRaises(ValueError):
            agent.op_write(self.env, "B", 'x" EVIL="1', only_if=agent.fingerprint("old"))

    def test_backups_are_private_and_never_follow_a_planted_symlink(self):
        # Arrange: a symlink planted where a backup might go must not be written through
        target = os.path.join(self.dir, "target")
        agent.op_write(self.env, "A", "new1", only_if=agent.fingerprint("old"))
        store = os.path.join(agent.BACKUP_DIR, os.listdir(agent.BACKUP_DIR)[0])
        backups = os.listdir(store)
        # Assert
        self.assertEqual(len(backups), 1)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(store, backups[0])).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(store).st_mode), 0o700)
        os.symlink(target, os.path.join(self.dir, "planted"))
        with self.assertRaises(OSError):
            agent.write_private(os.path.join(self.dir, "planted"), "secret")
        self.assertFalse(os.path.exists(target))

    def test_fingerprints_are_keyed(self):
        a = agent.fingerprint("password1")
        with mock.patch.object(agent, "KEY", b"another-key"):
            self.assertNotEqual(agent.fingerprint("password1"), a)


class SameAccount(unittest.TestCase):
    def test_handoff_ignores_a_valid_key_from_another_account(self):
        # Arrange: the clipboard first offers a working key from someone else's account, then ours
        spec = {"provider": "handoff", "check": "stripe", "url": "https://example.invalid"}
        prov = providers.Handoff("t", spec, {"open": False})
        clip = iter(["start", "sk_live_theirs_000000", "sk_live_ours_1111111"] + ["sk_live_ours_1111111"] * 3)
        ids = {"sk_live_old_00000000": "acct_ours", "sk_live_theirs_000000": "acct_theirs", "sk_live_ours_1111111": "acct_ours"}
        with mock.patch.object(providers, "pbpaste", lambda: next(clip)), mock.patch.object(providers, "pbclear"), \
             mock.patch.object(providers.time, "sleep"), mock.patch.dict(providers.CHECKS, {"stripe": lambda v, c: True}), \
             mock.patch.dict(providers.IDENTITY, {"stripe": lambda v, c: ids.get(v["value"])}):
            # Act
            new = prov.create({"value": "sk_live_old_00000000"})
        # Assert
        self.assertEqual(new, {"value": "sk_live_ours_1111111"})


if __name__ == "__main__":
    unittest.main()


class GithubCache(unittest.TestCase):
    def test_an_unversioned_cache_from_older_code_is_not_trusted(self):
        # Arrange: a listing in the old format, which may have been written by fail-open code
        import json, tempfile
        cache = os.path.join(tempfile.mkdtemp(), "github-secrets.json")
        with open(cache, "w") as f:
            json.dump({"me/old": ["STALE"]}, f)
        calls = []
        def fake_gh(args):
            calls.append(args[:2])
            return '[{"nameWithOwner": "me/app"}]' if args[0] == "repo" else '[{"name": "API_KEY"}]'
        # Act
        with mock.patch.object(engine, "GH_CACHE", cache), mock.patch.object(engine, "_gh", fake_gh):
            got = engine.github_secret_names()
        # Assert
        self.assertEqual(got, {"me/app": ["API_KEY"]})
        self.assertIn(["repo", "list"], calls)


class SlowKeys(unittest.TestCase):
    def test_a_new_key_that_works_after_a_minute_is_accepted(self):
        # Arrange: the provider refuses the new key twice, then accepts it (Google OAuth secrets do this)
        spec = {"provider": "handoff", "check": "google_oauth_client", "url": "https://example.invalid", "settle_seconds": 180}
        prov = providers.Handoff("t", spec, {"open": False, "accept_unverified": True, "from_clipboard": True})
        answers = iter([False, False, True])
        clock = [1000.0]
        def sleep(s): clock[0] += s
        with mock.patch.object(providers, "pbpaste", lambda: "GOCSPX-newsecret123456"), mock.patch.object(providers, "pbclear"), \
             mock.patch.object(providers.time, "sleep", sleep), mock.patch.object(providers.time, "time", lambda: clock[0]), \
             mock.patch.dict(providers.CHECKS, {"google_oauth_client": lambda v, c: next(answers)}):
            # Act
            got = prov.create({"value": "GOCSPX-oldsecret000000"})
        # Assert
        self.assertEqual(got, {"value": "GOCSPX-newsecret123456"})


class OptionalGithub(unittest.TestCase):
    """GitHub is optional for people who don't use it, and strict for people who do."""

    def test_auto_skips_github_when_gh_is_not_logged_in(self):
        # Arrange
        with mock.patch.object(engine.config, "github_mode", return_value="auto"), \
             mock.patch.object(engine, "_gh_ready", return_value=False), \
             mock.patch.object(engine, "_gh", side_effect=AssertionError("gh must not be called")):
            # Act / Assert
            self.assertEqual(engine.github_secret_names(), {})

    def test_off_never_calls_gh(self):
        with mock.patch.object(engine.config, "github_mode", return_value=False), \
             mock.patch.object(engine, "_gh", side_effect=AssertionError("gh must not be called")):
            self.assertEqual(engine.github_secret_names(), {})

    def test_strict_mode_fails_closed_even_when_gh_is_missing(self):
        with mock.patch.object(engine.config, "github_mode", return_value=True), \
             mock.patch.object(engine, "GH_CACHE", os.path.join(tempfile.mkdtemp(), "gh.json")), \
             mock.patch.object(engine.subprocess, "run", side_effect=FileNotFoundError):
            with self.assertRaises(providers.RotorError):
                engine.github_secret_names()
