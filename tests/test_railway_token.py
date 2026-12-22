"""Railway's CLI token expires after about a day; rotor renews it through the CLI instead of failing."""
import io, json, os, sys, tempfile, time, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: F401  (must come before rotor)
from rotor import railway


class TokenRefresh(unittest.TestCase):
    def setUp(self):
        self.file = os.path.join(tempfile.mkdtemp(), "config.json")
        patch = mock.patch.object(railway, "TOKEN_FILE", self.file)
        patch.start()
        self.addCleanup(patch.stop)

    def write(self, token, expires):
        with open(self.file, "w") as f:
            json.dump({"user": {"accessToken": token, "tokenExpiresAt": expires}}, f)

    def renew(self, *a, **kw):
        self.write("fresh", time.time() + 86400)

    def test_an_expired_token_is_renewed_by_the_cli_first(self):
        self.write("stale", time.time() - 10)
        with mock.patch.object(railway.subprocess, "run", side_effect=self.renew) as run:
            self.assertEqual(railway._token(), "fresh")
        self.assertEqual(run.call_args[0][0][1:], ["whoami"])

    def test_a_valid_token_does_not_run_the_cli(self):
        self.write("good", time.time() + 3600)
        with mock.patch.object(railway.subprocess, "run") as run:
            self.assertEqual(railway._token(), "good")
        run.assert_not_called()

    def test_not_authorized_renews_once_and_retries(self):
        self.write("stale", None)
        replies = iter([{"errors": [{"message": "Not Authorized"}]}, {"data": {"ok": 1}}])
        with mock.patch.object(railway.urllib.request, "urlopen",
                               side_effect=lambda *a, **kw: io.BytesIO(json.dumps(next(replies)).encode())), \
                mock.patch.object(railway.subprocess, "run", side_effect=self.renew) as run:
            self.assertEqual(railway.gql("{ ok }"), {"ok": 1})
        self.assertEqual(run.call_count, 1)

    def test_a_background_job_without_asdf_or_node_on_path_still_finds_the_cli(self):
        home = tempfile.mkdtemp()
        bin_dir = os.path.join(home, ".asdf", "installs", "nodejs", "22.0.0", "bin")
        os.makedirs(bin_dir)
        open(os.path.join(bin_dir, "railway"), "w").close()
        with mock.patch.object(railway.shutil, "which", return_value=None), \
                mock.patch.object(railway.os.path, "expanduser", lambda p: p.replace("~", home)):
            self.assertEqual(railway._cli(), (os.path.join(bin_dir, "railway"), bin_dir))
        self.write("stale", time.time() - 10)
        with mock.patch.object(railway, "_cli", return_value=(os.path.join(bin_dir, "railway"), bin_dir)), \
                mock.patch.object(railway.subprocess, "run", side_effect=self.renew) as run:
            railway._token()
        self.assertTrue(run.call_args[1]["env"]["PATH"].startswith(bin_dir + os.pathsep), "node's folder goes on PATH")

    def test_not_authorized_twice_is_a_real_error(self):
        self.write("stale", None)
        reply = {"errors": [{"message": "Not Authorized"}]}
        with mock.patch.object(railway.urllib.request, "urlopen",
                               side_effect=lambda *a, **kw: io.BytesIO(json.dumps(reply).encode())), \
                mock.patch.object(railway.subprocess, "run"), self.assertRaises(RuntimeError):
            railway.gql("{ ok }")


if __name__ == "__main__":
    unittest.main()
