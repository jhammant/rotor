"""Imported first by every test module: points rotor's key file, backups, log, config and registry at a temp dir or
the repo's examples before rotor is imported, so no test reads or writes the real ~/.local/state/rotor or
~/.config/rotor."""
import os, sys, tempfile

SANDBOX = tempfile.mkdtemp(prefix="rotor-test-")
os.environ.setdefault("ROTOR_KEY_FILE", os.path.join(SANDBOX, "fingerprint.key"))
os.environ.setdefault("ROTOR_BACKUP_DIR", os.path.join(SANDBOX, "backups"))
os.environ.setdefault("ROTOR_LOG", os.path.join(SANDBOX, "log.jsonl"))
os.environ.setdefault("ROTOR_STATE", os.path.join(SANDBOX, "state"))
os.environ.setdefault("ROTOR_TEST_STORE", os.path.join(SANDBOX, "store"))  # job values never reach the real Keychain
# The public examples double as the test setup: hosts web1 and jobs, and the example registry.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("ROTOR_CONFIG", os.path.join(_ROOT, "config.example.yaml"))
os.environ.setdefault("ROTOR_REGISTRY", os.path.join(_ROOT, "registry.example.yaml"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def put(path, text):
    with open(path, "w") as f:
        f.write(text)


def get(path):
    with open(path) as f:
        return f.read()
