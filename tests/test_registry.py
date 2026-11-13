"""Every registry entry must parse, name a known provider and check, and use well-formed places."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: F401  (must come before rotor)
from rotor import engine, providers, checks
from rotor.places import Place


class Registry(unittest.TestCase):
    def test_entries_are_well_formed(self):
        for sid, spec in engine.registry().items():
            with self.subTest(sid=sid):
                self.assertIn(spec["provider"], providers.PROVIDERS)
                if spec.get("check"):
                    self.assertIn(spec["check"], checks.CHECKS)
                for p in engine.sources(spec).values():
                    self.assertTrue(p.readable, f"{p} can't be read back")
                for ps in engine.extra_places(spec).values():
                    [Place.parse(str(p)) for p in ps]
                if spec["provider"] == "handoff":
                    self.assertIn("url", spec)

    def test_place_round_trip(self):
        for text in ("railway:a/b/c:VAR", "web1:/mnt/x/.env:K", "github:o/r:N", "keychain:some name", "mcp:srv:V"):
            self.assertEqual(str(Place.parse(text)), text)


if __name__ == "__main__":
    unittest.main()
