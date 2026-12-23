import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("refresh", Path(__file__).with_name("refresh-dependencies.py"))
refresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(refresh)


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.old = {"schema": 1, "tag": "rules-20261120-"+"f"*16,
                    "manifest_sha256": "b"*64, "recipe_commit": "a"*40}

    def release(self, **overrides):
        return {"draft": False, "prerelease": False, "tag_name": "rules-20261222-"+"d"*16,
                "target_commitish": "c"*40, **overrides}

    def test_valid_release(self):
        self.assertEqual(refresh.select_release(self.release(), self.old, "a"*40), self.release()["tag_name"])

    def test_reject_bad_release(self):
        for fields in ({"draft": True}, {"prerelease": True}, {"tag_name": "../unsafe"},
                       {"target_commitish": "main"}, {"tag_name": self.old["tag"].replace("20261120", "20261119")}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                refresh.select_release(self.release(**fields), self.old, "a"*40)

    def test_reject_wrong_recipe_identity(self):
        with self.assertRaises(ValueError):
            refresh.select_release(self.release(), self.old, "d"*40)

    def test_core_semver(self):
        ordered = ["1.14.2", "v1.15.0-alpha.13", "1.15.0-alpha.18", "v1.15.0-beta.1",
                   "1.15.0-rc.2", "1.15.0", "1.16.0-alpha.1"]
        self.assertEqual(sorted(ordered, key=refresh.version_key), ordered)
        with self.assertRaises(ValueError):
            refresh.version_key("main")

    def test_assets_digest_inventory_and_tag(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            data = b"a compressed rule archive fixture"
            digest = hashlib.sha256(data).hexdigest()
            (p/"magicnet-rules.tar.gz").write_bytes(data)
            (p/"SHA256SUMS").write_text(digest+"  magicnet-rules.tar.gz\n")
            assets = [{"name": name, "digest": "sha256:"+refresh.digest(p/name),
                       "size": (p/name).stat().st_size} for name in ("magicnet-rules.tar.gz", "SHA256SUMS")]
            release = self.release(tag_name="rules-20261222-"+digest[:16], assets=assets)
            self.assertEqual(refresh.verify_assets(release, p), digest)
            (p/"magicnet-rules.tar.gz").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                refresh.verify_assets(release, p)


if __name__ == "__main__":
    unittest.main()

