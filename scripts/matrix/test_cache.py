import tempfile
from pathlib import Path
import unittest

import cache
import report


class CacheIsolationTests(unittest.TestCase):
    def test_npm_observers_start_equal_and_do_not_share_mutations(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            seed = base / "seed" / ".matrix-cache-seeds" / "npm"
            seed.mkdir(parents=True)
            (seed / "package").write_text("seed")
            root = base / "work"
            root.mkdir()
            left = cache.WorkloadCache(base / "seed", root, "npm", {})
            right = cache.WorkloadCache(base / "seed", root, "npm", {})
            try:
                self.assertNotEqual(left.env["TMPDIR"], right.env["TMPDIR"])
                self.assertNotEqual(left.env["npm_config_cache"], right.env["npm_config_cache"])
                self.assertEqual(left.env["npm_config_offline"], "true")
                self.assertEqual(right.env["npm_config_offline"], "true")
                self.assertTrue(cache.comparison(left.snapshot(), right.snapshot())["equal"])
                (Path(left.env["TMPDIR"]) / "jest-cache").write_text("warm")
                (Path(left.env["npm_config_cache"]) / "package").write_text("changed")
                self.assertFalse(cache.comparison(left.snapshot(), right.snapshot())["equal"])
                self.assertEqual((Path(right.env["npm_config_cache"]) / "package").read_text(), "seed")
                self.assertIn("different", report._cache_state(cache.comparison(left.snapshot(), right.snapshot())))
            finally:
                left.close()
                right.close()

    def test_checkout_cache_and_uncached_workload(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".npm-cache").mkdir()
            item = cache.WorkloadCache(root, root, "npm-cache-in-checkout", {})
            try:
                self.assertEqual(item.env["npm_config_cache"], str(root / ".npm-cache"))
                self.assertEqual(set(item.snapshot()), {"npm", "temporary"})
            finally:
                item.close()
            item = cache.WorkloadCache(root, root, "make", {"TMPDIR": "original"})
            self.assertEqual(item.env["TMPDIR"], "original")
            self.assertEqual(item.snapshot(), {})
            item.close()


if __name__ == "__main__":
    unittest.main()
