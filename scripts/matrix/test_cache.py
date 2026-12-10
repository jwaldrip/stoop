import tempfile
from pathlib import Path
import unittest

import cache
import linux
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

    def test_network_allowance_is_only_passed_to_ptrace(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            calls = []
            def run(argv, _root, _env, _log):
                calls.append(argv)
                return 0, "MATRIX_WORKLOAD_OK npm", 0.1
            for mode in ("ptrace", "overlay"):
                result, _, _ = linux.observed(root / "stoop", mode, ["npm"], root,
                                              {"MATRIX_ALLOW_NETWORK": "1"}, root / mode,
                                              root / (mode + "-log"), mode, "auto", run=run)
                self.assertEqual(result["tracer_allow_network"], mode == "ptrace")
            self.assertTrue(all("--allow-network" in argv for argv in calls[:2]))
            self.assertTrue(all("--allow-network" not in argv for argv in calls[2:]))


if __name__ == "__main__":
    unittest.main()
