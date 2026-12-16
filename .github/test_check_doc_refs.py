import tempfile
import unittest
from pathlib import Path

from check_doc_refs import check


class DocumentationRefsTest(unittest.TestCase):
    def check_text(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "page.html"
            path.write_text(text, encoding="utf-8")
            return check([path], lambda tag: tag == "v0.5.1")

    def test_existing_release_passes(self):
        self.assertEqual(self.check_text("uses: jwaldrip/stoop@v0.5.1"), [])

    def test_moving_major_tag_passes_for_both_actions(self):
        self.assertEqual(self.check_text("uses: jwaldrip/stoop@v0\nuses: jwaldrip/stoop/report@v0"), [])

    def test_root_sha_pin_matches_release(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "page.html"
            sha = "a" * 40
            path.write_text(f"uses: jwaldrip/stoop@{sha} # v0.5.1", encoding="utf-8")
            self.assertEqual(check([path], lambda tag: True, lambda tag: sha), [])
            self.assertTrue(check([path], lambda tag: True, lambda tag: "b" * 40))

    def test_sha_rejected(self):
        self.assertTrue(self.check_text("uses: jwaldrip/stoop@" + "a" * 40))

    def test_encoded_subaction_placeholder_is_not_a_pin(self):
        self.assertEqual(self.check_text("uses: jwaldrip/stoop@v0.5.1\nuses: jwaldrip/stoop/prune@&lt;release-commit-sha&gt;"), [])

    def test_subaction_pin_matches_release(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "page.html"
            sha = "a" * 40
            for name in ("report", "ci-report", "prune"):
                with self.subTest(name=name):
                    path.write_text(f"uses: jwaldrip/stoop/{name}@{sha} # v0.5.1", encoding="utf-8")
                    self.assertEqual(check([path], lambda tag: True, lambda tag: sha), [])
                    self.assertTrue(check([path], lambda tag: True, lambda tag: "b" * 40))

    def test_missing_release_rejected(self):
        self.assertTrue(self.check_text("uses: jwaldrip/stoop@v99.0.0"))

    def test_missing_examples_rejected(self):
        self.assertTrue(self.check_text("no action examples"))

    def test_placeholder_rejected(self):
        self.assertTrue(self.check_text("uses: jwaldrip/stoop@&lt;sha&gt;"))


if __name__ == "__main__":
    unittest.main()
