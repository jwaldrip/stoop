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

    def test_sha_rejected(self):
        self.assertTrue(self.check_text("uses: jwaldrip/stoop@" + "a" * 40))

    def test_missing_release_rejected(self):
        self.assertTrue(self.check_text("uses: jwaldrip/stoop@v99.0.0"))

    def test_missing_examples_rejected(self):
        self.assertTrue(self.check_text("no action examples"))

    def test_placeholder_rejected(self):
        self.assertTrue(self.check_text("uses: jwaldrip/stoop@&lt;sha&gt;"))


if __name__ == "__main__":
    unittest.main()
