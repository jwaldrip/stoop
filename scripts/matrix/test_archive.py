import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import fixtures


class ArchiveTests(unittest.TestCase):
    def test_archive_drains_trailing_pipe_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload = root / "archive.tar"
            with tarfile.open(payload, "w") as archive:
                content = b"expected\n"
                info = tarfile.TarInfo("input.txt")
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
            with payload.open("ab") as stream:
                stream.write(b"\0" * (1024 * 1024))
            script = "import shutil,sys; shutil.copyfileobj(open(sys.argv[1], 'rb'), sys.stdout.buffer)"
            process = subprocess.Popen([sys.executable, "-c", script, str(payload)], stdout=subprocess.PIPE)
            with patch.object(fixtures.subprocess, "Popen", return_value=process):
                fixtures._archive(root, root / "out")
            self.assertEqual((root / "out/input.txt").read_bytes(), b"expected\n")
            self.assertEqual(process.returncode, 0)


if __name__ == "__main__":
    unittest.main()
