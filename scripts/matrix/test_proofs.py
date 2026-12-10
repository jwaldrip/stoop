import json
from pathlib import Path
import tempfile
import unittest

import proofs


class ProofReaderTests(unittest.TestCase):
    def test_reads_one_proof_and_rejects_multiple(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "proof.json"
            proof = {"inputs": [{"path": "input.txt", "id": "a"}]}
            path.write_text(json.dumps({"proofs": [proof]}))
            self.assertEqual(proofs.read_proof(path), proof)
            path.write_text(json.dumps({"proofs": [proof, proof]}))
            with self.assertRaises(ValueError):
                proofs.read_proof(path)


if __name__ == "__main__":
    unittest.main()
