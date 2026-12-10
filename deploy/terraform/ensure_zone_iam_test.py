import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).parent


class ZoneIamScriptTest(unittest.TestCase):
    def test_retry_preserves_concurrent_member_and_rerun_writes_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            state = temp / "policy.json"
            events = temp / "events"
            state.write_text(json.dumps({"etag": "v1", "bindings": [
                {"role": "roles/dns.reader", "members": ["user:original@example.com"]}]}))
            gcloud = temp / "gcloud"
            gcloud.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
p=pathlib.Path(os.environ["POLICY"]); events=pathlib.Path(os.environ["EVENTS"])
a=sys.argv[1:]
if a[:2] == ["auth", "print-access-token"]:
 print("test-token")
elif a[:3] == ["dns", "managed-zones", "set-iam-policy"]:
 with events.open("a") as out: out.write("set\\n")
 state=json.loads(p.read_text())
 if state["etag"] == "v1":
  state["etag"]="v2"; state["bindings"].append({"role":"roles/dns.admin","members":["user:concurrent@example.com"]})
  p.write_text(json.dumps(state)); print("HTTP 412 stale etag",file=sys.stderr); sys.exit(1)
 file=next(x.split("=",1)[1] for x in a if x.startswith("--policy-file="))
 new=json.loads(pathlib.Path(file).read_text())
 if new["etag"] != state["etag"]: print("stale etag",file=sys.stderr); sys.exit(1)
 new["etag"]="v3"; p.write_text(json.dumps(new))
else:
 print("unexpected gcloud",a,file=sys.stderr); sys.exit(1)
''')
            curl = temp / "curl"
            curl.write_text('''#!/usr/bin/env python3
import os, pathlib
print(pathlib.Path(os.environ["POLICY"]).read_text())
''')
            gcloud.chmod(0o755)
            curl.chmod(0o755)
            env = dict(os.environ, PATH=f"{temp}:{os.environ['PATH']}", POLICY=str(state), EVENTS=str(events))
            command = ["bash", str(ROOT / "ensure-zone-iam.sh")]
            first = subprocess.run(command, env=env, text=True, capture_output=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            current = json.loads(state.read_text())
            self.assertIn({"role": "roles/dns.admin", "members": ["user:concurrent@example.com"]}, current["bindings"])
            self.assertIn("user:original@example.com", current["bindings"][0]["members"])
            self.assertEqual(events.read_text().splitlines(), ["set", "set"])
            second = subprocess.run(command, env=env, text=True, capture_output=True)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertIn("no write needed", second.stdout)
            self.assertEqual(events.read_text().splitlines(), ["set", "set"])


if __name__ == "__main__":
    unittest.main()
