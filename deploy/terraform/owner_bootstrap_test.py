import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).parent

# Stateful local commands exercise the script without Google or GitHub writes.
MOCK = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
path=pathlib.Path(os.environ['MOCK_STATE'])
s=json.loads(path.read_text())
a=sys.argv[1:]
def save(): path.write_text(json.dumps(s))
def value(flag):
 for i,x in enumerate(a):
  if x.startswith('--'+flag+'='): return x.split('=',1)[1]
  if x == '--'+flag: return a[i+1]
 raise RuntimeError('missing flag '+flag)
def record(name): s['writes'].append(name); save()
def missing(): print('NOT_FOUND',file=sys.stderr); sys.exit(1)
def emit(obj): print(json.dumps(obj))
if pathlib.Path(sys.argv[0]).name == 'curl': emit(s['zone']); sys.exit()
if pathlib.Path(sys.argv[0]).name == 'gh':
 if a[:2] == ['variable','get']:
  if s['variable'] is None: missing()
  print(s['variable']); sys.exit()
 if a[:2] == ['variable','set']:
  s['variable']=value('body'); record('gh variable'); sys.exit()
 raise RuntimeError(str(a))
if a[:2] == ['auth','print-access-token']: print('test-token'); sys.exit()
if a[:2] == ['projects','describe']: print('123456789'); sys.exit()
if a[:3] == ['storage','buckets','describe']:
 if s['bucket'] is None: missing()
 emit(s['bucket']); sys.exit()
if a[:3] == ['storage','buckets','create']:
 s['bucket']={'projectNumber':'123456789','iamConfiguration':{'uniformBucketLevelAccess':{'enabled':True},'publicAccessPrevention':'enforced'},'versioning':{'enabled':False}}
 record('bucket create'); sys.exit()
if a[:3] == ['storage','buckets','update']:
 s['bucket']['versioning']['enabled']=True; record('bucket versioning'); sys.exit()
if a[:3] == ['storage','buckets','get-iam-policy']: emit(s['bucket_policy']); sys.exit()
if a[:3] == ['storage','buckets','add-iam-policy-binding']:
 s['bucket_policy']['bindings'].append({'role':value('role'),'members':[value('member')]}); record('bucket binding'); sys.exit()
if a[:3] == ['iam','service-accounts','describe']:
 email=a[3]
 if email not in s['accounts']: missing()
 emit(s['accounts'][email]); sys.exit()
if a[:3] == ['iam','service-accounts','create']:
 email=a[3]+'@waldrip-net.iam.gserviceaccount.com'; s['accounts'][email]={'email':email,'projectId':'waldrip-net'}; s['account_policies'][email]={'bindings':[]}; record('account create'); sys.exit()
if a[:3] == ['iam','service-accounts','get-iam-policy']: emit(s['account_policies'][a[3]]); sys.exit()
if a[:3] == ['iam','service-accounts','add-iam-policy-binding']:
 s['account_policies'][a[3]]['bindings'].append({'role':value('role'),'members':[value('member')]}); record('account binding'); sys.exit()
if a[:3] == ['iam','workload-identity-pools','describe']:
 if a[3] not in s['pools']: missing()
 emit(s['pools'][a[3]]); sys.exit()
if a[:3] == ['iam','workload-identity-pools','create']:
 s['pools'][a[3]]={'state':'ACTIVE'}; record('pool create'); sys.exit()
if a[:4] == ['iam','workload-identity-pools','providers','describe']:
 pool=value('workload-identity-pool')
 if pool not in s['providers']: missing()
 emit(s['providers'][pool]); sys.exit()
if a[:4] == ['iam','workload-identity-pools','providers','create-oidc']:
 if not s['interrupted']:
  s['interrupted']=True; save(); print('simulated interruption',file=sys.stderr); sys.exit(1)
 pool=value('workload-identity-pool'); s['providers'][pool]={'state':'ACTIVE','attributeCondition':value('attribute-condition'),'attributeMapping':{'google.subject':'assertion.sub','attribute.repository':'assertion.repository'},'oidc':{'issuerUri':'https://token.actions.githubusercontent.com'}}; record('provider create'); sys.exit()
if a[:3] == ['iam','roles','describe']:
 if s['role'] is None: missing()
 emit(s['role']); sys.exit()
if a[:3] == ['iam','roles','create']:
 s['role']={'stage':'GA','includedPermissions':value('permissions').split(',')}; record('role create'); sys.exit()
if a[:3] == ['dns','managed-zones','set-iam-policy']:
 s['zone']=json.loads(pathlib.Path(value('policy-file')).read_text()); s['zone']['etag']='after'; record('zone binding'); sys.exit()
if a[:3] == ['dns','managed-zones','get-iam-policy']: emit(s['zone']); sys.exit()
raise RuntimeError('unexpected command '+str(a))
'''


class OwnerBootstrapTest(unittest.TestCase):
    def test_interrupted_bootstrap_resumes_and_next_rerun_is_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            state = temp / "state.json"
            state.write_text(json.dumps({"writes": [], "bucket": None, "bucket_policy": {"bindings": []},
                "accounts": {}, "account_policies": {}, "pools": {}, "providers": {}, "role": None,
                "zone": {"etag": "before", "bindings": [{"role": "roles/dns.admin", "members": ["user:owner@example.com"]}]},
                "variable": None, "interrupted": False}))
            for executable in ("gcloud", "curl", "gh"):
                path = temp / executable
                path.write_text(MOCK)
                path.chmod(0o755)
            env = dict(os.environ, PATH=f"{temp}:{os.environ['PATH']}", MOCK_STATE=str(state))
            command = ["bash", str(ROOT / "owner-bootstrap.sh")]
            interrupted = subprocess.run(command, env=env, text=True, capture_output=True)
            self.assertNotEqual(interrupted.returncode, 0)
            self.assertIn("simulated interruption", interrupted.stderr)
            resumed = subprocess.run(command, env=env, text=True, capture_output=True)
            self.assertEqual(resumed.returncode, 0, resumed.stderr)
            complete = json.loads(state.read_text())
            self.assertTrue(complete["bucket"]["versioning"]["enabled"])
            self.assertEqual(complete["bucket"]["iamConfiguration"]["publicAccessPrevention"], "enforced")
            self.assertIn({"role": "roles/dns.admin", "members": ["user:owner@example.com"]}, complete["zone"]["bindings"])
            self.assertEqual(complete["variable"], "123456789")
            for identity in ("plan", "apply"):
                provider = complete["providers"][f"stoop-dns-{identity}"]
                condition = provider["attributeCondition"]
                for claim in ("assertion.repository_id == '1461965814'",
                              "assertion.repository_owner_id == '43164'",
                              "assertion.ref == 'refs/heads/main'",
                              "assertion.event_name == 'push'",
                              "jwaldrip/stoop/.github/workflows/terraform-dns.yml@refs/heads/main"):
                    self.assertIn(claim, condition)
                self.assertNotIn("pull_request", condition)
                if identity == "apply":
                    self.assertIn("assertion.environment == 'stoop-dns-production'", condition)
                else:
                    self.assertNotIn("assertion.environment", condition)
            roles = {binding["role"] for binding in complete["bucket_policy"]["bindings"]}
            self.assertEqual(roles, {"roles/storage.objectViewer", "roles/storage.objectAdmin"})
            writes = complete["writes"][:]
            rerun = subprocess.run(command, env=env, text=True, capture_output=True)
            self.assertEqual(rerun.returncode, 0, rerun.stderr)
            self.assertEqual(json.loads(state.read_text())["writes"], writes)


if __name__ == "__main__":
    unittest.main()
