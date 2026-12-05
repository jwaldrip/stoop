import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPORT = Path(__file__).with_name('plan-report.py')


class PlanReportTest(unittest.TestCase):
    def report(self, mode, content):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input'
            path.write_text(content)
            env = os.environ | {'METRICS_GCP_PROJECT': 'my-secret-project', 'METRICS_GCP_PROJECT_NUMBER': '123456789'}
            return subprocess.run([sys.executable, str(REPORT), mode, str(path)], env=env, text=True, capture_output=True, check=True).stdout

    def test_changes_never_show_values(self):
        plan = {'resource_changes': [{'address': 'google_artifact_registry_repository.collector', 'change': {'actions': ['update'], 'before': {'docker_config': [{'immutable_tags': False}], 'image': 'sha256:secret'}, 'after': {'docker_config': [], 'image': 'sha256:secret'}}}], 'output_changes': {'required_dns_updates': {'actions': ['update'], 'before': 'my-secret-project', 'after': '123456789'}}}
        output = self.report('changes', json.dumps(plan))
        self.assertEqual(output, 'change: google_artifact_registry_repository.collector update attributes=docker_config\noutput: required_dns_updates update\n')
        for secret in ('my-secret-project', '123456789', 'sha256:', 'False'):
            self.assertNotIn(secret, output)

    def test_replacement_index_and_no_changes(self):
        plan = {'resource_changes': [{'address': 'module.test["my-secret-project"].item.example', 'change': {'actions': ['delete', 'create'], 'before': {'config': 1}, 'after': {'config': 2}}}]}
        self.assertEqual(self.report('changes', json.dumps(plan)), 'change: module.test[<key>].item.example replace attributes=config\n')
        self.assertEqual(self.report('changes', '{}'), 'no changes\n')

    def test_diagnostics_hide_values_details_and_bound_lines(self):
        entry = {'diagnostic': {'severity': 'error', 'summary': 'Error creating resource my-secret-project 123456789 tokenSuperSecret ' + 'error ' * 100, 'detail': 'private-detail', 'snippet': 'private-snippet', 'address': 'example.test["private-key"]'}}
        output = self.report('diagnostics', json.dumps(entry) + '\nnot json\n')
        self.assertIn('<project>', output)
        self.assertIn('<project-number>', output)
        for value in ('my-secret-project', '123456789', 'tokenSuperSecret', 'private-detail', 'private-snippet', 'private-key'):
            self.assertNotIn(value, output)
        self.assertLessEqual(len(output.rstrip('\n')), 300)

    def test_empty_diagnostic_fails_safely(self):
        self.assertEqual(self.report('diagnostics', 'not json'), 'error: Terraform failed without a readable diagnostic\n')


if __name__ == '__main__':
    unittest.main()
