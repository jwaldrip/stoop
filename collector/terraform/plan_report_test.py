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
        output = self.report('changes', json.dumps(plan))
        self.assertRegex(output, r'^change: module\.test\[<key:[0-9a-f]{16}>\]\.item\.example replace attributes=config\n$')
        self.assertNotIn('my-secret-project', output)
        self.assertEqual(self.report('changes', '{}'), 'no changes\n')

    def test_index_labels_are_distinct_and_stable(self):
        def make_plan(keys):
            return {'resource_changes': [{'address': f'item.example["{key}"]', 'change': {'actions': ['delete']}} for key in keys]}
        result = self.report('changes', json.dumps(make_plan(['first-private-key', 'second-private-key', 'first-private-key'])))
        lines = result.splitlines()
        self.assertEqual(lines[0], lines[2])
        self.assertNotEqual(lines[0], lines[1])
        self.assertNotIn('private', result)

    def test_quoted_indices_cannot_escape_redaction(self):
        keys = ['private].dotted["fragment', 'another].dotted["fragment', 'backslash\\and"quote']
        resources = [{'address': 'item.example[' + json.dumps(key) + ']', 'change': {'actions': ['delete']}} for key in keys]
        resources.append(resources[0])
        resources.append({'address': 'item.example[not-supported].private', 'change': {'actions': ['delete']}})
        result = self.report('changes', json.dumps({'resource_changes': resources}))
        lines = result.splitlines()
        self.assertEqual(lines[0], lines[3])
        self.assertNotEqual(lines[0], lines[1])
        self.assertEqual(lines[4], 'change: <redacted> delete')
        for secret in ('private', 'dotted', 'fragment', 'backslash', 'quote', 'not-supported'):
            self.assertNotIn(secret, result)

    def test_show_error_classifies_without_echoing_values(self):
        for content, category in (
            ('Failed to load plugin schemas for private-secret 123456789', 'provider schema or dependency'),
            ('permission denied for my-secret-project', 'permission'),
            ('random private-secret payload', 'unclassified'),
        ):
            result = self.report('show-error', content)
            self.assertEqual(result, f'error: Terraform plan inspection failed ({category})\n')
            for private in ('private-secret', '123456789', 'my-secret-project'):
                self.assertNotIn(private, result)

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
