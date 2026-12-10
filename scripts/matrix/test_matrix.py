import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import gate
import report


def results():
    return {'runner': 'ubuntu-24.04', 'measurements': {'build': {
        'native': {'record': {'median_s': 1, 'max_s': 2}},
        'auto': {'requested_observer': 'overlay', 'requested_tier': 'auto',
                 'record': {'median_s': 3, 'max_s': 4},
                 'records': [{'tracer': 'overlay-fuse', 'tier': 'fuse-userns', 'contract': 2}]} }},
        'startup': {}, 'observations': {}, 'failures': [],
        'checks': {name: [{'name': name, 'passed': True}] for name in gate.CHECKS}}


def run_gate(data, *args):
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / 'result.json'
        path.write_text(json.dumps(data))
        return subprocess.run([sys.executable, str(Path(gate.__file__)), *args, str(path)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


class GateTests(unittest.TestCase):
    def test_every_correctness_failure_is_enforced(self):
        good = results()
        self.assertEqual(run_gate(good).returncode, 0)
        for name in gate.CHECKS:
            with self.subTest(check=name):
                bad = copy.deepcopy(good)
                bad['checks'][name][0]['passed'] = False
                self.assertEqual(run_gate(bad).returncode, 1)
                bad['checks'][name][0].pop('passed')
                self.assertEqual(run_gate(bad).returncode, 1)
        bad = copy.deepcopy(good)
        bad['failures'].append('command did not run')
        self.assertEqual(run_gate(bad).returncode, 1)

    def test_overlay_tier_and_contract_are_checked(self):
        good = results()
        self.assertEqual(run_gate(good).returncode, 0)
        for field, value in [('tracer', 'overlay-nfs'), ('tier', 'unknown'), ('contract', 1)]:
            bad = copy.deepcopy(good)
            bad['measurements']['build']['auto']['records'][0][field] = value
            self.assertEqual(run_gate(bad).returncode, 1)

    def test_required_platform_needs_overlay_or_valid_untraced_control(self):
        data = results()
        data['runner'] = 'macos-latest'
        self.assertEqual(run_gate(data).returncode, 0)
        data['measurements']['build']['auto']['records'] = []
        missing = run_gate(data)
        self.assertEqual(missing.returncode, 1)
        self.assertIn('macos-latest: no measured overlay row', missing.stdout)
        data['runner'] = 'ubuntu-slim'
        fallback = {'classification': 'ran without a proof on this runner', 'record_exit': 0, 'skip_exit': 0,
                    'command_ran': True, 'replay_command_ran': True,
                    'reason': ['not traced; running without a proof'],
                    'replay_reason': ['not traced; running without a proof']}
        data['measurements']['build']['auto']['runs'] = [fallback]
        self.assertEqual(run_gate(data).returncode, 0)
        fallback['reason'] = []
        self.assertEqual(run_gate(data).returncode, 1)
        data['runner'] = 'windows-2022'
        data['measurements']['build']['auto'].pop('runs')
        data['measurements']['build']['auto']['unsupported_control'] = {'passed': True, 'proof': False, 'job': False}
        data['observations']['windows-unsupported'] = {
            mode: {'passed': True, 'proof': False, 'job': False} for mode in ('default', 'auto', 'overlay')}
        self.assertEqual(run_gate(data).returncode, 0)
        data['observations']['windows-unsupported']['overlay']['proof'] = True
        self.assertEqual(run_gate(data).returncode, 1)

    def test_each_required_pair_rejects_missing_or_untraced_runs(self):
        data = results()
        data['runner'] = 'macos-latest'
        good = data['measurements']['build']['auto']
        data['measurements']['other'] = {'nfs': {
            'requested_observer': 'overlay', 'requested_tier': 'nfs', 'records': []}}
        failure = run_gate(data)
        self.assertEqual(failure.returncode, 1)
        self.assertIn('macos-latest: no measured overlay row for other / nfs', failure.stdout)
        del data['measurements']['other']
        good['runs'] = [{'reason': ['stoop: not traced; running without a proof'], 'replay_reason': []}]
        failure = run_gate(data)
        self.assertEqual(failure.returncode, 1)
        self.assertIn('macos-latest: build / auto: unexpected untraced run', failure.stdout)
        good['runs'] = [{'reason': [], 'replay_reason': []}, {'reason': [], 'replay_reason': []}]
        failure = run_gate(data)
        self.assertEqual(failure.returncode, 1)
        self.assertIn('1 proof records for 2 proof-required runs', failure.stdout)

    def test_missing_is_visible_and_optional_until_required(self):
        data = results()
        data['checks']['reuse'] = []
        self.assertEqual(run_gate(data).returncode, 0)
        result = run_gate(data, '--require-all')
        self.assertEqual(result.returncode, 1)
        self.assertIn('reuse: not measured', result.stdout)

    def test_slow_timings_do_not_gate(self):
        data = results()
        data['measurements']['build']['auto']['record'] = {'median_s': 999999, 'max_s': 999999}
        self.assertEqual(run_gate(data).returncode, 0)

    def test_report_only_is_not_a_gate_bypass(self):
        data = results()
        data['failures'].append('failure')
        self.assertNotEqual(run_gate(data, '--report-only').returncode, 0)

    def test_slim_fallbacks_are_separate_and_counted(self):
        data = results()
        data['runner'] = 'ubuntu-slim'
        data['observations']['untraced-fallback'] = [{'workload': 'make', 'tier': 'auto',
            'record_exit': 0, 'replay_exit': 0, 'reason': ['not traced: unavailable']}]
        text = report.render(data)
        self.assertIn('Ran without a proof on this runner: 1', text)
        self.assertIn('| make | auto | 0 | 0 | not traced: unavailable |', text)

    def test_startup_refusal_remains_visible(self):
        data = results()
        data['startup']['auto'] = {'reason': 'not traced: mount refused', 'samples_ms': []}
        self.assertIn('auto: not measured: not traced: mount refused', report.render(data))


if __name__ == '__main__':
    unittest.main()
