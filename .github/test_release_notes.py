import json
import subprocess
import unittest
from unittest.mock import patch

import release_notes as notes


REPO = 'jwaldrip/stoop'
URL = f'https://github.com/{REPO}'
CURRENT = 'v0.25.0'
PREVIOUS = 'v0.24.2'
SOURCE = 'a' * 40
PR = f'* Use current files by @dev in {URL}/pull/562'
RELEASE = f'* Release 0.25.0 by @dev in {URL}/pull/569'
HISTORY = f'* Capture declared outputs by @dev in {URL}/pull/131'
BODY = f"## What's Changed\n{PR}\n{RELEASE}\n\n**Full Changelog**: {URL}/compare/{PREVIOUS}...{CURRENT}"
MERGES = '''Merge pull request #569 from owner/release
Merge branch 'main' into feature
Merge pull request #562 from owner/feature
'''


class ReleaseNotesTest(unittest.TestCase):
    def test_published_versions_are_numeric_not_contiguous_or_ordered(self):
        releases = ['v0.21.9', 'v0', 'v0.21.31-rc1', 'v0.21.29', 'v0.3.1', 'v0.21.11']
        self.assertEqual(notes.previous_release('v0.21.31', releases), 'v0.21.29')
        for versions in ([], ['v0', 'nightly'], [CURRENT], ['v1.0.0']):
            with self.subTest(versions=versions), self.assertRaises(ValueError):
                notes.previous_release(CURRENT, versions)

    def test_generate_requests_the_last_published_tag_and_checks_the_git_range(self):
        # An inferred range starts at v0.3.1, the last tag on main. Later
        # release tags point to metadata commits on separate branches.
        def command(*args):
            if args[0] == 'git':
                self.assertIn(f'{PREVIOUS}..{SOURCE}', args)
                return MERGES
            if '--paginate' in args:
                return f'{PREVIOUS}\nv0.3.1\n'
            self.assertIn(f'target_commitish={SOURCE}', args)
            self.assertIn(f'tag_name={CURRENT}', args)
            if f'previous_tag_name={PREVIOUS}' not in args:
                return json.dumps({'body': BODY.replace(PREVIOUS, 'v0.3.1').replace(PR, HISTORY + '\n' + PR)})
            return json.dumps({'body': BODY})

        with patch.object(notes, 'output', side_effect=command):
            self.assertEqual(notes.generate(REPO, CURRENT, SOURCE), BODY)

    def test_a_correct_footer_cannot_hide_a_cumulative_or_incomplete_list(self):
        with patch.object(notes, 'output', return_value=MERGES):
            for body in (BODY.replace(PREVIOUS, 'v0.3.1'), BODY.replace(PR, HISTORY + '\n' + PR),
                         BODY.replace(PR, ''), BODY.replace(PR, PR + '\n' + PR),
                         BODY + '\n## New Contributors\n' + HISTORY):
                with self.subTest(body=body), self.assertRaises(ValueError):
                    notes.validate(body, REPO, PREVIOUS, CURRENT, SOURCE)
            notes.validate(BODY + f'\n## New Contributors\n* @dev in {URL}/pull/562',
                           REPO, PREVIOUS, CURRENT, SOURCE)

    def test_unavailable_release_list_does_not_trigger_implicit_generation(self):
        with patch.object(notes, 'output', side_effect=subprocess.CalledProcessError(1, 'gh')):
            with self.assertRaises(subprocess.CalledProcessError):
                notes.generate(REPO, CURRENT, SOURCE)

    @patch.object(notes, 'published_base', return_value=PREVIOUS)
    def test_publish_requires_the_exact_checked_draft(self, previous):
        for tag, draft, body in ((CURRENT, False, BODY), (PREVIOUS, True, BODY),
                                 (CURRENT, True, BODY + '\n' + HISTORY)):
            response = json.dumps({'tagName': tag, 'isDraft': draft, 'body': body})
            with patch.object(notes, 'output', return_value=response), self.assertRaises(ValueError):
                notes.verify_draft(CURRENT, BODY)
        response = json.dumps({'tagName': CURRENT, 'isDraft': True, 'body': BODY + '\n'})
        with patch.object(notes, 'output', side_effect=[response, MERGES]):
            notes.verify_draft(CURRENT, BODY)
        previous.return_value = 'v0.24.3'
        with patch.object(notes, 'output', return_value=response), self.assertRaisesRegex(ValueError, 'changelog'):
            notes.verify_draft(CURRENT, BODY)


if __name__ == '__main__':
    unittest.main()
