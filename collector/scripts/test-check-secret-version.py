#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).with_name('check-secret-version.py')
spec = importlib.util.spec_from_file_location('secret_version', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def plan(actions):
    return {'resource_changes': [{'address': 'google_secret_manager_secret_version.pkey', 'mode': 'managed', 'change': {'actions': actions}}]}


def version(number):
    return {'name': f'projects/p/secrets/stoop-metrics-pkey/versions/{number}'}


class VersionPreflightTest(unittest.TestCase):
    def test_first_creation_requires_no_versions(self):
        module.check(plan(['create']), [])
        for listing in ([version(1)], [version(1), version(2)]):
            with self.assertRaises(ValueError):
                module.check(plan(['create']), listing)

    def test_existing_key_must_be_version_one_only(self):
        module.check(plan(['no-op']), [version(1)])
        for listing in ([], [version(2)], [version(1), version(2)], [{}]):
            with self.assertRaises(ValueError):
                module.check(plan(['no-op']), listing)

    def test_replacement_and_missing_resource_fail(self):
        for actions in (['update'], ['delete', 'create'], ['delete']):
            with self.assertRaises(ValueError):
                module.check(plan(actions), [version(1)])
        with self.assertRaises(ValueError):
            module.check({'resource_changes': []}, [])


if __name__ == '__main__':
    unittest.main()
