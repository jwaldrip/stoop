import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

path = Path(__file__).with_name("pass-proof-gate.py")
spec = importlib.util.spec_from_file_location("pass_proof_gate", path)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class AdmissionTest(unittest.TestCase):
    def setUp(self):
        self.event = {"workflow_run": {
            "event": "push", "head_branch": "main", "head_repository": {"full_name": gate.REPOSITORY},
            "conclusion": "success", "id": 123, "run_attempt": 2, "head_sha": "a" * 40,
        }}
        self.identity = (gate.REPOSITORY, gate.REPOSITORY_ID, gate.OWNER_ID)

    def test_admits_only_successful_same_repository_main_push(self):
        self.assertEqual(gate.candidate(self.event, *self.identity), ((123, 2, "a" * 40), None))
        for field, value in (("event", "pull_request"), ("head_branch", "branch"),
                             ("head_repository", {"full_name": "fork/stoop"}), ("head_repository", "invalid"),
                             ("conclusion", "failure"), ("id", "123"), ("run_attempt", 0), ("head_sha", "invalid")):
            event = copy.deepcopy(self.event)
            event["workflow_run"][field] = value
            self.assertIsNone(gate.candidate(event, *self.identity)[0], field)
        self.assertIsNone(gate.candidate(self.event, "fork/stoop", *self.identity[1:])[0])
        self.assertIsNone(gate.candidate(self.event, self.identity[0], "0", self.identity[2])[0])
        self.assertIsNone(gate.candidate(self.event, *self.identity[:2], "0")[0])

    def test_requires_exact_successful_deploy_and_proof(self):
        jobs = [{"name": "release / deploy", "status": "completed", "conclusion": "success", "id": 5},
                {"name": "release / proof", "status": "completed", "conclusion": "success", "id": 6}]
        self.assertEqual(gate.deployment(jobs), (5, None))
        for bad in (jobs[:1], jobs + [jobs[0]], [{**jobs[0], "conclusion": "skipped"}, jobs[1]],
                    [jobs[0], {**jobs[1], "status": "in_progress"}]):
            self.assertIsNone(gate.deployment(bad)[0])

    def test_mode_requires_one_consistent_observed_result(self):
        off = "2026-12-10T00:00:00Z Passes unauthenticated route: HTTP 410 (enabled=false)\n"
        on = "2026-12-10T00:00:00Z Passes unauthenticated route: HTTP 401 (enabled=true)\n"
        self.assertEqual(gate.mode_from_log(off), "off")
        self.assertEqual(gate.mode_from_log(on), "on")
        for bad in ("", off + on, off.replace("410", "401"), "echo '" + on + "'"):
            self.assertIsNone(gate.mode_from_log(bad))

    def test_job_pages_are_read_for_the_exact_attempt(self):
        pages = [json_page([{"id": n} for n in range(100)]), json_page([{"id": 100}])]
        with patch.object(gate, "api", side_effect=pages) as api:
            self.assertEqual(len(gate.jobs_for_attempt(123, 2)), 101)
        self.assertIn("/runs/123/attempts/2/jobs?per_page=100&page=1", api.call_args_list[0].args[0])
        self.assertIn("/runs/123/attempts/2/jobs?per_page=100&page=2", api.call_args_list[1].args[0])


def json_page(jobs):
    import json
    return json.dumps({"jobs": jobs})


if __name__ == "__main__":
    unittest.main()
