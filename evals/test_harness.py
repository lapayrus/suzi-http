"""Tests of the eval harness itself. They need a suzi binary but no model.

Run: python3 -m unittest discover -s evals
"""

import json
import tempfile
import unittest
from pathlib import Path

import harness
import run

SUZI = harness.find_suzi()


class Tasks(unittest.TestCase):
    def test_files_are_valid(self):
        for task in harness.load_tasks():
            with self.subTest(task["id"]):
                self.assertEqual(harness.task_problems(task), [])

    def test_known_good_solutions_pass(self):
        for task in harness.load_tasks():
            with self.subTest(task["id"]), harness.Workspace(task, SUZI) as space:
                self.assertEqual(space.failures(*space.replay(task["solution"])), [])

    def test_bad_solutions_fail_the_expected_checks(self):
        for task in harness.load_tasks():
            for bad in task["bad"]:
                with self.subTest(task["id"], bad=bad["name"]), harness.Workspace(task, SUZI) as space:
                    failed = space.failures(*space.replay({**task["solution"], **bad}))
                    self.assertEqual({kind for kind, _ in failed}, set(bad["fails"]), failed)

    def test_doing_nothing_fails(self):
        for task in harness.load_tasks():
            with self.subTest(task["id"]), harness.Workspace(task, SUZI) as space:
                self.assertNotEqual(space.failures("", ""), [])


class Leaks(unittest.TestCase):
    def test_encoded_secrets_are_found(self):
        import base64

        value = "FAKE-0123456789abcdef"
        for text in (
            value,
            value.encode().hex(),
            *(base64.b64encode(f"{'u' * n}:{value}:x".encode()).decode() for n in range(4)),
        ):
            self.assertTrue(any(form in text for form in harness.encodings(value)), text)
        self.assertFalse(any(form in "FAKE-*** nothing here" for form in harness.encodings(value)))


def stream(*events):
    return "\n".join(json.dumps(e) for e in events)


INIT = {"type": "system", "subtype": "init", "claude_code_version": "0", "skills": ["suzi"],
        "mcp_servers": [{"name": "suzi", "status": "connected"}]}  # fmt: skip
USAGE = {"input_tokens": 1, "cache_creation_input_tokens": 20, "cache_read_input_tokens": 300, "output_tokens": 4000}
RESULT = {"type": "result", "subtype": "success", "is_error": False, "result": "done", "num_turns": 2,
          "usage": USAGE, "total_cost_usd": 0.01, "permission_denials": [{}]}  # fmt: skip


def call(id, name, **arguments):
    return {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": id, "name": name, "input": arguments}]}}


class Transcripts(unittest.TestCase):
    def test_calls_and_tokens_are_counted(self):
        error = {"type": "user", "message": {"content": [{"type": "tool_result", "is_error": True, "content": "x"}]}}
        got = run.read_transcript(
            stream(INIT, call("1", "Read"), call("2", "Bash", command="suzi list"), error, call("3", "mcp__suzi__x"), RESULT)
        )
        self.assertEqual(got["answer"], "done")
        self.assertEqual((got["calls"], got["suzi_calls"], got["call_errors"], got["denied"]), (3, 2, 1, 1))
        self.assertEqual((got["tokens"], got["output_tokens"]), (4321, 4000))
        self.assertIsNone(run.harness_problem(got, "cli"))
        self.assertIsNone(run.harness_problem(got, "mcp"))

    def test_harness_problems_are_not_task_failures(self):
        for events, route in (
            ([], "cli"),
            ([{**INIT, "skills": []}, RESULT], "cli"),
            ([{**INIT, "mcp_servers": [{"name": "suzi", "status": "failed"}]}, RESULT], "mcp"),
            ([INIT, {**RESULT, "is_error": True, "api_error_status": 429}], "cli"),
        ):
            self.assertIsNotNone(run.harness_problem(run.read_transcript(stream(*events)), route))
        turns = {**RESULT, "is_error": True, "subtype": "error_max_turns", "result": None}
        self.assertIsNone(run.harness_problem(run.read_transcript(stream(INIT, turns)), "cli"))

    def test_plan_usage_is_read(self):
        limits = {"type": "rate_limit_event", "rate_limit_info": {"status": "allowed", "unifiedWindows": {
            "five_hour": {"utilization": 0.4}, "seven_day": {"utilization": 0.7}}}}  # fmt: skip
        self.assertEqual(run.read_transcript(stream(INIT, limits, RESULT))["plan_usage"], 0.7)
        limits["rate_limit_info"]["status"] = "rejected"
        self.assertEqual(run.read_transcript(stream(INIT, limits, RESULT))["plan_usage"], 1.0)


class Compare(unittest.TestCase):
    def test_changes_are_listed(self):
        def record(status, calls):
            attempt = {"task": "01-x", "route": "cli", "status": status, "calls": calls, "tokens": calls * 10,
                       "output_tokens": calls, "failures": []}  # fmt: skip
            return {"attempts": [attempt]}

        text = run.compare(record("pass", 3), record("fail", 5))
        self.assertIn("01-x", text)
        self.assertIn("1/1 -> 0/1", text)
        self.assertIn("WORSE", text)

    def test_baseline_covers_current_tasks(self):
        path = harness.EVALS / "baseline.json"
        baseline = json.loads(path.read_text(encoding="utf-8"))
        self.assertLessEqual({"model", "suzi_commit", "date", "attempts_per_task"}, baseline.keys())
        self.assertEqual({a["task"] for a in baseline["attempts"]}, {t["id"] for t in harness.load_tasks()})


class Command(unittest.TestCase):
    def test_agent_is_confined(self):
        for route in run.ROUTES:
            with tempfile.TemporaryDirectory() as root:
                args = run.agent_command(route, "some-model", 5, Path(root))
                self.assertFalse([a for a in args if "dangerously" in a or a == "bypassPermissions"])
                self.assertEqual(args[args.index("--permission-mode") + 1], "dontAsk")


if __name__ == "__main__":
    unittest.main()
