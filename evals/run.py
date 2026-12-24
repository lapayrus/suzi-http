#!/usr/bin/env python3
"""Measures how well an agent uses suzi. See evals/README.md.

  run.py run [TASK...]          run tasks with a model and write a record (uses your plan)
  run.py show RECORD            summarize a record
  run.py compare BASE NEW       compare two records
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import signal
import statistics
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from harness import EVALS, REPO, Workspace, find_suzi, load_tasks

ROUTES = ("cli", "mcp")
RULES = {
    "cli": "\n\nUse suzi for every HTTP request. The shell is limited to suzi commands, printf and echo; create and change"
    " files with the Write and Edit tools. If a command is refused, a plain suzi command still works."
    " Nobody can answer questions, so finish on your own and end with the answer.",
    "mcp": "\n\nUse suzi for every HTTP request. Nobody can answer questions, so finish on your own and end with the answer.",
}


def fingerprint(rules=RULES):
    """Changes when the tasks or rules change, because records are then not comparable."""
    digest = hashlib.sha256(json.dumps(rules, sort_keys=True).encode())
    for path in sorted((EVALS / "tasks").glob("*.toml")):
        digest.update(path.name.encode() + path.read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()[:12]


def agent_command(route, model, max_turns, root):
    """The headless `claude` call. `dontAsk` refuses every tool that is not listed here."""
    command = [
        "claude", "--print", "--output-format", "stream-json", "--verbose",
        "--model", model, "--max-turns", str(max_turns),
        "--permission-mode", "dontAsk", "--permission-prompts", "none",
        "--setting-sources", "project", "--strict-mcp-config",
        "--no-session-persistence", "--no-chrome",
    ]  # fmt: skip
    if route == "cli":
        allowed = ["Bash(suzi *)", "Bash(printf *)", "Bash(echo *)", "Skill(suzi)"]
        tools = "Bash,Read,Write,Edit,Skill"
    else:
        config = root / "mcp.json"
        config.write_text(json.dumps({"mcpServers": {"suzi": {"command": "suzi", "args": ["mcp"]}}}))
        command += ["--mcp-config", str(config)]
        allowed = ["mcp__suzi"]
        tools = "Read,Write,Edit"
    return [*command, "--tools", tools, "--allowedTools", *allowed, "Edit(./**)"]


def read_transcript(text):
    """What the harness needs from `--output-format stream-json`."""
    init, result, calls, errors, usage = {}, {}, {}, 0, 0.0
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        kind = event.get("type")
        if kind == "system" and event.get("subtype") == "init":
            init = event
        elif kind == "result":
            result = event
        elif kind == "rate_limit_event":
            info = event.get("rate_limit_info", {})
            windows = info.get("unifiedWindows") or {}
            usage = max([usage, *(w.get("utilization") or 0 for w in windows.values())])
            if info.get("status") == "rejected":
                usage = 1.0
        elif kind in ("assistant", "user"):
            content = event["message"].get("content")
            for block in content if isinstance(content, list) else []:
                if block.get("type") == "tool_use":
                    calls[block["id"]] = block
                elif block.get("type") == "tool_result" and block.get("is_error"):
                    errors += 1

    def uses_suzi(block):
        return block["name"].startswith("mcp__suzi__") or "suzi" in block["input"].get("command", "")

    used = result.get("usage") or {}
    parts = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")
    return {
        "init": init,
        "result": result,
        "answer": result.get("result") or "",
        "plan_usage": usage,
        "calls": len(calls),
        "suzi_calls": sum(uses_suzi(b) for b in calls.values()),
        "call_errors": errors,
        "denied": len(result.get("permission_denials") or []),
        "tools": dict(sorted(Counter(b["name"] for b in calls.values()).items())),
        "turns": result.get("num_turns"),
        "tokens": sum(used.get(p) or 0 for p in parts) if used else None,
        "output_tokens": used.get("output_tokens"),
        "cost_usd": round(result.get("total_cost_usd") or 0, 5),
    }


def harness_problem(got, route):
    """Why this attempt says nothing about suzi, or None."""
    if not got["init"]:
        return "claude did not start"
    if route == "cli" and "suzi" not in got["init"].get("skills", []):
        return "the suzi skill was not loaded"
    servers = {s.get("name"): s.get("status") for s in got["init"].get("mcp_servers", [])}
    if route == "mcp" and servers.get("suzi") != "connected":
        return "the suzi MCP server did not connect"
    result = got["result"]
    if result.get("is_error") and result.get("subtype") != "error_max_turns":
        return f"claude failed: {result.get('subtype')} (API status {result.get('api_error_status')})"
    return None


def attempt(task, route, options, number):
    with Workspace(task, options.suzi) as space:
        if route == "cli":
            space.suzi(["skill"], check=True)
        # No notes from earlier attempts.
        space.env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "1"
        started = datetime.datetime.now()
        process = subprocess.Popen(
            agent_command(route, options.model, options.max_turns, space.root),
            cwd=space.dir, env=space.env, text=True, start_new_session=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )  # fmt: skip
        timed_out = False
        try:
            text, errors = process.communicate(space.fill(task["prompt"]).strip() + RULES[route], timeout=options.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGKILL)
            text, errors = process.communicate()
        seconds = round((datetime.datetime.now() - started).total_seconds(), 1)

        got = read_transcript(text)
        name = f"{task['id']}.{route}.{number}"
        (options.results / f"{name}.jsonl").write_text(text + errors, encoding="utf-8")
        problem = harness_problem(got, route)
        failures = [] if problem else [f"{kind}: {message}" for kind, message in space.failures(text, got["answer"])]
        if timed_out:
            failures.insert(0, f"time: stopped after {options.timeout} s")
        if got["result"].get("subtype") == "error_max_turns":
            failures.insert(0, f"turns: stopped after {options.max_turns} turns")
        failures = [f.replace(space.server.base, "%BASE%") for f in failures]

    record = {"task": task["id"], "route": route, "attempt": number}
    record["status"] = "harness_error" if problem else "fail" if failures else "pass"
    record["failures"] = [problem] if problem else failures
    keys = ("calls", "suzi_calls", "call_errors", "denied", "tools", "turns", "tokens", "output_tokens", "cost_usd")
    record |= {k: got[k] for k in keys} | {"seconds": seconds}
    return record, got


def git(*args):
    return subprocess.run(["git", "-C", REPO, *args], capture_output=True, text=True, check=True).stdout.strip()


def run_tasks(options):
    options.suzi = find_suzi(options.suzi)
    tasks = load_tasks(options.tasks)
    now = datetime.datetime.now().astimezone()
    options.results = EVALS / "results" / now.strftime("%Y%m%d-%H%M%S")
    options.results.mkdir(parents=True)
    out = Path(options.out) if options.out else options.results / "record.json"
    version = subprocess.run([options.suzi, "--version"], capture_output=True, text=True, check=True).stdout.strip()
    changed = bool(git("status", "--porcelain", "--", "src", "Cargo.toml", "Cargo.lock"))
    record = {
        "note": f"{options.attempts} attempt(s) per task and route. One attempt is noisy: read trends, not single tasks.",
        "date": now.date().isoformat(),
        "model": options.model,
        "claude_code": None,
        "suzi_commit": git("rev-parse", "HEAD") + (" with local changes" if changed else ""),
        "suzi_version": version,
        "tasks_and_rules": fingerprint(),
        "max_turns": options.max_turns,
        "attempts_per_task": options.attempts,
        "stopped": None,
        "attempts": [],
    }
    plan = [(t, r, n) for n in range(1, options.attempts + 1) for t in tasks for r in options.routes]

    def one(item):
        if record["stopped"]:
            return
        task, route, number = item
        result, got = attempt(task, route, options, number)
        record["attempts"].append(result)
        record["claude_code"] = got["init"].get("claude_code_version") or record["claude_code"]
        if result["status"] == "harness_error":
            record["stopped"] = f"{result['task']} {route}: {result['failures'][0]}"
        elif got["plan_usage"] >= options.stop_at:
            record["stopped"] = f"plan usage reached {got['plan_usage']:.0%}"
        line = f"{result['status']:5} {result['task']} {route}: {result['calls']} calls, {result['tokens']} tokens"
        print(line, *result["failures"], sep="\n      ", flush=True)

    with ThreadPoolExecutor(options.jobs) as pool:
        list(pool.map(one, plan))
    record["attempts"].sort(key=lambda a: (a["task"], a["route"], a["attempt"]))
    out.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    print(f"\n{summary(record)}\nrecord: {out}\ntranscripts: {options.results}")
    if record["stopped"]:
        raise SystemExit(f"stopped early: {record['stopped']}")


def scored(record, **filters):
    rows = [a for a in record["attempts"] if a["status"] != "harness_error"]
    return [a for a in rows if all(a[k] == v for k, v in filters.items())]


def median(rows, key):
    values = [r[key] for r in rows if r[key] is not None]
    return statistics.median(values) if values else 0


def passed(rows):
    return sum(r["status"] == "pass" for r in rows)


def summary(record):
    lines = ["route  passed  median calls  median tokens  median output tokens"]
    for route in ROUTES:
        if rows := scored(record, route=route):
            numbers = [median(rows, k) for k in ("calls", "tokens", "output_tokens")]
            lines.append("{:5}  {:>6}  {:12g}  {:13,.0f}  {:20,.0f}".format(route, f"{passed(rows)}/{len(rows)}", *numbers))
    refused = [a for a in scored(record) if a["status"] == "fail" and a["denied"]]
    if refused:
        names = ", ".join(f"{a['task']} {a['route']}" for a in refused)
        lines.append(f"failed after the permission setup refused a tool call: {names}")
    return "\n".join(lines)


def compare(base, new):
    lines = [f"base: {describe(base)}", f"new:  {describe(new)}", ""]
    if base.get("tasks_and_rules") != new.get("tasks_and_rules"):
        lines.insert(2, "NOTE: the tasks or rules changed in between, so differences may not come from suzi")
    for route in ROUTES:
        # Only tasks that both records have, so that a partial run compares fairly.
        tasks = sorted({a["task"] for a in scored(base, route=route)} & {a["task"] for a in scored(new, route=route)})
        if not tasks:
            continue
        both = [[a for a in scored(r, route=route) if a["task"] in tasks] for r in (base, new)]
        lines.append(f"{route}, {len(tasks)} tasks in both")
        lines.append("  passed: {}/{} -> {}/{}".format(*(n for rows in both for n in (passed(rows), len(rows)))))
        for key, label in (("calls", "calls"), ("tokens", "tokens"), ("output_tokens", "output tokens")):
            before, after = (median(rows, key) for rows in both)
            change = f" ({(after - before) / before:+.0%})" if before else ""
            lines.append(f"  median {label}: {before:,.0f} -> {after:,.0f}{change}")
        for task in tasks:
            before, after = ([a for a in rows if a["task"] == task] for rows in both)
            rates = [passed(rows) / len(rows) for rows in (before, after)]
            if rates[0] != rates[1]:
                word = "better" if rates[1] > rates[0] else "WORSE"
                lines.append(f"  {word} {task}: {passed(before)}/{len(before)} -> {passed(after)}/{len(after)}")
                lines += [f"      {f}" for a in after for f in a["failures"]]
        lines.append("")
    return "\n".join(lines)


def describe(record):
    commit = re.sub(r"\b([0-9a-f]{10})[0-9a-f]{30}\b", r"\1", record.get("suzi_commit", "?"))
    return f"{record.get('date')}, suzi {commit}, {record.get('model')}, {record.get('attempts_per_task')} attempt(s) per task"


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("run", help="run tasks with a model")
    p.add_argument("tasks", nargs="*", metavar="TASK", help="task ids or prefixes such as 02 (default: all)")
    p.add_argument("--routes", nargs="+", choices=ROUTES, default=ROUTES)
    p.add_argument("--model", default="claude-haiku-5-5")
    p.add_argument("--attempts", type=int, default=1, help="attempts per task and route")
    p.add_argument("--jobs", type=int, default=2, choices=(1, 2))
    p.add_argument("--max-turns", type=int, default=25)
    p.add_argument("--timeout", type=int, default=300, help="seconds per attempt")
    p.add_argument("--stop-at", type=float, default=0.95, help="stop when this share of a plan limit is used")
    p.add_argument("--suzi", help="binary to test (default: SUZI_BIN or target/debug/suzi)")
    p.add_argument("--out", help="where to write the record (default: evals/results/<time>/record.json)")
    p = commands.add_parser("show", help="summarize a record")
    p.add_argument("record", type=load)
    p = commands.add_parser("compare", help="compare two records")
    p.add_argument("base", type=load)
    p.add_argument("new", type=load)
    options = parser.parse_args()
    if options.command == "run":
        run_tasks(options)
    elif options.command == "show":
        print(describe(options.record), summary(options.record), sep="\n")
    else:
        print(compare(options.base, options.new))


if __name__ == "__main__":
    sys.exit(main())
