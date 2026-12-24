# Agent evals

These tasks measure how well an agent uses suzi, through the CLI with the agent skill and through the MCP server. They run a real model on your Claude plan, so they run only on demand: never in `cargo test` or CI.

You need Python 3.11 or later on Linux or macOS, a built suzi, and a logged-in `claude` CLI.

```bash
cargo build --locked
python3 -m unittest discover -s evals                # check the harness, no model
python3 evals/run.py run 02 --routes mcp             # one task, one route
python3 evals/run.py run                             # all tasks, both routes
python3 evals/run.py compare evals/baseline.json evals/results/<time>/record.json
```

To check a change to the skill, the MCP tools, or error messages, run the tasks before and after it and compare. One attempt per task is noisy, so use `--attempts 3` before you trust a difference. To replace the baseline, add `--out evals/baseline.json`.

## How it works

- Each attempt gets a new temp directory, a new loopback server (`server.py`), and new random fake secrets.
- The agent is `claude --print`, on Haiku unless you pass `--model`. It can use only suzi, `printf`, `echo`, and file tools inside its directory. Your own settings, `CLAUDE.md`, and MCP servers are not loaded. Rules managed by your organization still are, and can affect results.
- An attempt passes when every check in its task file holds: requests the server received, resulting files, suzi's exit code on those files, and values in the final answer. No model judges anything.
- Every attempt fails if a fake secret or the server's session token appears in the transcript, also as Base64 or hex.
- `tokens` counts everything the model read and wrote, including cached input, so it does not depend on how warm the cache is.
- A run stops early if the harness itself fails or if 95% of a plan limit is used (`--stop-at`). Attempts stop after 25 turns or 5 minutes.
- Transcripts go to `evals/results/`, which git ignores.

## Adding a task

Add `tasks/<number>-<name>.toml` with a `prompt`, optional `files` and `secrets`, a `check`, a `solution` that passes, and at least one `bad` example with the checks it must fail. `%BASE%` is the server's address. The harness tests replay every solution and bad example. Then record a new baseline.

Write the prompt as a user would, without hints about suzi features. Do not adjust a task because suzi does badly at it.
