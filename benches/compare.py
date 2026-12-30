#!/usr/bin/env python3
"""Time two suzi binaries on the same machine and fail when the second is much slower.

    benches/compare.py BASE HEAD [--rounds N]

Runs alternate between the binaries, so a busy machine slows both, and medians are compared.
The commands work with suzi 2.2.0; a case that BASE cannot run is skipped and reported.
All secrets here are fake.
"""

import argparse
import asyncio
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import NamedTuple

# A case is flagged when HEAD takes over RATIO times as long and at least FLOOR seconds longer.
RATIO = 1.5
FLOOR = 0.005

KEY_LINES = "\n".join(f"{line:02}ZmFrZS1kdW1teS1rZXk" * 3 for line in range(26))
CHAIN_LENGTH = 100
CHAIN_COOKIES = 64
SECRETS = {
    "TOKEN": "dummy-token-Alpha-7391",
    "PASSWORD": 'dummy "pass" & word/55',
    "SHORT": "dq7x",
    "KEY": f"-----BEGIN DUMMY KEY-----\n{KEY_LINES}\n-----END DUMMY KEY-----\n",
}


class Case(NamedTuple):
    name: str
    args: list
    expect: str  # must appear in the output, so that a run that does nothing does not count
    repeat: int = 1  # runs per sample, for commands too short to time alone


def redaction_body():
    rows = []
    for row in range(6000):
        text = f"row {row} of an ordinary response, path C:\\data\\{row} & more"
        if row % 3 == 0:
            text += " " + list(SECRETS.values())[row // 3 % len(SECRETS)]
        rows.append({"id": row, "text": text, "price": row * 1.5, "tags": ["a", "b"]})
    return json.dumps(rows).encode()


def start_server(body):
    """Serve `/body`, and 2 ms later than asked `/fast`, so that running in parallel pays off."""

    def response(content):
        head = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(content)}\r\n\r\n"
        return head.encode() + content

    def redirect_chain(hop):
        if hop == 0:
            return response(b'{"ok":true,"done":"redirect-chain"}')
        cookies = ""
        if hop == CHAIN_LENGTH:
            cookies = "".join(
                f"Set-Cookie: c{index}=dummy-cookie-{index}; Path=/\r\n"
                for index in range(CHAIN_COOKIES)
            )
        return (
            f"HTTP/1.1 302 Found\r\nLocation: /redirect-chain/{hop - 1}\r\n"
            f"{cookies}Content-Length: 0\r\n\r\n"
        ).encode()

    large, small = response(body), response(b'{"ok":true}')

    async def handle(reader, writer):
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                parts = head.split(b"\r\n", 1)[0].split()
                path = parts[1] if len(parts) > 1 else b""
                if path.startswith(b"/redirect-chain/"):
                    hop = int(path.rsplit(b"/", 1)[1])
                    writer.write(redirect_chain(hop))
                elif b" /body " in head:
                    writer.write(large)
                else:
                    await asyncio.sleep(0.002)
                    writer.write(small)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(asyncio.start_server(handle, "127.0.0.1", 0, backlog=512))
    threading.Thread(target=loop.run_forever, daemon=True).start()
    return server.sockets[0].getsockname()[1]


def make_cases(root):
    base = f"http://127.0.0.1:{start_server(redaction_body())}"

    listing = root / "listing"
    for folder in range(100):
        path = listing / f"folder{folder:03}" / "nested"
        path.mkdir(parents=True)
        for number in range(200):
            (path / f"file{number:03}.txt").write_text("unrelated\n")
        (path / "api.http").write_text(f"# @name listed{folder}\nGET http://127.0.0.1:9/\n")

    (root / "many.http").write_text(
        "@host = http://127.0.0.1:9\n"
        + "\n###\n".join(
            f"# @name item{n}\n# @tag bench\n# @assert status == 200\n"
            f"POST {{{{host}}}}/items/{n}?page=2\nAuthorization: Bearer {{{{secret:token}}}}\n"
            f'Content-Type: application/json\n\n{{"id": {n}, "name": "item {n}"}}\n'
            for n in range(5000)
        )
    )
    (root / "redact.http").write_text(
        f"# @name large\n# @assert status == 200\nPOST {base}/body\n"
        + "".join(f"X-{name}: {{{{secret:{name.lower()}}}}}\n" for name in ("TOKEN", "SHORT"))
        + "\n{{secret:password}}{{secret:key}}\n"
    )
    (root / "jobs.http").write_text(
        "\n###\n".join(
            f"# @name job{n}\n# @assert status == 200\nGET {base}/fast?n={n}\n" for n in range(1000)
        )
    )
    (root / "redirect-chain.http").write_text(
        f"# @name chain\n# @assert status == 200\n# @redirects {CHAIN_LENGTH}\n"
        f"GET {base}/redirect-chain/{CHAIN_LENGTH}\n"
    )
    return [
        Case("Startup, 20 times", ["--version"], "suzi ", repeat=20),
        Case("List 100 requests among 20,000 other files", ["list", "listing"], "listed99"),
        Case("Parse and dry-run 5,000 requests", ["run", "many.http", "--dry-run"], "/items/4999"),
        Case(
            "Redact a large response, 4 secrets",
            ["run", "redact.http", "--verbose", "--body-limit", "full"],
            "row 5999 of",
        ),
        Case("Send 1,000 requests, --jobs 8", ["run", "jobs.http", "--jobs", "8"], "job999"),
        Case(
            "Cookies across a 100-hop redirect chain",
            ["run", "redirect-chain.http", "--json"],
            "redirect-chain",
        ),
    ]


def check(binary, case, root, env):
    """Why `binary` cannot run this case, or None."""
    done = subprocess.run([binary, *case.args], cwd=root, env=env, capture_output=True, timeout=120)
    output = (done.stdout + done.stderr).decode(errors="replace")
    if done.returncode != 0:
        return f"exit code {done.returncode}"
    if case.expect not in output:
        return f"no {case.expect!r} in the output"
    return None


def sample(binary, case, root, env):
    # No timeout: with one, Python polls for the exit in steps of up to 50 ms.
    command = [binary, *case.args]
    started = time.perf_counter()
    for _ in range(case.repeat):
        subprocess.run(
            command,
            cwd=root,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )
    return time.perf_counter() - started


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("base", type=Path)
    parser.add_argument("head", type=Path)
    parser.add_argument("--rounds", type=int, default=15)
    options = parser.parse_args()
    binaries = [options.base.resolve(strict=True), options.head.resolve(strict=True)]

    with tempfile.TemporaryDirectory(prefix="suzi-bench-") as folder:
        root = Path(folder)
        # Nothing from the caller's environment: no proxies, configuration, or real secrets.
        env = {"HOME": folder, "PATH": os.defpath}
        env |= {f"SUZI_SECRET_{name}": value for name, value in SECRETS.items()}

        cases, skipped = [], []
        for case in make_cases(root):
            if problem := check(binaries[1], case, root, env):
                sys.exit(f"{case.name}: the new binary failed: {problem}")
            if problem := check(binaries[0], case, root, env):
                skipped.append(f"Skipped: {case.name}. The base cannot run it: {problem}.")
            else:
                cases.append(case)

        times = {case.name: ([], []) for case in cases}
        for number in range(options.rounds):
            for case in cases:
                for which in (0, 1) if number % 2 == 0 else (1, 0):
                    times[case.name][which].append(sample(binaries[which], case, root, env))

    lines = ["| Case | Base | New | Ratio | |", "| --- | ---: | ---: | ---: | --- |"]
    slower = 0
    for name, pair in times.items():
        base, head = map(statistics.median, pair)
        flagged = head > base * RATIO and head - base > FLOOR
        slower += flagged
        lines.append(
            f"| {name} | {base * 1000:.1f} ms | {head * 1000:.1f} ms | {head / base:.2f}x "
            f"| {'**slower**' if flagged else ''} |"
        )
    lines += ["", *skipped]
    lines.append(
        f"Medians of {options.rounds} alternating runs. Flagged: over {RATIO}x "
        f"and {FLOOR * 1000:.0f} ms slower."
    )
    report = "\n".join(lines) + "\n"
    print(report)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write(f"## Benchmarks\n\n{report}")
    if slower:
        sys.exit(f"{slower} case(s) became much slower")


if __name__ == "__main__":
    main()
