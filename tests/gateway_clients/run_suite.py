#!/usr/bin/env python3
"""Run the gateway against pinned official clients on a hosted runner.

Each row is one client against a gateway of its own, in front of a canned
upstream of its own. The gateway listens where a tool in the box meets it: on
an address of the machine that is not loopback, over plain HTTP. The Go client
at its pinned version sends its key over plain HTTP only to loopback, so its
row there is expected to show that it refuses, and a second Go row, on
loopback, shows that the gateway serves it. The job passes when every row is
what is expected.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "box"))

import gateway  # noqa: E402
from fake_openrouter import ADDRESS, UPSTREAM_TOKEN, FakeOpenRouter  # noqa: E402
from fake_openrouter import serve as serve_fake  # noqa: E402

MODEL = "canned/test-model"
CLIENT_TOKEN = "client-test-token"
EXPECTED_VERSIONS = {"Python": "3.62.2", "Node": "7.68.0", "Go": "4.0.0"}
CASES = {
    "plain": "Plain", "stream": "Stream", "tool_call": "Tool call", "typed_tool": "Typed tool",
    "second_turn": "Second turn", "cap_cutoff": "Cap cutoff", "provider_side_tool_refusal": "Provider-side refusal",
}
# The clients that write a tool's schema from a type in the program, and the function of theirs that
# does it. The Go client has no such function, and its rows say "not tried".
TYPED_TOOLS = {"Python": "pydantic_function_tool", "Node": "zodFunction"}
# Each row: the client, where its gateway listens, and whether the client is expected to send there.
ROWS = (("Python", "runner", True), ("Node", "runner", True), ("Go", "runner", False), ("Go", "loopback", True))
PLACES = {"runner": "the runner's address", "loopback": "loopback"}
# Each reply costs $0.02 by its usage, and each request holds $0.05 while it is out. Under this cap all
# of a client's cases fit (Node's seven requests are the most), and the cap case gets at least one more.
CAP = 0.2


def lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def runner_address() -> str:
    """This runner's first IPv4 address that is not loopback."""

    shown = subprocess.run(["ip", "-4", "-o", "address", "show", "scope", "global"],
                           capture_output=True, text=True, check=True).stdout
    found = re.findall(r"\binet (\d+\.\d+\.\d+\.\d+)/", shown)
    if not found:
        raise SystemExit("this runner has no IPv4 address besides loopback")
    return found[0]


def first_words(request: dict) -> str:
    messages = request.get("messages") or [{}]
    return messages[0].get("content", "") if isinstance(messages[0], dict) else ""


def run_row(label: str, address: str, command: list[str], runner_temp: Path) -> tuple[dict, FakeOpenRouter, list[dict]]:
    """The client's own report of one run against a fresh gateway at `address`, what the canned upstream
    received, and the gateway's record."""

    work = Path(tempfile.mkdtemp(prefix=f"gateway-{label.lower()}-", dir=runner_temp))
    record_path = work / "gateway.jsonl"
    fake = FakeOpenRouter()
    upstream = serve_fake(fake)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()

    settings = gateway.Settings(
        upstream=f"http://127.0.0.1:{upstream.server_address[1]}/api/v1",
        key=UPSTREAM_TOKEN,
        token=CLIENT_TOKEN,
        models={MODEL: (0.000001, 1000.0)},
        cap_usd=CAP,
        time_limit=60.0,
        record=str(record_path),
        max_output_tokens=50,
    )
    server, application = gateway.serve(settings, address, 0)
    gateway_thread = threading.Thread(target=server.serve_forever, daemon=True)
    gateway_thread.start()
    base_url = f"http://{address}:{server.server_address[1]}/v1/"

    try:
        completed = subprocess.run(
            [*command, base_url, CLIENT_TOKEN, MODEL],
            cwd=ROOT,
            text=True,
            capture_output=True,
            timeout=45,
            check=False,
        )
    finally:
        for running in (server, upstream):
            running.shutdown()
            running.server_close()
        application.out.close()
        gateway_thread.join(timeout=2)
        upstream_thread.join(timeout=2)

    if completed.returncode:
        raise RuntimeError(
            f"{label} client exited {completed.returncode}\n"
            f"stdout: {completed.stdout[-2000:]}\nstderr: {completed.stderr[-2000:]}"
        )
    output = [line for line in completed.stdout.splitlines() if line.strip()]
    if not output:
        raise RuntimeError(f"{label} client printed no result")
    result = json.loads(output[-1])
    if result.get("client") != label:
        raise AssertionError(f"{label} client named itself {result.get('client')!r}")
    if result.get("sdk_version") != EXPECTED_VERSIONS[label]:
        raise AssertionError(f"{label} client reported SDK {result.get('sdk_version')!r}, expected {EXPECTED_VERSIONS[label]}")
    return result, fake, lines(record_path)


def served(label: str, result: dict, fake: FakeOpenRouter, record: list[dict]) -> str:
    """Check, for a client that sent its requests, its own report, what reached the canned upstream and
    what the gateway's record says; return what the record shows the client sent beyond the API.
    Raises AssertionError."""

    if "refused" in result:
        raise AssertionError(f"the client sent nothing: {result['refused']}")
    tried = [case for case in CASES if case != "typed_tool" or label in TYPED_TOOLS]
    failed = [CASES[case] for case in tried if result.get(case) is not True]
    if failed:
        raise AssertionError("the client's own checks failed: " + ", ".join(failed))
    if any(item["path"] != "/api/v1/chat/completions" for item in fake.seen):
        raise AssertionError("a client request reached a different upstream path")
    if any(item["authorization"] != f"Bearer {UPSTREAM_TOKEN}" for item in fake.seen):
        raise AssertionError("the upstream did not receive only the gateway's test token")
    if CLIENT_TOKEN in json.dumps(fake.seen):
        raise AssertionError("the client's test token reached the upstream")
    asked: dict[str, list[dict]] = {}
    for item in fake.seen:
        asked.setdefault(first_words(item["request"]), []).append(item["request"])
    if ((asked.get("stream") or [{}])[0].get("stream_options") or {}).get("include_usage") is not True:
        raise AssertionError("the gateway did not ask for the usage in the stream")
    turns = asked.get("second turn") or []
    if len(turns) != 2 or [message.get("role") for message in turns[1]["messages"]] != ["user", "assistant", "tool"]:
        raise AssertionError("the second turn did not reach the upstream with the reply's message and the tool's result")
    if any(name.startswith("reasoning") for name in turns[1]["messages"][1]) or ADDRESS in json.dumps(turns[1]):
        raise AssertionError("the model's reasoning came back to the upstream")
    if label in TYPED_TOOLS and (not asked.get("typed tool") or "$schema" in json.dumps(asked["typed tool"])):
        raise AssertionError("the typed tool did not reach the upstream, or reached it with a $schema")

    replies = [line for line in record if line["event"] == "reply"]
    if len(replies) != len(fake.seen):
        raise AssertionError(f"{len(fake.seen)} requests reached the upstream and {len(replies)} replies are on record")
    for reply in replies:
        usage = reply.get("usage") or {}
        if reply["status"] != 200 or usage.get("cost") != 0.02 or usage.get("total_tokens") != 11:
            raise AssertionError("the gateway did not keep the upstream's usage and cost on record")
        if reply.get("cost_usd") != 0.02:
            raise AssertionError("the gateway did not charge the upstream-reported cost")
    if "provider_side_tool" not in [line["code"] for line in record if line["event"] == "refused"]:
        raise AssertionError("the provider-side request was not refused on the gateway's record")
    closed = [line for line in record if line["event"] == "closed"]
    if not closed or closed[-1].get("reason") != "spend_cap":
        raise AssertionError("the gateway did not close at its spend cap")

    # What the client sent, as the gateway's record holds it.
    sent = [line["request"] for line in record if line["event"] == "request"]
    back = next(request["messages"][1] for request in sent
                if first_words(request) == "second turn" and len(request["messages"]) == 3)
    reasoning = sorted(name for name in back if name.startswith("reasoning"))
    words = [f"second turn: the client sent back {' and '.join(reasoning)}, which the gateway left out" if reasoning
             else "second turn: the client sent no reasoning back"]
    if label in TYPED_TOOLS:
        written = {request["tools"][0]["function"].get("parameters", {}).get("$schema")
                   for request in sent if first_words(request) == "typed tool"}
        words.append(f"{TYPED_TOOLS[label]} wrote no $schema" if written == {None} else
                     f"{TYPED_TOOLS[label]} wrote $schema {', '.join(map(str, sorted(written, key=str)))}, "
                     "which the gateway left out")
    return "; ".join(words)


def refused(result: dict, fake: FakeOpenRouter, record: list[dict]) -> str:
    """Check, for a client expected to refuse plain HTTP off loopback, that it refused in its own words
    and that nothing reached the gateway or the canned upstream; say so. Raises AssertionError."""

    if "refused" not in result:
        raise AssertionError("the client was expected to refuse plain HTTP off loopback, and it sent its requests")
    if "HTTPS" not in result["refused"]:
        raise AssertionError(f"the client sent nothing, for another reason than plain HTTP: {result['refused']}")
    if fake.seen or any(line["event"] == "request_bytes" for line in record):
        raise AssertionError("the client refused, and still something reached the gateway")
    return (f"the client refused plain HTTP off loopback before sending anything: \"{result['refused']}\"; "
            "the gateway and the canned upstream received nothing from it")


def mark(value) -> str:
    if value is True:
        return "pass"
    if value is False:
        return "FAIL"
    return "not tried"


def cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def table(rows: list[tuple[str, str, str, list[str], str]]) -> str:
    headings = ["Client", "SDK", "Gateway at", *CASES.values(), "Details"]
    lines_out = ["| " + " | ".join(headings) + " |", "| " + " | ".join(["---"] * len(headings)) + " |"]
    for label, version, place, cells, details in rows:
        lines_out.append("| " + " | ".join(map(cell, [label, version, PLACES[place], *cells, details])) + " |")
    return "\n".join(lines_out)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--python", required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or not os.environ.get("RUNNER_TEMP"):
        raise SystemExit("this compatibility test runs only in a GitHub-hosted job")
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve()
    addresses = {"runner": runner_address(), "loopback": "127.0.0.1"}

    commands = {
        "Python": [args.python, str(ROOT / "tests/gateway_clients/python_client.py")],
        "Node": [args.node, str(ROOT / "tests/gateway_clients/node/client.mjs")],
        "Go": [args.go],
    }
    rows, expected = [], True
    for label, place, sends in ROWS:
        version, cells = EXPECTED_VERSIONS[label] + " (pin)", ["not run"] * len(CASES)
        try:
            result, fake, record = run_row(label, addresses[place], commands[label], runner_temp)
            version = result["sdk_version"]
            cells = ["not sent"] * len(CASES) if "refused" in result else [mark(result.get(case)) for case in CASES]
            details = served(label, result, fake, record) if sends else refused(result, fake, record)
        except Exception as error:  # Keep the other rows running and make the failure visible in the table.
            expected = False
            details = f"NOT AS EXPECTED: {type(error).__name__}: {' '.join(str(error).split())[:600]}"
        rows.append((label, version, place, cells, details))

    where = (f"Each gateway listened over plain HTTP, either at the runner's address {addresses['runner']}, "
             f"where a tool in the box meets the gateway at the machine's address on the box's bridge, or on "
             f"loopback ({addresses['loopback']}).")
    markdown = table(rows)
    print(where + "\n\n" + markdown)
    with open(args.summary, "a", encoding="utf-8") as summary:
        summary.write("## Gateway client compatibility\n\n" + where + "\n\n" + markdown + "\n")
    if not expected:
        return 1
    print("Every row is what was expected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
