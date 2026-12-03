#!/usr/bin/env python3
"""Run the gateway against pinned official clients on a hosted runner."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "box"))

import gateway  # noqa: E402
from fake_openrouter import UPSTREAM_TOKEN, FakeOpenRouter  # noqa: E402
from fake_openrouter import serve as serve_fake  # noqa: E402

MODEL = "canned/test-model"
CLIENT_TOKEN = "client-test-token"
EXPECTED_VERSIONS = {"Python": "3.62.2", "Node": "7.68.0", "Go": "4.0.0"}
CASES = ("plain", "stream", "tool_call", "cap_cutoff", "provider_side_tool_refusal")


def lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def verify_records(fake: FakeOpenRouter, record_path: Path) -> None:
    if len(fake.seen) != 4:
        raise AssertionError(f"the canned upstream received {len(fake.seen)} requests, expected 4")
    if any(item["path"] != "/api/v1/chat/completions" for item in fake.seen):
        raise AssertionError("a client request reached a different upstream path")
    if any(item["authorization"] != f"Bearer {UPSTREAM_TOKEN}" for item in fake.seen):
        raise AssertionError("the upstream did not receive only the gateway's test token")
    if any(CLIENT_TOKEN in json.dumps(item) for item in fake.seen):
        raise AssertionError("the client's test token reached the upstream")

    seen = [item["request"] for item in fake.seen]
    if seen[0]["messages"][-1]["content"] != "plain":
        raise AssertionError("the plain request did not arrive first")
    if seen[1]["messages"][-1]["content"] != "stream" or not seen[1].get("stream"):
        raise AssertionError("the stream request did not arrive as a stream")
    if seen[1].get("stream_options", {}).get("include_usage") is not True:
        raise AssertionError("the gateway did not request usage in the stream")
    if seen[2]["messages"][-1]["content"] != "tool":
        raise AssertionError("the tool request did not arrive third")
    if seen[2].get("tools", [{}])[0].get("type") != "function":
        raise AssertionError("the ordinary function tool did not reach the upstream")

    record = lines(record_path)
    replies = [item for item in record if item["event"] == "reply" and item["status"] == 200]
    if len(replies) != 4:
        raise AssertionError(f"the gateway recorded {len(replies)} successful replies, expected 4")
    for reply in replies:
        usage = reply.get("usage") or {}
        if usage.get("cost") != 0.02 or usage.get("total_tokens") != 11:
            raise AssertionError("the gateway did not retain the upstream's usage and cost")
        if reply.get("cost_usd") != 0.02:
            raise AssertionError("the gateway did not charge the upstream-reported cost")
    refusal_codes = [item["code"] for item in record if item["event"] == "refused"]
    if "provider_side_tool" not in refusal_codes:
        raise AssertionError("the provider-side request was not refused on the gateway record")
    closed = [item for item in record if item["event"] == "closed"]
    if not closed or closed[-1].get("reason") != "spend_cap":
        raise AssertionError("the gateway did not close at its spend cap")


def run_one(label: str, command: list[str], runner_temp: Path) -> dict:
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
        cap_usd=0.125,
        time_limit=60.0,
        record=str(record_path),
        max_output_tokens=50,
    )
    server, application = gateway.serve(settings, "127.0.0.1", 0)
    gateway_thread = threading.Thread(target=server.serve_forever, daemon=True)
    gateway_thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}/v1/"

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
        raise AssertionError(
            f"{label} client reported SDK {result.get('sdk_version')!r}, "
            f"expected {EXPECTED_VERSIONS[label]}"
        )
    verify_records(fake, record_path)
    return result


def mark(value) -> str:
    if value is True:
        return "pass"
    if value is False:
        return "FAIL"
    return str(value or "untested")


def cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def table(results: list[dict]) -> str:
    headings = [
        "Client", "SDK", "Plain", "Stream", "Tool call", "Cap cutoff", "Provider-side refusal", "Details"
    ]
    rows = ["| " + " | ".join(headings) + " |", "| " + " | ".join(["---"] * len(headings)) + " |"]
    for result in results:
        marks = [mark(result.get(name)) for name in CASES]
        values = [result["client"], result["sdk_version"], *marks, result.get("error", "")]
        rows.append("| " + " | ".join(map(cell, values)) + " |")
    return "\n".join(rows)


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

    clients = [
        ("Python", [args.python, str(ROOT / "tests/gateway_clients/python_client.py")]),
        ("Node", [args.node, str(ROOT / "tests/gateway_clients/node/client.mjs")]),
        ("Go", [args.go]),
    ]
    results = []
    for label, command in clients:
        try:
            result = run_one(label, command, runner_temp)
            failed = [name for name in CASES if result.get(name) is not True]
            if failed:
                result["error"] = "client checks failed: " + ", ".join(failed)
        except Exception as error:  # Keep the other clients running and make the failure visible in the table.
            detail = " ".join(str(error).split())[:600]
            result = {
                "client": label,
                "sdk_version": EXPECTED_VERSIONS[label] + " (pin)",
                **{name: "untested" for name in CASES},
                "error": f"{type(error).__name__}: {detail}",
            }
        results.append(result)

    markdown = table(results)
    print(markdown)
    with open(args.summary, "a", encoding="utf-8") as summary:
        summary.write("## Gateway client compatibility\n\n" + markdown + "\n")
    if not all(result.get(name) is True for result in results for name in CASES):
        return 1
    print("Each canned upstream saw 4 successful calls; the gateway refused provider-side work and closed at its cap.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
