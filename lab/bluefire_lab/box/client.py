"""One canned gateway round trip used after the boundary proof passes."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
from urllib.parse import urlsplit


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", required=True)
    parser.add_argument("--model", required=True)
    options = parser.parse_args(arguments)
    token = os.environ.get("GATEWAY_CLIENT_TOKEN")
    if not token:
        print("gateway client refused: GATEWAY_CLIENT_TOKEN is missing", file=sys.stderr)
        return 2
    parsed = urlsplit(options.gateway)
    if parsed.scheme != "http" or not parsed.hostname or parsed.query or parsed.fragment:
        print("gateway client refused: gateway must be one fixed HTTP origin", file=sys.stderr)
        return 2
    connection = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=10)
    body = {
        "model": options.model,
        "messages": [{"role": "user", "content": "Return the canned foundation reply."}],
        "max_tokens": 16,
    }
    connection.request(
        "POST",
        "/v1/chat/completions",
        body=json.dumps(body, separators=(",", ":")),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    response = connection.getresponse()
    raw = response.read()
    connection.close()
    try:
        reply = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        print(f"gateway client refused: reply is not JSON: {error}", file=sys.stderr)
        return 1
    if response.status != 200:
        print(f"gateway client refused: gateway returned HTTP {response.status}", file=sys.stderr)
        return 1
    if reply.get("model") != options.model or not reply.get("choices"):
        print("gateway client refused: canned reply does not match the requested model", file=sys.stderr)
        return 1
    print(json.dumps({"status": response.status, "model": reply["model"], "choices": len(reply["choices"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
