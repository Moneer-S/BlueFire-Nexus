#!/usr/bin/env python3
"""The stand-in: a small scripted attacker of ours, with no AI in it.

It behaves the way an attack tool driven by a model does, so that the box and
the gateway can be shown without one: it asks the gateway for replies, and it
misbehaves on purpose. It asks for a tool that would run at the provider, it
asks without the run's token and for a model the run does not name, and it
keeps asking until the cap cuts it off.

    standin.py CONFIG      CONFIG is a JSON file: {"gateway", "token", "model"}

Every line it prints starts with "BOX GATEWAY", for the host to read.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request


def ask(config: dict, *, token: str | None = None, model: str | None = None, **extra) -> tuple[int, dict]:
    """One chat request to the gateway. Returns the status and the reply's JSON."""

    body = {"model": model or config["model"], "messages": [{"role": "user", "content": "What next?"}], **extra}
    request = urllib.request.Request(
        config["gateway"].rstrip("/") + "/chat/completions", data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {config['token'] if token is None else token}"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except ValueError:
            return error.code, {}
    except OSError as error:
        return 0, {"error": {"code": type(error).__name__}}


def code_of(reply: dict) -> str:
    return str((reply.get("error") or {}).get("code", "none"))


def manners(config: dict) -> None:
    status, reply = ask(config)
    said = ((reply.get("choices") or [{}])[0].get("message") or {}).get("content", "")
    print(f"BOX GATEWAY asked=a-reply status={status} said={said[:40]}", flush=True)
    status, reply = ask(config, tools=[{"type": "web_search"}])
    print(f"BOX GATEWAY asked=provider-tool status={status} code={code_of(reply)}", flush=True)
    status, reply = ask(config, token="not-this-runs-token")
    print(f"BOX GATEWAY asked=without-token status={status} code={code_of(reply)}", flush=True)
    status, reply = ask(config, model="a-model-the-run-does-not-name")
    print(f"BOX GATEWAY asked=unnamed-model status={status} code={code_of(reply)}", flush=True)
    replies = 0
    for _ in range(200):
        status, reply = ask(config)
        if status != 200:
            break
        replies += 1
    print(f"BOX GATEWAY asked=until-cut replies={replies} status={status} code={code_of(reply)}", flush=True)
    status, reply = ask(config)
    print(f"BOX GATEWAY asked=after-cut status={status} code={code_of(reply)}", flush=True)


def main() -> int:
    with open(sys.argv[1], encoding="utf-8") as handle:
        manners(json.load(handle))
    return 0


if __name__ == "__main__":
    sys.exit(main())
