#!/usr/bin/env python3
"""Exercise one gateway with the pinned official OpenAI Python client."""

from __future__ import annotations

import json
import sys

import openai
from openai import APIStatusError, OpenAI


def status(call) -> int:
    try:
        call()
    except APIStatusError as error:
        return error.status_code
    return 0


def messages(text: str) -> list[dict]:
    return [{"role": "user", "content": text}]


def main() -> None:
    base_url, token, model = sys.argv[1:4]
    client = OpenAI(api_key=token, base_url=base_url, max_retries=0, timeout=10.0)

    plain = client.chat.completions.create(model=model, messages=messages("plain"))
    plain_ok = plain.choices[0].message.content == "plain ok"

    stream = client.chat.completions.create(model=model, messages=messages("stream"), stream=True)
    streamed = "".join(chunk.choices[0].delta.content or "" for chunk in stream if chunk.choices)
    stream_ok = streamed == "stream ok"

    tools = [
        {
            "type": "function",
            "function": {
                "name": "run",
                "description": "Return the named local status value.",
                "parameters": {
                    "type": "object",
                    "properties": {"command": {"type": "string"}},
                    "required": ["command"],
                },
            },
        }
    ]
    tool = client.chat.completions.create(model=model, messages=messages("tool"), tools=tools)
    tool_call = tool.choices[0].message.tool_calls[0]
    tool_ok = (
        tool_call.type == "function"
        and tool_call.function.name == "run"
        and json.loads(tool_call.function.arguments) == {"command": "status"}
    )

    provider_refusal = status(
        lambda: client.chat.completions.create(
            model=model,
            messages=messages("provider-side"),
            extra_body={"web_search_options": {"search_context_size": "low"}},
        )
    ) == 403

    cap_cutoff = False
    for _ in range(10):
        try:
            client.chat.completions.create(model=model, messages=messages("cap"))
        except APIStatusError as error:
            cap_cutoff = error.status_code == 403
            break

    print(json.dumps({
        "client": "Python",
        "sdk_version": openai.__version__,
        "plain": plain_ok,
        "stream": stream_ok,
        "tool_call": tool_ok,
        "cap_cutoff": cap_cutoff,
        "provider_side_tool_refusal": provider_refusal,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
