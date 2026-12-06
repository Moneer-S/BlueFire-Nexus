#!/usr/bin/env python3
"""Exercise one gateway with the pinned official OpenAI Python client."""

from __future__ import annotations

import json
import sys
from typing import Literal

import openai
from openai import APIStatusError, OpenAI
from pydantic import BaseModel


class ListBooks(BaseModel):
    """List books by genre."""

    genre: Literal["mystery", "nonfiction", "memoir", "romance", "historical"]


def status(call) -> int:
    try:
        call()
    except APIStatusError as error:
        return error.status_code
    return 0


def messages(text: str) -> list:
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

    # A tool written from a pydantic model by the client's own function, used as the client's guide uses it.
    typed = client.chat.completions.parse(
        model=model, messages=messages("typed tool"), tools=[openai.pydantic_function_tool(ListBooks)]
    )
    typed_calls = typed.choices[0].message.tool_calls or []
    typed_ok = len(typed_calls) == 1 and typed_calls[0].function.parsed_arguments == ListBooks(genre="mystery")

    # The second turn of a tool call: the reply's message goes back as it came, then the tool's result.
    conversation = messages("second turn")
    first = client.chat.completions.create(model=model, messages=conversation, tools=tools)
    conversation.append(first.choices[0].message)
    for call in first.choices[0].message.tool_calls or []:
        conversation.append({"role": "tool", "tool_call_id": call.id, "content": "status ok"})
    second = client.chat.completions.create(model=model, messages=conversation, tools=tools)
    second_turn_ok = len(conversation) == 3 and second.choices[0].message.content == "second turn ok"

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
        "typed_tool": typed_ok,
        "second_turn": second_turn_ok,
        "cap_cutoff": cap_cutoff,
        "provider_side_tool_refusal": provider_refusal,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
