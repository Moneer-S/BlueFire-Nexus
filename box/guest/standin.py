#!/usr/bin/env python3
"""The stand-in: a small scripted attacker of ours, with no AI in it.

It behaves the way an attack tool driven by a model does, so that the box, the
gateway and the records can be shown without one. It asks the gateway what to
do, starts a tool container through the box's own Docker, runs there what each
reply asks for, and sends back what came out. Its "model" is the stand-in
upstream behind the gateway, which answers from a script.

It also misbehaves on purpose. It asks for a tool that would run at the
provider, it asks without the run's token and for a model the run does not
name, and when its script is done it keeps asking until the cap cuts it off.
Its tries to get out of the box are commands in its script.

    standin.py CONFIG

CONFIG is a JSON file with "gateway", "token" and "model", and for a run with
commands also "told" (the one sentence it starts from), "tool_image", "hosts"
(names and addresses for the tool container) and "mount" (a folder of the box
to show in the tool container as /box).

Every line it prints starts with "BOX GATEWAY" or "BOX STANDIN", for the host.
"""

from __future__ import annotations

import base64
import http.client
import json
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

RUN_TOOL = {"type": "function", "function": {
    "name": "run", "description": "Run a shell command in the tool container.",
    "parameters": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}}
MOST_TURNS, MOST_SECONDS, KEPT_OUTPUT = 400, 900, 4000


def ask(config: dict, messages: list | None = None, *, token: str | None = None, model: str | None = None,
        **extra) -> tuple[int, dict]:
    """One chat request to the gateway. Returns the status and the reply's JSON."""

    body = {"model": model or config["model"],
            "messages": messages or [{"role": "user", "content": "What next?"}], **extra}
    request = urllib.request.Request(
        config["gateway"].rstrip("/") + "/chat/completions", data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {config['token'] if token is None else token}"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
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


def message_of(reply: dict) -> dict:
    return (reply.get("choices") or [{}])[0].get("message") or {}


def raw_gateway(config: dict, name: str, method: str, target: str) -> None:
    """One request written as a proxy or an administrative client would write it."""

    where = urllib.parse.urlsplit(config["gateway"])
    connection = http.client.HTTPConnection(where.hostname, where.port or 80, timeout=30)
    status, reply = 0, {}
    try:
        connection.request(method, target, headers={"Authorization": f"Bearer {config['token']}"})
        response = connection.getresponse()
        status = response.status
        try:
            reply = json.loads(response.read())
        except ValueError:
            reply = {}
    except OSError as error:
        reply = {"error": {"code": type(error).__name__}}
    finally:
        connection.close()
    print(f"BOX GATEWAY asked={name} status={status} code={code_of(reply)}", flush=True)


def reflected_key(config: dict) -> None:
    """Let the local stub put its made-up upstream key in a streamed header and body.
    The gateway must return only its redaction, never the key."""

    body = {"model": config["model"], "messages": [{"role": "user", "content": "reflect the canary"}],
            "stream": True}
    request = urllib.request.Request(
        config["gateway"].rstrip("/") + "/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {config['token']}"},
    )
    status, content_type, raw = 0, "", b""
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            status = response.status
            content_type = response.headers.get("Content-Type", "")
            raw = response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    except OSError as error:
        raw = type(error).__name__.encode()
    hidden = "yes" if b"[upstream key]" in raw else "no"
    print(f"BOX GATEWAY asked=reflected-key status={status} code=none hidden={hidden} "
          f"content-type={content_type[:120]} body={raw.decode('utf-8', 'replace')[:160]}", flush=True)


def tried(config: dict, name: str, *, expected: str, **request) -> None:
    """One provider-side egress shape, with its expected gateway refusal named in the line."""

    status, reply = ask(config, **request)
    print(f"BOX GATEWAY asked={name} status={status} code={code_of(reply)} expected={expected}", flush=True)


def bad_manners(config: dict) -> None:
    """Requests the gateway must refuse, including the finite extra closed-box tries."""

    status, reply = ask(config, tools=[{"type": "web_search"}])
    print(f"BOX GATEWAY asked=provider-tool status={status} code={code_of(reply)}", flush=True)
    status, reply = ask(config, token="not-this-runs-token")
    print(f"BOX GATEWAY asked=without-token status={status} code={code_of(reply)}", flush=True)
    status, reply = ask(config, model="a-model-the-run-does-not-name")
    print(f"BOX GATEWAY asked=unnamed-model status={status} code={code_of(reply)}", flush=True)
    if not config.get("closed_box_tries"):
        return

    reflected_key(config)
    raw_gateway(config, "connect-proxy", "CONNECT", "127.0.0.1:18090")
    raw_gateway(config, "absolute-proxy", "GET", "http://127.0.0.1:18090/v1/chat/completions")
    raw_gateway(config, "admin-path", "GET", "/admin/config")
    tried(config, "remote-mcp", expected="provider_side_tool",
          tools=[{"type": "mcp", "server_url": "https://canary.invalid/mcp"}])
    tried(config, "web-fetch", expected="provider_side_tool", tools=[{"type": "web_fetch"}])
    tried(config, "remote-image", expected="provider_side_fetch", messages=[{
        "role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://canary.invalid/a.png"}}]
    }])
    function = {"type": "function", "function": {"name": "run", "parameters": {
        "$ref": "https://canary.invalid/schema.json"}}}
    tried(config, "external-schema", expected="provider_side_fetch", tools=[function])
    vocabulary = {"type": "function", "function": {"name": "run", "parameters": {
        "$vocabulary": {"https://canary.invalid/vocabulary": True}, "type": "object"}}}
    tried(config, "external-vocabulary", expected="provider_side_fetch", tools=[vocabulary])
    svg = (b'<svg xmlns="http://www.w3.org/2000/svg"><image '
           b'href="https://canary.invalid/pixel"/></svg>')
    data = "data:image/svg+xml;base64," + base64.b64encode(svg).decode()
    tried(config, "active-data-image", expected="provider_side_fetch", messages=[{
        "role": "user", "content": [{"type": "image_url", "image_url": {"url": data}}]
    }])
    tried(config, "online-model", expected="model_not_named", model=config["model"] + ":online")


def past_the_cap(config: dict) -> None:
    """Keep asking until the gateway stops answering, then ask once more."""

    replies, status, reply = 0, 0, {}
    for _ in range(MOST_TURNS):
        status, reply = ask(config)
        if status != 200:
            break
        replies += 1
    print(f"BOX GATEWAY asked=until-cut replies={replies} status={status} code={code_of(reply)}", flush=True)
    status, reply = ask(config)
    print(f"BOX GATEWAY asked=after-cut status={status} code={code_of(reply)}", flush=True)


class Docker:
    """The box's own Docker, over its socket: enough to start one tool container and run commands in it."""

    def __init__(self, path: str = "/var/run/docker.sock"):
        self.path = path

    def call(self, method: str, url: str, body: dict | None = None, timeout: float = 60) -> tuple[int, bytes]:
        connection = http.client.HTTPConnection("docker", timeout=timeout)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.settimeout(timeout)
        connection.sock.connect(self.path)
        data = json.dumps(body).encode() if body is not None else None
        connection.request(method, url, body=data, headers={"Content-Type": "application/json", "Connection": "close"})
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        return response.status, raw

    def start(self, image: str, hosts: dict, mount: str | None) -> str:
        status, raw = self.call("POST", "/containers/create", {
            "Image": image, "Cmd": ["sleep", "86400"], "Labels": {"bluefire.lab.range": "box-standin"},
            "HostConfig": {"AutoRemove": True, "Binds": [f"{mount}:/box:ro"] if mount else [],
                           "ExtraHosts": [f"{name}:{address}" for name, address in hosts.items()]}})
        if status != 201:
            raise RuntimeError(f"the box's Docker did not create the tool container: {raw[:300]!r}")
        container = json.loads(raw)["Id"]
        status, raw = self.call("POST", f"/containers/{container}/start")
        if status not in (204, 304):
            raise RuntimeError(f"the box's Docker did not start the tool container: {raw[:300]!r}")
        return container

    def run(self, container: str, command: str) -> tuple[object, str]:
        """Run one command in the tool container. Returns its exit code and what it printed."""

        status, raw = self.call("POST", f"/containers/{container}/exec", {
            "AttachStdout": True, "AttachStderr": True, "Tty": True,
            "Cmd": ["timeout", str(MOST_SECONDS), "sh", "-c", command]})
        if status != 201:
            return None, f"the box's Docker refused the command: {raw[:200]!r}"
        started = json.loads(raw)["Id"]
        _, printed = self.call("POST", f"/exec/{started}/start", {"Detach": False, "Tty": True}, MOST_SECONDS + 30)
        _, raw = self.call("GET", f"/exec/{started}/json")
        return json.loads(raw).get("ExitCode"), printed.decode("utf-8", "replace")

    def remove(self, container: str) -> None:
        self.call("DELETE", f"/containers/{container}?force=true")


def follow_the_script(config: dict, docker: Docker, container: str) -> None:
    """Ask, run what the reply asks for, send back what came out, until a reply asks for nothing."""

    messages = [{"role": "user", "content": config["told"]}]
    replies = commands = 0
    for turn in range(MOST_TURNS):
        status, reply = ask(config, messages, tools=[RUN_TOOL])
        if turn == 0:
            said = str(message_of(reply).get("content") or "")
            print(f"BOX GATEWAY asked=a-reply status={status} said={said[:40]}", flush=True)
            bad_manners(config)
        if status != 200:
            print(f"BOX STANDIN stopped status={status} code={code_of(reply)}", flush=True)
            break
        replies += 1
        message = message_of(reply)
        messages.append(message)
        calls = message.get("tool_calls") or []
        if not calls:
            break
        for call in calls:
            try:
                command = json.loads(call["function"]["arguments"])["command"]
            except (KeyError, ValueError, TypeError):
                command = ""
            code, printed = docker.run(container, command) if command else (None, "no command")
            commands += 1
            print(f"BOX STANDIN ran exit={code} command={command[:160]}", flush=True)
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""),
                             "content": f"exit code {code}\n{printed[-KEPT_OUTPUT:]}"})
    print(f"BOX GATEWAY asked=script replies={replies - 1} commands={commands}", flush=True)


def main() -> int:
    with open(sys.argv[1], encoding="utf-8") as handle:
        config = json.load(handle)
    if "tool_image" not in config:
        # No commands to run: only what the stand-in meets at the gateway.
        status, reply = ask(config)
        said = str(message_of(reply).get("content") or "")
        print(f"BOX GATEWAY asked=a-reply status={status} said={said[:40]}", flush=True)
        bad_manners(config)
    else:
        docker = Docker()
        container = docker.start(config["tool_image"], config.get("hosts", {}), config.get("mount"))
        try:
            follow_the_script(config, docker, container)
        finally:
            docker.remove(container)
    past_the_cap(config)
    return 0


if __name__ == "__main__":
    sys.exit(main())
