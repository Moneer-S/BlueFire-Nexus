#!/usr/bin/python3
"""Wazuh active response that ends processes owned by the alerted account.

The stock ``disable-account`` response locks password authentication. This
second, stateless response closes processes of the same non-root account so an
already-open shell does not survive the lock. It deliberately has no timeout
or delete action: range hosts are disposable and the account stays locked for
the rest of the run.
"""

from __future__ import annotations

import json
import pwd
import re
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

LOG = Path("/var/ossec/logs/active-responses.log")
PROGRAM = "active-response/bin/end-account-sessions"
ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,255}\Z")


def _log(path: Path, message: str, clock: Callable[[], datetime]) -> None:
    timestamp = clock().astimezone(timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
    with path.open("a", encoding="utf-8") as target:
        target.write(f"{timestamp} {PROGRAM}: {message}\n")


def _result(
    account: object,
    status: str,
    return_code: int | None = None,
    alert_id: object = None,
) -> str:
    result: dict[str, object] = {"account": account, "status": status}
    if isinstance(alert_id, str):
        result["alert_id"] = alert_id
    if return_code is not None:
        result["return_code"] = return_code
    return json.dumps(
        {
            "version": 1,
            "origin": {"name": "end-account-sessions", "module": "active-response"},
            "command": "result",
            "parameters": {"program": PROGRAM, "bluefire_result": result},
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def handle(
    line: str,
    *,
    log_path: Path = LOG,
    lookup: Callable[[str], pwd.struct_passwd] = pwd.getpwnam,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> int:
    """Apply one add message, returning zero only when session ending was applied."""

    raw = line.rstrip("\n")
    _log(log_path, raw, clock)
    try:
        message = json.loads(raw)
    except (TypeError, ValueError):
        _log(log_path, _result(None, "invalid-json"), clock)
        return 1
    if not isinstance(message, dict) or message.get("version") != 1 or message.get("command") != "add":
        _log(log_path, _result(None, "invalid-message"), clock)
        return 1
    parameters = message.get("parameters")
    alert = parameters.get("alert") if isinstance(parameters, dict) else None
    data = alert.get("data") if isinstance(alert, dict) else None
    alert_id = alert.get("id") if isinstance(alert, dict) else None
    account = data.get("dstuser") if isinstance(data, dict) else None
    if not isinstance(account, str) or not ACCOUNT.fullmatch(account) or account == "root":
        _log(log_path, _result(account, "invalid-account", alert_id=alert_id), clock)
        return 1
    try:
        uid = lookup(account).pw_uid
    except KeyError:
        _log(log_path, _result(account, "unknown-account", alert_id=alert_id), clock)
        return 1
    if uid == 0:
        _log(log_path, _result(account, "root-account", alert_id=alert_id), clock)
        return 1
    completed = runner(["/usr/bin/pkill", "-KILL", "-u", str(uid)], check=False)
    status = {0: "processes-ended", 1: "no-processes"}.get(completed.returncode, "failed")
    _log(log_path, _result(account, status, completed.returncode, alert_id), clock)
    return 0 if completed.returncode in (0, 1) else 1


def main() -> int:
    return handle(sys.stdin.readline())


if __name__ == "__main__":
    sys.exit(main())
