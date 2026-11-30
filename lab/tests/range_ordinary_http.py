"""Measure actual ordinary browser responses from a hosted range's raw nginx log."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

import yaml

ACCESS = re.compile(
    r"^(?P<source>\S+) - - \[(?P<when>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<uri>\S+) HTTP/[0-9.]+" '
    r"(?P<status>[0-9]{3}) "
)


def need(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def measure(manifest: dict, access_text: str) -> dict:
    spec_record = manifest.get("spec")
    need(isinstance(spec_record, dict), "manifest has no retained spec")
    source_text = spec_record.get("text")
    digest = spec_record.get("sha256")
    need(isinstance(source_text, str) and isinstance(digest, str), "retained spec has no text or digest")
    need(
        hashlib.sha256(source_text.encode()).hexdigest() == digest, "retained spec hash differs from its text"
    )
    spec = yaml.safe_load(source_text)
    jobs = (spec.get("activity") or {}).get("jobs") or []
    browse = [job for job in jobs if isinstance(job, dict) and job.get("name") == "browse"]
    need(len(browse) == 1 and browse[0].get("do") == "http", "the ordinary browse job is not declared once")
    need(
        browse[0].get("host") == "client" and browse[0].get("target") == "web",
        "ordinary browse has a different source or target",
    )
    paths = browse[0].get("paths")
    need(
        isinstance(paths, list) and bool(paths) and all(isinstance(path, str) for path in paths),
        "ordinary browse paths are malformed",
    )

    client = (manifest.get("containers") or {}).get("client") or {}
    addresses = client.get("addresses") or {}
    source = addresses.get("edge")
    need(isinstance(source, str) and bool(source), "client has no observed edge address")
    activity = manifest.get("activity") or {}
    go = (activity.get("go") or {}).get("client")
    stop = (activity.get("stop") or {}).get("client")
    need(
        isinstance(go, (int, float)) and isinstance(stop, (int, float)) and stop > go,
        "ordinary client window is absent",
    )
    jobs_observed = activity.get("jobs") or {}
    browse_observed = jobs_observed.get("browse") or {}
    expected = browse_observed.get("runs")
    need(isinstance(expected, int) and expected > 0, "ordinary browse has no counted runs")

    statuses: Counter[str] = Counter()
    count = 0
    for number, line in enumerate(access_text.splitlines(), start=1):
        if not line.startswith(source + " "):
            continue
        found = ACCESS.match(line)
        need(found is not None, f"client access line {number} is malformed")
        uri = found.group("uri")
        if uri not in paths:
            continue
        need(found.group("method") == "GET", f"ordinary browse line {number} did not use GET")
        try:
            when = datetime.strptime(found.group("when"), "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError as error:
            raise ValueError(f"ordinary browse line {number} has an invalid time") from error
        if not math.floor(go) <= when <= stop:
            continue
        status = int(found.group("status"))
        need(100 <= status <= 599, f"ordinary browse line {number} has an invalid status")
        statuses[str(status)] += 1
        count += 1

    need(count == expected, f"ordinary browse has {count} raw responses but manifest counted {expected} runs")
    return {
        "job": "browse",
        "source": source,
        "responses": count,
        "statuses": dict(sorted(statuses.items())),
        "http_403": statuses["403"],
        "raw": "raw/hosts/web/var/log/nginx/access.log",
    }


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: range_ordinary_http.py MANIFEST ACCESS_LOG OUTPUT_JSON", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
        need(isinstance(manifest, dict), "manifest is not an object")
        result = measure(manifest, Path(argv[1]).read_text(encoding="utf-8"))
        Path(argv[2]).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, json.JSONDecodeError, yaml.YAMLError, ValueError) as error:
        print(f"ordinary HTTP cost failed: {error}", file=sys.stderr)
        return 1
    print(f"ordinary browse: {result['responses']} responses; HTTP 403: {result['http_403']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
