"""Verify the hosted web firewall against its retained JSON audit transactions."""

from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

PACKAGES = {
    "libnginx-mod-http-modsecurity": "1.0.3-1build3",
    "modsecurity-crs": "3.3.5-2",
}
SNAPSHOT = "20261120T000000Z"
RAW = Path("raw/hosts/web/var/log/modsecurity/audit.json")
URI = "/search.php?q=Blue%20mug"
USER_AGENT = "sqlmap/1.8.4#stable (https://sqlmap.org)"
RULES = {"913100", "949110"}


def need(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def transactions(data: bytes) -> list[dict]:
    need(len(data) <= 64 * 1024 * 1024, "ModSecurity audit file exceeded 64 MiB")
    need(not data or data.endswith(b"\n"), "ModSecurity audit file ends inside a transaction")
    result = []
    for number, line in enumerate(data.splitlines(), start=1):
        item = json.loads(line)
        tx = item.get("transaction") if isinstance(item, dict) else None
        need(isinstance(tx, dict), f"audit line {number} has no transaction")
        result.append(tx)
    return result


def view(tx: dict) -> dict:
    request = tx.get("request") or {}
    response = tx.get("response") or {}
    producer = tx.get("producer") or {}
    messages = tx.get("messages") or []
    need(
        isinstance(request, dict) and isinstance(response, dict) and isinstance(producer, dict),
        "audit transaction sections are malformed",
    )
    need(isinstance(messages, list), "audit transaction messages are malformed")
    headers = request.get("headers") or {}
    need(isinstance(headers, dict), "audit request headers are malformed")
    user_agents = [
        value for key, value in headers.items() if isinstance(key, str) and key.lower() == "user-agent"
    ]
    need(len(user_agents) <= 1, "audit request has duplicate User-Agent")
    rules = set()
    for message in messages:
        details = message.get("details") if isinstance(message, dict) else None
        need(isinstance(details, dict), "audit rule message is malformed")
        rule = details.get("ruleId")
        need(isinstance(rule, (str, int)) and str(rule).isdigit(), "audit rule id is malformed")
        rules.add(str(rule))
    status = response.get("http_code")
    need(isinstance(status, (str, int)) and str(status).isdigit(), "audit response status is malformed")
    return {
        "transaction_id": tx.get("unique_id"),
        "source_ip": tx.get("client_ip"),
        "method": request.get("method"),
        "uri": request.get("uri"),
        "user_agent": user_agents[0] if user_agents else None,
        "status": int(status),
        "engine": producer.get("secrules_engine"),
        "rule_ids": rules,
    }


def validate(case: str, manifest: dict, run: Path) -> dict:
    need(
        case
        in {
            "ssh-open",
            "shop-open",
            "shop-raised-rules",
            "ssh-account",
            "both-guards",
            "ssh-fail2ban",
            "shop-fail2ban",
        },
        "unknown hosted case",
    )
    mode = "blocking" if case == "both-guards" else "detection"
    record = manifest.get("web_firewall")
    need(isinstance(record, dict) and record.get("host") == "web", "the existing web host has no firewall")
    need(
        record.get("mode") == mode and record.get("snapshot") == SNAPSHOT,
        "web firewall mode or snapshot differs",
    )
    need(
        record.get("verified") is True and record.get("error") is None,
        "running web firewall was not verified",
    )
    packages = record.get("packages")
    need(isinstance(packages, list) and len(packages) == 2, "web firewall package inventory is incomplete")
    seen = {}
    for item in packages:
        need(isinstance(item, dict), "web firewall package entry is malformed")
        name = item.get("package")
        need(name in PACKAGES and name not in seen, "web firewall package name differs")
        need(
            item.get("declared_version") == PACKAGES[name]
            and item.get("observed_version") == PACKAGES[name]
            and item.get("snapshot") == SNAPSHOT,
            f"{name} did not run at its pin",
        )
        seen[name] = True
    need(set(seen) == set(PACKAGES), "one pinned web firewall package is absent")
    configuration = record.get("configuration")
    need(
        isinstance(configuration, dict) and configuration.get("matches") is True,
        "running ModSecurity config did not match",
    )
    need(
        configuration.get("rule_engine") == ("On" if mode == "blocking" else "DetectionOnly"),
        "running rule engine differs",
    )
    need(
        configuration.get("expected_sha256") == configuration.get("observed_sha256"),
        "running firewall config digest differs",
    )
    need(
        configuration.get("audit_log") == "/var/log/modsecurity/audit.json", "firewall audit location differs"
    )
    config_raw = Path("raw/hosts/web/etc/nginx/bluefire-modsecurity-" + mode + ".conf")
    need(configuration.get("raw_file") == str(config_raw), "firewall config raw path differs")
    config_copy = configuration.get("copy")
    need(
        isinstance(config_copy, dict)
        and config_copy.get("copied") is True
        and not config_copy.get("refused")
        and not config_copy.get("error"),
        "running firewall config was not copied as a regular file",
    )
    config_digest = hashlib.sha256((run / config_raw).read_bytes()).hexdigest()
    need(
        configuration.get("raw_sha256") == config_digest == configuration.get("expected_sha256"),
        "retained running firewall config digest differs",
    )

    audit = record.get("audit")
    need(isinstance(audit, dict), "firewall audit inventory is absent")
    need(
        audit.get("raw_file") == str(RAW) and audit.get("file") == "/var/log/modsecurity/audit.json",
        "firewall raw audit path differs",
    )
    audit_copy = audit.get("copy")
    need(
        isinstance(audit_copy, dict)
        and audit_copy.get("copied") is True
        and not audit_copy.get("refused")
        and not audit_copy.get("error"),
        "firewall audit file was not copied as a regular file",
    )
    data = (run / RAW).read_bytes()
    need(
        audit.get("bytes") == len(data) and audit.get("sha256") == hashlib.sha256(data).hexdigest(),
        "firewall raw audit size or digest differs",
    )
    all_tx = transactions(data)
    if audit.get("transactions") is not None:
        need(audit["transactions"] == len(all_tx), "firewall audit transaction count differs")

    probe = record.get("ordinary_request_probe")
    need(isinstance(probe, dict) and probe.get("requests") == 20, "ordinary firewall request probe is absent")
    need(probe.get("method") == "GET" and probe.get("uri") == "/", "ordinary firewall probe changed target")
    statuses = probe.get("statuses")
    need(
        isinstance(statuses, dict) and sum(statuses.values()) == 20,
        "ordinary firewall statuses do not reconcile",
    )
    for key in ("mean_ms", "median_ms", "max_ms"):
        value = probe.get(key)
        need(
            isinstance(value, (int, float)) and math.isfinite(value) and value >= 0,
            f"ordinary firewall {key} is invalid",
        )

    steps = (manifest.get("path") or {}).get("steps") or []
    tool = next((step for step in steps if step.get("id") == "t01"), None)
    window = record.get("path_window")
    if tool is None:
        need(window is None, "a run without sqlmap claims a path audit window")
        return {
            "mode": mode,
            "audit_transactions": len(all_tx),
            "probe_statuses": statuses,
            "shop_request": None,
        }
    need(
        isinstance(window, dict) and window.get("step") == "t01" and window.get("error") is None,
        "the sqlmap audit window is absent or errored",
    )
    start, end = window.get("start"), window.get("end")
    need(
        isinstance(start, int) and isinstance(end, int) and 0 <= start <= end <= len(data),
        "sqlmap audit cursor is invalid",
    )
    need(end - start == window.get("bytes"), "sqlmap audit window size differs")
    need(
        (start == 0 or data[start - 1 : start] == b"\n") and (end == start or data[end - 1 : end] == b"\n"),
        "sqlmap audit window is not line-aligned",
    )
    attacker_ip = (((manifest.get("containers") or {}).get("attacker") or {}).get("addresses") or {}).get(
        "edge"
    )
    request = window.get("request")
    need(
        request
        == {
            "source_host": "attacker",
            "source_ip": attacker_ip,
            "method": "GET",
            "uri": URI,
            "user_agent": USER_AGENT,
        },
        "sqlmap audit request identity differs",
    )
    candidates = [view(tx) for tx in transactions(data[start:end]) if isinstance(tx, dict)]
    candidates = [
        item
        for item in candidates
        if item["source_ip"] == attacker_ip
        and item["method"] == "GET"
        and item["uri"] == URI
        and item["user_agent"] == USER_AGENT
    ]
    need(bool(candidates), "no exact stock sqlmap request reached ModSecurity")
    expected_status = 403 if mode == "blocking" else 200
    expected_engine = "Enabled" if mode == "blocking" else "DetectionOnly"
    for item in candidates:
        need(
            item["status"] == expected_status,
            "stock sqlmap request did not receive the selected mode's HTTP status",
        )
        need(
            item["engine"] == expected_engine and RULES <= item["rule_ids"],
            "sqlmap request lacks pinned CRS evidence",
        )
    evidence = window.get("evidence")
    need(isinstance(evidence, dict), "sqlmap audit evidence is absent")
    need(
        evidence.get("transaction_id") == candidates[0]["transaction_id"],
        "retained sqlmap transaction differs",
    )
    need(evidence.get("matching_transactions") == len(candidates), "sqlmap transaction count differs")
    need(
        evidence.get("source_ip") == attacker_ip
        and evidence.get("method") == "GET"
        and evidence.get("uri") == URI
        and evidence.get("user_agent") == USER_AGENT
        and evidence.get("status") == expected_status
        and evidence.get("engine") == expected_engine
        and evidence.get("interrupted") is (mode == "blocking")
        and set(evidence.get("rule_ids") or []) == candidates[0]["rule_ids"],
        "manifest sqlmap evidence differs from its retained raw transaction",
    )
    if mode == "blocking":
        block = tool.get("block") or {}
        proof = block.get("evidence") or []
        need(
            block.get("result") == "pass"
            and any(
                item.get("transaction_id") == evidence["transaction_id"]
                for item in proof
                if isinstance(item, dict)
            ),
            "blocked path does not use the same firewall transaction",
        )
    return {
        "mode": mode,
        "audit_transactions": len(all_tx),
        "probe_statuses": statuses,
        "shop_request": {
            "status": expected_status,
            "interrupted": mode == "blocking",
            "matching_transactions": len(candidates),
        },
    }


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print("usage: range_web_firewall.py CASE MANIFEST RUN_FOLDER OUTPUT_JSON", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        need(isinstance(manifest, dict), "manifest is not an object")
        result = validate(argv[0], manifest, Path(argv[2]))
        Path(argv[3]).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as error:
        print(f"hosted web firewall failed: {error}", file=sys.stderr)
        return 1
    print(
        f"web firewall: {result['mode']}; audit transactions: {result['audit_transactions']}; ordinary probe: {result['probe_statuses']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
