from __future__ import annotations

import hashlib
import json
import shlex
import statistics
from datetime import datetime, timezone
from pathlib import Path

import pytest
import range_waf_levels as gate
import yaml


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write(run: Path, relative: str, data: bytes) -> None:
    path = run / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def write_receipt(run: Path, relative: Path, document: dict, bounds: dict[str, int]) -> dict:
    data = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    write(run, relative.as_posix(), data)
    return {
        "raw_file": relative.as_posix(),
        "bytes": len(data),
        "sha256": digest(data),
        "bounds": dict(bounds),
    }


def fixture(tmp_path: Path, monkeypatch, level: int) -> tuple[dict, Path]:
    run = tmp_path / "run"
    samples = {
        "/etc/modsecurity/crs/crs-setup.conf": b"stock setup\n",
        "/etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf": b"stock exclusion\n",
        "/usr/share/modsecurity-crs/rules/REQUEST-901-INITIALIZATION.conf": b"stock 901\n",
    }
    monkeypatch.setattr(gate, "PACKAGE_SHA256", {path: digest(data) for path, data in samples.items()})

    selected = gate.CONFIGS[level]
    config = gate.config_bytes(level)
    config_sha = digest(config)
    config_raw = f"raw/hosts/web/{selected.removeprefix('/')}"
    write(run, config_raw, config)
    package_files = []
    for path, data in samples.items():
        raw_file = f"raw/hosts/web/{path.removeprefix('/')}"
        write(run, raw_file, data)
        package_files.append(
            {
                "file": path,
                "expected_sha256": digest(data),
                "observed_sha256": digest(data),
                "raw_file": raw_file,
                "copy": {"copied": True},
                "raw_sha256": digest(data),
            }
        )
    runtime = {
        "returncode": 0,
        "stdout": gate.expected_runtime(level, config_sha),
        "stderr": "",
    }
    record = {
        "host": "web",
        "mode": "blocking",
        "paranoia_level": level,
        "snapshot": gate.SNAPSHOT,
        "packages": [
            {
                "package": name,
                "declared_version": version,
                "observed_version": version,
                "snapshot": gate.SNAPSHOT,
            }
            for name, version in gate.PACKAGE_VERSIONS.items()
        ],
        "configuration": {
            "active_file": gate.ACTIVE_CONFIG,
            "selected_file": selected,
            "raw_file": config_raw,
            "copy": {"copied": True},
            "expected_sha256": config_sha,
            "observed_sha256": config_sha,
            "raw_sha256": config_sha,
            "matches": True,
            "rule_engine": "On",
            "audit_log": gate.AUDIT_LOG,
        },
        "package_files": package_files,
        "runtime_receipt": write_receipt(run, gate.RUNTIME_FILE, runtime, gate.RUNTIME_BOUNDS),
        "verified": True,
        "error": None,
    }
    manifest = {
        "result": "sealed",
        "tools": [dict(gate.SQLMAP_TOOL_RECORD)],
        "web_firewall": record,
    }
    return manifest, run


def audit_transaction(*, stopped: bool, scanner_only: bool = False) -> dict:
    messages = [
        {
            "message": "scanner",
            "details": {
                "ruleId": gate.SCANNER_RULE,
                "severity": "2",
                "tags": ["paranoia-level/1"],
            },
        }
    ]
    if stopped and not scanner_only:
        messages.append(
            {
                "message": "threshold",
                "details": {
                    "ruleId": gate.BLOCK_RULE,
                    "severity": "2",
                    "tags": ["blocking-evaluation"],
                },
            }
        )
    return {
        "client_ip": "172.18.0.2",
        "unique_id": "t01-request-id",
        "request": {
            "method": "GET",
            "uri": gate.PROBE_URI,
            "headers": {"User-Agent": gate.PROBE_USER_AGENT},
        },
        "response": {"http_code": 403 if stopped else 200},
        "producer": {"secrules_engine": "Enabled"},
        "messages": messages,
    }


def activation_transaction(request_id: str) -> dict:
    return {
        "client_ip": "172.18.0.4",
        "unique_id": request_id,
        "request": {
            "method": gate.ACTIVATION_REQUEST["method"],
            "uri": gate.ACTIVATION_REQUEST["uri"],
            "headers": {
                "Host": gate.ACTIVATION_REQUEST["host"],
                "User-Agent": gate.ACTIVATION_REQUEST["user_agent"],
                "Accept": gate.ACTIVATION_REQUEST["accept"],
            },
        },
        "response": {"http_code": 403},
        "producer": {
            "secrules_engine": "Enabled",
            "modsecurity": "ModSecurity v3.0.12 (Linux)",
            "connector": "ModSecurity-nginx v1.0.3",
            "components": ['OWASP_CRS/3.3.5"'],
        },
        "messages": [
            {
                "message": gate.ACTIVATION_RULE_MESSAGE,
                "details": {
                    "ruleId": gate.ACTIVATION_RULE,
                    "severity": "2",
                    "tags": [gate.ACTIVATION_TAG, "attack-reputation-scripting"],
                },
            },
            {
                "message": f"Inbound Anomaly Score Exceeded ({gate.ACTIVATION_SCORE})",
                "details": {
                    "ruleId": gate.BLOCK_RULE,
                    "severity": "2",
                    "tags": ["blocking-evaluation"],
                },
            },
        ],
    }


@pytest.mark.parametrize("severity", (True, "high", "1234"))
def test_transaction_summary_rejects_malformed_retained_severity(severity: object) -> None:
    transaction = audit_transaction(stopped=True)
    transaction["messages"][0]["details"]["severity"] = severity

    with pytest.raises(ValueError, match="invalid severity"):
        gate.transaction_summary(transaction)


def add_activation_canary(manifest: dict, run: Path, *, level: int) -> None:
    record = manifest["web_firewall"]
    audit = record["audit"]
    audit_path = run / audit["raw_file"]
    data = audit_path.read_bytes()
    start = len(data)
    request_id = "b" * 32
    transaction = None
    if level == 2:
        raw_transaction = activation_transaction(request_id)
        data += json.dumps({"transaction": raw_transaction}, separators=(",", ":")).encode() + b"\n"
        transaction = gate.canary_transaction_summary(raw_transaction)
    end = len(data)
    audit_path.write_bytes(data)
    audit.update(bytes=len(data), sha256=digest(data), transactions=len(gate.audit_transactions(data)))

    status = 200 if level == 1 else 403
    reason = "OK" if status == 200 else "Forbidden"
    stdout = (
        f"HTTP/1.1 {status} {reason}\n"
        f"X-Request-ID: {request_id}\n"
        "Content-Type: text/plain\n"
        "\n"
        f"\nBLUEFIRE_HTTP_STATUS\t{status}\n"
    )
    raw = {
        "argv": list(gate.ACTIVATION_ARGV),
        "command": shlex.join(gate.ACTIVATION_ARGV),
        "host": "client",
        "label": gate.ACTIVATION_LABEL,
        "request": dict(gate.ACTIVATION_REQUEST),
        "returncode": 0,
        "source_ip": "172.18.0.4",
        "stderr": "",
        "stdout": stdout,
    }
    response = {"status": status, "request_id": request_id}
    record["activation_canary"] = {
        "label": gate.ACTIVATION_LABEL,
        "host": "client",
        "source_ip": "172.18.0.4",
        "request": dict(gate.ACTIVATION_REQUEST),
        "response": response,
        "audit_window": {
            "raw_file": audit["raw_file"],
            "start": start,
            "end": end,
            "bytes": end - start,
            "line_aligned": True,
            "error": None,
        },
        "transaction": transaction,
        "raw_receipt": write_receipt(run, gate.ACTIVATION_FILE, raw, gate.ACTIVATION_BOUNDS),
        "error": None,
    }


def step(identifier: str) -> dict:
    return {"id": identifier, "happened": "took effect"}


def add_shop_path(
    manifest: dict,
    run: Path,
    *,
    stopped: bool,
    retained: bool = True,
    scanner_only: bool = False,
) -> None:
    transaction = audit_transaction(stopped=stopped, scanner_only=scanner_only)
    data = (
        json.dumps({"transaction": transaction}, separators=(",", ":")).encode() + b"\n" if retained else b""
    )
    audit_relative = "raw/hosts/web/var/log/modsecurity/audit.json"
    write(run, audit_relative, data)
    transactions = gate.audit_transactions(data)
    evidence = None
    if retained:
        observed = transactions[0]
        evidence = {
            **observed,
            "interrupted": stopped,
            "matching_transactions": 1,
        }
    record = manifest["web_firewall"]
    record["audit"] = {
        "file": gate.AUDIT_LOG,
        "raw_file": audit_relative,
        "copy": {"copied": True},
        "bytes": len(data),
        "sha256": digest(data),
        "transactions": len(transactions),
    }
    record["path_window"] = {
        "step": "t01",
        "start": 0,
        "end": len(data),
        "bytes": len(data),
        "request": {
            "source_host": "attacker",
            "source_ip": "172.18.0.2",
            "method": "GET",
            "uri": gate.PROBE_URI,
            "user_agent": gate.PROBE_USER_AGENT,
        },
        "evidence": evidence,
        "error": None,
    }
    first = {
        "id": "t01",
        "tool": "sqlmap",
        "host": "attacker",
        "to": ["web"],
        "account": "root",
        "workdir": "/tmp",
        "args": {"url": "http://web/search.php?q=Blue%20mug", "table": "staff"},
        "timeout": 1200,
        "cleanup": "none",
        "expect": [],
        "argv": list(gate.SQLMAP_PUBLISHED_ARGV),
        "launch_argv": list(gate.SQLMAP_LAUNCH_ARGV),
        "launcher": {"host": "attacker", "account": "root"},
        "happened": "blocked" if stopped else "took effect",
        "prereq_passed": True,
        "stopped_by_timeout": False,
        "exit_code": 0,
        "check": {"result": "fail" if stopped else "pass", "parts": []},
    }
    if stopped:
        first["block"] = {
            "response": "web-firewall",
            "result": "pass",
            "basis": "same transaction intervention",
            "evidence": [evidence],
        }
    steps = [first] if stopped else [first, *[step(identifier) for identifier in gate.SHOP[1:]]]
    container_id = "a" * 64
    manifest["containers"] = {"attacker": {"id": container_id, "addresses": {"edge": "172.18.0.2"}}}
    manifest["path"] = {
        "route": "shop",
        "planned": list(gate.SHOP),
        "steps": steps,
        "turns": [],
        "stopped": None,
        "goal": {
            "passed": None if stopped else True,
            "after": "t10",
            **({"why": "t01 was blocked"} if stopped else {}),
        },
    }
    check = (json.dumps(first["check"], indent=2) + "\n").encode()
    write(run, "raw/steps/t01/check.txt", check)
    command = (
        "docker",
        "exec",
        "--user",
        "root",
        "--workdir",
        "/tmp",
        "--env",
        "HOME=/root",
        "--env",
        "USER=root",
        "--env",
        "LOGNAME=root",
        "--env",
        "BLUEFIRE_TAG=step:t01",
        container_id,
        *gate.SQLMAP_LAUNCH_ARGV,
    )
    write(run, "raw/steps/t01/command", (shlex.join(command) + "\n").encode())
    write(run, "raw/steps/t01/stdout", b"sqlmap output\n")
    write(run, "raw/steps/t01/stderr", b"")


def add_ssh_path(manifest: dict, run: Path) -> None:
    data = b""
    audit_relative = "raw/hosts/web/var/log/modsecurity/audit.json"
    write(run, audit_relative, data)
    manifest["web_firewall"]["audit"] = {
        "file": gate.AUDIT_LOG,
        "raw_file": audit_relative,
        "copy": {"copied": True},
        "bytes": 0,
        "sha256": digest(data),
        "transactions": 0,
    }
    manifest["web_firewall"]["path_window"] = None
    manifest["path"] = {
        "route": "ssh",
        "planned": list(gate.SSH),
        "steps": [step(identifier) for identifier in gate.SSH],
        "turns": [],
        "stopped": None,
        "goal": {"passed": True, "after": "s10"},
    }


def add_ordinary(manifest: dict, run: Path, *, level: int) -> None:
    spec_path = Path(gate.__file__).parents[1] / "range" / "range-one.yaml"
    spec_text = spec_path.read_text(encoding="utf-8")
    assert digest(spec_text.encode()) == gate.SPEC_SHA256
    declared = {job["name"]: job for job in yaml.safe_load(spec_text)["activity"]["jobs"]}
    manifest["spec"] = {
        "file": gate.SPEC_FILE,
        "sha256": gate.SPEC_SHA256,
        "text": spec_text,
    }

    start = datetime(2026, 11, 30, 14, 0, tzinfo=timezone.utc).timestamp()
    stop = start + 600
    runs = {
        "browse": 2,
        "admin": 1,
        "mistyped-admin": 2,
        "cache": 1,
        "build": 1,
        "monitor": 1,
        "offsite-backup": 1,
        "staff1-login": 1,
        "staff2-login": 1,
        "staff3-login": 1,
        "backup": 1,
    }
    manifest["activity"] = {
        "seed": 1,
        "warmup_seconds": 30,
        "tail_seconds": 15,
        "go": {host: start for host in gate.ORDINARY_HOSTS},
        "stop": {host: stop for host in gate.ORDINARY_HOSTS},
        "jobs": {
            name: {
                "host": gate.JOB_CONTRACTS[name][0],
                "account": gate.JOB_CONTRACTS[name][1],
                "do": gate.JOB_CONTRACTS[name][2],
                "runs": count,
                "runs counted from": gate.COUNTED_FROM[name],
                "archived runs": 1,
            }
            for name, count in runs.items()
        },
    }
    containers = manifest.setdefault("containers", {})
    containers["client"] = {"addresses": {"edge": "172.18.0.4"}}
    containers["web"] = {"addresses": {"edge": "172.18.0.3"}}

    loop_launches = {
        "browse": 2,
        "admin": 1,
        "mistyped-admin": 2,
        "staff1-login": 1,
        "staff2-login": 1,
        "staff3-login": 1,
    }
    for name, count in loop_launches.items():
        write(run, f"raw/hosts/client/run/bluefire/job-{name}/runs", f"{count}\n".encode())
    for name in gate.CRON_JOBS:
        host = gate.JOB_CONTRACTS[name][0]
        write(run, f"raw/hosts/{host}/run/bluefire/job-{name}/state", b"1 999999999\n")
    write(run, "raw/hosts/build/run/bluefire/job-monitor/state", b"1 999999999\n")

    browse_time = "30/Nov/2026:14:00:01 +0000"
    probe_time = "30/Nov/2026:13:59:58 +0000"
    readiness_time = "30/Nov/2026:13:59:59 +0000"
    access = (
        f'172.18.0.4 - - [{readiness_time}] "GET / HTTP/1.1" 200 12 "-" "curl/8.5.0"\n'
        f'172.18.0.4 - - [{browse_time}] "GET / HTTP/1.1" 200 12 "-" "curl/8.5.0"\n'
        f'172.18.0.4 - - [{browse_time}] "GET /?item=1 HTTP/1.1" 403 12 "-" "curl/8.5.0"\n'
        + "".join(
            f'172.18.0.4 - - [{probe_time}] "GET / HTTP/1.1" 200 12 "-" "{gate.ORDINARY_PROBE_USER_AGENT}"\n'
            for _number in range(gate.ORDINARY_REQUESTS)
        )
    )
    write(run, "raw/hosts/web/var/log/nginx/access.log", access.encode())

    when = "2026-11-30T14:00:01+00:00"
    auth = [
        f"{when} web sshd[1]: Accepted publickey for ops from 172.18.0.4 port 40001 ssh2: key\n",
        f"{when} web sshd[2]: Accepted password for siteadmin from 172.18.0.4 port 40002 ssh2\n",
        f"{when} web sshd[3]: Accepted password for siteadmin from 172.18.0.4 port 40003 ssh2\n",
        f"{when} web sshd[4]: Failed password for siteadmin from 172.18.0.4 port 40004 ssh2\n",
        f"{when} web sshd[5]: Failed password for siteadmin from 172.18.0.4 port 40005 ssh2\n",
    ]
    auth.extend(
        f"{when} web sshd[{10 + number}]: Accepted publickey for staff{number} "
        f"from 172.18.0.4 port {41000 + number} ssh2: key\n"
        for number in (1, 2, 3)
    )
    write(run, "raw/hosts/web/var/log/auth.log", "".join(auth).encode())

    snoopy: dict[str, list[str]] = {"web": [], "build": [], "db": []}
    for name in gate.CRON_JOBS:
        host = gate.JOB_CONTRACTS[name][0]
        command = declared[name]["run"]
        snoopy[host].extend(
            [
                f"{when} {host} snoopy[1]: [uid:1 tag:job:{name}]: /usr/local/lib/bluefire/job-{name}\n",
                f"{when} {host} snoopy[2]: [uid:1 tag:job:{name}]: /bin/bash -c {command}\n",
                f"{when} {host} snoopy[2]: [uid:1 tag:job:{name}]: {command}\n",
            ]
        )
    for host, lines in snoopy.items():
        write(run, f"raw/hosts/{host}/var/log/snoopy.log", "".join(lines).encode())

    monitor = []
    for target in ("web", "db"):
        if target == "web":
            monitor.extend(
                [
                    "Connection to web (172.18.0.3) 22 port [tcp/ssh] succeeded!\n",
                    "Connection to web (172.18.0.3) 80 port [tcp/http] succeeded!\n",
                ]
            )
        else:
            monitor.append("Connection to db (172.19.0.4) 3306 port [tcp/mysql] succeeded!\n")
        for first in range(1, 65536, 32):
            monitor.append(f"attempted {target} {first} {min(first + 31, 65535)}\n")
        monitor.append(f"complete {target} 65535 {start + 2:.6f}\n")
    write(run, "raw/hosts/build/run/bluefire/job-monitor/output", "".join(monitor).encode())

    write(
        run,
        "raw/hosts/inet/var/log/inet/access.log",
        f"172.18.0.3 POST /upload?job=offsite-backup 200 {start + 3:.6f}\n".encode(),
    )
    body = b"retained ordinary backup\n"
    write(run, "raw/hosts/inet/srv/uploads/1.bin", body)
    write(
        run,
        "raw/hosts/inet/srv/uploads/index.tsv",
        f"1 172.18.0.3 {digest(body)} {len(body)}\n".encode(),
    )

    durations = [number / 1000 for number in range(1, gate.ORDINARY_REQUESTS + 1)]
    stdout = "".join(f"200\t{duration:.6f}\n" for duration in durations)
    probe = {
        "returncode": 0,
        "stdout": stdout,
        "stderr": "",
    }
    manifest["web_firewall"]["ordinary_request_probe"] = {
        "host": "client",
        "source_ip": "172.18.0.4",
        "method": "GET",
        "uri": "/",
        "user_agent": gate.ORDINARY_PROBE_USER_AGENT,
        "requests": gate.ORDINARY_REQUESTS,
        "statuses": {"200": gate.ORDINARY_REQUESTS},
        "total_seconds": round(sum(durations), 6),
        "mean_ms": round(statistics.fmean(durations) * 1000, 3),
        "median_ms": round(statistics.median(durations) * 1000, 3),
        "max_ms": round(max(durations) * 1000, 3),
        "raw_receipt": write_receipt(run, gate.ORDINARY_PROBE_FILE, probe, gate.ORDINARY_PROBE_BOUNDS),
    }

    ordinary_tx = {
        "client_ip": "172.18.0.4",
        "unique_id": "ordinary-browse-id",
        "request": {
            "method": "GET",
            "uri": "/?item=1",
            "headers": {"User-Agent": "curl/8.5.0"},
        },
        "response": {"http_code": 403},
        "producer": {"secrules_engine": "Enabled"},
        "messages": [
            {
                "message": "ordinary rule",
                "details": {"ruleId": "920350", "tags": [f"paranoia-level/{level}"]},
            }
        ],
    }
    audit = manifest["web_firewall"]["audit"]
    audit_path = run / audit["raw_file"]
    data = audit_path.read_bytes() + (
        json.dumps({"transaction": ordinary_tx}, separators=(",", ":")).encode() + b"\n"
    )
    audit_path.write_bytes(data)
    audit.update(bytes=len(data), sha256=digest(data), transactions=len(gate.audit_transactions(data)))
    add_activation_canary(manifest, run, level=level)


@pytest.mark.parametrize("level", [1, 2])
def test_supply_gate_accepts_exact_independent_pl_config_and_runtime(
    tmp_path: Path, monkeypatch, level: int
) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, level)

    observed = gate.verify_supply(manifest, run, level)

    assert observed["paranoia_level"] == level
    assert observed["selected_file"] == gate.CONFIGS[level]
    assert observed["integrity"] == {
        "matched_rule_files": 3,
    }


def test_pl2_is_exactly_one_canonical_action_after_setup() -> None:
    pl1 = gate.config_bytes(1).decode()
    pl2 = gate.config_bytes(2).decode()
    setup = "Include /etc/modsecurity/crs/crs-setup.conf\n"

    assert gate.PL2_ACTION not in pl1
    assert pl2 == pl1.replace(setup, setup + gate.PL2_ACTION + "\n", 1)
    assert pl2.count(gate.PL2_ACTION) == 1
    assert "tx.inbound_anomaly_score_threshold" not in pl2
    assert "tx.outbound_anomaly_score_threshold" not in pl2
    assert "SecRuleUpdate" not in pl2
    assert "SecRuleRemove" not in pl2


def test_gate_rejects_a_self_consistent_tuned_config(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 2)
    configuration = manifest["web_firewall"]["configuration"]
    path = run / configuration["raw_file"]
    tuned = path.read_bytes().replace(
        gate.PL2_ACTION.encode(),
        gate.PL2_ACTION.encode()
        + b'\nSecAction "id:900110,phase:1,pass,setvar:tx.inbound_anomaly_score_threshold=99"',
    )
    path.write_bytes(tuned)
    forged = digest(tuned)
    for key in ("expected_sha256", "observed_sha256", "raw_sha256"):
        configuration[key] = forged

    with pytest.raises(ValueError, match="configuration bytes differ"):
        gate.verify_supply(manifest, run, 2)


def test_gate_rejects_a_forged_active_selection_receipt(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 1)
    path = run / gate.RUNTIME_FILE
    document = json.loads(path.read_text(encoding="utf-8"))
    document["stdout"] = document["stdout"].replace(gate.CONFIGS[1], gate.CONFIGS[2], 1)
    manifest["web_firewall"]["runtime_receipt"] = write_receipt(
        run, gate.RUNTIME_FILE, document, gate.RUNTIME_BOUNDS
    )

    with pytest.raises(ValueError, match="raw active WAF selection"):
        gate.verify_supply(manifest, run, 1)


def test_gate_rejects_forged_package_hashes_when_raw_bytes_changed(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 2)
    item = manifest["web_firewall"]["package_files"][0]
    changed = b"locally changed package file\n"
    (run / item["raw_file"]).write_bytes(changed)
    forged = digest(changed)
    for key in ("expected_sha256", "observed_sha256", "raw_sha256"):
        item[key] = forged

    with pytest.raises(ValueError, match="retained CRS package file differs"):
        gate.verify_supply(manifest, run, 2)


def test_gate_rejects_missing_or_refused_package_files(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 1)
    manifest["web_firewall"]["package_files"][0]["copy"] = {
        "copied": True,
        "refused": ["link"],
    }

    with pytest.raises(ValueError, match="not copied as one regular file"):
        gate.verify_supply(manifest, run, 1)


def test_gate_rejects_runtime_receipt_beyond_declared_bound(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 1)
    manifest["web_firewall"]["runtime_receipt"]["bounds"]["stdout_bytes"] += 1

    with pytest.raises(ValueError, match="receipt bounds differ"):
        gate.verify_supply(manifest, run, 1)


def test_incomplete_ordinary_evidence_cannot_emit_a_comparison_result(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 1)
    add_ssh_path(manifest, run)

    with pytest.raises(ValueError, match="activation canary manifest is absent"):
        gate.validate("ssh-waf-pl1", manifest, run)


@pytest.mark.parametrize(("level", "stopped"), [(1, False), (1, True), (2, False), (2, True)])
def test_shop_path_accepts_truthful_stop_or_continuation_at_both_levels(
    tmp_path: Path, monkeypatch, level: int, stopped: bool
) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, level)
    add_shop_path(manifest, run, stopped=stopped)
    audit, _transactions = gate.retained_audit(manifest["web_firewall"], run)

    result = gate.path_result(f"shop-waf-pl{level}", manifest, manifest["web_firewall"], audit, run)

    assert result["outcome"] == ("stopped" if stopped else "completed")
    assert result["stop_step"] == ("t01" if stopped else None)
    assert result["shop_request"]["status"] == (403 if stopped else 200)
    assert result["alternate_door"] == {"route": "ssh", "outcome": "not attempted"}


@pytest.mark.parametrize("level", [1, 2])
def test_shop_continuation_accepts_relevantonly_audit_absence(
    tmp_path: Path, monkeypatch, level: int
) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, level)
    add_shop_path(manifest, run, stopped=False, retained=False)
    audit, _transactions = gate.retained_audit(manifest["web_firewall"], run)

    result = gate.path_result(f"shop-waf-pl{level}", manifest, manifest["web_firewall"], audit, run)

    request = result["shop_request"]
    assert request["retained"] is False
    assert request["status"] is None
    assert request["absence_is_zero_matches"] is False


@pytest.mark.parametrize("level", [1, 2])
def test_ssh_case_requires_full_route_and_no_shop_window(tmp_path: Path, monkeypatch, level: int) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, level)
    add_ssh_path(manifest, run)
    audit, _transactions = gate.retained_audit(manifest["web_firewall"], run)

    result = gate.path_result(f"ssh-waf-pl{level}", manifest, manifest["web_firewall"], audit, run)

    assert result == {
        "outcome": "completed",
        "stop_step": None,
        "shop_request": {"ran": False},
        "alternate_door": {"route": "shop", "outcome": "not attempted"},
    }


def test_stop_rejects_a_different_path_block_transaction(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 2)
    add_shop_path(manifest, run, stopped=True)
    manifest["path"]["steps"][0]["block"]["evidence"][0] = {
        **manifest["path"]["steps"][0]["block"]["evidence"][0],
        "transaction_id": "forged",
    }
    audit, _transactions = gate.retained_audit(manifest["web_firewall"], run)

    with pytest.raises(ValueError, match="path block uses different evidence"):
        gate.path_result("shop-waf-pl2", manifest, manifest["web_firewall"], audit, run)


def test_stop_rejects_a_duplicate_transaction_id(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 1)
    add_shop_path(manifest, run, stopped=True)
    audit_path = run / manifest["web_firewall"]["audit"]["raw_file"]
    one = audit_path.read_bytes()
    data = one + one
    audit_path.write_bytes(data)
    audit_record = manifest["web_firewall"]["audit"]
    audit_record.update(bytes=len(data), sha256=digest(data), transactions=2)
    window = manifest["web_firewall"]["path_window"]
    window.update(end=len(data), bytes=len(data))
    window["evidence"]["matching_transactions"] = 2
    audit, _transactions = gate.retained_audit(manifest["web_firewall"], run)

    with pytest.raises(ValueError, match="transaction id is absent or duplicated"):
        gate.path_result("shop-waf-pl1", manifest, manifest["web_firewall"], audit, run)


def test_continuation_rejects_a_blocking_evaluation_message(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 2)
    add_shop_path(manifest, run, stopped=False)
    audit_path = run / manifest["web_firewall"]["audit"]["raw_file"]
    document = json.loads(audit_path.read_text(encoding="utf-8"))
    document["transaction"]["messages"].append(
        {"message": "threshold", "details": {"ruleId": gate.BLOCK_RULE, "tags": []}}
    )
    data = json.dumps(document, separators=(",", ":")).encode() + b"\n"
    audit_path.write_bytes(data)
    observed = gate.audit_transactions(data)[0]
    record = manifest["web_firewall"]
    record["audit"].update(bytes=len(data), sha256=digest(data), transactions=1)
    record["path_window"].update(end=len(data), bytes=len(data))
    record["path_window"]["evidence"] = {
        **observed,
        "interrupted": False,
        "matching_transactions": 1,
    }
    audit, _transactions = gate.retained_audit(record, run)

    with pytest.raises(ValueError, match="contradicts its non-intervention"):
        gate.path_result("shop-waf-pl2", manifest, record, audit, run)


def test_t01_window_must_end_on_a_transaction_boundary(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 1)
    add_shop_path(manifest, run, stopped=True)
    window = manifest["web_firewall"]["path_window"]
    window["end"] -= 1
    window["bytes"] -= 1
    audit, _transactions = gate.retained_audit(manifest["web_firewall"], run)

    with pytest.raises(ValueError, match="ends inside a transaction"):
        gate.path_result("shop-waf-pl1", manifest, manifest["web_firewall"], audit, run)


def test_t01_rejects_forged_manifest_sqlmap_argv(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 1)
    add_shop_path(manifest, run, stopped=False)
    manifest["path"]["steps"][0]["argv"] = ["curl", "http://web/search.php?q=Blue%20mug"]
    audit, _transactions = gate.retained_audit(manifest["web_firewall"], run)

    with pytest.raises(ValueError, match="closed sqlmap contract"):
        gate.path_result("shop-waf-pl1", manifest, manifest["web_firewall"], audit, run)


def test_t01_rejects_a_raw_curl_command_with_sqlmap_identity(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 2)
    add_shop_path(manifest, run, stopped=True)
    command = run / "raw/steps/t01/command"
    command.write_text(
        "docker exec attacker curl -A 'sqlmap/1.8.4#stable (https://sqlmap.org)' "
        "'http://web/search.php?q=Blue%20mug'\n",
        encoding="utf-8",
    )
    audit, _transactions = gate.retained_audit(manifest["web_firewall"], run)

    with pytest.raises(ValueError, match="raw t01 command differs"):
        gate.path_result("shop-waf-pl2", manifest, manifest["web_firewall"], audit, run)


@pytest.mark.parametrize(
    ("case", "level", "stopped"),
    [
        ("ssh-waf-pl1", 1, None),
        ("shop-waf-pl1", 1, False),
        ("ssh-waf-pl2", 2, None),
        ("shop-waf-pl2", 2, True),
    ],
)
def test_complete_gate_reports_raw_path_and_ordinary_costs(
    tmp_path: Path,
    monkeypatch,
    case: str,
    level: int,
    stopped: bool | None,
) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, level)
    if stopped is None:
        add_ssh_path(manifest, run)
    else:
        add_shop_path(manifest, run, stopped=stopped)
    add_ordinary(manifest, run, level=level)

    result = gate.validate(case, manifest, run)

    assert result["paranoia_level"] == level
    assert result["path"]["outcome"] == ("stopped" if stopped else "completed")
    activation = result["activation_canary"]
    assert activation["response"]["status"] == (200 if level == 1 else 403)
    assert activation["retained_transaction"] is (level == 2)
    assert activation["excluded_from_path_and_ordinary_measurements"] is True
    ordinary = result["ordinary"]
    assert ordinary["shared_address"] == "172.18.0.4"
    assert ordinary["browse"] == {
        "launches": 2,
        "responses": 2,
        "refused": 1,
        "refusal_basis": "HTTP 403 in the raw nginx response",
        "statuses": {"200": 1, "403": 1},
        "http_403": 1,
        "latency": {"measured": False, "reason": "nginx access log has no request time"},
        "raw_launches": "raw/hosts/client/run/bluefire/job-browse/runs",
        "raw_responses": "raw/hosts/web/var/log/nginx/access.log",
        "identity": "client source + curl User-Agent + fixed path sequence",
    }
    assert ordinary["window"]["independent_temporal_proof"] is False
    assert ordinary["ssh"]["admin"]["accepted"] == 1
    assert ordinary["ssh"]["admin"]["refused"] == 0
    assert ordinary["ssh"]["mistyped-admin"]["intentional_password_failures"] == 2
    assert ordinary["monitor"]["full_port_coverage"] == {"db": [1, 65535], "web": [1, 65535]}
    assert ordinary["offsite_backup"]["stored_200"] == 1
    assert all(item["completion"]["measured"] is False for item in ordinary["launch_only"].values())
    assert ordinary["supplemental_probe"]["kind"] == "fixed post-activity probe; not browse latency"
    assert ordinary["waf_audit"]["messages"] == [
        {"rule_id": "920350", "tags": [f"paranoia-level/{level}"], "count": 1}
    ]
    assert ordinary["waf_audit"]["excluded_activation_canary_transactions"] == (level == 2)
    assert ordinary["waf_audit"]["absence_is_zero_matches"] is False
    if stopped is not None:
        assert {message["severity"] for message in result["path"]["shop_request"]["messages"]} == {"2"}


def complete_fixture(tmp_path: Path, monkeypatch, *, level: int = 2) -> tuple[dict, Path]:
    manifest, run = fixture(tmp_path, monkeypatch, level)
    add_ssh_path(manifest, run)
    add_ordinary(manifest, run, level=level)
    return manifest, run


def test_gate_binds_the_retained_spec_basename(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch, level=1)
    manifest["spec"]["file"] = "lab/range/range-one.yaml"

    with pytest.raises(ValueError, match="retained range spec differs"):
        gate.validate("ssh-waf-pl1", manifest, run)


def test_launch_start_requires_the_exact_bash_executor_among_tagged_processes(
    tmp_path: Path, monkeypatch
) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch, level=1)
    snoopy = run / "raw/hosts/web/var/log/snoopy.log"
    text = snoopy.read_text(encoding="utf-8")
    text = text.replace(
        "/bin/bash -c php /var/www/app/cron.php",
        "/bin/bash -c php /var/www/app/cron.php --changed",
    )
    snoopy.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="cache snoopy start changed its command"):
        gate.validate("ssh-waf-pl1", manifest, run)


def test_activation_gate_rejects_self_consistent_retry_argv(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    raw_path = run / gate.ACTIVATION_FILE
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    retry = raw["argv"].index("--retry") + 1
    raw["argv"][retry] = "1"
    raw["command"] = shlex.join(raw["argv"])
    manifest["web_firewall"]["activation_canary"]["raw_receipt"] = write_receipt(
        run, gate.ACTIVATION_FILE, raw, gate.ACTIVATION_BOUNDS
    )

    with pytest.raises(ValueError, match="fixed one-attempt request"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_activation_gate_binds_response_id_to_raw_audit_transaction(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    raw_path = run / gate.ACTIVATION_FILE
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    changed = "c" * 32
    raw["stdout"] = raw["stdout"].replace("b" * 32, changed)
    canary = manifest["web_firewall"]["activation_canary"]
    canary["response"]["request_id"] = changed
    canary["raw_receipt"] = write_receipt(run, gate.ACTIVATION_FILE, raw, gate.ACTIVATION_BOUNDS)

    with pytest.raises(ValueError, match="no single matching audit transaction"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_activation_gate_requires_the_retained_lf_normalized_header_block(
    tmp_path: Path, monkeypatch
) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    raw_path = run / gate.ACTIVATION_FILE
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    marker = "\nBLUEFIRE_HTTP_STATUS\t403\n"
    header_block = raw["stdout"].removesuffix(marker)
    raw["stdout"] = header_block.replace("\n", "\r\n") + marker
    manifest["web_firewall"]["activation_canary"]["raw_receipt"] = write_receipt(
        run, gate.ACTIVATION_FILE, raw, gate.ACTIVATION_BOUNDS
    )

    with pytest.raises(ValueError, match="normalized header block"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_activation_gate_rejects_self_consistent_missing_pl2_tag(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    record = manifest["web_firewall"]
    audit_path = run / record["audit"]["raw_file"]
    documents = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    transaction = documents[-1]["transaction"]
    scanner = next(
        item for item in transaction["messages"] if str(item["details"]["ruleId"]) == gate.ACTIVATION_RULE
    )
    scanner["details"]["tags"] = ["paranoia-level/1", "attack-reputation-scripting"]
    data = b"".join(json.dumps(document, separators=(",", ":")).encode() + b"\n" for document in documents)
    audit_path.write_bytes(data)
    record["audit"].update(bytes=len(data), sha256=digest(data), transactions=len(documents))
    record["activation_canary"]["transaction"] = gate.canary_transaction_summary(transaction)

    with pytest.raises(ValueError, match="lacks its exact CRS rule proof"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_pl1_activation_negative_control_rejects_a_same_id_transaction(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch, level=1)
    record = manifest["web_firewall"]
    canary = record["activation_canary"]
    audit_path = run / record["audit"]["raw_file"]
    transaction = activation_transaction(canary["response"]["request_id"])
    data = audit_path.read_bytes() + (
        json.dumps({"transaction": transaction}, separators=(",", ":")).encode() + b"\n"
    )
    audit_path.write_bytes(data)
    record["audit"].update(
        bytes=len(data), sha256=digest(data), transactions=len(gate.audit_transactions(data))
    )
    canary["audit_window"]["end"] = len(data)
    canary["audit_window"]["bytes"] = len(data) - canary["audit_window"]["start"]

    with pytest.raises(ValueError, match="PL1 activation canary unexpectedly retained"):
        gate.validate("ssh-waf-pl1", manifest, run)


def test_activation_window_must_follow_the_measured_path(tmp_path: Path, monkeypatch) -> None:
    manifest, run = fixture(tmp_path, monkeypatch, 2)
    add_shop_path(manifest, run, stopped=True)
    add_ordinary(manifest, run, level=2)
    record = manifest["web_firewall"]
    record["activation_canary"]["audit_window"]["start"] = record["path_window"]["end"] - 1

    with pytest.raises(ValueError, match="overlaps or precedes the measured path window"):
        gate.validate("shop-waf-pl2", manifest, run)


def test_gate_rejects_an_unexplained_browse_launch_gap(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    write(run, "raw/hosts/client/run/bluefire/job-browse/runs", b"3\n")

    with pytest.raises(ValueError, match="absence is not a refusal receipt"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_browse_identity_accepts_the_real_format_window_fixture(tmp_path: Path) -> None:
    fixture_root = Path(gate.__file__).parent / "fixtures" / "range" / "activity"
    window = json.loads((fixture_root / "window.json").read_text(encoding="utf-8"))
    run = tmp_path / "run"
    write(
        run,
        "raw/hosts/web/var/log/nginx/access.log",
        (fixture_root / "web-nginx-access.txt").read_bytes(),
    )
    write(run, "raw/hosts/client/run/bluefire/job-browse/runs", b"7\n")
    activity = {"jobs": {"browse": {"runs": 7}}}

    result, _responses, probe = gate.browse_cost(
        run,
        activity,
        "172.22.0.3",
        (window["go"]["client"], window["stop"]["client"]),
    )

    assert result["responses"] == result["launches"] == 7
    assert result["statuses"] == {"200": 5, "404": 2}
    assert probe == {}


def test_fixed_probe_user_agent_cannot_substitute_for_browse(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    path = run / "raw/hosts/web/var/log/nginx/access.log"
    text = path.read_text(encoding="utf-8").replace("GET /?item=1 HTTP", "GET / HTTP", 1)
    text = text.replace('"curl/8.5.0"', f'"{gate.ORDINARY_PROBE_USER_AGENT}"')
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="no independently proved response"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_shifted_manifest_window_cannot_count_fixed_probe_as_browse(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    started = manifest["activity"]["go"]["client"]
    manifest["activity"]["go"]["client"] = started - 3
    manifest["activity"]["stop"]["client"] = started - 0.5

    with pytest.raises(ValueError, match="absence is not a refusal receipt"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_browse_responses_must_follow_the_fixed_path_sequence(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    path = run / "raw/hosts/web/var/log/nginx/access.log"
    text = path.read_text(encoding="utf-8").replace("GET /?item=1 HTTP", "GET / HTTP", 1)
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="fixed raw path sequence"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_gate_rejects_manifest_auth_success_not_present_in_raw_log(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    path = run / "raw/hosts/web/var/log/auth.log"
    text = path.read_text(encoding="utf-8").replace("Accepted publickey for ops", "Failed publickey for ops")
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="admin has no independently proved accept"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_gate_rejects_a_monitor_coverage_gap(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    path = run / "raw/hosts/build/run/bluefire/job-monitor/output"
    text = path.read_text(encoding="utf-8").replace("attempted web 33 64\n", "", 1)
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="monitor has a gap"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_gate_rejects_forged_supplemental_probe_statuses(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    path = run / gate.ORDINARY_PROBE_FILE
    document = json.loads(path.read_text(encoding="utf-8"))
    document["stdout"] = document["stdout"].replace("200\t", "403\t", 1)
    manifest["web_firewall"]["ordinary_request_probe"]["statuses"] = {"200": 19, "403": 1}
    manifest["web_firewall"]["ordinary_request_probe"]["raw_receipt"] = write_receipt(
        run, gate.ORDINARY_PROBE_FILE, document, gate.ORDINARY_PROBE_BOUNDS
    )

    with pytest.raises(ValueError, match="changed HTTP status"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_gate_rejects_an_upload_body_that_differs_from_its_index(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    write(run, "raw/hosts/inet/srv/uploads/1.bin", b"changed\n")

    with pytest.raises(ValueError, match="upload 1 differs from its index"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_gate_rejects_a_self_consistent_changed_activity_spec(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    changed = manifest["spec"]["text"].replace("paths: [/,", "paths: [/changed,", 1)
    manifest["spec"]["text"] = changed
    manifest["spec"]["sha256"] = digest(changed.encode())

    with pytest.raises(ValueError, match="differs from the pinned comparison"):
        gate.validate("ssh-waf-pl2", manifest, run)


def test_cli_writes_only_a_complete_raw_comparison(tmp_path: Path, monkeypatch) -> None:
    manifest, run = complete_fixture(tmp_path, monkeypatch)
    manifest_path = tmp_path / "manifest.json"
    output = tmp_path / "waf-level-cost.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    assert gate.main(["ssh-waf-pl2", str(manifest_path), str(run), str(output)]) == 0
    result = json.loads(output.read_text(encoding="utf-8"))
    assert result["case"] == "ssh-waf-pl2"
    assert result["ordinary"]["browse"]["launches"] == 2

    output.unlink()
    write(run, "raw/hosts/client/run/bluefire/job-browse/runs", b"3\n")
    assert gate.main(["ssh-waf-pl2", str(manifest_path), str(run), str(output)]) == 1
    assert not output.exists()
