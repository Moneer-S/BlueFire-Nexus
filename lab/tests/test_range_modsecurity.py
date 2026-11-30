"""Focused contracts for the real range firewall; JSON examples are parser fixtures, not results."""

import base64
import json
import subprocess
from pathlib import Path

import pytest

from bluefire_lab import __main__ as lab_main
from bluefire_lab.range import build, engine, modsecurity
from bluefire_lab.range import spec as range_spec

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"


def loaded():
    return range_spec.load(RANGE_ONE)


def runtime_text(mode: str) -> str:
    lines = [
        f"mode\t{mode}",
        f"selected\t{modsecurity.CONFIGS[mode]}",
        f"sha256\t{modsecurity.expected_config_sha256(mode)}",
    ]
    lines += [
        f"package\t{name}\tinstall ok installed\t{version}"
        for name, version in modsecurity.PACKAGE_VERSIONS.items()
    ]
    return "\n".join(lines) + "\n"


def transaction(mode: str, **changes) -> dict:
    made = {
        "client_ip": "172.18.0.2",
        "unique_id": "request-123",
        "request": {
            "method": modsecurity.PROBE_METHOD,
            "uri": modsecurity.PROBE_URI,
            "hostname": "web",
            "headers": {"Host": "web", "User-Agent": modsecurity.PROBE_USER_AGENT},
        },
        "response": {"http_code": 403 if mode == modsecurity.BLOCKING else 200},
        "producer": {
            "modsecurity": "ModSecurity v3.0.12 (Linux)",
            "connector": "ModSecurity-nginx v1.0.3",
            "secrules_engine": modsecurity.OBSERVED_ENGINE[mode],
            "components": ["OWASP_CRS/3.3.5"],
        },
        "messages": [
            {"message": "scanner", "details": {"ruleId": modsecurity.SCANNER_RULE}},
            {"message": "threshold", "details": {"ruleId": modsecurity.INBOUND_BLOCK_RULE}},
        ],
    }
    made.update(changes)
    return made


def audit_line(mode: str, **changes) -> str:
    return json.dumps({"transaction": transaction(mode, **changes)}, separators=(",", ":")) + "\n"


def test_range_one_enables_only_the_existing_web_host_from_the_pinned_snapshot() -> None:
    spec = loaded()
    web = spec.hosts["web"]

    assert modsecurity.host_for(spec) == "web"
    assert set(modsecurity.PACKAGE_VERSIONS).issubset(web.packages)
    assert spec.base.apt_snapshot == modsecurity.SNAPSHOT
    assert web.networks == ("edge", "inside", "mgmt")
    assert web.listens == (22, 80)


def test_rendered_nginx_host_selects_one_exact_config_without_new_topology_or_capabilities() -> None:
    spec = loaded()
    host = spec.hosts["web"]
    site = build.nginx_site(host)
    script = build.start_script(spec, "web")
    stage = build.dockerfile(spec)
    files = build.host_files(spec, host)

    assert f"modsecurity_rules_file {modsecurity.ACTIVE_CONFIG};" in site
    assert 'modsecurity_transaction_id "$request_id";' in site
    assert f"add_header {modsecurity.REQUEST_ID_HEADER} $request_id always;" in site
    assert modsecurity.MODE_ENV in script
    assert f"${{{modsecurity.MODE_ENV}:-{modsecurity.DETECTION}}}" in script
    assert f'ln -sfn "$config" {modsecurity.ACTIVE_CONFIG}' in script
    lines = script.splitlines()
    assert lines.index("nginx -t") < lines.index("nginx")
    assert files["files/web/modsecurity-detection.conf"] == modsecurity.config(modsecurity.DETECTION).encode()
    assert files["files/web/modsecurity-blocking.conf"] == modsecurity.config(modsecurity.BLOCKING).encode()
    assert "worker_processes" not in stage
    assert "--cap-add" not in stage
    assert "FROM owasp/modsecurity" not in stage


def test_configs_keep_bodies_out_of_the_serial_json_audit_and_load_packaged_crs() -> None:
    for mode in modsecurity.MODES:
        text = modsecurity.config(mode)
        assert f"SecRuleEngine {modsecurity.RULE_ENGINE[mode]}" in text
        assert "SecAuditLogFormat JSON" in text
        assert "SecAuditLogType Serial" in text
        assert "SecAuditLogParts ABFHZ" in text
        assert "SecAuditLogParts ABCE" not in text
        includes = [line for line in text.splitlines() if line.startswith("Include ")]
        assert includes == [
            "Include /etc/nginx/modsecurity.conf",
            "Include /etc/modsecurity/crs/crs-setup.conf",
            "Include /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf",
            "Include /usr/share/modsecurity-crs/rules/*.conf",
            "Include /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf",
        ]
        assert not any(line.startswith("IncludeOptional ") for line in text.splitlines())
        assert (
            modsecurity.expected_config_sha256(mode)
            == __import__("hashlib").sha256(text.encode()).hexdigest()
        )


@pytest.mark.parametrize("mode", modsecurity.MODES)
def test_runtime_observation_requires_exact_packages_mode_and_config(mode: str) -> None:
    observed = modsecurity.parse_runtime(runtime_text(mode), mode)

    assert [item["observed_version"] for item in observed["packages"]] == list(
        modsecurity.PACKAGE_VERSIONS.values()
    )
    assert observed["configuration"]["selected_file"] == modsecurity.CONFIGS[mode]
    assert observed["configuration"]["matches"] is True

    wrong = runtime_text(mode).replace("3.3.5-2", "3.3.5-3")
    with pytest.raises(modsecurity.EvidenceError, match="pinned version"):
        modsecurity.parse_runtime(wrong, mode)


@pytest.mark.parametrize("mode", modsecurity.MODES)
def test_fresh_stock_sqlmap_transaction_proves_detection_or_blocking(mode: str) -> None:
    unrelated = audit_line(
        mode,
        request={
            "method": "GET",
            "uri": "/",
            "hostname": "web",
            "headers": {"Host": "web", "User-Agent": modsecurity.ORDINARY_USER_AGENT},
        },
    )
    matching = audit_line(mode)
    text = unrelated + matching
    start = 4096
    proof = modsecurity.evidence(
        text,
        start=start,
        end=start + len(text.encode()),
        mode=mode,
        source_ip="172.18.0.2",
    )

    assert proof["transaction_id"] == "request-123"
    assert proof["source_ip"] == "172.18.0.2"
    assert proof["method"] == "GET"
    assert proof["uri"] == modsecurity.PROBE_URI
    assert proof["user_agent"] == modsecurity.PROBE_USER_AGENT
    assert proof["status"] == (403 if mode == modsecurity.BLOCKING else 200)
    assert proof["interrupted"] is (mode == modsecurity.BLOCKING)
    assert modsecurity.REQUIRED_RULES.issubset(proof["rule_ids"])


def test_a_matching_request_with_weak_or_contradictory_proof_fails_closed() -> None:
    weak = audit_line(modsecurity.BLOCKING, messages=[{"details": {"ruleId": "913100"}}])
    with pytest.raises(modsecurity.EvidenceError, match="contradicts"):
        modsecurity.evidence(
            weak,
            start=0,
            end=len(weak.encode()),
            mode=modsecurity.BLOCKING,
            source_ip="172.18.0.2",
        )

    detected = audit_line(modsecurity.DETECTION)
    with pytest.raises(modsecurity.EvidenceError, match="contradicts"):
        modsecurity.evidence(
            detected,
            start=0,
            end=len(detected.encode()),
            mode=modsecurity.BLOCKING,
            source_ip="172.18.0.2",
        )


def test_raw_audit_analysis_uses_only_the_line_aligned_fresh_cursor(tmp_path: Path) -> None:
    record = modsecurity.manifest("web", modsecurity.BLOCKING)
    record["configuration"]["observed_sha256"] = modsecurity.expected_config_sha256(modsecurity.BLOCKING)
    before = audit_line(
        modsecurity.BLOCKING,
        request={
            "method": "GET",
            "uri": "/",
            "hostname": "web",
            "headers": {"Host": "web", "User-Agent": modsecurity.ORDINARY_USER_AGENT},
        },
    ).encode()
    fresh = audit_line(modsecurity.BLOCKING).encode()
    record["path_window"] = {
        "step": "t01",
        "start": len(before),
        "end": len(before) + len(fresh),
        "bytes": None,
        "request": {
            "source_ip": "172.18.0.2",
            "method": modsecurity.PROBE_METHOD,
            "uri": modsecurity.PROBE_URI,
            "user_agent": modsecurity.PROBE_USER_AGENT,
        },
        "evidence": None,
    }
    audit = tmp_path / "audit.json"
    config = tmp_path / "selected.conf"
    audit.write_bytes(before + fresh)
    config.write_text(modsecurity.config(modsecurity.BLOCKING))

    modsecurity.analyse_config(config, record)
    modsecurity.analyse_raw(audit, record)

    assert record["configuration"]["raw_sha256"] == record["configuration"]["expected_sha256"]
    assert record["audit"]["bytes"] == len(before + fresh)
    assert record["audit"]["sha256"]
    assert record["path_window"]["bytes"] == len(fresh)
    assert record["path_window"]["evidence"]["status"] == 403


def test_ordinary_request_cost_has_exact_rows_statuses_and_milliseconds() -> None:
    rows = "".join(f"200\t0.{number:06d}\n" for number in range(1, 21))

    measured = modsecurity.parse_ordinary(rows)

    assert measured["requests"] == 20
    assert measured["statuses"] == {"200": 20}
    assert measured["total_seconds"] == pytest.approx(0.00021)
    assert measured["median_ms"] == pytest.approx(0.011)
    assert measured["max_ms"] == pytest.approx(0.02)


def test_runtime_adapter_records_observed_packages_config_and_ordinary_cost(tmp_path: Path) -> None:
    run = engine.Run(loaded(), "range-one.yaml", tmp_path, None, 0)
    run.containers = {"web": "web-id", "client": "client-id"}
    run.manifest["containers"] = {
        "web": {"addresses": {"edge": "172.18.0.3"}},
        "client": {"addresses": {"edge": "172.18.0.4"}},
    }
    run.write = lambda: None

    def execute(identifier: str, script: str, timeout: float, tag: str):
        if identifier == "web-id":
            assert script == modsecurity.runtime_probe()
            return subprocess.CompletedProcess([], 0, runtime_text(modsecurity.DETECTION), "")
        assert (identifier, script, tag) == (
            "client-id",
            modsecurity.ordinary_probe(),
            "engine:web-firewall-cost",
        )
        return subprocess.CompletedProcess([], 0, "200\t0.001000\n" * 20, "")

    run.execute = execute
    run.verify_web_firewall()

    record = run.manifest["web_firewall"]
    assert all(item["observed_version"] for item in record["packages"])
    assert record["configuration"]["matches"] is True
    assert record["ordinary_request_probe"]["host"] == "client"
    assert record["ordinary_request_probe"]["source_ip"] == "172.18.0.4"
    assert record["ordinary_request_probe"]["median_ms"] == 1.0


def test_path_adapter_takes_and_proves_a_window_at_the_actual_stock_tool_boundary(
    tmp_path: Path,
) -> None:
    run = engine.Run(
        loaded(),
        "range-one.yaml",
        tmp_path,
        None,
        0,
        route="shop",
        web_firewall_mode=modsecurity.BLOCKING,
    )
    run.containers = {"web": "web-id"}
    run.manifest["containers"] = {
        "web": {"addresses": {"edge": "172.18.0.3"}},
        "attacker": {"addresses": {"edge": "172.18.0.2"}},
    }
    run.write = lambda: None
    fresh = audit_line(modsecurity.BLOCKING).encode()
    start, end = 123, 123 + len(fresh)
    cursors = iter((start, end))

    def execute(_identifier: str, _script: str, _timeout: float, tag: str):
        if tag == "engine:web-firewall-cursor":
            return subprocess.CompletedProcess([], 0, f"{next(cursors)}\n", "")
        assert tag == "engine:web-firewall-proof"
        return subprocess.CompletedProcess([], 0, base64.b64encode(fresh).decode() + "\n", "")

    run.execute = execute

    cursor = run.web_firewall_cursor()
    run.web_firewall_finish(cursor)
    proof = run.web_firewall_proof(
        cursor,
        source_ip="172.18.0.2",
        uri_path=modsecurity.PROBE_PATH,
        request_method=modsecurity.PROBE_METHOD,
        user_agent_prefix=modsecurity.PROBE_USER_AGENT_PREFIX,
    )

    window = run.manifest["web_firewall"]["path_window"]
    assert (window["step"], window["start"], window["end"]) == ("t01", start, end)
    assert window["request"] == {
        "source_host": "attacker",
        "source_ip": "172.18.0.2",
        "method": "GET",
        "uri": modsecurity.PROBE_URI,
        "user_agent": modsecurity.PROBE_USER_AGENT,
    }
    assert window["bytes"] == len(fresh)
    assert window["error"] is None
    assert proof == window["evidence"]
    assert proof["status"] == 403
    assert proof["interrupted"] is True


def test_cli_defaults_to_detection_and_accepts_blocking(monkeypatch, tmp_path: Path) -> None:
    calls = []
    monkeypatch.setattr(
        lab_main.range_engine, "run", lambda *args, **kwargs: calls.append((args, kwargs)) or 0
    )

    assert lab_main.main(["range", "run", str(RANGE_ONE), "--out", str(tmp_path / "one")]) == 0
    assert calls[-1][1]["web_firewall_mode"] == modsecurity.DETECTION
    assert (
        lab_main.main(
            [
                "range",
                "run",
                str(RANGE_ONE),
                "--out",
                str(tmp_path / "two"),
                "--web-firewall-mode",
                modsecurity.BLOCKING,
            ]
        )
        == 0
    )
    assert calls[-1][1]["web_firewall_mode"] == modsecurity.BLOCKING


def test_successful_run_becomes_invalid_when_firewall_evidence_did_not_verify() -> None:
    assert engine.outcome((0, "sealed", None), True, True, {"passed": True}, None, "missing audit") == (
        engine.EXIT_INVALID,
        "invalid",
        "the web firewall evidence failed: missing audit",
    )
