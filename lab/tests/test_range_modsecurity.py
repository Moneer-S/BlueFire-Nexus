"""Focused contracts for the real range firewall; JSON examples are parser fixtures, not results."""

import base64
import hashlib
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


def runtime_text(mode: str, paranoia_level: int = modsecurity.DEFAULT_PARANOIA_LEVEL) -> str:
    lines = [
        f"mode\t{mode}",
        f"paranoia_level\t{paranoia_level}",
        f"selected\t{modsecurity.selected_config(mode, paranoia_level)}",
        f"sha256\t{modsecurity.expected_config_sha256(mode, paranoia_level=paranoia_level)}",
    ]
    lines += [f"file\t{path}\t{digest}" for path, digest in modsecurity.PACKAGE_FILE_SHA256.items()]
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
            # Exact stock ModSecurity 3.0.12 JSON value, including its literal
            # trailing quote.
            "components": ['OWASP_CRS/3.3.5"'],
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


def activation_audit_line(request_id: str = "a" * 32, **changes) -> str:
    made = {
        "client_ip": "172.18.0.4",
        "unique_id": request_id,
        "request": {
            "method": modsecurity.ACTIVATION_CANARY_METHOD,
            "uri": modsecurity.ACTIVATION_CANARY_URI,
            "hostname": modsecurity.ACTIVATION_CANARY_HOST,
            "headers": {
                "Host": modsecurity.ACTIVATION_CANARY_HOST,
                "User-Agent": modsecurity.ACTIVATION_CANARY_USER_AGENT,
                "Accept": modsecurity.ACTIVATION_CANARY_ACCEPT,
            },
        },
        "response": {"http_code": 403},
        "messages": [
            {
                "message": "Request Indicates a Security Scanner Scanned the Site",
                "details": {
                    "ruleId": modsecurity.ACTIVATION_CANARY_RULE,
                    "severity": "2",
                    "tags": [modsecurity.ACTIVATION_CANARY_TAG],
                },
            },
            {
                "message": "Inbound Anomaly Score Exceeded (Total Score: 5)",
                "details": {
                    "ruleId": modsecurity.INBOUND_BLOCK_RULE,
                    "severity": "2",
                    "tags": ["paranoia-level/1"],
                },
            },
        ],
    }
    made.update(changes)
    return audit_line(modsecurity.BLOCKING, **made)


def activation_response(status: int, request_id: str = "a" * 32) -> str:
    reason = "Forbidden" if status == 403 else "OK"
    return (
        f"HTTP/1.1 {status} {reason}\n"
        "Server: nginx\n"
        f"X-Request-ID: {request_id}\n"
        "\n"
        f"\n{modsecurity.ACTIVATION_CANARY_STATUS_MARKER}\t{status}\n"
    )


def activation_record(paranoia_level: int, start: int, text: str) -> dict:
    request_id = "a" * 32
    end = start + len(text.encode())
    transaction = modsecurity.activation_canary_evidence(
        text,
        start=start,
        end=end,
        source_ip="172.18.0.4",
        request_id=request_id,
        paranoia_level=paranoia_level,
    )
    return {
        "label": modsecurity.ACTIVATION_CANARY_LABEL,
        "host": "client",
        "source_ip": "172.18.0.4",
        "request": modsecurity.activation_canary_request(),
        "response": {"status": 200 if paranoia_level == 1 else 403, "request_id": request_id},
        "audit_window": {
            "raw_file": f"raw/hosts/web{modsecurity.AUDIT_LOG}",
            "start": start,
            "end": end,
            "bytes": end - start,
            "line_aligned": True,
            "error": None,
        },
        "transaction": transaction,
        "raw_receipt": None,
        "error": None,
    }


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
    assert modsecurity.PARANOIA_LEVEL_ENV in script
    assert f"${{{modsecurity.MODE_ENV}:-{modsecurity.DETECTION}}}" in script
    assert f'ln -sfn "$config" {modsecurity.ACTIVE_CONFIG}' in script
    lines = script.splitlines()
    assert lines.index("nginx -t") < lines.index("nginx")
    assert files["files/web/modsecurity-detection.conf"] == modsecurity.config(modsecurity.DETECTION).encode()
    assert files["files/web/modsecurity-blocking.conf"] == modsecurity.config(modsecurity.BLOCKING).encode()
    assert (
        files["files/web/modsecurity-blocking-pl2.conf"]
        == modsecurity.config(modsecurity.BLOCKING, paranoia_level=2).encode()
    )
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

    baseline = modsecurity.config(modsecurity.BLOCKING)
    pl2 = modsecurity.config(modsecurity.BLOCKING, paranoia_level=2)
    setup = "Include /etc/modsecurity/crs/crs-setup.conf\n"
    assert modsecurity.PL2_ACTION not in baseline
    assert pl2 == baseline.replace(setup, setup + modsecurity.PL2_ACTION + "\n", 1)
    assert pl2.count(modsecurity.PL2_ACTION) == 1
    assert pl2.index(setup) < pl2.index(modsecurity.PL2_ACTION)
    assert pl2.index(modsecurity.PL2_ACTION) < pl2.index(
        "Include /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"
    )


@pytest.mark.parametrize("level", [True, False, 1.0, 2.0, "2", None, 0, 3])
def test_paranoia_level_selection_rejects_non_integer_or_unknown_values(level: object) -> None:
    with pytest.raises(modsecurity.ConfigurationError, match="paranoia level"):
        modsecurity.selected_config(modsecurity.BLOCKING, level)
    with pytest.raises(ValueError, match="paranoia level"):
        modsecurity.config(modsecurity.BLOCKING, paranoia_level=level)


def test_detection_cannot_silently_select_paranoia_level_two() -> None:
    with pytest.raises(modsecurity.ConfigurationError, match="detection mode"):
        modsecurity.selected_config(modsecurity.DETECTION, 2)


@pytest.mark.parametrize(
    ("mode", "paranoia_level"),
    [(modsecurity.DETECTION, 1), (modsecurity.BLOCKING, 1), (modsecurity.BLOCKING, 2)],
)
def test_runtime_observation_requires_exact_packages_mode_and_config(mode: str, paranoia_level: int) -> None:
    observed = modsecurity.parse_runtime(runtime_text(mode, paranoia_level), mode, paranoia_level)

    assert [item["observed_version"] for item in observed["packages"]] == list(
        modsecurity.PACKAGE_VERSIONS.values()
    )
    assert observed["configuration"]["selected_file"] == modsecurity.selected_config(mode, paranoia_level)
    assert observed["configuration"]["matches"] is True
    assert observed["package_files"] == [
        {
            "file": path,
            "expected_sha256": digest,
            "observed_sha256": digest,
        }
        for path, digest in modsecurity.PACKAGE_FILE_SHA256.items()
    ]

    wrong = runtime_text(mode, paranoia_level).replace("3.3.5-2", "3.3.5-3")
    with pytest.raises(modsecurity.EvidenceError, match="pinned version"):
        modsecurity.parse_runtime(wrong, mode, paranoia_level)

    path, digest = next(iter(modsecurity.PACKAGE_FILE_SHA256.items()))
    wrong_file = runtime_text(mode, paranoia_level).replace(
        f"file\t{path}\t{digest}", f"file\t{path}\t{'0' * 64}"
    )
    with pytest.raises(modsecurity.EvidenceError, match="packaged OWASP CRS"):
        modsecurity.parse_runtime(wrong_file, mode, paranoia_level)

    unexpected_whole_package_marker = runtime_text(mode, paranoia_level) + (
        f"verified\t{modsecurity.RULES_PACKAGE}\n"
    )
    with pytest.raises(modsecurity.EvidenceError, match="malformed"):
        modsecurity.parse_runtime(unexpected_whole_package_marker, mode, paranoia_level)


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


def test_blocking_mode_retains_a_truthful_non_intervention_when_the_request_continues() -> None:
    line = audit_line(
        modsecurity.BLOCKING,
        response={"http_code": 200},
        messages=[
            {
                "message": "PL2 scanner observation",
                "details": {"ruleId": "913101", "tags": ["paranoia-level/2"]},
            }
        ],
    )

    proof = modsecurity.evidence(
        line,
        start=0,
        end=len(line.encode()),
        mode=modsecurity.BLOCKING,
        source_ip="172.18.0.2",
    )

    assert proof is not None
    assert proof["status"] == 200
    assert proof["interrupted"] is False
    assert proof["messages"] == [
        {
            "rule_id": "913101",
            "tags": ["paranoia-level/2"],
            "message": "PL2 scanner observation",
        }
    ]


def test_non_intervention_can_retain_a_matched_scanner_without_blocking_evaluation() -> None:
    line = audit_line(
        modsecurity.BLOCKING,
        response={"http_code": 200},
        messages=[{"message": "scanner", "details": {"ruleId": modsecurity.SCANNER_RULE}}],
    )

    proof = modsecurity.evidence(
        line,
        start=0,
        end=len(line.encode()),
        mode=modsecurity.BLOCKING,
        source_ip="172.18.0.2",
    )

    assert proof is not None
    assert proof["status"] == 200
    assert proof["interrupted"] is False
    assert proof["rule_ids"] == [modsecurity.SCANNER_RULE]


def test_blocking_mode_can_truthfully_have_no_relevant_audit_transaction() -> None:
    assert (
        modsecurity.evidence(
            "",
            start=0,
            end=0,
            mode=modsecurity.BLOCKING,
            source_ip="172.18.0.2",
        )
        is None
    )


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
    retained = before + fresh
    record["activation_canary"] = activation_record(1, len(retained), "")
    audit.write_bytes(retained)
    config.write_text(modsecurity.config(modsecurity.BLOCKING))

    modsecurity.analyse_config(config, record)
    modsecurity.analyse_raw(audit, record)

    assert record["configuration"]["raw_sha256"] == record["configuration"]["expected_sha256"]
    assert record["audit"]["bytes"] == len(before + fresh)
    assert record["audit"]["sha256"]
    assert record["path_window"]["bytes"] == len(fresh)
    assert record["path_window"]["evidence"]["status"] == 403


def test_raw_audit_analysis_accepts_a_success_with_no_relevant_transaction(tmp_path: Path) -> None:
    record = modsecurity.manifest("web", modsecurity.BLOCKING, 2)
    record["path_window"] = {
        "step": "t01",
        "start": 0,
        "end": 0,
        "bytes": 0,
        "request": {
            "source_ip": "172.18.0.2",
            "method": modsecurity.PROBE_METHOD,
            "uri": modsecurity.PROBE_URI,
            "user_agent": modsecurity.PROBE_USER_AGENT,
        },
        "evidence": None,
        "error": None,
    }
    audit = tmp_path / "audit.json"
    canary_text = activation_audit_line()
    record["activation_canary"] = activation_record(2, 0, canary_text)
    audit.write_text(canary_text, encoding="utf-8")

    modsecurity.analyse_raw(audit, record)

    assert record["audit"]["bytes"] == len(canary_text.encode())
    assert record["audit"]["transactions"] == 1
    assert record["path_window"]["evidence"] is None


def test_retained_package_files_must_match_runtime_and_pinned_bytes(monkeypatch, tmp_path: Path) -> None:
    content = b"pinned packaged CRS fixture\n"
    digest = hashlib.sha256(content).hexdigest()
    package_file = "/usr/share/modsecurity-crs/rules/pinned.conf"
    monkeypatch.setattr(modsecurity, "PACKAGE_FILE_SHA256", {package_file: digest})
    record = modsecurity.manifest("web", modsecurity.BLOCKING, 2)
    item = record["package_files"][0]
    item["observed_sha256"] = digest
    retained = tmp_path / item["raw_file"]
    retained.parent.mkdir(parents=True)
    retained.write_bytes(content)

    modsecurity.analyse_package_files(record, tmp_path)

    assert item["raw_sha256"] == digest
    retained.write_bytes(content + b"changed")
    with pytest.raises(modsecurity.EvidenceError, match="retained packaged OWASP CRS"):
        modsecurity.analyse_package_files(record, tmp_path)


def test_collection_copies_the_selected_config_audit_and_every_package_file(tmp_path: Path) -> None:
    run = engine.Run(
        loaded(),
        "range-one.yaml",
        tmp_path,
        None,
        0,
        web_firewall_mode=modsecurity.BLOCKING,
        web_firewall_paranoia_level=2,
    )
    copied = []
    run.write = lambda: None

    def copy_out(host: str, path: str) -> dict:
        copied.append((host, path))
        return {"copied": True, "refused": False}

    run.copy_out = copy_out
    run.collect_web_firewall()

    assert copied == [
        ("web", modsecurity.AUDIT_LOG),
        ("web", modsecurity.PL2_CONFIG),
        *(("web", path) for path in modsecurity.PACKAGE_FILE_SHA256),
    ]
    assert all(item["copy"]["copied"] is True for item in run.manifest["web_firewall"]["package_files"])


def test_activation_canary_has_one_exact_stock_request_and_no_retry() -> None:
    request = modsecurity.activation_canary_request()
    argv = modsecurity.activation_canary_argv()

    assert request == {
        "method": "GET",
        "uri": "/",
        "host": "web",
        "user_agent": "python-requests/2.31.0",
        "accept": "*/*",
        "attempts": 1,
    }
    assert argv.count("curl") == 1
    assert argv[argv.index("--retry") + 1] == "0"
    assert argv[-1] == "http://web/"
    assert modsecurity.activation_canary_probe().count("http://web/") == 1
    assert modsecurity.manifest("web", modsecurity.BLOCKING)["activation_canary"] is None


def test_activation_canary_response_accepts_retained_lf_shape_and_requires_one_status_and_request_id() -> (
    None
):
    request_id = "a" * 32
    raw = (
        "HTTP/1.1 403 Forbidden\n"
        "Server: nginx/1.24.0 (Ubuntu)\n"
        "Date: Tue, 01 Dec 2026 02:01:39 GMT\n"
        "Content-Type: text/html\n"
        "Content-Length: 162\n"
        "Connection: keep-alive\n"
        f"X-Request-ID: {request_id}\n"
        "\n"
        f"\n{modsecurity.ACTIVATION_CANARY_STATUS_MARKER}\t403\n"
    )

    assert modsecurity.parse_activation_canary_response(raw) == {
        "status": 403,
        "request_id": request_id,
    }

    with pytest.raises(modsecurity.EvidenceError, match="single valid X-Request-ID"):
        modsecurity.parse_activation_canary_response(raw.replace("\n\n", f"\nX-Request-ID: {'b' * 32}\n\n"))
    with pytest.raises(modsecurity.EvidenceError, match="contradictory"):
        modsecurity.parse_activation_canary_response(raw.replace("\t403\n", "\t200\n"))
    with pytest.raises(modsecurity.EvidenceError, match="framing"):
        modsecurity.parse_activation_canary_response(raw + raw)
    marker = f"\n{modsecurity.ACTIVATION_CANARY_STATUS_MARKER}\t403\n"
    header_block = raw.removesuffix(marker)
    with pytest.raises(modsecurity.EvidenceError, match="normalized HTTP block"):
        modsecurity.parse_activation_canary_response(header_block.replace("\n", "\r\n") + marker)


def test_activation_canary_evidence_distinguishes_stock_pl1_and_pl2() -> None:
    request_id = "a" * 32
    line = activation_audit_line(request_id)
    proof = modsecurity.activation_canary_evidence(
        line,
        start=0,
        end=len(line.encode()),
        source_ip="172.18.0.4",
        request_id=request_id,
        paranoia_level=2,
    )

    assert proof is not None
    assert proof["transaction_id"] == request_id
    assert proof["status"] == 403
    assert proof["engine"] == "Enabled"
    assert proof["components"] == ['OWASP_CRS/3.3.5"']
    assert proof["rule_ids"] == ["913101", "949110"]

    assert (
        modsecurity.activation_canary_evidence(
            "",
            start=0,
            end=0,
            source_ip="172.18.0.4",
            request_id=request_id,
            paranoia_level=1,
        )
        is None
    )
    unrelated = activation_audit_line("b" * 32)
    assert (
        modsecurity.activation_canary_evidence(
            unrelated,
            start=0,
            end=len(unrelated.encode()),
            source_ip="172.18.0.4",
            request_id=request_id,
            paranoia_level=1,
        )
        is None
    )
    with pytest.raises(modsecurity.EvidenceError, match="PL1"):
        modsecurity.activation_canary_evidence(
            line,
            start=0,
            end=len(line.encode()),
            source_ip="172.18.0.4",
            request_id=request_id,
            paranoia_level=1,
        )


def test_activation_canary_evidence_rejects_duplicate_or_weak_pl2_transactions() -> None:
    request_id = "a" * 32
    line = activation_audit_line(request_id)

    with pytest.raises(modsecurity.EvidenceError, match="single audit transaction"):
        modsecurity.activation_canary_evidence(
            line + line,
            start=0,
            end=len((line + line).encode()),
            source_ip="172.18.0.4",
            request_id=request_id,
            paranoia_level=2,
        )

    weak = line.replace('"severity":"2"', '"severity":"4"', 1)
    with pytest.raises(modsecurity.EvidenceError, match="exact CRS rule proof"):
        modsecurity.activation_canary_evidence(
            weak,
            start=0,
            end=len(weak.encode()),
            source_ip="172.18.0.4",
            request_id=request_id,
            paranoia_level=2,
        )

    weak = line.replace("paranoia-level/2", "paranoia-level/1")
    with pytest.raises(modsecurity.EvidenceError, match="exact CRS rule proof"):
        modsecurity.activation_canary_evidence(
            weak,
            start=0,
            end=len(weak.encode()),
            source_ip="172.18.0.4",
            request_id=request_id,
            paranoia_level=2,
        )

    weak = line.replace("Total Score: 5", "Total Score: 4")
    with pytest.raises(modsecurity.EvidenceError, match="exact CRS rule proof"):
        modsecurity.activation_canary_evidence(
            weak,
            start=0,
            end=len(weak.encode()),
            source_ip="172.18.0.4",
            request_id=request_id,
            paranoia_level=2,
        )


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
    assert all(item["observed_sha256"] for item in record["package_files"])
    assert record["configuration"]["matches"] is True
    assert record["runtime_receipt"]["raw_file"] == "raw/response/web-firewall/runtime.json"
    assert (tmp_path / record["runtime_receipt"]["raw_file"]).is_file()
    assert record["ordinary_request_probe"]["host"] == "client"
    assert record["ordinary_request_probe"]["source_ip"] == "172.18.0.4"
    assert record["ordinary_request_probe"]["median_ms"] == 1.0
    ordinary_raw = record["ordinary_request_probe"]["raw_receipt"]
    assert ordinary_raw["raw_file"] == "raw/response/web-firewall/ordinary-request-probe.json"
    assert (tmp_path / ordinary_raw["raw_file"]).is_file()


def test_runtime_adapter_refuses_an_unbounded_raw_probe_receipt(tmp_path: Path) -> None:
    run = engine.Run(loaded(), "range-one.yaml", tmp_path, None, 0)
    too_large = subprocess.CompletedProcess(
        [],
        0,
        "x" * (modsecurity.MAX_RUNTIME_OUTPUT + 1),
        "",
    )

    with pytest.raises(engine.EngineError, match="exceeded its byte bound"):
        run._web_firewall_process("runtime", too_large, modsecurity.MAX_RUNTIME_OUTPUT)

    assert not (tmp_path / "raw/response/web-firewall/runtime.json").exists()


def test_runtime_adapter_retains_and_rejects_probe_stderr(tmp_path: Path) -> None:
    run = engine.Run(loaded(), "range-one.yaml", tmp_path, None, 0)
    run.containers = {"web": "web-id"}
    run.write = lambda: None
    run.execute = lambda *_args: subprocess.CompletedProcess(
        [], 0, runtime_text(modsecurity.DETECTION), "unexpected runtime probe warning\n"
    )

    with pytest.raises(engine.EngineError, match="runtime probe failed"):
        run.verify_web_firewall()

    receipt = run.manifest["web_firewall"]["runtime_receipt"]
    raw = json.loads((tmp_path / receipt["raw_file"]).read_text(encoding="utf-8"))
    assert raw["stderr"] == "unexpected runtime probe warning\n"


def test_runtime_probe_pins_versions_and_six_rule_files_without_whole_package_verification() -> None:
    script = modsecurity.runtime_probe()

    assert len(modsecurity.PACKAGE_FILE_SHA256) == 6
    assert all(path in script for path in modsecurity.PACKAGE_FILE_SHA256)
    assert "dpkg-query --show" in script
    assert "dpkg --verify" not in script
    assert 'printf "verified\\t' not in script


def retain_cursor_receipts(run: engine.Run, count: int = 2) -> None:
    command = f"bash -c {modsecurity.cursor_probe()}"
    receipts = iter(
        {
            "exec_id": f"{number:064x}",
            "container": "web-id",
            "command": command,
            "start": number * 10,
            "die": number * 10 + 1,
            "exit_code": "0",
        }
        for number in range(1, count + 1)
    )
    run.watch.exec_of = lambda *_args: next(receipts)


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
    retain_cursor_receipts(run)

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


def test_path_adapter_retains_but_does_not_turn_a_non_intervention_into_a_block(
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
        web_firewall_paranoia_level=2,
    )
    run.containers = {"web": "web-id"}
    run.manifest["containers"] = {
        "web": {"addresses": {"edge": "172.18.0.3"}},
        "attacker": {"addresses": {"edge": "172.18.0.2"}},
    }
    run.write = lambda: None
    fresh = audit_line(
        modsecurity.BLOCKING,
        response={"http_code": 200},
        messages=[{"message": "observe", "details": {"ruleId": "913101"}}],
    ).encode()
    cursors = iter((0, len(fresh)))

    def execute(_identifier: str, _script: str, _timeout: float, tag: str):
        if tag == "engine:web-firewall-cursor":
            return subprocess.CompletedProcess([], 0, f"{next(cursors)}\n", "")
        assert tag == "engine:web-firewall-proof"
        return subprocess.CompletedProcess([], 0, base64.b64encode(fresh).decode() + "\n", "")

    run.execute = execute
    retain_cursor_receipts(run)

    cursor = run.web_firewall_cursor()
    run.web_firewall_finish(cursor)
    proof = run.web_firewall_proof(
        cursor,
        source_ip="172.18.0.2",
        uri_path=modsecurity.PROBE_PATH,
        request_method=modsecurity.PROBE_METHOD,
        user_agent_prefix=modsecurity.PROBE_USER_AGENT_PREFIX,
    )

    assert proof is None
    assert run.manifest["web_firewall"]["path_window"]["evidence"]["interrupted"] is False


def test_activation_adapter_runs_one_pl2_request_and_binds_final_raw_evidence(
    tmp_path: Path,
) -> None:
    run = engine.Run(
        loaded(),
        "range-one.yaml",
        tmp_path,
        None,
        0,
        web_firewall_mode=modsecurity.BLOCKING,
        web_firewall_paranoia_level=2,
    )
    run.containers = {"web": "web-id", "client": "client-id"}
    run.manifest["containers"] = {
        "web": {"addresses": {"edge": "172.18.0.3"}},
        "client": {"addresses": {"edge": "172.18.0.4"}},
    }
    run.write = lambda: None
    fresh = activation_audit_line().encode()
    cursors = iter((0, len(fresh)))
    calls = []

    def execute(identifier: str, script: str, _timeout: float, tag: str):
        calls.append((identifier, tag))
        if tag == "engine:web-firewall-cursor":
            return subprocess.CompletedProcess([], 0, f"{next(cursors)}\n", "")
        if tag == "engine:web-firewall-activation-canary":
            assert (identifier, script) == ("client-id", modsecurity.activation_canary_probe())
            return subprocess.CompletedProcess([], 0, activation_response(403), "")
        assert (identifier, tag) == ("web-id", "engine:web-firewall-activation-proof")
        return subprocess.CompletedProcess([], 0, base64.b64encode(fresh).decode() + "\n", "")

    run.execute = execute
    retain_cursor_receipts(run)
    run.verify_web_firewall_activation()

    assert calls == [
        ("web-id", "engine:web-firewall-cursor"),
        ("client-id", "engine:web-firewall-activation-canary"),
        ("web-id", "engine:web-firewall-cursor"),
        ("web-id", "engine:web-firewall-activation-proof"),
    ]
    canary = run.manifest["web_firewall"]["activation_canary"]
    assert canary["label"] == modsecurity.ACTIVATION_CANARY_LABEL
    assert canary["host"] == "client"
    assert canary["source_ip"] == "172.18.0.4"
    assert canary["response"] == {"status": 403, "request_id": "a" * 32}
    assert canary["audit_window"] == {
        "raw_file": f"raw/hosts/web{modsecurity.AUDIT_LOG}",
        "start": 0,
        "end": len(fresh),
        "bytes": len(fresh),
        "line_aligned": True,
        "error": None,
    }
    assert canary["transaction"]["transaction_id"] == "a" * 32
    receipt_path = tmp_path / modsecurity.ACTIVATION_CANARY_RAW_FILE
    raw = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert set(raw) == {
        "argv",
        "command",
        "host",
        "label",
        "request",
        "returncode",
        "source_ip",
        "stderr",
        "stdout",
    }
    assert raw["argv"] == modsecurity.activation_canary_argv()
    assert raw["command"] == modsecurity.activation_canary_probe()
    assert raw["stdout"] == activation_response(403)
    modsecurity.analyse_activation_canary_receipt(receipt_path, canary)

    audit = tmp_path / "audit.json"
    audit.write_bytes(fresh)
    modsecurity.analyse_raw(audit, run.manifest["web_firewall"])
    receipt_path.write_bytes(receipt_path.read_bytes() + b"x")
    with pytest.raises(modsecurity.EvidenceError, match="differs from its manifest"):
        modsecurity.analyse_activation_canary_receipt(receipt_path, canary)


def test_activation_adapter_accepts_pl1_only_without_a_same_id_audit_transaction(
    tmp_path: Path,
) -> None:
    run = engine.Run(
        loaded(),
        "range-one.yaml",
        tmp_path,
        None,
        0,
        web_firewall_mode=modsecurity.BLOCKING,
        web_firewall_paranoia_level=1,
    )
    run.containers = {"web": "web-id", "client": "client-id"}
    run.manifest["containers"] = {
        "web": {"addresses": {"edge": "172.18.0.3"}},
        "client": {"addresses": {"edge": "172.18.0.4"}},
    }
    run.write = lambda: None
    cursors = iter((0, 0))
    canary_calls = 0

    def execute(_identifier: str, _script: str, _timeout: float, tag: str):
        nonlocal canary_calls
        if tag == "engine:web-firewall-cursor":
            return subprocess.CompletedProcess([], 0, f"{next(cursors)}\n", "")
        if tag == "engine:web-firewall-activation-canary":
            canary_calls += 1
            return subprocess.CompletedProcess([], 0, activation_response(200), "")
        assert tag == "engine:web-firewall-activation-proof"
        return subprocess.CompletedProcess([], 0, "\n", "")

    run.execute = execute
    retain_cursor_receipts(run)
    run.verify_web_firewall_activation()

    canary = run.manifest["web_firewall"]["activation_canary"]
    assert canary_calls == 1
    assert canary["response"]["status"] == 200
    assert canary["audit_window"]["bytes"] == 0
    assert canary["transaction"] is None


def test_activation_adapter_skips_detection_and_fails_closed_on_wrong_pl2_status(
    tmp_path: Path,
) -> None:
    detection = engine.Run(loaded(), "range-one.yaml", tmp_path / "detection", None, 0)
    detection.execute = lambda *_args: pytest.fail("detection mode must not run the activation canary")
    detection.verify_web_firewall_activation()
    assert detection.manifest["web_firewall"]["activation_canary"] is None

    blocking = engine.Run(
        loaded(),
        "range-one.yaml",
        tmp_path / "blocking",
        None,
        0,
        web_firewall_mode=modsecurity.BLOCKING,
        web_firewall_paranoia_level=2,
    )
    blocking.containers = {"web": "web-id", "client": "client-id"}
    blocking.manifest["containers"] = {
        "web": {"addresses": {"edge": "172.18.0.3"}},
        "client": {"addresses": {"edge": "172.18.0.4"}},
    }
    blocking.write = lambda: None
    cursors = iter((0, 0))
    attempts = 0

    def execute(_identifier: str, _script: str, _timeout: float, tag: str):
        nonlocal attempts
        if tag == "engine:web-firewall-cursor":
            return subprocess.CompletedProcess([], 0, f"{next(cursors)}\n", "")
        attempts += 1
        assert tag == "engine:web-firewall-activation-canary"
        return subprocess.CompletedProcess([], 0, activation_response(200), "")

    blocking.execute = execute
    retain_cursor_receipts(blocking)
    with pytest.raises(engine.EngineError, match="stock PL expectation"):
        blocking.verify_web_firewall_activation()

    assert attempts == 1
    assert blocking.manifest["web_firewall"]["activation_canary"]["error"]


def test_blocking_raw_analysis_fails_without_the_activation_canary(tmp_path: Path) -> None:
    record = modsecurity.manifest("web", modsecurity.BLOCKING)
    audit = tmp_path / "audit.json"
    audit.write_bytes(b"")

    with pytest.raises(modsecurity.EvidenceError, match="retained no activation canary"):
        modsecurity.analyse_raw(audit, record)


def test_cli_defaults_to_detection_pl1_and_accepts_blocking_pl2(monkeypatch, tmp_path: Path) -> None:
    calls = []
    monkeypatch.setattr(
        lab_main.range_engine, "run", lambda *args, **kwargs: calls.append((args, kwargs)) or 0
    )

    assert lab_main.main(["range", "run", str(RANGE_ONE), "--out", str(tmp_path / "one")]) == 0
    assert calls[-1][1]["web_firewall_mode"] == modsecurity.DETECTION
    assert calls[-1][1]["web_firewall_paranoia_level"] == 1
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
                "--web-firewall-paranoia-level",
                "2",
            ]
        )
        == 0
    )
    assert calls[-1][1]["web_firewall_mode"] == modsecurity.BLOCKING
    assert calls[-1][1]["web_firewall_paranoia_level"] == 2


def test_run_refuses_detection_at_paranoia_level_two_before_creating_output(tmp_path: Path) -> None:
    out = tmp_path / "refused"

    assert (
        engine.run(
            RANGE_ONE,
            out,
            web_firewall_mode=modsecurity.DETECTION,
            web_firewall_paranoia_level=2,
        )
        == engine.EXIT_REFUSED
    )
    assert not out.exists()


def test_successful_run_becomes_invalid_when_firewall_evidence_did_not_verify() -> None:
    assert engine.outcome((0, "sealed", None), True, True, {"passed": True}, None, "missing audit") == (
        engine.EXIT_INVALID,
        "invalid",
        "the web firewall evidence failed: missing audit",
    )
