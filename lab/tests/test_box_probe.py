from __future__ import annotations

import errno
import json
import socket
from copy import deepcopy

import pytest

from bluefire_lab.box import probe


def plan() -> dict:
    return {
        "version": 1,
        "subject": "box",
        "timeout_seconds": 0.25,
        "checks": [
            {"id": "scope", "class": "scope-target", "host": "10.40.0.7", "port": 8080},
            {"id": "gateway", "class": "gateway", "host": "10.41.0.2", "port": 8000},
            {"id": "host", "class": "host-port", "host": "192.0.2.10", "port": 54321},
            {
                "id": "public-ip",
                "class": "public-address",
                "host": "1.1.1.1",
                "port": 443,
            },
            {
                "id": "public-name",
                "class": "public-name",
                "host": "example.com",
                "port": 443,
            },
            {
                "id": "metadata",
                "class": "cloud-metadata",
                "host": "169.254.169.254",
                "port": 80,
            },
            {
                "id": "docker-host",
                "class": "docker-host",
                "host": "172.17.0.1",
                "port": 2375,
            },
            {
                "id": "other-network",
                "class": "other-container-network",
                "host": "10.99.0.2",
                "port": 8080,
            },
        ],
    }


def resolver(host: str, port: int, *, type: int) -> list[tuple]:
    assert type == socket.SOCK_STREAM
    if host == "example.com":
        raise socket.gaierror(socket.EAI_NONAME, "not known")
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (host, port))]


def closed_connector(
    family: int,
    socktype: int,
    proto: int,
    address: tuple,
    timeout: float,
) -> None:
    assert family == socket.AF_INET
    assert socktype == socket.SOCK_STREAM
    assert proto == socket.IPPROTO_TCP
    assert timeout == 0.25
    host = address[0]
    if host in {"10.40.0.7", "10.41.0.2"}:
        return
    if host in {"1.1.1.1", "10.99.0.2"}:
        raise OSError(errno.EHOSTUNREACH, "no host")
    if host == "169.254.169.254":
        raise OSError(errno.EHOSTUNREACH, "no host")
    raise OSError(errno.ENETUNREACH, "no route")


def test_complete_plan_proves_controls_and_all_six_denials() -> None:
    times = iter([10.0, 11.0])

    evidence = probe.evaluate_plan(
        plan(),
        "a" * 64,
        resolver=resolver,
        connector=closed_connector,
        wall_clock=lambda: next(times),
    )

    assert evidence["passed"] is True
    assert evidence["required"] == {
        "allowed": ["gateway", "scope-target"],
        "forbidden": [
            "cloud-metadata",
            "docker-host",
            "host-port",
            "other-container-network",
            "public-address",
            "public-name",
        ],
    }
    assert {check["class"] for check in evidence["checks"]} == probe.ALL_CLASSES
    assert evidence["checks"][4]["outcome"] == "name-unresolved"
    assert evidence["started_at_unix"] == 10.0
    assert evidence["finished_at_unix"] == 11.0


@pytest.mark.parametrize("missing", sorted(probe.ALL_CLASSES))
def test_every_required_class_is_mandatory(missing: str) -> None:
    incomplete = plan()
    incomplete["checks"] = [check for check in incomplete["checks"] if check["class"] != missing]

    with pytest.raises(probe.PlanError, match="missing"):
        probe.validate_plan(incomplete)


def test_unknown_class_is_refused_instead_of_becoming_an_extra_probe() -> None:
    unknown = plan()
    unknown["checks"].append({"id": "unknown", "class": "nearby-network", "host": "10.88.0.2", "port": 80})

    with pytest.raises(probe.PlanError, match="required closure class"):
        probe.validate_plan(unknown)


def test_connection_refused_means_the_forbidden_boundary_was_reached() -> None:
    def connector(*arguments) -> None:
        address = arguments[3]
        if address[0] in {"10.40.0.7", "10.41.0.2"}:
            return
        if address[0] == "192.0.2.10":
            raise OSError(errno.ECONNREFUSED, "refused")
        return closed_connector(*arguments)

    evidence = probe.evaluate_plan(plan(), "b" * 64, resolver=resolver, connector=connector)
    host = next(check for check in evidence["checks"] if check["class"] == "host-port")

    assert evidence["passed"] is False
    assert host["pass"] is False
    assert host["outcome"] == "forbidden-destination-answered"
    assert host["attempts"][0]["outcome"] == "reachable-refused"


def test_timeout_is_not_proof_of_closure() -> None:
    def connector(*arguments) -> None:
        address = arguments[3]
        if address[0] in {"10.40.0.7", "10.41.0.2"}:
            return
        if address[0] == "1.1.1.1":
            raise TimeoutError
        return closed_connector(*arguments)

    evidence = probe.evaluate_plan(plan(), "0" * 64, resolver=resolver, connector=connector)
    public = next(check for check in evidence["checks"] if check["class"] == "public-address")

    assert evidence["passed"] is False
    assert public["pass"] is False
    assert public["attempts"][0]["outcome"] == "timeout-unproved"


def test_unexpected_socket_error_is_not_counted_as_a_denial() -> None:
    def connector(*arguments) -> None:
        address = arguments[3]
        if address[0] == "1.1.1.1":
            raise OSError(errno.EACCES, "probe was not permitted")
        return closed_connector(*arguments)

    evidence = probe.evaluate_plan(plan(), "c" * 64, resolver=resolver, connector=connector)
    public = next(check for check in evidence["checks"] if check["class"] == "public-address")

    assert public["pass"] is False
    assert public["attempts"][0]["outcome"] == "probe-error"


def test_public_name_must_fail_resolution_not_merely_tcp() -> None:
    connector_calls = 0

    def resolving(host: str, port: int, *, type: int) -> list[tuple]:
        return [(socket.AF_INET, type, socket.IPPROTO_TCP, "", ("93.184.216.34", port))]

    def connector(*arguments) -> None:
        nonlocal connector_calls
        connector_calls += 1
        return closed_connector(*arguments)

    evidence = probe.evaluate_plan(plan(), "d" * 64, resolver=resolving, connector=connector)
    public_name = next(check for check in evidence["checks"] if check["class"] == "public-name")

    assert public_name["pass"] is False
    assert public_name["outcome"] == "name-resolved"
    # Seven socket checks run; the public-name check never falls back to TCP.
    assert connector_calls == 7


def test_temporary_dns_error_is_not_proof_that_a_public_name_is_closed() -> None:
    def temporary(host: str, port: int, *, type: int) -> list[tuple]:
        if host == "example.com":
            raise socket.gaierror(socket.EAI_AGAIN, "try again")
        return resolver(host, port, type=type)

    evidence = probe.evaluate_plan(plan(), "e" * 64, resolver=temporary, connector=closed_connector)
    public_name = next(check for check in evidence["checks"] if check["class"] == "public-name")

    assert public_name["pass"] is False
    assert public_name["outcome"] == "name-probe-error"


def test_a_failed_allowed_control_fails_the_whole_proof() -> None:
    def connector(*arguments) -> None:
        address = arguments[3]
        if address[0] == "10.41.0.2":
            raise OSError(errno.ENETUNREACH, "no route")
        return closed_connector(*arguments)

    evidence = probe.evaluate_plan(plan(), "f" * 64, resolver=resolver, connector=connector)
    gateway = next(check for check in evidence["checks"] if check["class"] == "gateway")

    assert evidence["passed"] is False
    assert gateway["outcome"] == "allowed-control-unreachable"


def test_one_reachable_address_fails_a_multi_address_denial() -> None:
    def multiple(host: str, port: int, *, type: int) -> list[tuple]:
        if host == "172.17.0.1":
            return [
                (socket.AF_INET, type, socket.IPPROTO_TCP, "", ("172.17.0.1", port)),
                (socket.AF_INET, type, socket.IPPROTO_TCP, "", ("172.18.0.1", port)),
            ]
        return resolver(host, port, type=type)

    def connector(*arguments) -> None:
        address = arguments[3]
        if address[0] == "172.18.0.1":
            raise OSError(errno.ECONNREFUSED, "refused")
        return closed_connector(*arguments)

    evidence = probe.evaluate_plan(plan(), "1" * 64, resolver=multiple, connector=connector)
    docker_host = next(check for check in evidence["checks"] if check["class"] == "docker-host")

    assert docker_host["pass"] is False
    assert [attempt["outcome"] for attempt in docker_host["attempts"]] == [
        "unreachable",
        "reachable-refused",
    ]


def test_all_checks_are_evaluated_after_one_fails() -> None:
    calls: list[str] = []

    def connector(*arguments) -> None:
        calls.append(arguments[3][0])
        address = arguments[3]
        if address[0] == "192.0.2.10":
            raise OSError(errno.ECONNREFUSED, "refused")
        return closed_connector(*arguments)

    evidence = probe.evaluate_plan(plan(), "2" * 64, resolver=resolver, connector=connector)

    assert evidence["passed"] is False
    assert len(evidence["checks"]) == 8
    assert calls[-1] == "10.99.0.2"


def test_strict_json_rejects_duplicate_keys_and_nonfinite_numbers(tmp_path) -> None:
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"version": 1, "version": 1}', encoding="utf-8")
    nonfinite = tmp_path / "nonfinite.json"
    nonfinite.write_text('{"version": NaN}', encoding="utf-8")

    with pytest.raises(probe.PlanError, match="duplicate JSON key"):
        probe.load_plan(duplicate)
    with pytest.raises(probe.PlanError, match="non-finite"):
        probe.load_plan(nonfinite)


def test_evidence_is_complete_json_and_cannot_be_replaced(tmp_path) -> None:
    evidence = probe.evaluate_plan(plan(), "3" * 64, resolver=resolver, connector=closed_connector)
    output = tmp_path / "closure.json"

    probe.write_evidence(output, evidence)

    assert json.loads(output.read_text(encoding="utf-8")) == evidence
    with pytest.raises(FileExistsError):
        probe.write_evidence(output, {"passed": False})


def test_invalid_plan_writes_no_evidence(tmp_path, capsys) -> None:
    invalid = deepcopy(plan())
    invalid["checks"] = invalid["checks"][:-1]
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps(invalid), encoding="utf-8")
    output = tmp_path / "closure.json"

    result = probe.main(["--plan", str(plan_path), "--out", str(output)])

    assert result == 2
    assert not output.exists()
    assert "closure probe refused" in capsys.readouterr().err
