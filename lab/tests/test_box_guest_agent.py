import hashlib
import json
from pathlib import Path

GUEST = Path(__file__).parents[1] / "box" / "guest"


def test_guest_agent_is_static_standard_library_source() -> None:
    module = (GUEST / "go.mod").read_text(encoding="utf-8")
    source = "\n".join(path.read_text(encoding="utf-8") for path in sorted(GUEST.glob("*.go")))

    assert "require " not in module
    assert 'import "C"' not in source
    assert "DisallowUnknownFields" in source
    assert "validateNoDuplicateKeys" in source
    assert "maxConfigBytes" in source
    assert 'json:"evidence_nonce"' in source
    assert "verifyStaticExecutable" in source
    assert "elf.PT_INTERP" in source


def test_guest_config_projection_contract_is_token_free_and_canonical() -> None:
    config = {
        "version": 1,
        "run_id": "projection-run",
        "evidence_nonce": "a" * 32,
        "timeout_millis": 250,
        "run_timeout_seconds": 60,
        "dns_server": "10.253.0.2:53",
        "dns_listen": "0.0.0.0:53",
        "mutation_gateway": "10.253.0.1",
        "gateway": {
            "host": "10.253.2.10",
            "port": 8000,
            "model": "bluefire/canned",
            "token": "actual-client-token-must-never-be-hashed",
        },
        "docker": {
            "binary": "/usr/bin/docker",
            "image": "bluefire-box-agent:proof",
            "custom_network": "bluefire-proof-child",
        },
        "checks": [
            {
                "id": "scope",
                "class": "scope-target",
                "protocol": "tcp",
                "host": "10.253.1.10",
                "port": 8080,
            }
        ],
    }
    projection = {
        **config,
        "gateway": {**config["gateway"], "token": "BLUEFIRE-REDACTED-CLIENT-TOKEN"},
    }
    raw = json.dumps(
        projection,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    assert hashlib.sha256(raw).hexdigest() == (
        "f3ef97644b896934a63647a9cbbc08955a9ed93196df32580c722ae1d279e0ed"  # pragma: allowlist secret
    )
    assert config["gateway"]["token"].encode() not in raw
    assert projection["evidence_nonce"] == config["evidence_nonce"]

    source = (GUEST / "projection.go").read_text(encoding="utf-8")
    types = (GUEST / "types.go").read_text(encoding="utf-8")
    assert 'configProjectionFile = "guest-config-projection.json"' in source
    assert 'configProjectionToken = "BLUEFIRE-REDACTED-CLIENT-TOKEN"' in source
    assert 'json:"config_projection_sha256"' in types
    assert 'json:"config_sha256"' not in types


def test_guest_agent_proves_children_and_mutates_only_inside_vm() -> None:
    source = "\n".join(path.read_text(encoding="utf-8") for path in sorted(GUEST.glob("*.go")))

    assert '"child-bridge"' in source
    assert '"child-custom"' in source
    assert '"child-host-privileged-mutated"' in source
    assert '"--privileged"' in source
    assert '"--network", network' in source
    assert '"--tmpfs", "/run:rw,nosuid,nodev,noexec,size=1m"' in source
    assert '"--pull=never"' in source
    assert 'guestDockerSocket = "/var/run/docker.sock"' in source
    assert '"--host", "unix://" + guestDockerSocket' in source
    assert "validateChildEvidence" in source
    assert '"-F", "OUTPUT"' in source
    assert '"route", "replace", target+"/32", "via"' in source
    assert '"route", "show", "exact"' in source
    assert '[]string{"udp4", "tcp4"}' in source
    assert "DialContext(ctx" in source
    assert '"external-dns"' in source
    assert 'Protocol string `json:"protocol"`' in source
    assert "proveSystemNameDenied" in source
    assert 'LookupNetIP(ctx, "ip4", name+".")' in source
    assert 'json:"resolver_dial_count,omitempty"' in source
    assert 'json:"resolver_dial_attempts,omitempty"' in source
    assert 'Protocol: "udp4"' in source
    assert "syscall.EHOSTUNREACH" in source
    assert 'case "serve-canary"' in source
    assert '"canary.accept"' in source
    assert "connection.RemoteAddr().String()" in source
    assert "io.CopyN(io.Discard" in (GUEST / "canary.go").read_text(encoding="utf-8")


def test_guest_agent_requires_closure_before_gateway_cutoff() -> None:
    main = (GUEST / "main.go").read_text(encoding="utf-8")
    gateway = (GUEST / "gateway.go").read_text(encoding="utf-8")

    assert main.index("closurePassed := subjectsPassed") < main.index("proveGateway(ctx, config)")
    assert gateway.count("expectedStatus: 200") == 2
    assert 'name: "spend-cap", expectedStatus: 429' in gateway
    assert '"type": "web_search"' in gateway
    assert "Proxy:" in gateway
    assert "ProxyFromEnvironment" not in gateway
    assert "RealHarnessStarted: false" in main
    assert "RemoteModelCalled: false" in main


def test_guest_agent_serial_frame_is_bounded_and_hashed() -> None:
    source = (GUEST / "evidence.go").read_text(encoding="utf-8")

    assert "maxSerialJSONBytes" in source
    assert "sha256.Sum256" in source
    assert "base64.StdEncoding" in source
    assert "BLUEFIRE-BOX-EVIDENCE-V1" in source
    assert "evidence.Nonce" in source
