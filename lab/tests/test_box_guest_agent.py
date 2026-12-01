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
