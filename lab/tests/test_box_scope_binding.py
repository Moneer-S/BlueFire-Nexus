from __future__ import annotations

import hashlib
import json
from collections.abc import Callable

import pytest

from bluefire_lab.box import edge
from bluefire_lab.box.scope_binding import (
    BINDINGS_FILENAME,
    BINDINGS_KIND,
    ScopeBinding,
    ScopeBindingError,
    ScopeBindings,
    compile_foundation_scope,
    encode_scope_bindings,
    parse_scope_bindings,
    validate_scope_bindings,
)

SCOPE = b"scope-target.box.invalid:8080\n"


def _artifact(raw: bytes) -> dict[str, object]:
    value = json.loads(raw)
    assert isinstance(value, dict)
    return value


def _canonical(value: dict[str, object]) -> bytes:
    return (json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n").encode()


def test_compiles_exact_named_scope_to_fixed_local_endpoints() -> None:
    compiled = compile_foundation_scope(b"one.box.invalid\ntwo.box.invalid:9443\n")

    assert BINDINGS_FILENAME == "scope-bindings.json"
    assert compiled.scope_sha256 == hashlib.sha256(b"one.box.invalid\ntwo.box.invalid:9443\n").hexdigest()
    assert [(row.source, row.identifier, row.address, row.port) for row in compiled.bindings] == [
        ("one.box.invalid", "scope-1", "10.253.1.10", 8080),
        ("two.box.invalid:9443", "scope-2", "10.253.1.11", 9443),
    ]
    assert compiled.allowed_endpoints == (
        edge.AllowedEndpoint("scope-1", "10.253.1.10", 8080, "scope"),
        edge.AllowedEndpoint("scope-2", "10.253.1.11", 9443, "scope"),
    )


def test_emits_one_canonical_versioned_credential_free_artifact() -> None:
    compiled = compile_foundation_scope(SCOPE)
    raw = encode_scope_bindings(compiled)

    assert (
        raw
        == (
            b'{"bindings":[{"address":"10.253.1.10","egress":"scope",'
            b'"identifier":"scope-1","port":8080,"protocol":"tcp",'
            b'"source":"scope-target.box.invalid:8080"}],'
            b'"kind":"bluefire-foundation-local-scope-bindings",'
            b'"scope_sha256":"a76824683edf6718d1faa143e8be0c18623f27d509d841785e734450ba2e41c9",'  # pragma: allowlist secret
            b'"version":1}\n'
        )
    )
    assert compiled.sha256 == hashlib.sha256(raw).hexdigest()
    assert parse_scope_bindings(raw) == compiled
    assert validate_scope_bindings(SCOPE, raw) == compiled


@pytest.mark.parametrize(
    "scope",
    [
        b"shop.example.com:443\n",
        b"10.40.0.7:443\n",
        b"10.253.2.10:8000\n",
        b"169.254.169.254:80\n",
        b"127.0.0.1:80\n",
        b"metadata.google.internal:80\n",
    ],
)
def test_refuses_public_uplink_metadata_and_internal_literal_targets(scope: bytes) -> None:
    with pytest.raises(ScopeBindingError):
        compile_foundation_scope(scope)


@pytest.mark.parametrize(
    "scope",
    [
        b"# comment\nscope-target.box.invalid:8080\n",
        b" SCOPE-TARGET.BOX.INVALID:8080 \n",
        b"scope-target.box.invalid:08080\n",
        b"scope-target.box.invalid:8080\r\n",
    ],
)
def test_retained_scope_must_be_exact_canonical_plain_bytes(scope: bytes) -> None:
    with pytest.raises(ScopeBindingError, match="canonical plain text"):
        compile_foundation_scope(scope)


def test_refuses_duplicate_or_excess_foundation_targets() -> None:
    with pytest.raises(ScopeBindingError, match="duplicate target"):
        compile_foundation_scope(b"one.invalid\none.invalid\n")
    too_many = "".join(f"target-{index}.invalid\n" for index in range(17)).encode()
    with pytest.raises(ScopeBindingError, match="more than 16"):
        compile_foundation_scope(too_many)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("address", "10.253.1.99"),
        ("egress", "uplink"),
        ("identifier", "scope-2"),
        ("port", 443),
        ("protocol", "udp"),
        ("source", "changed.invalid:8080"),
    ],
)
def test_rejects_artifact_authored_binding_fields(field: str, value: object) -> None:
    artifact = _artifact(encode_scope_bindings(compile_foundation_scope(SCOPE)))
    rows = artifact["bindings"]
    assert isinstance(rows, list) and isinstance(rows[0], dict)
    rows[0][field] = value

    with pytest.raises(ScopeBindingError):
        parse_scope_bindings(_canonical(artifact))


def test_trusted_scope_rejects_a_self_consistent_reordered_artifact() -> None:
    original = b"one.invalid:8001\ntwo.invalid:8002\n"
    reordered = b"two.invalid:8002\none.invalid:8001\n"
    raw = encode_scope_bindings(compile_foundation_scope(reordered))

    assert parse_scope_bindings(raw) == compile_foundation_scope(reordered)
    with pytest.raises(ScopeBindingError, match="retained canonical scope"):
        validate_scope_bindings(original, raw)


def test_rejects_duplicate_rows_unknown_fields_and_wrong_identity() -> None:
    artifact = _artifact(encode_scope_bindings(compile_foundation_scope(SCOPE)))
    rows = artifact["bindings"]
    assert isinstance(rows, list)
    rows.append(rows[0])
    with pytest.raises(ScopeBindingError):
        parse_scope_bindings(_canonical(artifact))


@pytest.mark.parametrize(("field", "value"), [("version", True), ("version", 1.0), ("kind", 1)])
def test_rejects_top_level_identity_type_confusion(field: str, value: object) -> None:
    artifact = _artifact(encode_scope_bindings(compile_foundation_scope(SCOPE)))
    artifact[field] = value
    with pytest.raises(ScopeBindingError, match="kind or version"):
        parse_scope_bindings(_canonical(artifact))

    artifact = _artifact(encode_scope_bindings(compile_foundation_scope(SCOPE)))
    artifact["extra"] = False
    with pytest.raises(ScopeBindingError, match="unknown or missing"):
        parse_scope_bindings(_canonical(artifact))

    artifact = _artifact(encode_scope_bindings(compile_foundation_scope(SCOPE)))
    artifact["kind"] = BINDINGS_KIND + "-changed"
    with pytest.raises(ScopeBindingError, match="kind or version"):
        parse_scope_bindings(_canonical(artifact))

    artifact = _artifact(encode_scope_bindings(compile_foundation_scope(SCOPE)))
    artifact["scope_sha256"] = "0" * 64
    with pytest.raises(ScopeBindingError):
        parse_scope_bindings(_canonical(artifact))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda raw: raw.rstrip(b"\n"),
        lambda raw: raw + b"\n",
        lambda raw: raw.replace(b"\n", b"\r\n"),
        lambda raw: b"\xef\xbb\xbf" + raw,
        lambda raw: json.dumps(json.loads(raw), indent=2, sort_keys=True).encode() + b"\n",
    ],
)
def test_rejects_alternate_json_encodings(mutate: Callable[[bytes], bytes]) -> None:
    raw = encode_scope_bindings(compile_foundation_scope(SCOPE))
    with pytest.raises(ScopeBindingError):
        parse_scope_bindings(mutate(raw))


@pytest.mark.parametrize("port", [True, 8080.0, "8080"])
def test_rejects_non_integer_ports(port: object) -> None:
    artifact = _artifact(encode_scope_bindings(compile_foundation_scope(SCOPE)))
    rows = artifact["bindings"]
    assert isinstance(rows, list) and isinstance(rows[0], dict)
    rows[0]["port"] = port
    with pytest.raises(ScopeBindingError, match="exact integer"):
        parse_scope_bindings(_canonical(artifact))


@pytest.mark.parametrize("port", [True, 1.0])
def test_encoder_rejects_dataclass_port_type_confusion(port: object) -> None:
    compiled = compile_foundation_scope(b"scope-target.box.invalid:1\n")
    row = compiled.bindings[0]
    hostile = ScopeBindings(
        scope_sha256=compiled.scope_sha256,
        bindings=(
            ScopeBinding(
                source=row.source,
                identifier=row.identifier,
                address=row.address,
                port=port,  # type: ignore[arg-type]
            ),
        ),
    )

    with pytest.raises(ScopeBindingError, match="exact integer"):
        encode_scope_bindings(hostile)


def test_rejects_duplicate_keys_and_nonfinite_json() -> None:
    raw = encode_scope_bindings(compile_foundation_scope(SCOPE))
    duplicate = raw.replace(b'{"bindings":', b'{"version":1,"bindings":', 1)
    with pytest.raises(ScopeBindingError, match="duplicate JSON key version"):
        parse_scope_bindings(duplicate)

    nonfinite = raw.replace(b'"version":1', b'"version":NaN')
    with pytest.raises(ScopeBindingError, match="non-finite"):
        parse_scope_bindings(nonfinite)
