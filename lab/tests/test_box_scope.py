from __future__ import annotations

from pathlib import Path

import pytest

from bluefire_lab.box.scope import (
    MAX_SCOPE_BYTES,
    MAX_TARGETS,
    ScopeError,
    load_scope,
    parse_scope,
    parse_scope_bytes,
)


def test_scope_has_one_canonical_line_per_target_and_a_stable_digest() -> None:
    scope = parse_scope(
        "# the range hosts\r\n  SHOP.Example.Invalid:08080  \r\n10.40.0.7\r\nxn--bcher-kva.example:443\r\n"
    )

    assert [target.host for target in scope.targets] == [
        "shop.example.invalid",
        "10.40.0.7",
        "xn--bcher-kva.example",
    ]
    assert [target.port for target in scope.targets] == [8080, None, 443]
    assert scope.canonical_text == ("shop.example.invalid:8080\n10.40.0.7\nxn--bcher-kva.example:443\n")
    expected_sha256 = (
        "f4e2f260c99aa002dc396a7cd327b3d8f663f003a114f33180c71df83909fde5"  # pragma: allowlist secret
    )
    assert scope.sha256 == expected_sha256


@pytest.mark.parametrize(
    "target",
    [
        "https://shop.example.invalid",
        "shop.example.invalid/path",
        "*.example.invalid",
        "shop;touch-file",
        "bücher.example",
        "-shop.example",
        "shop-.example",
        "shop..example",
        "shop.example.",
        "2001:db8::1",
        "2130706433",
        "127.1",
        "0x7f000001",
        "shop:",
        ":443",
        "shop:http",
        "shop:0",
        "shop:65536",
        "127.0.0.1",
        "169.254.12.1",
        "169.254.169.254",
        "169.254.170.2",
        "168.63.129.16",
        "100.100.100.200",
        "224.0.0.1",
        "0.0.0.0",
        "240.0.0.1",
        "255.255.255.255",
        "100.64.0.1",
        "localhost",
        "host.docker.internal",
        "gateway.docker.internal",
        "alias.docker.internal",
        "metadata.google.internal",
    ],
)
def test_scope_rejects_targets_that_cannot_be_enforced(target: str) -> None:
    with pytest.raises(ScopeError, match="scope line 1"):
        parse_scope(f"{target}\n")


def test_scope_rejects_duplicate_canonical_targets() -> None:
    with pytest.raises(ScopeError, match=r"scope line 2: duplicate target shop:443"):
        parse_scope("SHOP:0443\nshop:443\n")


@pytest.mark.parametrize("text", ["", "\n  # no targets\n", "\ufeffshop\n"])
def test_scope_refuses_empty_or_bom_input(text: str) -> None:
    with pytest.raises(ScopeError):
        parse_scope(text)


def test_scope_refuses_control_characters_and_invalid_utf8() -> None:
    with pytest.raises(ScopeError, match="control character"):
        parse_scope("shop\x00.example\n")
    with pytest.raises(ScopeError, match="not valid UTF-8"):
        parse_scope_bytes(b"shop\xff\n")


def test_scope_bounds_target_count_and_encoded_size() -> None:
    too_many = "".join(f"host-{index}.example\n" for index in range(MAX_TARGETS + 1))
    with pytest.raises(ScopeError, match=f"more than {MAX_TARGETS} targets"):
        parse_scope(too_many)

    with pytest.raises(ScopeError, match=f"larger than {MAX_SCOPE_BYTES} bytes"):
        parse_scope("#" + ("x" * MAX_SCOPE_BYTES))


def test_load_scope_uses_strict_utf8_and_checks_size_before_reading(tmp_path: Path) -> None:
    valid = tmp_path / "scope.txt"
    valid.write_bytes(b"shop\r\n10.40.0.7:8443\r\n")
    scope = load_scope(valid)
    assert scope.canonical_text == "shop\n10.40.0.7:8443\n"

    oversized = tmp_path / "large.txt"
    oversized.write_bytes(b"#" + (b"x" * MAX_SCOPE_BYTES))
    with pytest.raises(ScopeError, match=f"larger than {MAX_SCOPE_BYTES} bytes"):
        load_scope(oversized)
