from __future__ import annotations

from pathlib import Path

from bluefire_lab import __main__ as cli


def test_box_validate_dispatches_without_hosted_permission(monkeypatch, tmp_path: Path, capsys) -> None:
    scope = tmp_path / "scope.txt"
    scope.write_text("shop.box.invalid\n", encoding="utf-8")
    called = []

    def validate(path: Path):
        called.append(path)
        return {"valid": True, "privileged_started": False}

    monkeypatch.setattr(cli.box_orchestrator, "validate", validate)
    assert cli.main(["box", "validate", "--scope", str(scope)]) == 0
    assert called == [scope]
    assert '"privileged_started": false' in capsys.readouterr().out


def test_box_prove_passes_explicit_hosted_acknowledgement(monkeypatch, tmp_path: Path) -> None:
    scope = tmp_path / "scope.txt"
    scope.write_text("shop.box.invalid\n", encoding="utf-8")
    out = tmp_path / "proof"
    called = []

    def prove(path: Path, destination: Path, *, hosted: bool, plant: str | None):
        called.append((path, destination, hosted, plant))
        return 3

    monkeypatch.setattr(cli.box_orchestrator, "prove", prove)
    assert (
        cli.main(
            [
                "box",
                "prove",
                "--scope",
                str(scope),
                "--out",
                str(out),
                "--hosted",
                "--plant",
                "extra-network",
            ]
        )
        == 3
    )
    assert called == [(scope, out, True, "extra-network")]


def test_box_kvm_preflight_passes_explicit_hosted_acknowledgement(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    out = tmp_path / "preflight"
    cache = tmp_path / "cache"
    cache.mkdir()
    called = []

    def run(destination: Path, asset_cache: Path, *, hosted: bool):
        called.append((destination, asset_cache, hosted))
        return {"passed": True, "acceleration": "kvm", "network_devices": 0}

    monkeypatch.setattr(cli.box_preflight, "run", run)
    assert (
        cli.main(
            [
                "box",
                "kvm-preflight",
                "--out",
                str(out),
                "--cache",
                str(cache),
                "--hosted",
            ]
        )
        == 0
    )
    assert called == [(out, cache, True)]
    assert '"acceleration": "kvm"' in capsys.readouterr().out
