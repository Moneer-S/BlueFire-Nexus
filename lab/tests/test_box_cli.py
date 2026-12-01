from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from bluefire_lab import __main__ as cli

LAB = Path(__file__).resolve().parents[1]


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
    cache = tmp_path / "cache"
    cache.mkdir()
    guest_agent = tmp_path / "guest-agent"
    guest_agent.write_bytes(b"static-agent")
    called = []

    def prove(
        path: Path,
        destination: Path,
        *,
        cache: Path,
        guest_agent: Path,
        hosted: bool,
        plant: str | None,
    ):
        called.append((path, destination, cache, guest_agent, hosted, plant))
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
                "--cache",
                str(cache),
                "--guest-agent",
                str(guest_agent),
                "--hosted",
                "--plant",
                "extra-forward",
            ]
        )
        == 3
    )
    assert called == [(scope, out, cache, guest_agent, True, "extra-forward")]


def test_box_prove_help_states_that_normal_hosted_proof_is_disabled(capsys) -> None:
    with pytest.raises(SystemExit) as stopped:
        cli.main(["box", "prove", "--help"])

    assert stopped.value.code == 0
    help_text = " ".join(capsys.readouterr().out.split())
    assert "Normal KVM boundary proof is disabled pending hosted runtime proof." in help_text
    assert "Only --plant extra-forward runs the pre-mutation static policy check." in help_text
    assert "create the box and prove" not in help_text


def test_box_verify_dispatches_expected_failure(monkeypatch, tmp_path: Path, capsys) -> None:
    proof = tmp_path / "proof"
    proof.mkdir()
    called = []

    def verify(path: Path, *, expect_failure: bool):
        called.append((path, expect_failure))
        return {"valid": True, "expected_failure": True}

    monkeypatch.setattr(cli.box_orchestrator, "verify", verify)
    assert (
        cli.main(
            [
                "box",
                "verify",
                "--proof",
                str(proof),
                "--expect-failure",
            ]
        )
        == 0
    )
    assert called == [(proof, True)]
    assert '"expected_failure": true' in capsys.readouterr().out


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


def test_cli_import_and_kvm_preflight_do_not_require_evidence_module() -> None:
    program = textwrap.dedent(
        """
        import importlib.abc
        import sys
        import tempfile
        from pathlib import Path

        class RefuseEvidence(importlib.abc.MetaPathFinder):
            def find_spec(self, fullname, path=None, target=None):
                if fullname == "bluefire_lab.box.evidence":
                    raise ModuleNotFoundError("evidence intentionally unavailable")
                return None

        sys.meta_path.insert(0, RefuseEvidence())
        from bluefire_lab import __main__ as cli

        cli.box_preflight.run = lambda out, cache, *, hosted: {
            "passed": True,
            "acceleration": "kvm",
            "network_devices": 0,
        }
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cache = root / "cache"
            cache.mkdir()
            result = cli.main([
                "box",
                "kvm-preflight",
                "--out",
                str(root / "proof"),
                "--cache",
                str(cache),
                "--hosted",
            ])
        assert "bluefire_lab.box.evidence" not in sys.modules
        raise SystemExit(result)
        """
    )

    result = subprocess.run(
        [sys.executable, "-c", program],
        cwd=LAB,
        text=True,
        capture_output=True,
        check=False,
        timeout=15,
    )

    assert result.returncode == 0, result.stderr
    assert '"network_devices": 0' in result.stdout
