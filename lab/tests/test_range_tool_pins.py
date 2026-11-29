"""Published-tool probes are simulated here; no range or package command runs."""

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from bluefire_lab.range import engine, recording, seal, sqlmap_step, tool_pins
from bluefire_lab.range.spec import Base, Host, Spec

SNAPSHOT = "20261120T000000Z"
VERSION = "1.8.4-1"


def document() -> dict:
    return {
        "base": {"apt_snapshot": SNAPSHOT},
        "hosts": {
            "attacker": {
                "kind": "attacker",
                "packages": ["openssh-client", "sqlmap"],
            }
        },
        "tools": [
            {
                "package": "sqlmap",
                "host": "attacker",
                "version": VERSION,
                "snapshot": SNAPSHOT,
            }
        ],
    }


def pin() -> tool_pins.ToolPin:
    return tool_pins.declarations(document())[0]


def record(observed: str | None = VERSION) -> dict:
    return {
        "package": "sqlmap",
        "host": "attacker",
        "declared_version": VERSION,
        "observed_version": observed,
        "snapshot": SNAPSHOT,
    }


def completed(returncode: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(("dpkg-query",), returncode, stdout, stderr)


def test_a_pin_is_bound_to_the_attacker_package_and_base_snapshot() -> None:
    declared = tool_pins.declarations(document())

    assert declared == (tool_pins.ToolPin("sqlmap", "attacker", VERSION, SNAPSHOT),)
    assert tool_pins.declared_records(declared) == [record(None)]


@pytest.mark.parametrize("problem", ["snapshot", "package", "host", "duplicate"])
def test_a_declaration_cannot_escape_its_snapshot_host_package_or_identity(problem: str) -> None:
    made = document()
    if problem == "snapshot":
        made["tools"][0]["snapshot"] = "20261119T000000Z"
    elif problem == "package":
        made["tools"][0]["package"] = "not-installed"
    elif problem == "host":
        made["hosts"]["attacker"]["kind"] = "host"
    else:
        made["tools"].append(dict(made["tools"][0]))

    with pytest.raises(tool_pins.ToolPinError):
        tool_pins.declarations(made)


def test_the_probe_queries_the_declared_host_and_requires_exact_dpkg_status() -> None:
    calls = []

    def probe(host: str, command: str) -> subprocess.CompletedProcess:
        calls.append((host, command))
        return completed(0, f"sqlmap\tinstall ok installed\t{VERSION}\n")

    assert tool_pins.verify((pin(),), probe) == [record()]
    assert calls[0][0] == "attacker"
    assert calls[0][1].startswith("dpkg-query --show --showformat=")
    assert calls[0][1].endswith(" -- sqlmap")
    assert "${Package}" in calls[0][1] and "${Status}" in calls[0][1]


def test_a_version_mismatch_keeps_only_the_safe_observation_and_fails() -> None:
    with pytest.raises(tool_pins.VerificationError) as raised:
        tool_pins.verify((pin(),), lambda *_: completed(0, "sqlmap\tinstall ok installed\t1.8.5-1\n"))

    assert raised.value.records == [record("1.8.5-1")]
    assert "has version 1.8.5-1, not declared version 1.8.4-1" in str(raised.value)


@pytest.mark.parametrize("mode", ["missing", "malformed"])
def test_a_missing_or_malformed_package_fails_without_retaining_probe_content(mode: str) -> None:
    private = [
        "staff-" + "password",
        "dump-" + "contents",
        "/" + "home" + "/attacker/.local/share/sqlmap",
    ]
    if mode == "missing":
        result = completed(1, private[1], " ".join(private))
    else:
        result = completed(0, "\n".join(private) + "\n")

    with pytest.raises(tool_pins.VerificationError) as raised:
        tool_pins.verify((pin(),), lambda *_: result)

    retained = json.dumps({"error": str(raised.value), "tools": raised.value.records})
    assert raised.value.records == [record(None)]
    assert all(value not in retained for value in private)


def test_a_probe_exception_fails_closed_without_retaining_exception_content() -> None:
    private = "stderr-" + "from-package-tool"

    def stopped(*_arguments) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired("dpkg-query", 30, stderr=private)

    with pytest.raises(tool_pins.VerificationError) as raised:
        tool_pins.verify((pin(),), stopped)

    retained = json.dumps({"error": str(raised.value), "tools": raised.value.records})
    assert raised.value.records == [record(None)]
    assert private not in retained
    assert "could not be queried" in str(raised.value)


def test_stored_provenance_must_be_complete_canonical_and_exact() -> None:
    assert tool_pins.verified_records(document(), [record()]) == [record()]

    for changed in (
        [record(None)],
        [{**record(), "observed_version": "1.8.5-1"}],
        [{**record(), "dump": "not provenance"}],
        [],
    ):
        with pytest.raises(tool_pins.ToolPinError):
            tool_pins.verified_records(document(), changed)


def test_recording_source_uses_the_observed_version_and_only_canonical_provenance() -> None:
    source = recording.published_tool_sources(document(), {"tools": [record()]}, set())

    assert source == [
        {
            "name": "sqlmap",
            "version": VERSION,
            "role": "executor",
            **record(),
        }
    ]
    assert set(source[0]) == {
        "name",
        "version",
        "role",
        "package",
        "host",
        "declared_version",
        "observed_version",
        "snapshot",
    }
    with pytest.raises(tool_pins.ToolPinError):
        recording.published_tool_sources(
            document(), {"tools": [{**record(), "observed_version": "1.8.5-1"}]}, set()
        )
    with pytest.raises(ValueError, match="collides"):
        recording.published_tool_sources(document(), {"tools": [record()]}, {"sqlmap"})


def test_recorded_tool_step_uses_observed_version_and_no_atomic_identity() -> None:
    declared = {"tool": "sqlmap", "args": {"url": sqlmap_step.TARGET_URL, "table": "staff"}}
    invocation = sqlmap_step.parse("sqlmap", declared["args"])
    manifest_step = {
        "id": "t01",
        "tool": "sqlmap",
        "account": "root",
        "argv": list(invocation.published_argv),
        "launch_argv": list(invocation.launch_argv),
    }
    verified = tool_pins.verified_records(document(), [record()])
    versions = {str(entry["package"]): str(entry["observed_version"]) for entry in verified}

    made = recording.step_provenance(declared, manifest_step, versions)

    assert made == {
        "tool": {"name": "sqlmap", "version": VERSION},
        "command": "sqlmap -u 'http://web/search.php?q=Blue%20mug' --batch --non-interactive "
        "--ignore-stdin --ignore-proxy --output-dir /run/bluefire/sqlmap --dump -T staff",
    }
    assert "test" not in made and "technique" not in made

    with pytest.raises(ValueError, match="must not claim an Atomic technique or GUID"):
        recording.step_provenance(declared, {**manifest_step, "guid": "made-up"}, versions)
    with pytest.raises(ValueError, match="no verified observed version"):
        recording.step_provenance(declared, manifest_step, {})
    with pytest.raises(ValueError, match="exact quiet launch argv"):
        recording.step_provenance(declared, {**manifest_step, "launch_argv": []}, versions)
    with pytest.raises(ValueError, match="exact published argv"):
        recording.step_provenance(declared, {**manifest_step, "argv": ["sqlmap"]}, versions)


def spec() -> Spec:
    return Spec(
        range="tool-pin",
        version=1,
        prefix="bluefire-lab-tool-pin",
        min_engine=28,
        networks=("edge",),
        hosts={
            "attacker": Host(
                name="attacker",
                kind="attacker",
                role="published tool host",
                networks=("edge",),
                listens=(),
                image=None,
                packages=("sqlmap",),
            )
        },
        text=yaml.safe_dump(document(), sort_keys=False),
        base=Base("ubuntu:noble", SNAPSHOT),
        steps=(("T1082", "attacker"),),
    )


class LifecycleRun(engine.Run):
    """A Docker-free run double that preserves Run.run's real ordering."""

    def __init__(self, folder: Path, result: subprocess.CompletedProcess):
        super().__init__(spec(), "tool-pin.yaml", folder, None, 0)
        # Exercise the real ordinary-activity branch without asking its parser
        # or scheduler to build a second fixture for this lifecycle spy.
        object.__setattr__(self.spec, "activity", SimpleNamespace(warmup_seconds=1, tail_seconds=1))
        self.probe_result = result
        self.steps = []
        self.check_calls = 0
        self.watch.check = lambda _command: seal.check(
            "event watch", "range", "Docker events", "expected events", "expected events", True
        )

    def preflight(self) -> None:
        self.watch.start = lambda _since: None

    def fetch_rule_sets(self) -> None:
        pass

    def prepare_images(self) -> None:
        self.plan = SimpleNamespace(steps=[SimpleNamespace(id="s01")])

    def create_networks(self) -> None:
        pass

    def create_containers(self) -> None:
        self.containers = {"attacker": "container-id"}

    def static_checks(self, started: bool) -> list[dict]:
        return []

    def start(self) -> None:
        self.started = True
        self.steps.append("start")

    def ready(self) -> None:
        self.steps.append("ready")

    def sealed_checks(self, watch_command: str, services_up: bool) -> list[dict]:
        self.check_calls += 1
        name = "no way out" if not services_up else "segmentation"
        if self.check_calls == 3:
            name = "after path"
        self.steps.append(name)
        return []

    def execute(
        self,
        identifier: str,
        script: str,
        timeout: float,
        tag: str = "engine:seal",
        user: str = "root",
    ) -> subprocess.CompletedProcess:
        assert (identifier, timeout, tag, user) == ("container-id", 30, "engine:tool-pin", "root")
        assert script == tool_pins.query("sqlmap")
        self.steps.append("verify tools")
        return self.probe_result

    def plant_checks(self) -> None:
        self.steps.append("plant checks")

    def activity_go(self) -> None:
        self.steps.append("activity go")

    def pause(self, seconds: float) -> None:
        assert seconds == 1
        self.steps.append("activity warmup")

    def activity_tail(self) -> None:
        self.steps.append("activity tail")

    def run_path(self) -> None:
        self.steps.append("path")

    def hold_window(self) -> None:
        pass


def run_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, result: subprocess.CompletedProcess
) -> LifecycleRun:
    monkeypatch.setattr(engine, "docker", lambda *args, **kwargs: completed(0, "2026-11-29T00:00:00Z\n"))
    run = LifecycleRun(tmp_path, result)
    run.run()
    return run


def test_the_exact_probe_runs_after_segmentation_and_before_any_path_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = run_lifecycle(tmp_path, monkeypatch, completed(0, f"sqlmap\tinstall ok installed\t{VERSION}\n"))

    assert run.steps[:9] == [
        "start",
        "no way out",
        "ready",
        "segmentation",
        "verify tools",
        "plant checks",
        "activity go",
        "activity warmup",
        "path",
    ]
    assert run.manifest["tools"] == [record()]
    assert (run.manifest["exit_code"], run.manifest["result"]) == (engine.EXIT_OK, "sealed")


@pytest.mark.parametrize(
    ("result", "observed"),
    [
        (completed(0, "sqlmap\tinstall ok installed\t1.8.5-1\n"), "1.8.5-1"),
        (completed(1, "", "package is absent"), None),
    ],
    ids=["wrong version", "missing package"],
)
def test_a_runtime_tool_failure_stops_before_plant_activity_or_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    result: subprocess.CompletedProcess,
    observed: str | None,
) -> None:
    run = run_lifecycle(tmp_path, monkeypatch, result)

    assert run.steps == ["start", "no way out", "ready", "segmentation", "verify tools"]
    assert run.manifest["tools"] == [record(observed)]
    assert (run.manifest["exit_code"], run.manifest["result"]) == (
        engine.EXIT_REFUSED,
        "engine error",
    )
    assert "published tool verification failed" in run.manifest["reason"]
    assert run.manifest["path"] is None
