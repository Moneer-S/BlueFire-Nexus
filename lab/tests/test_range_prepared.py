"""A range run from a folder prepared before it: what the run would fetch is read from the folder and
checked against the same locks, the layers of the pinned images come from it, and the run fetches, pulls
and builds nothing."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import urllib.request
from pathlib import Path

import pytest
from test_range_build import PUBLISHED, fake_get
from test_range_rulesets import defended

from bluefire_lab.__main__ import main
from bluefire_lab.range import atomics, build, engine, prepared, rulesets
from bluefire_lab.range import spec as range_spec

SMALL = Path(__file__).parent / "fixtures" / "range" / "small"
RULE_SET = Path(__file__).parent / "fixtures" / "range" / "rule-set"
COMMIT = "a" * 40
ATOMIC = f"raw.githubusercontent.com/redcanaryco/atomic-red-team/{COMMIT}/atomics/T1105/src/atomic.sh"
BASE = "ubuntu:noble-20261110.1@sha256:882e1e56091c9ffbc70c026ff5935fe85d3c91ad155917865ba2ffa23ede1560"
MANAGER = (
    "wazuh/wazuh-manager:4.14.10@sha256:eabfa7ee4e63acb51c2130fa0583e30f843d030b091cf45a4fbd93d78fa21517"
)
# What a registry says of the two pinned images: an index for the base, and one configuration for the manager.
CONFIGS = {
    BASE: {
        "linux/amd64": {"rootfs": {"type": "layers", "diff_ids": ["sha256:base-amd64"]}},
        "linux/arm64": {"rootfs": {"type": "layers", "diff_ids": ["sha256:base-arm64"]}},
    },
    MANAGER: {"rootfs": {"type": "layers", "diff_ids": ["sha256:manager-1", "sha256:manager-2"]}},
}


def small(folder: Path) -> Path:
    """The small range of the tests, copied with its lock and its file, so that a test may change them."""

    shutil.copytree(SMALL, folder)
    return folder / "small.yaml"


def with_rules(folder: Path) -> range_spec.Spec:
    """The small range with the made-up rule set, whose files are fetched from example/rules."""

    shutil.copytree(SMALL, folder)
    shutil.copy(RULE_SET / "made-up.lock", folder)
    return defended(folder)


@pytest.fixture
def network(served):
    """The two repositories as GitHub serves them, and the addresses asked of them."""

    asked: list[str] = []
    rules = served()

    def get(url: str) -> bytes:
        asked.append(url)
        return fake_get(url) if "/redcanaryco/atomic-red-team/" in url else rules(url)

    get.asked = asked
    return get


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(*arguments, **options):
        raise AssertionError("a run from a prepared folder fetched something")

    monkeypatch.setattr(urllib.request, "urlopen", refused)


def test_the_folder_holds_every_file_a_run_fetches_and_the_run_reads_them_from_it(
    tmp_path: Path, network, no_network
) -> None:
    spec = with_rules(tmp_path / "spec")
    rule_set = spec.rule_sets[0]
    folder = tmp_path / "prepared"

    count = prepared.write(spec, folder, network)

    assert count == len(PUBLISHED) + len(rulesets.locked(spec, rule_set)) == len(network.asked)
    assert (folder / ATOMIC).read_bytes() == PUBLISHED["atomics/T1105/src/atomic.sh"]
    read = prepared.reader(folder)
    assert atomics.fetch(spec, read) == atomics.fetch(spec, fake_get)
    fetched = rulesets.fetch(spec, rule_set, tmp_path / "fetched", network)
    assert rulesets.fetch(spec, rule_set, tmp_path / "read", read) == fetched
    for path in (tmp_path / "fetched").rglob("*"):
        if path.is_file():
            assert (
                tmp_path / "read" / path.relative_to(tmp_path / "fetched")
            ).read_bytes() == path.read_bytes()


def test_preparing_again_fetches_only_what_the_folder_lacks_or_holds_changed(tmp_path: Path, network) -> None:
    spec = with_rules(tmp_path / "spec")
    folder = tmp_path / "prepared"
    prepared.write(spec, folder, network)
    network.asked.clear()

    prepared.write(spec, folder, network)
    assert network.asked == []

    (folder / ATOMIC).unlink()
    licence = folder / f"raw.githubusercontent.com/redcanaryco/atomic-red-team/{COMMIT}/LICENSE.txt"
    licence.write_bytes(b"changed\n")
    prepared.write(spec, folder, network)
    assert sorted(network.asked) == sorted(
        f"https://{path}" for path in (ATOMIC, licence.relative_to(folder))
    )
    assert licence.read_bytes() == PUBLISHED["LICENSE.txt"]


def test_a_fetched_file_that_is_not_the_locks_is_not_kept(tmp_path: Path) -> None:
    spec = range_spec.load(small(tmp_path / "spec"))

    def changed(url: str) -> bytes:
        return b"not the published file\n" if url.endswith("/atomic.sh") else fake_get(url)

    with pytest.raises(
        range_spec.SpecError, match=r"atomics/T1105/src/atomic\.sh has SHA-256 .* the spec's lock"
    ):
        prepared.write(spec, tmp_path / "prepared", changed)
    assert not (tmp_path / "prepared" / ATOMIC).exists()


def test_a_file_the_folder_lacks_or_holds_changed_stops_the_run_by_its_name(
    tmp_path: Path, network, no_network
) -> None:
    spec = with_rules(tmp_path / "spec")
    rule_set = spec.rule_sets[0]
    folder = tmp_path / "prepared"
    prepared.write(spec, folder, network)
    read = prepared.reader(folder)

    (folder / ATOMIC).unlink()
    with pytest.raises(range_spec.SpecError) as missing:
        atomics.fetch(spec, read)
    assert "atomics/T1105/src/atomic.sh" in str(missing.value)
    assert "holds no copy" in str(missing.value) and "bluefire-lab range prepare" in str(missing.value)

    prepared.write(spec, folder, network)
    one = next(url for url in prepared.files(spec) if "/example/rules/" in url and url.endswith(".yml"))
    (folder / one.removeprefix("https://")).write_bytes(b"title: changed\n")
    name = one.split(f"/{rule_set.commit}/", 1)[1]
    with pytest.raises(range_spec.SpecError, match=f"{name} of made-up at {rule_set.commit} has SHA-256"):
        rulesets.fetch(spec, rule_set, tmp_path / "run", read)


def docker_holding(images: dict[str, list[str]], asked: list[tuple]):
    """Docker as a run from a prepared folder may ask it: it holds `images`, by tag, with their layers."""

    def docker(*arguments: str, timeout: float = 300, check: bool = True) -> subprocess.CompletedProcess:
        asked.append(arguments)
        if arguments[:2] == ("image", "inspect"):
            if arguments[2] not in images:
                return subprocess.CompletedProcess(arguments, 1, "", "No such image")
            found = {"Id": f"sha256:{len(asked):064x}", "RootFS": {"Layers": images[arguments[2]]}}
            return subprocess.CompletedProcess(arguments, 0, json.dumps([found]), "")
        raise AssertionError(f"a run from a prepared folder asked Docker for {' '.join(arguments)}")

    return docker


def a_run(tmp_path: Path, configs: dict = CONFIGS) -> tuple[engine.Run, build.Rendered]:
    """A run of the small range from a prepared folder, with a rendered context."""

    spec = range_spec.load(small(tmp_path / "spec"))
    rendered = build.render(spec, tmp_path / "context", fake_get)
    folder = tmp_path / "prepared"
    prepared.write(spec, folder, fake_get)
    for image, config in configs.items():
        prepared.keep_image(folder, image, config)
    (tmp_path / "run").mkdir()
    run = engine.Run(spec, "small.yaml", tmp_path / "run", None, 0, build_context=rendered, prepared=folder)
    run.platform = "linux/amd64"
    return run, rendered


def built(rendered: build.Rendered, *, leave_out: str | None = None) -> dict[str, list[str]]:
    """The range's images as Docker holds them once built: each on the layers of its pinned image."""

    parents = {"manager": ["sha256:manager-1", "sha256:manager-2"]}
    return {
        tag: [*parents.get(host, ["sha256:base-amd64"]), "sha256:own"]
        for host, tag in rendered.tags.items()
        if host != leave_out
    }


def test_a_run_from_the_folder_takes_the_layers_from_it_and_asks_no_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, rendered = a_run(tmp_path)
    asked: list[tuple] = []
    monkeypatch.setattr(engine, "docker", docker_holding(built(rendered), asked))

    run.prepare_images()

    assert run.parents["web"] == {"image": BASE, "layers": ["sha256:base-amd64"]}
    assert run.parents["manager"] == {"image": MANAGER, "layers": ["sha256:manager-1", "sha256:manager-2"]}
    assert run.manifest["build"]["built_now"] is False
    assert "read nothing from the network" in run.manifest["prepared"]["note"]
    assert {arguments[:2] for arguments in asked} == {("image", "inspect")}


def test_a_run_from_the_folder_builds_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run, rendered = a_run(tmp_path)
    asked: list[tuple] = []
    monkeypatch.setattr(engine, "docker", docker_holding(built(rendered, leave_out="db"), asked))
    monkeypatch.setattr(engine.subprocess, "run", lambda *a, **k: pytest.fail("a run from the folder built"))

    with pytest.raises(range_spec.SpecError) as refusal:
        run.prepare_images()
    assert rendered.tags["db"] in str(refusal.value) and "builds nothing" in str(refusal.value)


def test_a_run_from_a_folder_without_an_image_names_the_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, rendered = a_run(tmp_path, {BASE: CONFIGS[BASE]})
    monkeypatch.setattr(engine, "docker", docker_holding(built(rendered), []))

    with pytest.raises(range_spec.SpecError, match=f"holds nothing of the image {MANAGER}"):
        run.prepare_images()


def test_the_command_reads_into_the_folder_once_and_a_run_from_it_is_refused_by_the_file_it_lacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    spec_path = small(tmp_path / "spec")
    fetched: list[str] = []
    registry: list[str] = []

    def urlopen(request, timeout):
        fetched.append(request.full_url)
        return io.BytesIO(fake_get(request.full_url))

    def docker(*arguments: str, timeout: float = 300, check: bool = True) -> subprocess.CompletedProcess:
        assert arguments[:3] == ("buildx", "imagetools", "inspect")
        registry.append(arguments[3])
        return subprocess.CompletedProcess(arguments, 0, json.dumps(CONFIGS[arguments[3]]), "")

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(engine, "docker", docker)
    folder = tmp_path / "prepared"

    assert main(["range", "prepare", str(spec_path), "--out", str(folder)]) == 0
    assert len(fetched) == len(PUBLISHED) and sorted(registry) == sorted(CONFIGS)
    assert json.loads((folder / prepared.IMAGES).read_text()) == CONFIGS
    fetched.clear()
    registry.clear()
    assert main(["range", "prepare", str(spec_path), "--out", str(folder)]) == 0
    assert fetched == [] and registry == []

    # A run that is given the folder reads from it alone, and refuses with the name of what it lacks.
    context = tmp_path / "context"
    build.render(range_spec.load(spec_path), context, fake_get)
    (folder / ATOMIC).unlink()
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: pytest.fail("the run fetched something"))
    monkeypatch.setattr(engine, "docker", lambda *a, **k: pytest.fail("the run asked Docker before refusing"))
    capsys.readouterr()
    code = main(
        ["range", "run", str(spec_path), "--out", str(tmp_path / "run")]
        + ["--build-context", str(context), "--prepared", str(folder)]
    )
    assert code == engine.EXIT_REFUSED
    said = capsys.readouterr().out
    assert "atomics/T1105/src/atomic.sh" in said and "holds no copy" in said
