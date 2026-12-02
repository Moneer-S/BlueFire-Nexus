from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "range-one.yml"
ALL_CASES = [
    {
        "case": "ssh-open",
        "route": "ssh",
        "ssh_response": "off",
        "web_firewall": "detection",
        "web_firewall_pl": 1,
        "fail2ban": "off",
        "waf_comparison": False,
    },
    {
        "case": "shop-open",
        "route": "shop",
        "ssh_response": "off",
        "web_firewall": "detection",
        "web_firewall_pl": 1,
        "fail2ban": "off",
        "waf_comparison": False,
    },
    {
        "case": "shop-raised-rules",
        "route": "shop",
        "ssh_response": "off",
        "web_firewall": "detection",
        "web_firewall_pl": 1,
        "fail2ban": "off",
        "waf_comparison": False,
        "wazuh_raised_rules": "lab/rules/wazuh-raised/raised_rules.xml",
        "against": "shop-open",
    },
    {
        "case": "ssh-account",
        "route": "ssh",
        "ssh_response": "account",
        "web_firewall": "detection",
        "web_firewall_pl": 1,
        "fail2ban": "off",
        "waf_comparison": False,
    },
    {
        "case": "both-guards",
        "route": "ssh",
        "ssh_response": "account",
        "web_firewall": "blocking",
        "web_firewall_pl": 1,
        "fail2ban": "off",
        "waf_comparison": False,
    },
    {
        "case": "ssh-fail2ban",
        "route": "ssh",
        "ssh_response": "off",
        "web_firewall": "detection",
        "web_firewall_pl": 1,
        "fail2ban": "sshd",
        "waf_comparison": False,
    },
    {
        "case": "shop-fail2ban",
        "route": "shop",
        "ssh_response": "off",
        "web_firewall": "detection",
        "web_firewall_pl": 1,
        "fail2ban": "sshd",
        "waf_comparison": False,
    },
    {
        "case": "ssh-waf-pl1",
        "route": "ssh",
        "ssh_response": "off",
        "web_firewall": "blocking",
        "web_firewall_pl": 1,
        "fail2ban": "off",
        "waf_comparison": True,
    },
    {
        "case": "shop-waf-pl1",
        "route": "shop",
        "ssh_response": "off",
        "web_firewall": "blocking",
        "web_firewall_pl": 1,
        "fail2ban": "off",
        "waf_comparison": True,
    },
    {
        "case": "ssh-waf-pl2",
        "route": "ssh",
        "ssh_response": "off",
        "web_firewall": "blocking",
        "web_firewall_pl": 2,
        "fail2ban": "off",
        "waf_comparison": True,
    },
    {
        "case": "shop-waf-pl2",
        "route": "shop",
        "ssh_response": "off",
        "web_firewall": "blocking",
        "web_firewall_pl": 2,
        "fail2ban": "off",
        "waf_comparison": True,
    },
]
RETAINED_PACKET = ROOT / ".github" / "workflows" / "retained-packet.yml"


def cases(*names: str) -> list[dict]:
    return [item for item in ALL_CASES if item["case"] in names]


FAIL2BAN_CASES = cases("ssh-fail2ban", "shop-fail2ban")
ACCOUNT_CASES = cases("ssh-account", "both-guards")
# The four cases that a response ends early, and the two of them that a shared change starts.
SHORT_CASES = cases("ssh-account", "both-guards", "shop-waf-pl1", "shop-waf-pl2")
PAIR_CASES = cases("ssh-account", "shop-waf-pl1")
# The case whose manager loads the raised rules, and the case it is compared with.
RAISED_RULES_CASES = cases("shop-open", "shop-raised-rules")


def workflow(path: Path = WORKFLOW) -> dict:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def named_step(job: dict, name: str) -> dict:
    return next(step for step in job["steps"] if step.get("name") == name)


def atomic_selector_source() -> str:
    job = workflow()["jobs"]["atomic-parity"]
    script = named_step(job, "Fetch the tests and the executor at the spec's pins")["run"]
    _, after_marker = script.split("<<'PY' |\n", 1)
    source, _ = after_marker.split("\nPY\n", 1)
    return source


def case_selector_source() -> str:
    job = workflow()["jobs"]["select-cases"]
    script = named_step(job, "Select cases from changed files")["run"]
    _, after_marker = script.split("<<'PY'\n", 1)
    source, _ = after_marker.split("\nPY\n", 1)
    return source


def git(repo: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["git", *arguments],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    )
    return result.stdout.strip()


def run_case_selector(
    tmp_path: Path,
    changed_paths: str | list[str] | None,
    *,
    action: str = "synchronize",
    event_name: str = "pull_request",
    message: str = "change",
    prior_changed_path: str | None = None,
    moved_to: str | None = None,
    payload_case: str | None = None,
    force_push: bool = False,
    fail_git_diff: bool = False,
) -> subprocess.CompletedProcess[str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "--quiet")
    git(repo, "config", "user.email", "range@example.invalid")
    git(repo, "config", "user.name", "Range test")
    marker = repo / "base.txt"
    marker.write_text("base\n", encoding="utf-8")
    git(repo, "add", "base.txt")
    git(repo, "commit", "--quiet", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    if prior_changed_path is not None:
        prior = repo / prior_changed_path
        prior.parent.mkdir(parents=True, exist_ok=True)
        prior.write_text("prior shared change\n", encoding="utf-8")
        git(repo, "add", prior_changed_path)
        git(repo, "commit", "--quiet", "-m", "prior shared change")
    if force_push:
        old = repo / "old-head.txt"
        old.write_text("old head\n", encoding="utf-8")
        git(repo, "add", "old-head.txt")
        git(repo, "commit", "--quiet", "-m", "old head")
    before = git(repo, "rev-parse", "HEAD")
    if force_push:
        git(repo, "switch", "--quiet", "-c", "replacement", base)
    after = before
    paths = [changed_paths] if isinstance(changed_paths, str) else (changed_paths or [])
    for changed_path in paths:
        changed = repo / changed_path
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("changed\n", encoding="utf-8")
    if paths:
        git(repo, "add", "--", *paths)
    if moved_to is not None:
        assert prior_changed_path is not None
        (repo / moved_to).parent.mkdir(parents=True, exist_ok=True)
        git(repo, "mv", prior_changed_path, moved_to)
    if paths or moved_to is not None:
        git(repo, "commit", "--quiet", "-m", message)
        after = git(repo, "rev-parse", "HEAD")
    elif force_push:
        after = git(repo, "rev-parse", "HEAD")

    event = tmp_path / "event.json"
    output = tmp_path / "output.txt"
    summary = tmp_path / "summary.md"
    if event_name == "pull_request":
        payload = {
            "action": action,
            "before": before,
            "after": after,
            "pull_request": {"base": {"sha": base}, "head": {"sha": after}},
        }
        if action != "synchronize":
            # Only a push to the pull request names the commits before and after it.
            del payload["before"], payload["after"]
    elif event_name == "push":
        payload = {"before": before, "after": after}
    else:
        payload = {}
    if payload_case is not None:
        assert payload
    if payload_case == "missing":
        payload.pop("before")
    elif payload_case == "malformed":
        payload["before"] = "not-a-sha"
    elif payload_case == "old-head-gone":
        payload["before"] = "a" * 40
    elif payload_case == "head-mismatch":
        payload["pull_request"]["head"]["sha"] = "0" * 39 + "1"
    elif payload_case == "head-elsewhere":
        payload["pull_request"]["head"]["sha"] = base
    elif payload_case == "unresolvable":
        payload["before"] = "e" * 40
        payload["after"] = "f" * 40
        payload["pull_request"]["head"]["sha"] = "f" * 40
    event.write_text(json.dumps(payload), encoding="utf-8")
    environment = os.environ.copy()
    environment["EVENT_NAME"] = event_name
    if fail_git_diff:
        real_git = shutil.which("git")
        assert real_git is not None
        shim_directory = tmp_path / "shim"
        shim_directory.mkdir()
        shim = shim_directory / "git"
        shim.write_text(
            "#!/usr/bin/env python3\n"
            "import os\n"
            "import sys\n"
            "if sys.argv[1:2] == ['diff']:\n"
            "    raise SystemExit(2)\n"
            f"os.execv({real_git!r}, [{real_git!r}, *sys.argv[1:]])\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)
        environment["PATH"] = f"{shim_directory}{os.pathsep}{environment['PATH']}"
    return subprocess.run(
        [sys.executable, "-", str(event), str(output), str(summary)],
        cwd=repo,
        input=case_selector_source(),
        text=True,
        capture_output=True,
        check=False,
        env=environment,
    )


def selected_matrix(tmp_path: Path) -> dict:
    lines = (tmp_path / "output.txt").read_text(encoding="utf-8").splitlines()
    outputs = dict(line.split("=", 1) for line in lines)
    matrix = json.loads(outputs["matrix"])
    # The case job runs only when this second output says that a case was selected.
    assert outputs["any"] == ("true" if matrix["include"] else "false")
    return matrix


def run_atomic_selector(tmp_path: Path, routes: list[dict]) -> subprocess.CompletedProcess[str]:
    spec = tmp_path / "range.yaml"
    spec.write_text(yaml.safe_dump({"path": {"routes": routes}}), encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-", str(spec)],
        input=atomic_selector_source(),
        text=True,
        capture_output=True,
        check=False,
    )


def test_each_named_route_runs_every_hosted_range_gate() -> None:
    document = workflow()
    job = document["jobs"]["range-one"]

    assert job["runs-on"] == "ubuntu-24.04"
    assert job["timeout-minutes"] == "60"
    assert job["needs"] == "select-cases"
    assert job["strategy"] == {
        "fail-fast": "false",
        "matrix": "${{ fromJSON(needs.select-cases.outputs.matrix) }}",
    }
    assert job["env"]["CASE"] == "${{ matrix.case }}"
    assert job["env"]["ROUTE"] == "${{ matrix.route }}"
    assert job["env"]["SSH_RESPONSE"] == "${{ matrix.ssh_response }}"
    assert job["env"]["WEB_FIREWALL"] == "${{ matrix.web_firewall }}"
    assert job["env"]["WEB_FIREWALL_PL"] == "${{ matrix.web_firewall_pl }}"
    assert job["env"]["FAIL2BAN"] == "${{ matrix.fail2ban }}"

    install = named_step(job, "Install the lab")["run"]
    render = named_step(job, "Render the images")["run"]
    run = named_step(job, "Run the range")["run"]
    path_gate = named_step(job, "The path followed its declared route and recorded each stop")["run"]
    delivery_gate = named_step(job, "The defense saw every mark and every line, and every plant is in place")[
        "run"
    ]
    defense_gate = named_step(job, "Every defense has a complete or measured incomplete result")["run"]
    recording_gate = named_step(job, "Every step is scored, and the recording plays")["run"]
    transport_gate = named_step(job, "Later tests reached web through their opened SSH door")["run"]
    guards_gate = named_step(job, "Each guard is in the manifest with its cost to ordinary work")["run"]
    summary = named_step(job, "Summary")["run"]
    upload = named_step(job, "Upload the run")["with"]

    assert 'echo "OUT=$RUNNER_TEMP/range-one-$CASE"' in install
    assert 'range render "$SPEC" --out range-build' in render
    assert '--ssh-response-mode "$SSH_RESPONSE"' in render
    assert '--web-firewall-mode "$WEB_FIREWALL"' in render
    assert '--fail2ban-mode "$FAIL2BAN"' in render
    assert 'range run "$SPEC" --route "$ROUTE" --out "$OUT/run"' in run
    assert '--ssh-response-mode "$SSH_RESPONSE"' in run
    assert '--web-firewall-mode "$WEB_FIREWALL"' in run
    assert '--web-firewall-paranoia-level "$WEB_FIREWALL_PL"' in run
    assert '--fail2ban-mode "$FAIL2BAN"' in run
    assert "--build-context range-build" in run
    assert 'range_path_case.py "$CASE" "$OUT/run/manifest.json"' in path_gate
    assert '"$CASE" "$OUT/run/manifest.json" --transport' in transport_gate
    assert '"$OUT/run/raw/hosts/web/var/log/auth.log"' in transport_gate
    assert '"$CASE" "$OUT/run/manifest.json" --guards' in guards_gate
    # What a guard cost ordinary work is the lab's own measurement, in the manifest and guards.md:
    # no step of the workflow computes it or writes a cost file.
    assert "for part in path guards plants activity score defense packets seal; do" in summary
    assert not [step["name"] for step in job["steps"] if "cost.json" in step.get("run", "")]
    assert '.result == "sealed"' in delivery_gate
    assert ".plants.passed == true" in delivery_gate
    assert ".judged == false" in defense_gate
    assert '.incomplete."packet delivery gaps" == $packet_delivery_gaps' in defense_gate
    assert '.judged == true and (has("incomplete") | not)' in defense_gate
    assert "[input.score.defenses[] | select(.judged) | .id]" in defense_gate
    assert r'kernel dropped \(."dropped by kernel"), unaccounted \(.unaccounted)' in defense_gate
    assert 'contains("packet-capture was incomplete")' in defense_gate
    assert '"packet drops"' not in defense_gate
    assert '{name: "sqlmap", version: "1.8.4-1", role: "executor"}' in recording_gate
    assert upload["name"] == "range-one-${{ matrix.case }}-run${{ matrix.run_suffix }}"
    assert upload["path"] == "${{ runner.temp }}/range-one-${{ matrix.case }}"

    gate_names = {step.get("name") for step in job["steps"]}
    assert {
        "A packet burst and final packet survive capture",
        "The path followed its declared route and recorded each stop",
        "Later tests reached web through their opened SSH door",
        "The published tool version is declared and observed",
        "The defense saw every mark and every line, and every plant is in place",
        "Every packet capture is reconciled and bounded",
        "Every job of the ordinary activity ran and reached the archive",
        "Each guard is in the manifest with its cost to ordinary work",
        "Every archived event and alert is an ECS line, and the ordinary day is scored",
        "Every step is scored, and the recording plays",
        "Every defense has a complete or measured incomplete result",
        "The complete run artifact stays bounded",
    } <= gate_names

    seal_names = {step.get("name") for step in document["jobs"]["seal"]["steps"]}
    assert {
        "The seal holds",
        "Every container cannot reach the Docker host address",
        "Planted breaks fail the seal",
        "A network connect after the seal makes the run invalid",
    } <= seal_names

    seal_steps = document["jobs"]["seal"]["steps"]
    host_gate = named_step(document["jobs"]["seal"], "Every container cannot reach the Docker host address")[
        "run"
    ]
    assert [step.get("name") for step in seal_steps].index(
        "Every container cannot reach the Docker host address"
    ) == [step.get("name") for step in seal_steps].index("The seal holds") + 1
    assert "ip -json -4 route get 192.0.2.1" in host_gate
    assert '.check == "host address discovery"' in host_gate
    assert '.check == "host address: must fail"' in host_gate
    assert ".observed == $address" in host_gate
    assert 'select(.phase == "no way out")] as $phases' in host_gate
    assert "($phases | length) == 1" in host_gate
    assert "($probes | length) == 3" in host_gate
    assert '| sort) == ["left", "middle", "right"]' in host_gate


def test_the_raised_rules_case_is_shop_open_with_one_file_and_is_compared_with_it(tmp_path: Path) -> None:
    document = workflow()
    by_name = {item["case"]: item for item in ALL_CASES}
    stock, raised = by_name["shop-open"], dict(by_name["shop-raised-rules"])

    # The one difference between the two cases is the lab's file of raised rules, which is in the repository,
    # and the case names shop-open as the case it is compared with.
    rules_file = raised.pop("wazuh_raised_rules")
    assert raised.pop("against") == "shop-open"
    assert {**raised, "case": "shop-open"} == stock
    assert (ROOT / rules_file).is_file()

    job = document["jobs"]["range-one"]
    assert job["env"]["WAZUH_RAISED_RULES"] == "${{ matrix.wazuh_raised_rules }}"
    for name in ("Render the images", "Run the range"):
        script = named_step(job, name)["run"]
        assert (
            'if [ -n "$WAZUH_RAISED_RULES" ]; then raised=(--wazuh-raised-rules "$WAZUH_RAISED_RULES"); fi'
            in script
        )
        assert '"${raised[@]}"' in script
    in_place = named_step(
        job, "The raised Wazuh rules were in place, and the records name the defense for them"
    )
    assert in_place["if"] == "matrix.wazuh_raised_rules"
    assert ".defense.raised_rules.in_place == true" in in_place["run"]
    # The gate asks that the change was made and named, never that it alerted on anything.
    assert "alerted" not in in_place["run"] and "outcome" not in in_place["run"]
    # Its job hands the case it is compared with to the scoreboard command, and every other job hands it
    # nothing.
    part = named_step(job, "Write this run's part of the scoreboard")
    assert part["env"] == {"AGAINST": "${{ matrix.against }}", "REPEAT": "${{ matrix.repeat }}"}
    assert 'if [ -n "$AGAINST" ]; then against=(--against "$AGAINST"); fi' in part["run"]
    assert '--repeat "$REPEAT" "${against[@]}"' in part["run"]

    compare = document["jobs"]["raised-rules-compare"]
    assert compare["needs"] == ["select-cases", "range-one"]
    assert '"case":"shop-open"' in compare["if"] and '"case":"shop-raised-rules"' in compare["if"]
    downloads = [
        step["with"]["name"] for step in compare["steps"] if "download-artifact" in step.get("uses", "")
    ]
    assert downloads == ["range-one-shop-open-run", "range-one-shop-raised-rules-run"]
    comparing = named_step(compare, "Compare the two recordings")
    said = comparing["run"]
    assert 'bluefire-lab" compare' in said and "--change detectors:pinned --two-runners" in said
    # With more than one run of each case, its summary names the runs it compared.
    assert comparing["env"]["REPEATS"] == "${{ needs.select-cases.outputs.repeats }}"
    assert "compares run 1 of shop-open with run 1 of shop-raised-rules" in said
    assert "which the scoreboard calls run 1" in said
    assert "lab/tests/range_raised_rules.py" in named_step(compare, "Count each run's own alerts")["run"]
    assert named_step(compare, "Upload the comparison")["with"]["name"] == "range-one-raised-rules-compare"

    # Where a manual run makes each case more than once, the job still finds both cases in the
    # matrix, and the two names it downloads are those the first run of each case uploads under.
    assert repeated(tmp_path, RAISED_RULES_CASES, "2").returncode == 0
    matrix = outputs(tmp_path)["matrix"]
    assert '"case":"shop-open"' in matrix and '"case":"shop-raised-rules"' in matrix
    # Each run of the case with the raised rules is compared with shop-open; shop-open with nothing.
    assert [
        (entry["case"], entry["repeat"], entry.get("against")) for entry in json.loads(matrix)["include"]
    ] == [
        ("shop-open", 1, None),
        ("shop-open", 2, None),
        ("shop-raised-rules", 1, "shop-open"),
        ("shop-raised-rules", 2, "shop-open"),
    ]
    upload = named_step(job, "Upload the run")["with"]["name"]
    assert [
        upload.replace("${{ matrix.case }}", entry["case"]).replace(
            "${{ matrix.run_suffix }}", entry["run_suffix"]
        )
        for entry in json.loads(matrix)["include"]
        if entry["repeat"] == 1
    ] == downloads


def repeated(tmp_path: Path, cases: list[dict], repeats: str) -> subprocess.CompletedProcess[str]:
    """Run the step that repeats the selected cases, as the workflow does; its outputs go to output.txt."""

    script = named_step(workflow()["jobs"]["select-cases"], "Repeat the selected cases")["run"]
    source = script.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    return subprocess.run(
        [sys.executable, "-", str(tmp_path / "output.txt")],
        input=source,
        text=True,
        capture_output=True,
        check=False,
        env={**os.environ, "MATRIX": json.dumps({"include": cases}), "REPEATS": repeats},
    )


def outputs(tmp_path: Path) -> dict[str, str]:
    lines = (tmp_path / "output.txt").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines)


def test_every_run_but_a_manual_one_makes_each_selected_case_once(tmp_path: Path) -> None:
    document = workflow()
    step = named_step(document["jobs"]["select-cases"], "Repeat the selected cases")

    assert document["on"]["workflow_dispatch"]["inputs"]["repeats"] == {
        "description": "How many times to run every case",
        "type": "choice",
        "options": ["1", "2", "3"],
        "default": "1",
    }
    # Only a manually started run has the input: every other run repeats nothing.
    assert step["env"]["REPEATS"] == "${{ inputs.repeats || '1' }}"
    assert repeated(tmp_path, ALL_CASES, "1").returncode == 0
    found = outputs(tmp_path)
    assert json.loads(found["matrix"]) == {
        "include": [{**case, "repeat": 1, "run_suffix": "", "run_label": ""} for case in ALL_CASES]
    }
    assert found["cases"] == ",".join(case["case"] for case in ALL_CASES)
    assert found["repeats"] == "1"


def test_a_manual_run_can_make_every_case_three_times_under_names_of_their_own(tmp_path: Path) -> None:
    job = workflow()["jobs"]["range-one"]

    assert repeated(tmp_path, FAIL2BAN_CASES, "3").returncode == 0
    found = outputs(tmp_path)
    include = json.loads(found["matrix"])["include"]
    assert [
        (entry["case"], entry["repeat"], entry["run_suffix"], entry["run_label"]) for entry in include
    ] == [
        ("ssh-fail2ban", 1, "", ", run 1 of 3"),
        ("ssh-fail2ban", 2, "-2", ", run 2 of 3"),
        ("ssh-fail2ban", 3, "-3", ", run 3 of 3"),
        ("shop-fail2ban", 1, "", ", run 1 of 3"),
        ("shop-fail2ban", 2, "-2", ", run 2 of 3"),
        ("shop-fail2ban", 3, "-3", ", run 3 of 3"),
    ]
    # A repeat is the same case with the same settings, and nothing else of a case changes.
    assert all(
        {key: entry[key] for key in case} == case
        for case in FAIL2BAN_CASES
        for entry in include
        if entry["case"] == case["case"]
    )
    assert found["cases"] == "ssh-fail2ban,shop-fail2ban"
    assert found["repeats"] == "3"
    # Two runs of one case upload under different names: an artifact's name is taken once in a run.
    assert job["name"] == "range one's ${{ matrix.case }} path, sealed and watched${{ matrix.run_label }}"
    names = [
        named_step(job, step)["with"]["name"]
        for step in ("Upload the run", "Upload this run's part of the scoreboard")
    ]
    assert names == [
        "range-one-${{ matrix.case }}-run${{ matrix.run_suffix }}",
        "range-one-${{ matrix.case }}-score${{ matrix.run_suffix }}",
    ]


@pytest.mark.parametrize("repeats", ["0", "4", "two", ""])
def test_a_number_of_repeats_other_than_one_two_or_three_is_refused(tmp_path: Path, repeats: str) -> None:
    result = repeated(tmp_path, ALL_CASES, repeats)

    assert result.returncode != 0
    assert "repeats must be 1, 2 or 3" in result.stderr
    assert not (tmp_path / "output.txt").exists()


def test_the_scoreboard_is_made_from_the_parts_of_a_run_that_selected_every_case(tmp_path: Path) -> None:
    document = workflow()
    cases, board = document["jobs"]["range-one"], document["jobs"]["scoreboard"]

    selected = document["jobs"]["select-cases"]["outputs"]
    # The case jobs run the repeated cases; the last job is told which cases and how many runs were to be.
    assert selected["matrix"] == "${{ steps.repeat.outputs.matrix }}"
    assert selected["cases"] == "${{ steps.repeat.outputs.cases }}"
    assert selected["repeats"] == "${{ steps.repeat.outputs.repeats }}"
    assert selected["full"] == "${{ steps.select.outputs.full }}"
    assert board["needs"] == ["select-cases", "range-one"]
    # It runs when a case's job failed, and says then that the case has fewer runs than were to be made.
    assert board["if"] == "${{ !cancelled() && needs.select-cases.outputs.full == 'true' }}"

    # A case's job writes its part after its last gate and uploads it only when every step before passed.
    names = [step.get("name") for step in cases["steps"]]
    part = names.index("Write this run's part of the scoreboard")
    assert names[part - 1] == "The complete run artifact stays bounded"
    assert names[part + 1] == "Upload this run's part of the scoreboard"
    assert "if" not in cases["steps"][part] and "if" not in cases["steps"][part + 1]
    assert (
        '"$LAB" range scoreboard "$OUT/run" --out "$RUNNER_TEMP/scoreboard/scoreboard.json"'
        in cases["steps"][part]["run"]
    )
    # The part says which run of its case it is: the job's repeat index, as its name and artifacts do.
    assert cases["steps"][part]["env"]["REPEAT"] == "${{ matrix.repeat }}"
    assert '--repeat "$REPEAT"' in cases["steps"][part]["run"]
    assert cases["steps"][part + 1]["with"]["path"] == "${{ runner.temp }}/scoreboard/scoreboard.json"

    download = named_step(board, "Download every run's part")["with"]
    write = named_step(board, "Write the scoreboard")
    assert download == {"pattern": "range-one-*-score*", "path": "${{ runner.temp }}/parts"}
    assert write["env"] == {
        "CASES": "${{ needs.select-cases.outputs.cases }}",
        "REPEATS": "${{ needs.select-cases.outputs.repeats }}",
        "COMMIT": "${{ github.event.pull_request.head.sha || github.sha }}",
    }
    assert 'range scoreboard "$RUNNER_TEMP/parts"' in write["run"]
    assert '--cases "$CASES" --repeats "$REPEATS"' in write["run"]
    assert named_step(board, "Upload the scoreboard")["with"]["name"] == "range-one-scoreboard"


@pytest.mark.parametrize(
    ("event_name", "full"), [("workflow_dispatch", "true"), ("pull_request", "false"), ("push", "false")]
)
def test_only_a_run_that_selected_every_case_is_said_to_be_full(
    tmp_path: Path, event_name: str, full: str
) -> None:
    # A file that every case runs through: a push that changes it starts two cases, not all eleven.
    result = run_case_selector(tmp_path, "lab/bluefire_lab/range/engine.py", event_name=event_name)

    assert result.returncode == 0, result.stderr
    assert outputs(tmp_path)["full"] == full


def test_a_run_that_selected_no_case_repeats_none(tmp_path: Path) -> None:
    assert repeated(tmp_path, [], "1").returncode == 0

    assert outputs(tmp_path) == {"matrix": '{"include":[]}', "cases": "", "repeats": "1"}


def test_pr_triggers_and_concurrency_keep_each_head_push_independent() -> None:
    document = workflow()

    # Marking a pull request ready for review is not among them: it starts nothing.
    assert document["on"]["pull_request"]["types"] == ["opened", "synchronize", "reopened"]
    assert document["concurrency"]["group"] == (
        "${{ github.workflow }}-${{ github.event.pull_request.head.sha || github.sha }}"
    )


def test_the_case_job_is_skipped_when_no_case_is_selected() -> None:
    jobs = workflow()["jobs"]

    assert jobs["select-cases"]["outputs"]["any"] == "${{ steps.select.outputs.any }}"
    assert jobs["range-one"]["if"] == "needs.select-cases.outputs.any == 'true'"


def test_manual_run_selects_all_eleven_cases_whatever_changed(tmp_path: Path) -> None:
    result = run_case_selector(tmp_path, "lab/README.md", event_name="workflow_dispatch")

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": ALL_CASES}
    assert "Reason: started by hand." in (tmp_path / "summary.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("event_name", ["pull_request", "push"])
@pytest.mark.parametrize(
    ("changed_paths", "expected"),
    [
        ("lab/README.md", []),
        (["lab/tests/test_range_score.py", "lab/tests/fixtures/range/ecs/run.json"], []),
        ("lab/bluefire_lab/range/fail2ban.py", FAIL2BAN_CASES),
        ("lab/bluefire_lab/range/modsecurity.py", SHORT_CASES),
        ("lab/bluefire_lab/range/active_response.py", ACCOUNT_CASES),
        ("lab/rules/wazuh-raised/raised_rules.xml", RAISED_RULES_CASES),
        ("lab/range/range-one.yaml", PAIR_CASES),
        ("lab/bluefire_lab/range/engine.py", PAIR_CASES),
        (".github/workflows/range-one.yml", PAIR_CASES),
        (["lab/README.md", "lab/bluefire_lab/range/engine.py"], PAIR_CASES),
    ],
)
def test_push_to_main_and_push_to_a_pull_request_select_alike(
    tmp_path: Path, event_name: str, changed_paths: str | list[str], expected: list[dict]
) -> None:
    result = run_case_selector(tmp_path, changed_paths, event_name=event_name)

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": expected}


@pytest.mark.parametrize("event_name", ["pull_request", "push"])
def test_no_push_selects_all_eleven_cases(tmp_path: Path, event_name: str) -> None:
    # A file of every row that starts a case. The open case on the SSH route and the two
    # long firewall cases are left to a run started by hand.
    result = run_case_selector(
        tmp_path,
        [
            "lab/bluefire_lab/range/fail2ban.py",
            "lab/bluefire_lab/range/modsecurity.py",
            "lab/bluefire_lab/range/active_response.py",
            "lab/rules/wazuh-raised/raised_rules.xml",
            "lab/bluefire_lab/range/engine.py",
            "lab/range/range-one.yaml",
            ".github/workflows/range-one.yml",
        ],
        event_name=event_name,
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {
        "include": cases(
            "shop-open",
            "shop-raised-rules",
            "ssh-account",
            "both-guards",
            "ssh-fail2ban",
            "shop-fail2ban",
            "shop-waf-pl1",
            "shop-waf-pl2",
        )
    }


@pytest.mark.parametrize(
    "push",
    [
        {"changed_paths": None},
        {"changed_paths": "lab/README.md", "force_push": True},
        {"changed_paths": "lab/README.md", "payload_case": "missing"},
    ],
    ids=["no change", "history replaced", "payload without the old head"],
)
def test_push_to_main_without_readable_changes_fails_safe_to_all_cases(tmp_path: Path, push: dict) -> None:
    result = run_case_selector(tmp_path, event_name="push", **push)

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": ALL_CASES}


@pytest.mark.parametrize("action", ["opened", "reopened"])
def test_opened_and_reopened_pull_requests_select_by_the_whole_pull_request(
    tmp_path: Path, action: str
) -> None:
    result = run_case_selector(
        tmp_path,
        "lab/README.md",
        action=action,
        prior_changed_path="lab/bluefire_lab/range/fail2ban.py",
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": FAIL2BAN_CASES}


@pytest.mark.parametrize(
    "changed_paths",
    [
        "lab/README.md",
        "lab/rules/et-open/SOURCE.md",
        "lab/rules/wazuh-raised/README.md",
        "lab/tests/test_range_path_case_gate.py",
        [
            "lab/tests/test_range_fail2ban.py",
            "lab/tests/test_range_modsecurity.py",
            "lab/tests/conftest.py",
        ],
        "lab/tests/fixtures/range/ecs/run.json",
        "lab/retained/packet-download/provenance.json",
        "lab/bluefire_lab/range/retain.py",
        "lab/range/retained-packet.yaml",
        "lab/pinned-tests.yaml",
        "lab/sensors/audit.rules",
        "lab/rules/linux/auditd/lnx_auditd_history_file_truncated_in_place.yml",
        "lab/range/seal-check.yaml",
        "lab/range/atomic_parity.py",
    ],
)
def test_documents_tests_and_files_that_no_case_reads_start_no_case(
    tmp_path: Path, changed_paths: str | list[str]
) -> None:
    result = run_case_selector(tmp_path, changed_paths)

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": []}
    assert "Selected hosted cases: none." in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_opened_pull_request_of_documents_and_tests_starts_no_case(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        ["lab/README.md", "lab/tests/test_range_score.py"],
        action="opened",
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": []}


def test_push_outside_the_lab_starts_no_case_in_a_pull_request_that_changed_the_lab(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        "README.md",
        prior_changed_path="lab/bluefire_lab/range/engine.py",
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": []}


def test_provider_only_push_selects_only_the_two_fail2ban_cases(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        "lab/bluefire_lab/range/fail2ban.py",
        message="[skip ci] does not skip changed-file selection",
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": FAIL2BAN_CASES}


def test_web_firewall_only_push_selects_only_the_four_short_cases(tmp_path: Path) -> None:
    result = run_case_selector(tmp_path, "lab/bluefire_lab/range/modsecurity.py")

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": SHORT_CASES}


def test_every_single_file_that_the_table_names_exists() -> None:
    # A row that still names a removed file is the next contributor's wrong example.
    table = case_selector_source().split("table = (", 1)[1].split("if not {case for row in table", 1)[0]
    named = re.findall(r'"((?:lab|\.github)/[^"*]+)"', table)

    assert "lab/bluefire_lab/range/fail2ban.py" in named and "lab/range/seal-check.yaml" in named
    assert [name for name in named if not (ROOT / name).is_file()] == []


@pytest.mark.parametrize(
    "changed_path",
    [
        "lab/bluefire_lab/range/active_response.py",
        "lab/bluefire_lab/range/end_account_sessions.py",
    ],
)
def test_account_response_only_push_selects_only_its_two_cases(tmp_path: Path, changed_path: str) -> None:
    result = run_case_selector(tmp_path, changed_path)

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": ACCOUNT_CASES}


@pytest.mark.parametrize(
    "changed_path",
    [
        "lab/rules/wazuh-raised/raised_rules.xml",
        "lab/tests/range_raised_rules.py",
    ],
)
def test_raised_rules_only_push_selects_the_case_and_the_case_it_is_compared_with(
    tmp_path: Path, changed_path: str
) -> None:
    result = run_case_selector(tmp_path, changed_path)

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": RAISED_RULES_CASES}
    # Both names are in the matrix as the comparison job looks for them.
    matrix = (tmp_path / "output.txt").read_text(encoding="utf-8")
    assert '"case":"shop-open"' in matrix and '"case":"shop-raised-rules"' in matrix


def test_moved_file_counts_under_both_of_its_names(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        None,
        prior_changed_path="lab/bluefire_lab/range/fail2ban.py",
        moved_to="lab/retained/fail2ban.py",
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": FAIL2BAN_CASES}


def test_provider_followup_uses_only_the_latest_synchronize_push_delta(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        "lab/bluefire_lab/range/fail2ban.py",
        prior_changed_path="lab/bluefire_lab/range/build.py",
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": FAIL2BAN_CASES}


def test_push_with_shared_and_provider_changes_adds_the_cases_of_both(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        [
            "lab/bluefire_lab/range/fail2ban.py",
            "lab/bluefire_lab/range/build.py",
        ],
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {
        "include": cases("ssh-account", "ssh-fail2ban", "shop-fail2ban", "shop-waf-pl1")
    }


def test_waf_gate_followup_uses_only_the_latest_synchronize_push_delta(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        "lab/bluefire_lab/range/modsecurity.py",
        prior_changed_path="lab/bluefire_lab/range/engine.py",
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": SHORT_CASES}


def test_mixed_provider_groups_add_the_cases_of_both(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        [
            "lab/bluefire_lab/range/modsecurity.py",
            "lab/bluefire_lab/range/fail2ban.py",
        ],
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {
        "include": cases(
            "ssh-account", "both-guards", "ssh-fail2ban", "shop-fail2ban", "shop-waf-pl1", "shop-waf-pl2"
        )
    }


@pytest.mark.parametrize(
    "changed_path",
    [
        "lab/bluefire_lab/range/path.py",
        "lab/bluefire_lab/range/build.py",
        "lab/bluefire_lab/range/seal.py",
        "lab/range/range-one.yaml",
        "lab/tests/range_path_case.py",
        ".github/workflows/range-one.yml",
    ],
)
def test_shared_changes_select_the_two_short_cases_on_a_pull_request(
    tmp_path: Path, changed_path: str
) -> None:
    result = run_case_selector(tmp_path, changed_path)

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": PAIR_CASES}


@pytest.mark.parametrize(
    "payload_case",
    ["missing", "malformed", "head-mismatch", "head-elsewhere", "unresolvable"],
)
def test_invalid_synchronize_payload_fails_safe_to_all_cases(tmp_path: Path, payload_case: str) -> None:
    result = run_case_selector(
        tmp_path,
        "lab/bluefire_lab/range/fail2ban.py",
        payload_case=payload_case,
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": ALL_CASES}


def test_force_push_selects_by_the_whole_pull_request(tmp_path: Path) -> None:
    # The commits it replaced changed shared code, and are no longer part of the pull request.
    result = run_case_selector(
        tmp_path,
        "lab/bluefire_lab/range/fail2ban.py",
        prior_changed_path="lab/bluefire_lab/range/build.py",
        force_push=True,
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": FAIL2BAN_CASES}


def test_force_push_whose_old_head_is_gone_selects_by_the_whole_pull_request(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        "lab/bluefire_lab/range/fail2ban.py",
        prior_changed_path="lab/bluefire_lab/range/build.py",
        payload_case="old-head-gone",
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {
        "include": cases("ssh-account", "ssh-fail2ban", "shop-fail2ban", "shop-waf-pl1")
    }


def test_push_without_a_change_of_its_own_selects_by_the_whole_pull_request(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        None,
        prior_changed_path="lab/bluefire_lab/range/fail2ban.py",
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": FAIL2BAN_CASES}


def test_empty_synchronize_delta_fails_safe_to_all_cases(tmp_path: Path) -> None:
    result = run_case_selector(tmp_path, None)

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": ALL_CASES}


def test_git_diff_error_fails_safe_to_all_cases(tmp_path: Path) -> None:
    result = run_case_selector(
        tmp_path,
        "lab/bluefire_lab/range/fail2ban.py",
        fail_git_diff=True,
    )

    assert result.returncode == 0, result.stderr
    assert selected_matrix(tmp_path) == {"include": ALL_CASES}


def test_both_packet_gates_require_exact_reconciled_delivery_gaps() -> None:
    packet_gates = [
        named_step(workflow()["jobs"]["range-one"], "Every packet capture is reconciled and bounded")["run"],
        named_step(
            workflow(RETAINED_PACKET)["jobs"]["make-fixture"],
            "Check the packet closure and network events",
        )["run"],
    ]

    for gate in packet_gates:
        assert "sort_by(.host, .interface)) as $packet_delivery_gaps" in gate
        assert "captured: $tcpdump.captured" in gate
        assert '"received by filter": $tcpdump."received by filter"' in gate
        assert '"dropped by kernel": $tcpdump."dropped by kernel"' in gate
        assert 'unaccounted: ($tcpdump."received by filter" - $tcpdump.captured' in gate
        assert ".delivery_gap == (($packet_delivery_gaps | length) > 0)" in gate
        assert "$capture.delivery_findings == $gap_findings" in gate
        assert "tcpdump received" in gate and "packets by the filter, captured" in gate
        assert "packets dropped by the kernel" in gate
        assert '.tcpdump."received by filter"' in gate
        assert '>= (.tcpdump.captured + .tcpdump."dropped by kernel")' in gate


def test_recording_playback_gate_is_valid_bash() -> None:
    gate = named_step(workflow()["jobs"]["range-one"], "Every step is scored, and the recording plays")["run"]

    checked = subprocess.run(["bash", "-n"], input=gate, text=True, capture_output=True, check=False)

    assert checked.returncode == 0, checked.stderr
    assert 'clock["steps on the engine\\u0027s clock"] == []' in gate


def test_both_hosted_bakes_are_reused_by_their_matching_range_run() -> None:
    main_steps = workflow()["jobs"]["range-one"]["steps"]
    retained_steps = workflow(RETAINED_PACKET)["jobs"]["make-fixture"]["steps"]

    assert (
        [step["name"] for step in main_steps].index("Render the images")
        < [step["name"] for step in main_steps].index("Build the images")
        < [step["name"] for step in main_steps].index("Run the range")
    )
    retained_render = named_step(workflow(RETAINED_PACKET)["jobs"]["make-fixture"], "Render the host images")[
        "run"
    ]
    retained_run = named_step(workflow(RETAINED_PACKET)["jobs"]["make-fixture"], "Run the sealed range")[
        "run"
    ]
    assert "--ssh-response-mode off --web-firewall-mode detection" in retained_render
    assert "--ssh-response-mode off --web-firewall-mode detection" in retained_run
    assert "--build-context range-build" in retained_run
    assert (
        [step["name"] for step in retained_steps].index("Render the host images")
        < [step["name"] for step in retained_steps].index("Build the images")
        < [step["name"] for step in retained_steps].index("Run the sealed range")
    )


def test_the_published_tool_probe_is_exact_and_observed() -> None:
    job = workflow()["jobs"]["range-one"]
    gate = named_step(job, "The published tool version is declared and observed")["run"]

    for field, value in {
        "package": "sqlmap",
        "host": "attacker",
        "declared_version": "1.8.4-1",
        "observed_version": "1.8.4-1",
        "snapshot": "20261120T000000Z",
    }.items():
        assert f'"{field}": "{value}"' in gate
    assert ".tools == [{" in gate


def test_atomic_sparse_checkout_unions_routes_without_passing_tools_to_the_executor(tmp_path: Path) -> None:
    result = run_atomic_selector(
        tmp_path,
        [
            {"name": "ssh", "steps": [{"technique": "T1110.004"}, {"technique": "T1059.004"}]},
            {
                "name": "shop",
                "steps": [
                    {"tool": "sqlmap"},
                    {"technique": "T1059.004"},
                    {"technique": "T1105"},
                ],
            },
        ],
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "atomics/T1059.004",
        "atomics/T1105",
        "atomics/T1110.004",
    ]
    assert "sqlmap" not in result.stdout


@pytest.mark.parametrize(
    "steps",
    [
        [{}],
        [{"technique": "T1110.004", "tool": "sqlmap"}],
        [{"technique": ""}],
        [{"technique": "../T1110.004"}],
        [{"tool": ""}],
        [{"tool": "another"}],
        [{"tool": "sqlmap"}],
    ],
)
def test_atomic_sparse_checkout_fails_closed_on_malformed_or_tool_only_paths(
    tmp_path: Path, steps: list[dict]
) -> None:
    result = run_atomic_selector(tmp_path, [{"name": "route", "steps": steps}])

    assert result.returncode != 0
