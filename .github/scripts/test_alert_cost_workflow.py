from pathlib import Path

import yaml

ROOT = Path(__file__).parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "alert-costs.yml"
VERIFIER = ROOT / ".github" / "scripts" / "verify_alert_costs.py"
REPLAY_BUILDER = ROOT / ".github" / "scripts" / "build_sqlmap_alert_replay.py"
REPLAY_VERIFIER = ROOT / ".github" / "scripts" / "verify_sqlmap_alert_replay.py"


def workflow() -> dict:
    return yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def step(job: dict, name: str) -> dict:
    return next(item for item in job["steps"] if item.get("name") == name)


def test_retained_alert_costs_are_pinned_to_the_exact_successful_source() -> None:
    document = workflow()
    job = document["jobs"]["retained-alert-costs"]
    checkout = step(job, "Checkout")
    base = step(job, "Require the pull request base object")

    assert document["permissions"] == {"actions": "read", "contents": "read"}
    assert "lab/bluefire_lab/**" in document["on"]["pull_request"]["paths"]
    assert "lab/pyproject.toml" in document["on"]["pull_request"]["paths"]
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["timeout-minutes"] == "15"
    assert checkout["with"] == {"persist-credentials": "false", "fetch-depth": "0"}
    assert 'git cat-file -e "$BASE_SHA^{commit}"' in base["run"]
    assert job["env"] == {
        "SOURCE_RUN": "46299053334",
        "SOURCE_HEAD": "405e12fa6b19392864ceff078733e99e49da6ead",  # pragma: allowlist secret
        "SSH_ARTIFACT_ID": "15325283916",
        "SSH_ARTIFACT_SIZE": "37999647",
        "SSH_ARTIFACT_DIGEST": "sha256:5b62fff8594a15e86d94066fe397e466611f17935e8d01918d037f92763bd932",
        "SHOP_ARTIFACT_ID": "15325982168",
        "SHOP_ARTIFACT_SIZE": "31681119",
        "SHOP_ARTIFACT_DIGEST": "sha256:368ac95e352acd9d591c34687328cb84a094fb5d7c8e480fa7902fe5ae783de6",
        "ZIRCOLITE_URL": "https://github.com/wagga40/Zircolite/releases/download/v4.7.1/Zircolite-4.7.1-linux-x64.zip",
        "ZIRCOLITE_DIGEST": "sha256:f09d3ba377ef0bf4899bba71b63ffca38d714f71765a716e46ad3549da5e316a",
    }

    authenticate = step(job, "Authenticate the source run and artifact records")["run"]
    assert 'gh api "repos/$GITHUB_REPOSITORY/actions/runs/$SOURCE_RUN"' in authenticate
    assert 'gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$id"' in authenticate
    for clause in (
        ".head_sha == $head",
        '.conclusion == "success"',
        ".name == $name",
        ".digest == $digest",
        ".size_in_bytes == $size",
        ".expired == false",
        ".workflow_run.id == $run",
    ):
        assert clause in authenticate

    download = step(job, "Hash the exact artifact ZIPs before extraction")["run"]
    assert "actions/artifacts/$id/zip" in download
    assert 'test "$(stat --format=%s "$archive")" = "$size"' in download
    assert 'test "sha256:$(sha256sum "$archive"' in download
    assert download.index("sha256sum") < download.index("unzip -q")


def test_hosted_result_is_independently_recomputed_and_exactly_compared() -> None:
    job = workflow()["jobs"]["retained-alert-costs"]
    derive = step(job, "Derive the two-route result")["run"]
    verify = step(job, "Independently recompute every bucket and threshold")["run"]
    compare = step(job, "A tracked result is the exact hosted result")["run"]
    upload = step(job, "Upload the independently verified result")

    assert ".github/scripts/build_alert_costs.py" in derive
    assert ".github/scripts/verify_alert_costs.py" in verify
    assert '--source-run "$SOURCE_RUN"' in derive and '--source-run "$SOURCE_RUN"' in verify
    assert '--source-head "$SOURCE_HEAD"' in derive and '--source-head "$SOURCE_HEAD"' in verify
    assert 'cmp "$tracked" "$RUNNER_TEMP/result/alert-costs.json"' in compare
    assert upload["uses"] == "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a"
    assert upload["with"]["path"] == "${{ runner.temp }}/result/alert-costs.json"

    source = VERIFIER.read_text(encoding="utf-8")
    assert "bluefire_lab" not in source
    assert "import score" not in source
    assert "def _buckets(" in source
    assert "def _strictest(" in source


def test_shop_sqlmap_replay_uses_one_retained_input_and_an_independent_verifier() -> None:
    job = workflow()["jobs"]["retained-alert-costs"]
    derive = step(job, "Derive the shop sqlmap alert replay")["run"]
    verify = step(job, "Independently verify the shop sqlmap alert replay")["run"]
    compare = step(job, "The tracked sqlmap replay is the exact hosted result")["run"]
    upload = step(job, "Upload the independently verified sqlmap replay")
    names = [item["name"] for item in job["steps"] if "name" in item]

    assert ".github/scripts/build_sqlmap_alert_replay.py" in derive
    assert ".github/scripts/verify_sqlmap_alert_replay.py" in verify
    assert '--shop "${{ steps.retained.outputs.shop }}"' in derive
    assert '--shop "${{ steps.retained.outputs.shop }}"' in verify
    assert "--ssh " not in derive and "--ssh " not in verify
    assert "--baseline docs/assets/front/alert-costs.json" in derive
    assert '--engine "$ENGINE"' in derive and '--engine "$ENGINE"' in verify
    assert 'cmp "$tracked" "$RUNNER_TEMP/result/shop-sqlmap-alert-replay.json"' in compare
    assert "docs/assets/front/shop-sqlmap-alert-replay.json" in compare
    assert upload["uses"] == "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a"
    assert upload["with"]["name"] == "shop-sqlmap-alert-replay"
    assert upload["with"]["path"] == ("${{ runner.temp }}/result/shop-sqlmap-alert-replay.json")
    assert names.index("Derive the shop sqlmap alert replay") < names.index(
        "Independently verify the shop sqlmap alert replay"
    )
    assert names.index("Fetch the pinned offline rule engine") < names.index(
        "Derive the shop sqlmap alert replay"
    )
    assert names.index("Independently verify the shop sqlmap alert replay") < names.index(
        "The tracked sqlmap replay is the exact hosted result"
    )

    builder = REPLAY_BUILDER.read_text(encoding="utf-8")
    verifier = REPLAY_VERIFIER.read_text(encoding="utf-8")
    assert "same_retained_input" in builder
    assert "sigma_engine.evaluate_set" in builder
    assert "sigma_engine.evaluate_set" in verifier
    assert "combined_only_at_defense_measurement" in builder
    assert "measured_counterfactual" in builder
    assert "def _measure(" in verifier
    assert "build_sqlmap_alert_replay" not in verifier
