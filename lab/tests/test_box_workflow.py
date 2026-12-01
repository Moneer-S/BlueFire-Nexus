from pathlib import Path

WORKFLOW = Path(__file__).parents[2] / ".github" / "workflows" / "box-boundary.yml"


def test_privileged_proof_is_hosted_portable_and_secretless() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")

    assert "runs-on: ubuntu-24.04" in text
    assert "permissions:\n  contents: read" in text
    assert "persist-credentials: false" in text
    assert "--hosted" in text
    assert "RUNNER_ENVIRONMENT" not in text
    assert "secrets." not in text
    assert "self-hosted" not in text
    assert "box prove" in text
    assert "--plant extra-network" in text
    assert "real_harness_started == false" in text
    assert "remote_model_called == false" in text


def test_proof_precedes_gate_and_artifact_upload() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")

    proof = text.index("- name: Prove the boundary and canned gateway")
    complete = text.index("- name: Check the complete proof")
    planted = text.index("- name: A planted extra network fails closed")
    upload = text.index("- name: Upload boundary evidence")
    assert proof < complete < planted < upload


def test_workflow_runs_only_for_trusted_pull_request_code() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")

    assert "github.event.pull_request.head.repo.full_name == github.repository" in text
    assert "github.event_name != 'pull_request'" in text
