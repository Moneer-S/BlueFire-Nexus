from pathlib import Path

WORKFLOW = Path(__file__).parents[2] / ".github" / "workflows" / "box-boundary.yml"


def test_kvm_preflight_is_hosted_secretless_and_has_no_privileged_container() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")

    assert "runs-on: ubuntu-24.04" in text
    assert "permissions:\n  contents: read" in text
    assert "persist-credentials: false" in text
    assert "--hosted" in text
    assert "RUNNER_ENVIRONMENT" not in text
    assert "secrets." not in text
    assert "self-hosted" not in text
    assert "box kvm-preflight" in text
    assert "-accel kvm" not in text  # the repository command owns the QEMU profile
    assert "--privileged" not in text
    assert "TCG" not in text
    assert "real_harness_started == false" in text
    assert "remote_model_called == false" in text


def test_networkless_boot_precedes_gate_and_artifact_upload() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")

    boot = text.index("- name: Boot pinned Flatcar with KVM and no network device")
    complete = text.index("- name: Check KVM and Docker evidence")
    upload = text.index("- name: Upload preflight evidence")
    assert boot < complete < upload


def test_preflight_requires_kvm_and_records_no_guest_network() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")

    assert "test -c /dev/kvm" not in text
    assert "test -r /dev/kvm" not in text
    assert "test -w /dev/kvm" not in text
    assert "authoritative KVM gate" in text
    assert '.acceleration == "kvm"' in text
    assert ".network_devices == 0" in text


def test_workflow_runs_only_for_trusted_pull_request_code() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")

    assert "github.event.pull_request.head.repo.full_name == github.repository" in text
    assert "github.event_name != 'pull_request'" in text
