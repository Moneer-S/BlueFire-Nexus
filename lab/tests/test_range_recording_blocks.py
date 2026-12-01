from __future__ import annotations

import copy

import pytest

from bluefire_lab.range import recording


def turn_case(
    *,
    source: str,
    declared: str | list[str] | tuple[str, ...],
    response: str,
) -> tuple[dict, dict]:
    ssh_steps = [
        {"id": "s01"},
        {"id": "s02"},
        {"id": "s03"},
    ]
    source_step = next(step for step in ssh_steps if step["id"] == source)
    source_step["blocked_by"] = declared
    source_position = next(index for index, step in enumerate(ssh_steps) if step["id"] == source)
    prefix = [{"id": step["id"], "happened": "took effect"} for step in ssh_steps[:source_position]]
    basis = "a fresh response receipt proved that this SSH attempt was denied"
    prefix.append(
        {
            "id": source,
            "happened": "blocked",
            "why": basis,
            "block": {
                "response": response,
                "result": "pass",
                "basis": basis,
                "evidence": [{"receipt": "response-7"}],
            },
            "turn": {"outcome": "blocked", "to_step": "t01"},
        }
    )
    spec = {
        "path": {
            "edges": [{"from_step": source, "outcome": "blocked", "to_step": "t01"}],
            "routes": [
                {"name": "ssh", "steps": ssh_steps},
                {"name": "shop", "steps": [{"id": "t01"}, {"id": "t02"}]},
            ],
        }
    }
    path = {
        "route": "ssh",
        "planned": [*(step["id"] for step in ssh_steps[: source_position + 1]), "t01", "t02"],
        "steps": prefix,
        "turns": [
            {
                "from_step": source,
                "outcome": "blocked",
                "to_step": "t01",
                "from_route": "ssh",
                "to_route": "shop",
            }
        ],
    }
    return spec, path


@pytest.mark.parametrize("response", ["ssh-account", "fail2ban-sshd"])
def test_s02_accepts_only_the_positive_response_selected_from_its_declared_candidates(
    response: str,
) -> None:
    spec, path = turn_case(
        source="s02",
        declared=["ssh-account", "fail2ban-sshd"],
        response=response,
    )

    selected = recording.selected_path_steps(spec, path)

    assert [step["id"] for step in selected] == ["s01", "s02", "t01", "t02"]


def test_s01_accepts_a_positive_fail2ban_stop_and_turns_to_the_shop_route() -> None:
    spec, path = turn_case(
        source="s01",
        declared="fail2ban-sshd",
        response="fail2ban-sshd",
    )

    selected = recording.selected_path_steps(spec, path)

    assert [step["id"] for step in selected] == ["s01", "t01", "t02"]


@pytest.mark.parametrize("forged_response", ["web-firewall", "unknown-response"])
def test_block_proof_refuses_a_response_not_declared_for_that_exact_step(
    forged_response: str,
) -> None:
    spec, path = turn_case(
        source="s02",
        declared=["ssh-account", "fail2ban-sshd"],
        response=forged_response,
    )

    with pytest.raises(ValueError, match="blocked step 's02' has no closed positive proof"):
        recording.selected_path_steps(spec, path)


@pytest.mark.parametrize(
    "declared",
    [
        [],
        ["fail2ban-sshd", "fail2ban-sshd"],
        ["fail2ban-sshd", "unknown-response"],
    ],
)
def test_path_edge_refuses_an_empty_duplicate_or_unknown_response_candidate_list(
    declared: list[str],
) -> None:
    spec, path = turn_case(
        source="s01",
        declared=declared,
        response="fail2ban-sshd",
    )

    with pytest.raises(ValueError, match="blocked path edge without a closed response source"):
        recording.selected_path_steps(spec, path)


def test_internal_candidate_tuple_keeps_the_same_closed_membership_contract() -> None:
    spec, path = turn_case(
        source="s02",
        declared=("ssh-account", "fail2ban-sshd"),
        response="fail2ban-sshd",
    )

    assert [step["id"] for step in recording.selected_path_steps(spec, path)] == [
        "s01",
        "s02",
        "t01",
        "t02",
    ]


@pytest.mark.parametrize(
    "unsupported_claim",
    [
        {"mode": "fail2ban", "exit_code": 255},
        {"effect": "absent"},
    ],
)
def test_mode_nonzero_exit_or_absent_effect_cannot_replace_positive_response_proof(
    unsupported_claim: dict,
) -> None:
    spec, path = turn_case(
        source="s01",
        declared="fail2ban-sshd",
        response="fail2ban-sshd",
    )
    forged = copy.deepcopy(path)
    source = forged["steps"][0]
    source.pop("block")
    source.update(unsupported_claim)

    with pytest.raises(ValueError, match="blocked step 's01' has no closed positive proof"):
        recording.selected_path_steps(spec, forged)
