import pytest

from bluefire_lab.range import block_proof

REQUEST = {
    "_source_ip": "10.0.0.2",
    "_request": {
        "uri_path": "/search.php",
        "request_method": "GET",
        "user_agent_prefix": "sqlmap/",
    },
}
SSH_REQUEST = {
    "id": "s02",
    "_source_host": "attacker",
    "_target_host": "web",
    "_source_ip": "10.0.0.2",
}
SSH_DENIAL = {
    "phase": "step",
    "target_host": "web",
    "target_port": 22,
    "exit_code": 255,
    "reason": "connection-refused",
}
SSH_DENIED_REQUEST = {**SSH_REQUEST, "_ssh_denial": SSH_DENIAL}


def test_fail2ban_proof_binds_the_closed_window_and_exact_ssh_identity() -> None:
    calls = []

    class Run:
        def fail2ban_cursor(self, **identity):
            calls.append(("cursor", identity))
            return {"journal_cursor": "s=41"}

        def fail2ban_finish(self, cursor):
            calls.append(("finish", cursor))

        def fail2ban_proof(self, cursor, **identity):
            calls.append(("proof", cursor, identity))
            return {
                "response_id": "fail2ban-sshd",
                "jail": "sshd",
                "source_ip": identity["source_ip"],
                "nft_source_member": True,
                "attacker_tcp22_denied": True,
                "control_tcp22_reachable": True,
                "ssh_denial": identity["ssh_denial"],
            }

    provider = block_proof.for_run(Run())
    assert provider is not None
    cursor = provider.before("fail2ban-sshd", SSH_REQUEST)
    cursor = provider.finish("fail2ban-sshd", SSH_REQUEST, cursor)
    proof = provider.after("fail2ban-sshd", SSH_DENIED_REQUEST, cursor)

    identity = {
        "step_id": "s02",
        "source_host": "attacker",
        "target_host": "web",
        "source_ip": "10.0.0.2",
    }
    assert calls == [
        ("cursor", identity),
        ("finish", {"journal_cursor": "s=41"}),
        ("proof", {"journal_cursor": "s=41"}, {**identity, "ssh_denial": SSH_DENIAL}),
    ]
    assert proof is not None and proof.result == "pass"
    assert proof.evidence[0]["response_id"] == "fail2ban-sshd"


GUESSING_DENIAL = {
    "phase": "step",
    "target_host": "web",
    "target_port": 22,
    "reason": "connection-refused",
    "refused_connections": 467,
}
FAILED_LOGIN = {"time": "2026-12-01T18:36:57.312773+00:00", "raw": {"host": "web", "line": 101}}


def guessing_proof(receipt: dict, returned) -> block_proof.BlockProof | None:
    class Run:
        def fail2ban_cursor(self, **_identity):
            return {"journal_cursor": "s=41"}

        def fail2ban_finish(self, _cursor):
            return None

        def fail2ban_proof(self, _cursor, **identity):
            assert identity["ssh_denial"] == receipt
            return returned(identity["ssh_denial"])

    request = {**SSH_REQUEST, "id": "s01", "_ssh_denial": receipt}
    provider = block_proof.for_run(Run())
    assert provider is not None
    cursor = provider.finish("fail2ban-sshd", request, provider.before("fail2ban-sshd", request))
    return provider.after("fail2ban-sshd", request, cursor)


def test_a_guessing_tests_count_of_refused_connections_proves_its_block_in_plain_words() -> None:
    proof = guessing_proof(
        GUESSING_DENIAL,
        lambda denial: {
            "response_id": "fail2ban-sshd",
            "ssh_denial": {**denial, "failed_login": FAILED_LOGIN},
        },
    )

    assert proof is not None and proof.result == "pass"
    assert proof.basis == (
        "fail2ban's own log shows it banned the attacker's address during the guessing; web refused the "
        "test's next 467 connections and accepted no password from that address"
    )
    # The runtime may add the raw line of one refused login, and nothing else, to the receipt.
    assert proof.evidence[0]["ssh_denial"] == {**GUESSING_DENIAL, "failed_login": FAILED_LOGIN}
    changed = guessing_proof(
        GUESSING_DENIAL,
        lambda denial: {"response_id": "fail2ban-sshd", "ssh_denial": {**denial, "refused_connections": 1}},
    )
    extra = guessing_proof(
        GUESSING_DENIAL,
        lambda denial: {"response_id": "fail2ban-sshd", "ssh_denial": {**denial, "exit_code": 255}},
    )
    assert changed is not None and changed.result == "error"
    assert extra is not None and extra.result == "error"


def test_a_guessing_test_that_waited_until_the_time_limit_proves_its_block_in_plain_words() -> None:
    waiting = {**GUESSING_DENIAL, "reason": "ended-by-time-limit", "refused_connections": 0}

    proof = guessing_proof(waiting, lambda denial: {"response_id": "fail2ban-sshd", "ssh_denial": denial})

    assert proof is not None and proof.result == "pass"
    assert proof.basis == (
        "fail2ban's own log shows it banned the attacker's address during the guessing; the test was "
        "still waiting when the lab's time limit ended it, web refused a new connection from that "
        "address and accepted no password from it"
    )
    assert proof.evidence[0]["ssh_denial"] == waiting


@pytest.mark.parametrize(
    "receipt",
    [
        {**GUESSING_DENIAL, "refused_connections": 0},
        {**GUESSING_DENIAL, "reason": "ended-by-time-limit"},
        {**GUESSING_DENIAL, "reason": "timeout", "refused_connections": 0},
        {**GUESSING_DENIAL, "refused_connections": True},
        {**GUESSING_DENIAL, "phase": "prerequisite"},
        {**GUESSING_DENIAL, "target_host": "build"},
        {**GUESSING_DENIAL, "exit_code": 255},
    ],
)
def test_a_guessing_receipt_without_a_refused_connection_to_web_never_reaches_the_runtime(receipt) -> None:
    def unreachable(_denial):
        raise AssertionError("a malformed receipt must not reach the runtime proof")

    request = {**SSH_REQUEST, "id": "s01", "_ssh_denial": receipt}
    provider = block_proof.for_run(
        type(
            "Run",
            (),
            {
                "fail2ban_cursor": lambda self, **_: {"journal_cursor": "s=41"},
                "fail2ban_finish": lambda self, _cursor: None,
                "fail2ban_proof": lambda self, _cursor, **_: unreachable(None),
            },
        )()
    )
    assert provider is not None
    cursor = provider.finish("fail2ban-sshd", request, provider.before("fail2ban-sshd", request))

    proof = provider.after("fail2ban-sshd", request, cursor)

    assert proof is not None and proof.result == "fail"


def test_fail2ban_denial_without_the_runtime_proof_hook_is_rejected() -> None:
    class Run:
        def fail2ban_cursor(self, **_identity):
            return {"journal_cursor": "s=41"}

        def fail2ban_finish(self, _cursor):
            return None

    provider = block_proof.for_run(Run())
    assert provider is not None
    cursor = provider.before("fail2ban-sshd", SSH_REQUEST)
    cursor = provider.finish("fail2ban-sshd", SSH_REQUEST, cursor)
    proof = provider.after("fail2ban-sshd", SSH_DENIED_REQUEST, cursor)

    assert proof is not None and proof.result == "error"
    assert "lacks its closed real-SSH identity" in proof.basis


def test_fail2ban_no_match_or_wrong_response_id_cannot_prove_a_block() -> None:
    class Run:
        def __init__(self, evidence):
            self.evidence = evidence

        def fail2ban_cursor(self, **_identity):
            return {"journal_cursor": "s=41"}

        def fail2ban_finish(self, _cursor):
            return None

        def fail2ban_proof(self, _cursor, **_identity):
            return self.evidence

    def proof(evidence):
        provider = block_proof.for_run(Run(evidence))
        assert provider is not None
        cursor = provider.before("fail2ban-sshd", SSH_REQUEST)
        cursor = provider.finish("fail2ban-sshd", SSH_REQUEST, cursor)
        return provider.after("fail2ban-sshd", SSH_DENIED_REQUEST, cursor)

    no_match = proof(None)
    wrong_response = proof({"response_id": "ssh-account", "ssh_denial": SSH_DENIAL})

    assert no_match is not None and no_match.result == "fail"
    assert wrong_response is not None and wrong_response.result == "error"


@pytest.mark.parametrize(
    "receipt",
    [
        None,
        {**SSH_DENIAL, "phase": "setup"},
        {**SSH_DENIAL, "target_host": "build"},
        {**SSH_DENIAL, "target_port": 2222},
        {**SSH_DENIAL, "exit_code": 70},
        {**SSH_DENIAL, "reason": "connection-timed-out"},
        {**SSH_DENIAL, "extra": True},
    ],
)
def test_fail2ban_rejects_missing_or_malformed_actual_ssh_denial(receipt) -> None:
    class Run:
        def fail2ban_cursor(self, **_identity):
            return {"journal_cursor": "s=41"}

        def fail2ban_finish(self, _cursor):
            return None

        def fail2ban_proof(self, _cursor, **_identity):
            raise AssertionError("invalid actual-command evidence must not reach the runtime proof")

    request = dict(SSH_REQUEST)
    if receipt is not None:
        request["_ssh_denial"] = receipt
    provider = block_proof.for_run(Run())
    assert provider is not None
    cursor = provider.before("fail2ban-sshd", SSH_REQUEST)
    cursor = provider.finish("fail2ban-sshd", SSH_REQUEST, cursor)

    proof = provider.after("fail2ban-sshd", request, cursor)

    assert proof is not None and proof.result == "fail"
    assert "exact web port 22 connection refusal" in proof.basis


def test_fail2ban_runtime_must_retain_the_exact_ssh_denial_receipt() -> None:
    class Run:
        def fail2ban_cursor(self, **_identity):
            return {"journal_cursor": "s=41"}

        def fail2ban_finish(self, _cursor):
            return None

        def fail2ban_proof(self, _cursor, **_identity):
            return {
                "response_id": "fail2ban-sshd",
                "ssh_denial": {**SSH_DENIAL, "reason": "connection-timed-out"},
            }

    provider = block_proof.for_run(Run())
    assert provider is not None
    cursor = provider.before("fail2ban-sshd", SSH_REQUEST)
    cursor = provider.finish("fail2ban-sshd", SSH_REQUEST, cursor)

    proof = provider.after("fail2ban-sshd", SSH_DENIED_REQUEST, cursor)

    assert proof is not None and proof.result == "error"
    assert "malformed evidence" in proof.basis


def test_web_firewall_proof_binds_the_fresh_cursor_and_closed_sqlmap_request() -> None:
    calls = []

    class Run:
        def web_firewall_cursor(self):
            return {"offset": 41}

        def web_firewall_finish(self, cursor):
            calls.append(("finish", cursor))

        def web_firewall_proof(self, cursor, **request):
            calls.append((cursor, request))
            return {
                "transaction_id": "tx-7",
                "source_ip": request["source_ip"],
                "uri": request["uri_path"],
                "method": request["request_method"],
                "user_agent": "sqlmap/1.8.4#stable (https://sqlmap.org)",
                "status": 403,
                "interrupted": True,
                "rules": [913100, 949110],
            }

    provider = block_proof.for_run(Run())
    assert provider is not None
    cursor = provider.before("web-firewall", REQUEST)
    cursor = provider.finish("web-firewall", REQUEST, cursor)
    proof = provider.after("web-firewall", REQUEST, cursor)

    assert calls == [
        ("finish", {"offset": 41}),
        (
            {"offset": 41},
            {
                "source_ip": "10.0.0.2",
                "uri_path": "/search.php",
                "request_method": "GET",
                "user_agent_prefix": "sqlmap/",
            },
        ),
    ]
    assert proof is not None and proof.result == "pass"
    assert proof.evidence[0]["transaction_id"] == "tx-7"


def test_web_firewall_proof_fails_closed_for_no_match_or_changed_request_identity() -> None:
    class Run:
        def web_firewall_cursor(self):
            return {"offset": 41}

        def web_firewall_finish(self, _cursor):
            return None

        def web_firewall_proof(self, _cursor, **_request):
            return None

    provider = block_proof.for_run(Run())
    assert provider is not None
    cursor = provider.before("web-firewall", REQUEST)
    cursor = provider.finish("web-firewall", REQUEST, cursor)

    no_match = provider.after("web-firewall", REQUEST, cursor)
    changed = {
        **REQUEST,
        "_request": {**REQUEST["_request"], "user_agent_prefix": "browser/"},
    }
    wrong_request = provider.after("web-firewall", changed, cursor)

    assert no_match is not None and no_match.result == "fail"
    assert wrong_request is not None and wrong_request.result == "error"


def test_web_firewall_proof_requires_its_step_window_to_finish() -> None:
    class MissingFinish:
        def web_firewall_cursor(self):
            return {"offset": 41}

        def web_firewall_proof(self, _cursor, **_request):
            raise AssertionError("proof must not run for an open window")

    provider = block_proof.for_run(MissingFinish())
    assert provider is not None
    opened = provider.before("web-firewall", REQUEST)

    still_open = provider.after("web-firewall", REQUEST, opened)
    close_failed = provider.finish("web-firewall", REQUEST, opened)
    after_failed_close = provider.after("web-firewall", REQUEST, close_failed)

    assert still_open is not None and still_open.result == "error"
    assert "not closed" in still_open.basis
    assert after_failed_close is not None and after_failed_close.result == "error"
    assert "could not be closed" in after_failed_close.basis


def test_a_mode_or_an_unprepared_cursor_cannot_become_block_proof() -> None:
    class Run:
        web_firewall_mode = "blocking"

    assert block_proof.for_run(Run()) is None

    class WithMethods:
        def web_firewall_cursor(self):
            return None

        def web_firewall_proof(self, _cursor, **_request):
            raise AssertionError("an unprepared proof must not run")

    provider = block_proof.for_run(WithMethods())
    assert provider is not None
    assert provider.before("ssh-account", REQUEST) is None
    assert provider.before("web-firewall", REQUEST) is None
    malformed = provider.after("web-firewall", REQUEST, {"offset": 1})
    assert malformed is not None and malformed.result == "error"


def test_manifest_block_evidence_is_bounded_and_json_serializable() -> None:
    with pytest.raises(ValueError, match="retain positive evidence"):
        block_proof.BlockProof("pass", "matched")
    with pytest.raises(ValueError, match="at most 16 items"):
        block_proof.BlockProof("pass", "matched", tuple({"id": number} for number in range(17)))
    with pytest.raises(ValueError, match="JSON data"):
        block_proof.BlockProof("pass", "matched", ({"raw": object()},))
    with pytest.raises(ValueError, match="UTF-8 bytes"):
        block_proof.BlockProof("pass", "matched", ({"raw": "x" * (32 * 1024)},))
