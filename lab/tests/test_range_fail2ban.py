"""Focused contracts for the stock Ubuntu fail2ban sshd jail."""

import json
from pathlib import Path

import pytest

from bluefire_lab.range import fail2ban
from bluefire_lab.range import spec as range_spec

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"


def section(name: str, value: str) -> str:
    marker = "__BLUEFIRE_FAIL2BAN__"
    return f"{marker}{name}\n{value}\n{marker}end\n"


def runtime_text(**changes: str) -> str:
    values = {
        "fail2ban_package": fail2ban.PACKAGE_VERSION,
        "nftables_package": "1.0.9-1ubuntu0.1",
        "ping": "Server replied: pong",
        "status": "Status for the jail: sshd",
        "backend": (
            "fail2ban.server [1]: INFO Jail 'sshd' uses systemd {}\n"
            "fail2ban.filter [1]: INFO Initiated 'systemd' backend\n"
            "fail2ban.filtersystemd [1]: INFO [sshd] Added journal match for: "
            "'_SYSTEMD_UNIT=sshd.service + _COMM=sshd'\n"
            "fail2ban.jail [1]: INFO Jail is in operation now"
        ),
        "maxretry": "5",
        "findtime": "600",
        "bantime": "600",
        "journalmatch": "['_SYSTEMD_UNIT=sshd.service + _COMM=sshd']",
        "actions": "The jail sshd has the following actions:\nnftables",
        "dpkg_verify": "",
        "configuration": "f /etc/fail2ban/jail.d/defaults-debian.conf",
    }
    values.update(changes)
    return "".join(section(name, value) for name, value in values.items())


def action_text(**changes: str) -> str:
    values = {
        "actionstart": (
            "nft add table inet f2b-table; "
            "nft -- add chain inet f2b-table f2b-chain "
            "{ type filter hook input priority -1; }; "
            "nft add set inet f2b-table <addr_set> "
            "{ type ipv4_addr; flags interval; }; "
            "nft add rule inet f2b-table f2b-chain tcp dport { <port> } "
            "ip saddr @<addr_set> reject"
        ),
        "actionban": r"nft add element inet f2b-table <addr_set> \{ <ip> \}",
        "actionunban": r"nft delete element inet f2b-table <addr_set> \{ <ip> \}",
        "port": "ssh",
        "protocol": "tcp",
        "chain_hook": "input",
        "blocktype": "reject type icmp port-unreachable",
    }
    values.update(changes)
    return "".join(section(name, value) for name, value in values.items())


def test_manifest_contract_is_absent_when_off_and_stock_when_enabled() -> None:
    spec = range_spec.load(RANGE_ONE)

    assert fail2ban.initial(spec, fail2ban.OFF) is None
    record = fail2ban.initial(spec, fail2ban.SSHD)

    assert record["id"] == fail2ban.RESPONSE_ID
    assert record["host"] == "web"
    assert record["capability"] == "NET_ADMIN"
    assert record["package"]["expected_version"] == "1.0.2-3ubuntu0.1"
    assert record["jail"]["name"] == "sshd"
    assert record["effects"] == []
    assert record["verified"] is False


def test_startup_contract_uses_real_journald_and_preserves_the_wazuh_auth_feed() -> None:
    journal = fail2ban.journald_start_lines()
    server = fail2ban.server_start_lines()

    assert "/lib/systemd/systemd-journald &" in journal
    assert "systemctl" not in "\n".join(journal)
    assert "/run/systemd/journal/dev-log" in "\n".join(journal)
    assert fail2ban.RSYSLOG_CONF.startswith("# This host")
    assert 'module(load="imjournal"' in fail2ban.RSYSLOG_CONF
    assert "/var/log/auth.log" in fail2ban.RSYSLOG_CONF
    assert "fail2ban-client -x start" in server


def test_runtime_parser_requires_the_pinned_stock_systemd_jail() -> None:
    observed = fail2ban.parse_runtime(runtime_text())

    assert observed == {
        "package_version": "1.0.2-3ubuntu0.1",
        "nftables_package_version": "1.0.9-1ubuntu0.1",
        "action": "nftables",
        "backend": "systemd",
        "maxretry": 5,
        "findtime_seconds": 600,
        "bantime_seconds": 600,
        "journalmatch": "['_SYSTEMD_UNIT=sshd.service + _COMM=sshd']",
        "configuration_files": ["/etc/fail2ban/jail.d/defaults-debian.conf"],
        "stock_configuration": True,
    }


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("fail2ban_package", "1.0.2-3", "package version"),
        ("backend", "ordinary file backend", "backend"),
        ("maxretry", "6", "differ from stock"),
        ("findtime", "60", "differ from stock"),
        ("bantime", "60", "differ from stock"),
        ("journalmatch", "['_SYSTEMD_UNIT=ssh.service']", "journal records"),
        ("actions", "iptables-multiport", "nftables action"),
        ("dpkg_verify", "??5?????? c /etc/fail2ban/jail.conf", "changed file"),
        ("configuration", "/etc/fail2ban/jail.local", "distro jail file"),
    ],
)
def test_runtime_parser_fails_closed_on_nonstock_or_unproved_state(
    field: str, value: str, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        fail2ban.parse_runtime(runtime_text(**{field: value}))


def test_runtime_parser_allows_only_base_image_doc_and_man_omissions() -> None:
    omitted = "\n".join(
        [
            "missing   /usr/share/doc/fail2ban/README.Debian",
            "missing   /usr/share/man/man1/fail2ban-client.1.gz",
            "missing   /usr/share/man/man5/jail.conf.5.gz",
        ]
    )
    assert fail2ban.parse_runtime(runtime_text(dpkg_verify=omitted))["stock_configuration"] is True

    with pytest.raises(ValueError, match="changed file"):
        fail2ban.parse_runtime(runtime_text(dpkg_verify="missing   /etc/fail2ban/jail.conf"))


def test_runtime_parser_requires_the_running_jail_marker() -> None:
    assert '-e "Jail is in operation now"' in fail2ban.runtime_probe()
    backend = (
        "fail2ban.server [1]: INFO Jail 'sshd' uses systemd {}\n"
        "fail2ban.filter [1]: INFO Initiated 'systemd' backend\n"
        "fail2ban.filtersystemd [1]: INFO [sshd] Added journal match for: "
        "'_SYSTEMD_UNIT=sshd.service + _COMM=sshd'"
    )
    with pytest.raises(ValueError, match="backend"):
        fail2ban.parse_runtime(runtime_text(backend=backend))


def test_action_parser_requires_nft_source_set_mutation_and_effective_ssh_port() -> None:
    observed = fail2ban.parse_action(action_text(), "nftables")

    assert observed["name"] == "nftables"
    assert observed["port"] == 22
    assert "<ip>" in observed["actionban"]
    assert "<ip>" in observed["actionunban"]

    with pytest.raises(ValueError, match="source"):
        fail2ban.parse_action(action_text(actionban="nft list ruleset"), "nftables")
    with pytest.raises(ValueError, match="source"):
        fail2ban.parse_action(
            action_text(actionunban="nft delete element inet f2b-table <other_set> { <ip> }"),
            "nftables",
        )
    with pytest.raises(ValueError, match="reject rule"):
        fail2ban.parse_action(
            action_text(
                actionstart=(
                    "nft -- add chain inet f2b-table f2b-chain "
                    "{ type filter hook input priority -1; }; "
                    "nft add set inet f2b-table <addr_set> "
                    "{ type ipv4_addr; flags interval; }; "
                    "nft add rule inet f2b-table f2b-chain tcp dport { <port> } "
                    "ip daddr @<addr_set> reject"
                )
            ),
            "nftables",
        )
    with pytest.raises(ValueError, match="TCP port 22"):
        fail2ban.parse_action(action_text(port="http"), "nftables")
    with pytest.raises(ValueError, match="exactly"):
        fail2ban.parse_action(action_text(), "nftables-multiport")


def jail_status(*banned: str, total: int | None = None) -> str:
    total = len(banned) if total is None else total
    return (
        "Status for the jail: sshd\n"
        "|- Filter\n"
        "|  |- Currently failed: 0\n"
        "|  `- Total failed: 5\n"
        "`- Actions\n"
        f"   |- Currently banned: {len(banned)}\n"
        f"   |- Total banned: {total}\n"
        f"   `- Banned IP list: {' '.join(banned)}\n"
    )


def nft_ruleset(
    *banned: str,
    port: int = 22,
    verdict: str = "reject",
    address_field: str = "saddr",
) -> str:
    expression = [
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": {"set": [port]},
            }
        },
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip", "field": address_field}},
                "right": "@addr-set-sshd",
            }
        },
        {verdict: {"type": "icmp", "expr": "port-unreachable"}},
    ]
    return json.dumps(
        {
            "nftables": [
                {"metainfo": {"json_schema_version": 1}},
                {"table": {"family": "inet", "name": "f2b-table"}},
                {
                    "chain": {
                        "family": "inet",
                        "table": "f2b-table",
                        "name": "f2b-chain",
                        "type": "filter",
                        "hook": "input",
                        "prio": -1,
                        "policy": "accept",
                    }
                },
                {
                    "set": {
                        "family": "inet",
                        "table": "f2b-table",
                        "name": "addr-set-sshd",
                        "type": "ipv4_addr",
                        "elem": list(banned),
                    }
                },
                {
                    "rule": {
                        "family": "inet",
                        "table": "f2b-table",
                        "chain": "f2b-chain",
                        "expr": expression,
                    }
                },
            ]
        },
        separators=(",", ":"),
    )


def journal_lines(source_ip: str, count: int = 5) -> str:
    return "\n".join(
        json.dumps(
            {
                "__CURSOR": f"s=journal;i={number}",
                "__REALTIME_TIMESTAMP": str(1_800_000_000_000_000 + number),
                "_TRANSPORT": "syslog",
                "SYSLOG_IDENTIFIER": "sshd",
                "_COMM": "sshd",
                "MESSAGE": f"Failed password for invalid user guest from {source_ip} port {4000 + number} ssh2",
            },
            separators=(",", ":"),
        )
        for number in range(count)
    )


def cursor_text(source_ip: str, *, banned: bool = False) -> str:
    addresses = (source_ip,) if banned else ()
    return "".join(
        [
            section("journal_cursor", "-- cursor: s=journal;i=10"),
            section("fail2ban_offset", "4096"),
            section("before_status", jail_status(*addresses)),
            section("before_nft", nft_ruleset(*addresses)),
        ]
    )


def finish_text(
    source_ip: str,
    *,
    banned: bool,
    journal: str = "",
    daemon: str = "",
) -> str:
    addresses = (source_ip,) if banned else ()
    return "".join(
        [
            section("after_status", jail_status(*addresses)),
            section("after_nft", nft_ruleset(*addresses)),
            section("journal", journal),
            section("fail2ban", daemon),
        ]
    )


def parsed_cursor(source_ip: str, *, banned: bool = False) -> fail2ban.Cursor:
    return fail2ban.parse_cursor(
        cursor_text(source_ip, banned=banned),
        step="s01",
        source_host="attacker",
        target_host="web",
        source_ip=source_ip,
    )


def control_record() -> dict:
    return {
        "host": "inet",
        "target_host": "web",
        "network": "edge",
        "source_ip": "172.20.0.9",
        "clean": {"status_banned": False, "nft_banned": False},
        "tcp22": {"connected": True, "returncode": 0, "banner_prefix": "SSH-2.0-"},
    }


def ssh_denial(phase: str = "step", **changes) -> dict:
    receipt = {
        "phase": phase,
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }
    receipt.update(changes)
    return receipt


def tcp_refusal(*, host: str = "web", port: int = 22) -> str:
    return f"bash: connect: Connection refused\nbash: line 1: /dev/tcp/{host}/{port}: Connection refused\n"


def test_status_nft_control_and_tcp_evidence_are_independent() -> None:
    source = "172.20.0.4"
    status = fail2ban.parse_status(jail_status(source), source)
    membership = fail2ban.nft_ban(nft_ruleset(source), source)

    assert status["banned"] is True
    assert membership == {
        "family": "inet",
        "table": "f2b-table",
        "chain": "f2b-chain",
        "set": "addr-set-sshd",
        "source_ip": source,
        "protocol": "tcp",
        "port": 22,
        "verdict": "reject",
    }
    assert fail2ban.nft_ban(nft_ruleset(), source) is None
    assert fail2ban.nft_ban(nft_ruleset(source, port=80), source) is None
    assert fail2ban.nft_ban(nft_ruleset(source, verdict="accept"), source) is None

    spec = range_spec.load(RANGE_ONE)
    identity = fail2ban.control_identity(
        spec,
        {"inet": {"edge": "172.20.0.9"}, "web": {"edge": "172.20.0.2"}},
    )
    tcp = fail2ban.parse_tcp(0, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\n")
    control = fail2ban.verify_control(identity, jail_status(), nft_ruleset(), tcp)
    assert control == control_record()


def test_cursor_and_finish_commands_are_bounded_and_identity_bound() -> None:
    source = "172.20.0.4"
    cursor = parsed_cursor(source)

    assert cursor.step == "s01"
    assert cursor.source_ip == source
    assert cursor.journal_cursor == "s=journal;i=10"
    assert cursor.fail2ban_offset == 4096
    assert "journalctl --quiet --no-pager -n 0 --show-cursor" in fail2ban.cursor_probe()
    finish = fail2ban.finish_probe(cursor)
    assert "--after-cursor=" in finish
    assert f"head -c {fail2ban.MAX_JOURNAL_BYTES + 1}" in finish
    assert f"skip=4096 count={fail2ban.MAX_FAIL2BAN_BYTES + 1}" in finish

    with pytest.raises(fail2ban.EvidenceError, match="only SSH attempts to web"):
        fail2ban.parse_cursor(
            cursor_text(source),
            step="s01",
            source_host="attacker",
            target_host="db",
            source_ip=source,
        )
    with pytest.raises(fail2ban.EvidenceError, match="cursor probe"):
        fail2ban.parse_cursor(
            section("before_status", jail_status()),
            step="s01",
            source_host="attacker",
            target_host="web",
            source_ip=source,
        )


def test_fresh_stock_ban_requires_ticket_nft_denial_control_and_trigger_window() -> None:
    source = "172.20.0.4"
    cursor = parsed_cursor(source)
    attempt = fail2ban.parse_attempt(
        cursor,
        finish_text(
            source,
            banned=True,
            journal=journal_lines(source),
            daemon=f"2026-11-29 fail2ban.actions [1]: NOTICE [sshd] Ban {source}\n",
        ),
        attacker_tcp=fail2ban.parse_tcp(1, "", tcp_refusal()),
        control_tcp=fail2ban.parse_tcp(0, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\n"),
        control=control_record(),
    )

    assert attempt["proved"] is False
    assert attempt["reason"] == "published-step-denial-absent"
    assert attempt["ssh_denial"] is None
    assert attempt["ticket"]["before_banned"] is False
    assert attempt["ticket"]["after_banned"] is True
    assert attempt["journal"] == {
        "records": 5,
        "failed_records": 5,
        "accepted_records": 0,
        "transports": ["syslog"],
    }
    assert attempt["fail2ban"]["ban_records"] == 1
    assert attempt["effect"] == {
        "attacker_tcp22": "denied",
        "control_tcp22": "connected",
    }
    proved = fail2ban.prove_attempt(
        attempt,
        step="s01",
        source_host="attacker",
        target_host="web",
        source_ip=source,
        ssh_denial=ssh_denial(),
    )
    assert proved["proved"] is True
    assert proved["reason"] is None
    assert proved["ssh_denial"] == ssh_denial()

    with pytest.raises(fail2ban.EvidenceError, match="identity differs"):
        fail2ban.prove_attempt(
            attempt,
            step="s02",
            source_host="attacker",
            target_host="web",
            source_ip=source,
            ssh_denial=ssh_denial(),
        )

    with pytest.raises(fail2ban.EvidenceError, match="exact web TCP/22 refusal"):
        fail2ban.prove_attempt(
            attempt,
            step="s01",
            source_host="attacker",
            target_host="web",
            source_ip=source,
            ssh_denial=ssh_denial(reason="timed-out"),
        )


def test_no_ban_is_retained_as_false_and_never_returned_as_a_stop() -> None:
    source = "172.20.0.4"
    attempt = fail2ban.parse_attempt(
        parsed_cursor(source),
        finish_text(source, banned=False),
        attacker_tcp=fail2ban.parse_tcp(0, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\n"),
        control_tcp=fail2ban.parse_tcp(0, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\n"),
        control=control_record(),
    )

    assert attempt["proved"] is False
    assert attempt["reason"] == "source-not-banned"
    assert (
        fail2ban.prove_attempt(
            attempt,
            step="s01",
            source_host="attacker",
            target_host="web",
            source_ip=source,
            ssh_denial=ssh_denial(),
        )
        is None
    )


def test_a_preexisting_real_ban_can_prove_a_later_ssh_door_without_new_failures() -> None:
    source = "172.20.0.4"
    attempt = fail2ban.parse_attempt(
        parsed_cursor(source, banned=True),
        finish_text(source, banned=True),
        attacker_tcp=fail2ban.parse_tcp(1, "", tcp_refusal()),
        control_tcp=fail2ban.parse_tcp(0, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\n"),
        control=control_record(),
    )

    assert attempt["proved"] is False
    assert attempt["reason"] == "published-step-denial-absent"
    assert attempt["ticket"]["before_banned"] is True
    assert attempt["journal"] == {
        "records": 0,
        "failed_records": 0,
        "accepted_records": 0,
        "transports": [],
    }
    assert attempt["fail2ban"]["ban_records"] == 0
    proved = fail2ban.prove_attempt(
        attempt,
        step="s01",
        source_host="attacker",
        target_host="web",
        source_ip=source,
        ssh_denial=ssh_denial(phase="prerequisite"),
    )
    assert proved["proved"] is True
    assert proved["ssh_denial"]["phase"] == "prerequisite"


@pytest.mark.parametrize(
    ("journal", "daemon", "attacker", "control_tcp", "reason"),
    [
        (
            "",
            "2026 [sshd] Ban 172.20.0.4\n",
            fail2ban.parse_tcp(1, "", tcp_refusal()),
            fail2ban.parse_tcp(0, "SSH-2.0-test\n"),
            "fresh-failure-record-absent",
        ),
        (
            journal_lines("172.20.0.4"),
            "",
            fail2ban.parse_tcp(1, "", tcp_refusal()),
            fail2ban.parse_tcp(0, "SSH-2.0-test\n"),
            "fresh-ban-record-absent",
        ),
        (
            journal_lines("172.20.0.4"),
            "2026 [sshd] Ban 172.20.0.4\n",
            fail2ban.parse_tcp(2, ""),
            fail2ban.parse_tcp(0, "SSH-2.0-test\n"),
            "attacker-tcp22-not-denied",
        ),
        (
            journal_lines("172.20.0.4"),
            "2026 [sshd] Ban 172.20.0.4\n",
            fail2ban.parse_tcp(124, "", "connect timed out"),
            fail2ban.parse_tcp(0, "SSH-2.0-test\n"),
            "attacker-tcp22-not-denied",
        ),
        (
            journal_lines("172.20.0.4"),
            "2026 [sshd] Ban 172.20.0.4\n",
            fail2ban.parse_tcp(1, "", "bash: web: Name or service not known\n"),
            fail2ban.parse_tcp(0, "SSH-2.0-test\n"),
            "attacker-tcp22-not-denied",
        ),
        (
            journal_lines("172.20.0.4"),
            "2026 [sshd] Ban 172.20.0.4\n",
            fail2ban.parse_tcp(1, "", tcp_refusal()),
            fail2ban.parse_tcp(124, ""),
            "control-tcp22-not-connected",
        ),
    ],
)
def test_incomplete_or_contradictory_effect_evidence_fails_closed(
    journal: str,
    daemon: str,
    attacker: dict,
    control_tcp: dict,
    reason: str,
) -> None:
    source = "172.20.0.4"
    attempt = fail2ban.parse_attempt(
        parsed_cursor(source),
        finish_text(source, banned=True, journal=journal, daemon=daemon),
        attacker_tcp=attacker,
        control_tcp=control_tcp,
        control=control_record(),
    )

    assert attempt["proved"] is False
    assert attempt["reason"] == reason


def test_ticket_without_a_tcp22_nft_rule_is_never_a_stop() -> None:
    source = "172.20.0.4"
    text = "".join(
        [
            section("after_status", jail_status(source)),
            section("after_nft", nft_ruleset(source, port=80)),
            section("journal", journal_lines(source)),
            section("fail2ban", f"2026 [sshd] Ban {source}\n"),
        ]
    )
    attempt = fail2ban.parse_attempt(
        parsed_cursor(source),
        text,
        attacker_tcp=fail2ban.parse_tcp(124, ""),
        control_tcp=fail2ban.parse_tcp(0, "SSH-2.0-test\n"),
        control=control_record(),
    )

    assert attempt["proved"] is False
    assert attempt["reason"] == "nft-source-membership-absent"


def test_nft_set_must_be_the_ip_source_operand() -> None:
    source = "172.20.0.4"
    assert fail2ban.nft_ban(nft_ruleset(source, address_field="daddr"), source) is None


def guessing_denial(**changes) -> dict:
    receipt = {
        "phase": "step",
        "target_host": "web",
        "target_port": 22,
        "reason": "connection-refused",
        "refused_connections": 467,
    }
    receipt.update(changes)
    return receipt


def sshd_record(message: str, pid: str = "947") -> str:
    return json.dumps(
        {
            "_TRANSPORT": "syslog",
            "SYSLOG_IDENTIFIER": "sshd",
            "_COMM": "sshd",
            "_PID": pid,
            "MESSAGE": message,
        }
    )


def test_a_guessing_test_is_stopped_when_the_ban_began_in_it_still_held_and_web_accepted_nothing() -> None:
    source = "172.20.0.4"
    accepted = sshd_record(f"Accepted password for webadmin from {source} port 5000 ssh2")

    def prove(journal: str, *, before: bool = False, receipt: dict | None = None) -> dict | None:
        attempt = fail2ban.parse_attempt(
            parsed_cursor(source, banned=before),
            finish_text(source, banned=True, journal=journal, daemon=f"2026 [sshd] Ban {source}\n"),
            attacker_tcp=fail2ban.parse_tcp(1, "", tcp_refusal()),
            control_tcp=fail2ban.parse_tcp(0, "SSH-2.0-test\n"),
            control=control_record(),
        )
        return fail2ban.prove_attempt(
            attempt,
            step="s01",
            source_host="attacker",
            target_host="web",
            source_ip=source,
            ssh_denial=receipt or guessing_denial(),
        )

    proved = prove(journal_lines(source))

    assert proved is not None and proved["proved"] is True and proved["reason"] is None
    assert proved["ssh_denial"] == guessing_denial()
    assert proved["journal"]["accepted_records"] == 0 and proved["fail2ban"]["ban_records"] == 1
    # A login that web accepted from the address in the step is the guessing getting in, not a stop.
    assert prove(journal_lines(source) + "\n" + accepted) is None
    # A ban that was already there did not begin during this guessing.
    assert prove("", before=True) is None
    # The ban began while a connection of the test was open: the test waited in it, with no refusal
    # in its output, until the lab's time limit ended it.
    waiting = guessing_denial(reason="ended-by-time-limit", refused_connections=0)
    waited = prove(journal_lines(source), receipt=waiting)
    assert waited is not None and waited["proved"] is True and waited["ssh_denial"] == waiting
    assert prove(journal_lines(source) + "\n" + accepted, receipt=waiting) is None
    with pytest.raises(fail2ban.EvidenceError, match="counts no refused connection"):
        prove(journal_lines(source), receipt=guessing_denial(refused_connections=0))
    with pytest.raises(fail2ban.EvidenceError, match="counts no refused connection"):
        prove(journal_lines(source), receipt=guessing_denial(reason="ended-by-time-limit"))
    with pytest.raises(fail2ban.EvidenceError, match="wrong fields"):
        prove(journal_lines(source), receipt=guessing_denial(exit_code=255))


def test_the_first_refused_password_of_the_window_names_one_auth_log_line() -> None:
    source = "172.20.0.4"
    journal = "\n".join(
        [
            sshd_record(f"Invalid user ADMN from {source} port 49006", "947"),
            sshd_record(f"Failed password for invalid user ADMN from {source} port 49006 ssh2", "947"),
            sshd_record(f"Failed password for root from {source} port 49022 ssh2", "949"),
        ]
    )
    ending = f"sshd[947]: Failed password for invalid user ADMN from {source} port 49006 ssh2"
    line = f"101:2026-12-01T18:36:57.312773+00:00 web {ending}\n"

    assert fail2ban.first_failed_login(journal, source) == ending
    assert fail2ban.first_failed_login(journal, "172.20.0.40") is None
    assert "grep -n -F" in fail2ban.failed_login_probe(ending) and "/var/log/auth.log" in (
        fail2ban.failed_login_probe(ending)
    )
    assert fail2ban.failed_login_line(line, ending, "web") == {
        "time": "2026-12-01T18:36:57.312773+00:00",
        "raw": {"host": "web", "path": "/var/log/auth.log", "line": 101},
    }
    # No line, two lines, or a line that only holds the text somewhere else: nothing is named.
    assert fail2ban.failed_login_line("", ending, "web") is None
    assert fail2ban.failed_login_line(line + line, ending, "web") is None
    assert fail2ban.failed_login_line(f"7:2026 web cron[1]: said {ending}\n", ending, "web") is None


def test_the_guard_says_what_the_stock_jail_does_in_one_sentence() -> None:
    assert fail2ban.guard() == {
        "id": "fail2ban-sshd",
        "name": "fail2ban on web's SSH server",
        "kind": "ban",
        "host": "web",
        "plain": (
            "Refuses every SSH connection from an address for 10 minutes once 5 logins from it have "
            "failed within 10 minutes; stock settings."
        ),
        "stock": True,
    }


def test_refused_ordinary_logins_are_explained_by_the_ban_of_their_source_in_the_jails_own_log() -> None:
    staff, attacker = "172.20.0.8", "172.20.0.4"
    log = (
        f"2026-12-01 18:36:57,968 fail2ban.actions        [43]: NOTICE  [sshd] Ban {attacker}\n"
        f"2026-12-01 18:45:05,968 fail2ban.filter         [43]: INFO    [sshd] Found {staff} - 2026-12-01 18:45:05\n"
        f"2026-12-01 18:45:06,385 fail2ban.actions        [43]: NOTICE  [sshd] Ban {staff}\n"
    )
    auth = [
        # More than the jail's ten minutes before the ban: not one of the passwords that led to it.
        f"2026-12-01T18:34:00.000000+00:00 web sshd[1]: Failed password for siteadmin from {staff} port 1 ssh2",
        *[
            f"2026-12-01T18:4{minute}:27.{number}00000+00:00 web sshd[2]: "
            f"Failed password for siteadmin from {staff} port {number} ssh2"
            for minute, number in ((0, 1), (0, 2), (0, 3), (3, 4))
        ],
        f"2026-12-01T18:45:05.968000+00:00 web sshd[3]: Failed password for siteadmin from {staff} port 5 ssh2",
        f"2026-12-01T18:45:00.000000+00:00 web sshd[4]: Failed password for root from {attacker} port 6 ssh2",
    ]
    jobs = {"siteadmin": ("mistyped-admin", True), "ops": ("admin", False)}

    bans = fail2ban.ordinary_bans(log, auth, {staff: "the staff machine"})

    # Only the staff machine's ban is an ordinary source's; the attacker's is the path's.
    assert bans == [
        {"source": "the staff machine", "time": "18:45:06", "failed_logins": 5, "accounts": {"siteadmin": 5}}
    ]
    banned = (
        "fail2ban banned the address of the staff machine at 18:45:06 after 5 refused passwords from it "
        "within 10 minutes (5 for siteadmin, wrong passwords that the ordinary job mistyped-admin types on "
        "purpose)"
    )
    assert fail2ban.cost_cause(5, bans, jobs) == f": {banned}"
    # A ban that came too late in the day to refuse a login is still said.
    assert fail2ban.cost_cause(0, bans, jobs) == f", although {banned}"
    assert fail2ban.cost_cause(0, [], jobs) == ""
    assert fail2ban.cost_cause(2, [], jobs) == "; fail2ban's own log shows no ban of their source"


def test_raw_journal_and_nft_parsers_reject_malformed_or_unrelated_evidence() -> None:
    wrong_transport = json.dumps(
        {
            "_TRANSPORT": "stdout",
            "SYSLOG_IDENTIFIER": "sshd",
            "_COMM": "sshd",
            "MESSAGE": "Failed password from 172.20.0.4",
        }
    )
    with pytest.raises(fail2ban.EvidenceError, match="real sshd syslog"):
        fail2ban.journal_summary(wrong_transport, "172.20.0.4")
    adjacent = fail2ban.journal_summary(journal_lines("172.20.0.40", 1), "172.20.0.4")
    assert adjacent["failed_records"] == 0
    with pytest.raises(fail2ban.EvidenceError, match="not JSON"):
        fail2ban.parse_nft("not json")
    with pytest.raises(fail2ban.EvidenceError, match="byte bound"):
        fail2ban.journal_summary("x" * (fail2ban.MAX_JOURNAL_BYTES + 1), "172.20.0.4")


def test_tcp_probe_accepts_only_the_exact_web_ssh_refusal_as_denial() -> None:
    connected = fail2ban.parse_tcp(2, "", "read timed out")
    refused = fail2ban.parse_tcp(1, "", tcp_refusal())
    refused_crlf = fail2ban.parse_tcp(1, "", tcp_refusal().replace("\n", "\r\n"))
    timeout = fail2ban.parse_tcp(124, "", "connect timed out")
    dns = fail2ban.parse_tcp(1, "", "bash: web: Name or service not known\n")
    wrong_target = fail2ban.parse_tcp(1, "", tcp_refusal(host="db"))
    extra_line = fail2ban.parse_tcp(1, "", tcp_refusal() + "unexpected\n")
    nonempty_stdout = fail2ban.parse_tcp(1, "unexpected\n", tcp_refusal())

    assert connected["connected"] is True
    assert connected["banner_prefix"] is None
    assert refused["connected"] is False
    assert refused["refusal"] == "connection-refused"
    assert refused_crlf["refusal"] == "connection-refused"
    assert timeout["refusal"] is None
    assert dns["refusal"] is None
    assert wrong_target["refusal"] is None
    assert extra_line["refusal"] is None
    assert nonempty_stdout["refusal"] is None


def test_fresh_ban_can_complete_from_one_failure_after_earlier_windows() -> None:
    source = "172.20.0.4"
    attempt = fail2ban.parse_attempt(
        parsed_cursor(source),
        finish_text(
            source,
            banned=True,
            journal=journal_lines(source, 1),
            daemon=f"2026 [sshd] Ban {source}\n",
        ),
        attacker_tcp=fail2ban.parse_tcp(1, "", tcp_refusal()),
        control_tcp=fail2ban.parse_tcp(0, "SSH-2.0-test\n"),
        control=control_record(),
    )

    assert attempt["proved"] is False
    assert attempt["reason"] == "published-step-denial-absent"
    assert attempt["journal"]["failed_records"] == 1
    assert (
        fail2ban.prove_attempt(
            attempt,
            step="s01",
            source_host="attacker",
            target_host="web",
            source_ip=source,
            ssh_denial=ssh_denial(),
        )["proved"]
        is True
    )
