"""Focused contracts for the stock Ubuntu fail2ban sshd jail."""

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
        "backend": "fail2ban.filter [1]: INFO Added logfile: 'systemd-journal'",
        "maxretry": "5",
        "findtime": "600",
        "bantime": "600",
        "journalmatch": "['_SYSTEMD_UNIT=sshd.service + _COMM=sshd']",
        "actions": "The jail sshd has the following actions:\nnftables-multiport",
        "dpkg_verify": "",
        "configuration": "/etc/fail2ban/jail.d/defaults-debian.conf",
    }
    values.update(changes)
    return "".join(section(name, value) for name, value in values.items())


def action_text(**changes: str) -> str:
    values = {
        "actionstart": (
            "nft add table inet f2b-table; "
            "nft add rule inet f2b-table f2b-chain tcp dport { <port> } "
            "ip saddr @addr-set-<name> reject"
        ),
        "actionban": "nft add element inet f2b-table addr-set-<name> { <ip> }",
        "actionunban": "nft delete element inet f2b-table addr-set-<name> { <ip> }",
        "port": "ssh",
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
    assert 'module(load="imjournal"' in fail2ban.RSYSLOG_CONF
    assert "/var/log/auth.log" in fail2ban.RSYSLOG_CONF
    assert "fail2ban-client -x start" in server


def test_runtime_parser_requires_the_pinned_stock_systemd_jail() -> None:
    observed = fail2ban.parse_runtime(runtime_text())

    assert observed == {
        "package_version": "1.0.2-3ubuntu0.1",
        "nftables_package_version": "1.0.9-1ubuntu0.1",
        "action": "nftables-multiport",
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


def test_action_parser_requires_nft_source_set_mutation_and_effective_ssh_port() -> None:
    observed = fail2ban.parse_action(action_text(), "nftables-multiport")

    assert observed["name"] == "nftables-multiport"
    assert observed["port"] == 22
    assert "<ip>" in observed["actionban"]
    assert "<ip>" in observed["actionunban"]

    with pytest.raises(ValueError, match="source"):
        fail2ban.parse_action(action_text(actionban="nft list ruleset"), "nftables-multiport")
    with pytest.raises(ValueError, match="TCP port 22"):
        fail2ban.parse_action(action_text(port="http"), "nftables-multiport")
