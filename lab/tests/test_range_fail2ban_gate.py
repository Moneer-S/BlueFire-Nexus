from __future__ import annotations

import json
from pathlib import Path

import pytest
import range_fail2ban as gate

ATTACKER = "172.20.0.2"
CONTROL = "172.20.0.3"
CLIENT = "172.20.0.4"


def framed(**values: str) -> str:
    return "".join(
        f"{gate.MARKER}{name}\n{value.rstrip()}\n{gate.MARKER}end\n" for name, value in values.items()
    )


def write(root: Path, relative: str, text: str) -> str:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return relative


def write_json(root: Path, relative: str, value: object) -> str:
    return write(root, relative, json.dumps(value, indent=2) + "\n")


def jail_status(*banned: str, total: int | None = None) -> str:
    return "\n".join(
        [
            "Status for the jail: sshd",
            "|- Filter",
            "|  |- Currently failed: 0",
            "|  `- Total failed: 4",
            "`- Actions",
            f"   |- Currently banned: {len(banned)}",
            f"   |- Total banned: {len(banned) if total is None else total}",
            f"   `- Banned IP list: {' '.join(banned)}",
        ]
    )


def nft_ruleset(*banned: str) -> str:
    return json.dumps(
        {
            "nftables": [
                {"table": {"family": "inet", "name": "f2b-table"}},
                {
                    "chain": {
                        "family": "inet",
                        "table": "f2b-table",
                        "name": "f2b-chain",
                        "type": "filter",
                        "hook": "input",
                    }
                },
                {
                    "set": {
                        "family": "inet",
                        "table": "f2b-table",
                        "name": "addr-set-sshd",
                        "elem": list(banned),
                    }
                },
                {
                    "rule": {
                        "family": "inet",
                        "table": "f2b-table",
                        "chain": "f2b-chain",
                        "expr": [
                            {
                                "match": {
                                    "op": "==",
                                    "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                    "right": {"set": [22]},
                                }
                            },
                            {
                                "match": {
                                    "op": "==",
                                    "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                                    "right": "@addr-set-sshd",
                                }
                            },
                            {"reject": None},
                        ],
                    }
                },
            ]
        },
        separators=(",", ":"),
    )


def cursor(status_text: str, nft_text: str) -> str:
    return framed(
        journal_cursor="-- cursor: s=cursor",
        fail2ban_offset="41",
        before_status=status_text,
        before_nft=nft_text,
    )


def finish(status_text: str, nft_text: str, *, failed: int, banned: bool) -> str:
    journal = "\n".join(
        json.dumps(
            {
                "_TRANSPORT": "syslog",
                "SYSLOG_IDENTIFIER": "sshd",
                "_COMM": "sshd",
                "MESSAGE": f"Failed password for webadmin from {ATTACKER} port {2200 + number} ssh2",
            }
        )
        for number in range(failed)
    )
    daemon = f"2026-11-30 04:00:00 fail2ban.actions [sshd] Ban {ATTACKER}\n" if banned else ""
    return framed(after_status=status_text, after_nft=nft_text, journal=journal, fail2ban=daemon)


def tcp_receipt(connected: bool) -> dict:
    return {
        "returncode": 0 if connected else 1,
        "stdout": "SSH-2.0-OpenSSH_9.6p1\r\n" if connected else "",
        "stderr": (
            ""
            if connected
            else ("bash: connect: Connection refused\nbash: line 1: /dev/tcp/web/22: Connection refused\n")
        ),
    }


def runtime_text() -> str:
    backend = "\n".join(
        [
            "Jail 'sshd' uses systemd {}",
            "Initiated 'systemd' backend",
            "[sshd] Added journal match for: _SYSTEMD_UNIT=ssh.service + _COMM=sshd",
            "Jail is in operation now",
        ]
    )
    return framed(
        fail2ban_package=gate.PACKAGE_VERSION,
        nftables_package="1.0.9-1build1",
        ping="Server replied: pong",
        status=jail_status(),
        backend=backend,
        maxretry="5",
        findtime="600",
        bantime="600",
        journalmatch="_SYSTEMD_UNIT=ssh.service + _COMM=sshd",
        actions="The jail has the following actions:\n|- nftables",
        dpkg_verify="missing     /usr/share/doc/fail2ban/changelog.gz",
        configuration="f /etc/fail2ban/jail.d/defaults-debian.conf",
    )


def action_text() -> str:
    return framed(
        actionstart=(
            "nft add table inet f2b-table; nft -- add chain inet f2b-table f2b-chain "
            "{ type filter hook input priority -1; }; "
            "nft add set inet f2b-table <addr_set> { type ipv4_addr; }; "
            "nft add rule inet f2b-table f2b-chain tcp dport { ssh } "
            "ip saddr @<addr_set> reject"
        ),
        actionban=r"nft add element inet f2b-table <addr_set> \{ <ip> \}",
        actionunban=r"nft delete element inet f2b-table <addr_set> \{ <ip> \}",
        port="ssh",
        protocol="tcp",
        chain_hook="input",
        blocktype="reject type icmp port-unreachable",
    )


def monitor_output() -> str:
    lines = []
    for target in ("web", "db"):
        first = 1
        while first <= 65535:
            last = min(first + 31, 65535)
            lines.append(f"attempted {target} {first} {last}")
            first = last + 1
        lines.append(f"complete {target} 65535 1796000000.1")
    return "\n".join(lines) + "\n"


def observed_effect(*, banned: bool, failed: int, denial: dict | None) -> dict:
    result = {
        "schema": gate.SCHEMA,
        "proved": banned,
        "reason": None if banned else "source-not-banned",
        "response_id": gate.RESPONSE_ID,
        "step": "t02",
        "source_host": "attacker",
        "target_host": "web",
        "source_ip": ATTACKER,
        "jail": "sshd",
        "ticket": {
            "before_banned": False,
            "after_banned": banned,
            "currently_banned": 1 if banned else 0,
            "total_banned": 1 if banned else 0,
        },
        "nftables": (
            {
                "family": "inet",
                "table": "f2b-table",
                "chain": "f2b-chain",
                "set": "addr-set-sshd",
                "source_ip": ATTACKER,
                "protocol": "tcp",
                "port": 22,
                "verdict": "reject",
            }
            if banned
            else None
        ),
        "effect": {
            "attacker_tcp22": "denied" if banned else "connected",
            "control_tcp22": "connected",
        },
        "journal": {
            "records": failed,
            "failed_records": failed,
            "transports": ["syslog"] if failed else [],
        },
        "fail2ban": {"ban_records": 1 if banned else 0},
        "control": {"host": "inet", "source_ip": CONTROL},
        "ssh_denial": denial,
    }
    return result


def make_run(tmp_path: Path, *, banned: bool, ordinary_banned: bool = False) -> tuple[dict, Path]:
    run = tmp_path / "run"
    root = gate.RAW_ROOT
    raw: dict[str, object] = {}
    raw["runtime"] = write(run, (root / "runtime.txt").as_posix(), runtime_text())
    raw["action"] = write(run, (root / "action.txt").as_posix(), action_text())

    control_cursor = cursor(jail_status(), nft_ruleset())
    raw["control"] = {
        "cursor": write(run, (root / "control/cursor.txt").as_posix(), control_cursor),
        "tcp": write_json(run, (root / "control/tcp.txt").as_posix(), tcp_receipt(True)),
    }
    control_record = {
        "host": "inet",
        "target_host": "web",
        "network": "edge",
        "source_ip": CONTROL,
        "clean": {"status_banned": False, "nft_banned": False},
        "tcp22": {"connected": True, "returncode": 0, "banner_prefix": "SSH-2.0-"},
    }

    denial = (
        {
            "phase": "step",
            "target_host": "web",
            "target_port": 22,
            "exit_code": 255,
            "reason": "connection-refused",
        }
        if banned
        else None
    )
    effect = observed_effect(banned=banned, failed=1, denial=denial)
    folder = root / "steps/t02/step"
    files = {
        "cursor": write(run, (folder / "cursor.txt").as_posix(), cursor(jail_status(), nft_ruleset())),
        "finish": write(
            run,
            (folder / "finish.txt").as_posix(),
            finish(
                jail_status(ATTACKER) if banned else jail_status(),
                nft_ruleset(ATTACKER) if banned else nft_ruleset(),
                failed=1,
                banned=banned,
            ),
        ),
        "attacker_tcp": write_json(
            run,
            (folder / "attacker-tcp.txt").as_posix(),
            tcp_receipt(not banned),
        ),
        "control_tcp": write_json(
            run,
            (folder / "control-tcp.txt").as_posix(),
            tcp_receipt(True),
        ),
        "effect": write_json(run, (folder / "effect.json").as_posix(), effect),
    }
    raw["steps"] = {
        "t02": {"proved": banned, "reason": None if banned else "source-not-banned", "files": files}
    }
    raw["prerequisites"] = {}

    t02 = {
        "id": "t02",
        "happened": "blocked" if banned else "took effect",
        "prereq_passed": True,
        "exit_code": 255 if banned else 0,
        "check": {"result": "fail" if banned else "pass"},
    }
    write(
        run,
        "raw/steps/t02/stderr",
        "ssh: connect to host web port 22: Connection refused\n" if banned else "",
    )
    if banned:
        t02["block"] = {
            "response": gate.RESPONSE_ID,
            "result": "pass",
            "basis": "retained stock-jail evidence",
            "evidence": [effect],
        }

    counters = []
    activity = {}
    jobs = []
    auth = []
    launches = 2 if ordinary_banned else 1
    for name, source, target, account, method, absolute, format_name in gate.ORDINARY:
        if name == "monitor":
            state_text = "1 99999999\n"
            successes = 1
            success_path = "raw/hosts/build/run/bluefire/job-monitor/output"
            write(run, success_path, monitor_output())
        else:
            state_text = f"{launches}\n"
            successes = 1
            success_path = "raw/hosts/web/var/log/auth.log"
            auth.append(
                f"2026-11-30T04:00:00+00:00 web sshd[100]: Accepted {method} for {account} "
                f"from {CLIENT} port 2200 ssh2: key"
            )
        launched_path = f"raw/hosts/{source}{absolute}"
        write(run, launched_path, state_text)
        counters.append(
            {
                "name": name,
                "source_host": source,
                "target_host": target,
                "account": account,
                "path": launched_path,
                "format": format_name,
                "text": state_text,
            }
        )
        activity[name] = {"launched": launched_path, "successes": success_path}
        runs = 1 if name == "monitor" else launches
        jobs.append(
            {
                "name": name,
                "source_host": source,
                "target_host": target,
                "account": account,
                "runs": runs,
                "successes": successes,
                "refused": runs - successes,
            }
        )
    write(run, "raw/hosts/web/var/log/auth.log", "\n".join(auth) + "\n")

    ordinary_status = jail_status(CLIENT) if ordinary_banned else jail_status()
    ordinary_nft = nft_ruleset(CLIENT) if ordinary_banned else nft_ruleset()
    ordinary_root = root / "ordinary"
    raw_ordinary = {
        "cursor": write(
            run,
            (ordinary_root / "cursor.txt").as_posix(),
            cursor(ordinary_status, ordinary_nft),
        ),
        "status": write(run, (ordinary_root / "status.txt").as_posix(), ordinary_status + "\n"),
        "nft": write(run, (ordinary_root / "nft.json").as_posix(), ordinary_nft + "\n"),
        "tcp": write_json(
            run,
            (ordinary_root / "tcp.txt").as_posix(),
            tcp_receipt(not ordinary_banned),
        ),
        "counters": write_json(run, (ordinary_root / "counters.txt").as_posix(), counters),
        "activity": activity,
    }
    raw["ordinary"] = raw_ordinary
    ordinary_record = {
        "source_host": "client",
        "source_ip": CLIENT,
        "banned": ordinary_banned,
        "tcp22": {
            "connected": not ordinary_banned,
            "returncode": 1 if ordinary_banned else 0,
            "banner_prefix": None if ordinary_banned else "SSH-2.0-",
        },
        "jobs": jobs,
        "measured": True,
    }

    runtime_observed = gate.runtime(runtime_text())
    action_observed = gate.action(action_text(), "nftables")
    fail2ban = {
        "id": gate.RESPONSE_ID,
        "mode": "sshd",
        "host": "web",
        "capability": "NET_ADMIN",
        "package": {
            "name": "fail2ban",
            "expected_version": gate.PACKAGE_VERSION,
            "observed_version": gate.PACKAGE_VERSION,
        },
        "nftables_package": {
            "name": "nftables",
            "observed_version": runtime_observed["nftables_package_version"],
        },
        "jail": {
            "name": "sshd",
            "enabled": True,
            "backend": "systemd",
            "banaction": "nftables",
            "port": 22,
            "maxretry": 5,
            "findtime_seconds": 600,
            "bantime_seconds": 600,
            "journalmatch": runtime_observed["journalmatch"],
        },
        "action": action_observed,
        "control": control_record,
        "stock_configuration": True,
        "verified": True,
        "effects": [effect] if banned else [],
        "ordinary": ordinary_record,
        "raw": raw,
        "error": None,
    }
    manifest = {
        "result": "sealed",
        "activity": {
            "go": {"client": 0.0, "build": 0.0},
            "stop": {"client": 2_000_000_000.0, "build": 2_000_000_000.0},
        },
        "containers": {
            "attacker": {"addresses": {"edge": ATTACKER}},
            "inet": {"addresses": {"edge": CONTROL}},
            "client": {"addresses": {"edge": CLIENT}},
        },
        "path": {
            "route": "shop",
            "steps": [{"id": "t01", "happened": "took effect"}, t02],
        },
        "fail2ban": fail2ban,
    }
    return manifest, run


def rename_canonical_attempt(manifest: dict, run: Path, *, identifier: str, phase: str) -> dict:
    raw = manifest["fail2ban"]["raw"]
    entry = raw["steps"].pop("t02")
    old = run / gate.RAW_ROOT / "steps/t02/step"
    new = run / gate.RAW_ROOT / "steps" / identifier / phase
    new.parent.mkdir(parents=True, exist_ok=True)
    old.rename(new)
    names = {
        "cursor": "cursor.txt",
        "finish": "finish.txt",
        "attacker_tcp": "attacker-tcp.txt",
        "control_tcp": "control-tcp.txt",
        "effect": "effect.json",
    }
    entry["files"] = {
        key: (gate.RAW_ROOT / "steps" / identifier / phase / name).as_posix() for key, name in names.items()
    }
    raw["steps"][identifier] = entry
    return entry


def make_passed_prerequisite_run(tmp_path: Path) -> tuple[dict, Path]:
    manifest, run = make_run(tmp_path, banned=False)
    entry = rename_canonical_attempt(manifest, run, identifier="s09", phase="step")
    effect_path = run / entry["files"]["effect"]
    effect = json.loads(effect_path.read_text(encoding="utf-8"))
    effect["step"] = "s09"
    write_json(run, entry["files"]["effect"], effect)
    manifest["path"]["route"] = "ssh"
    manifest["path"]["steps"] = [
        {
            "id": "s09",
            "happened": "took effect",
            "prereq_passed": True,
            "exit_code": 0,
            "check": {"result": "pass"},
        }
    ]
    names = {
        "cursor": "cursor.txt",
        "finish": "finish.txt",
        "attacker_tcp": "attacker-tcp.txt",
        "control_tcp": "control-tcp.txt",
        "effect": "effect.json",
    }
    prior_files = {}
    for key, name in names.items():
        source = run / entry["files"][key]
        reference = (gate.RAW_ROOT / "steps/s09/prerequisite" / name).as_posix()
        prior_files[key] = write(run, reference, source.read_text(encoding="utf-8"))
    manifest["fail2ban"]["raw"]["prerequisites"]["s09"] = {
        "proved": False,
        "reason": "source-not-banned",
        "files": prior_files,
    }
    return manifest, run


def make_retained_ban_then_proved_stop_run(tmp_path: Path) -> tuple[dict, Path]:
    manifest, run = make_run(tmp_path, banned=True)
    raw = manifest["fail2ban"]["raw"]

    s02_entry = rename_canonical_attempt(manifest, run, identifier="s02", phase="step")
    denial = {
        "phase": "step",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }
    s02_effect = observed_effect(banned=True, failed=0, denial=denial)
    s02_effect["step"] = "s02"
    s02_effect["ticket"]["before_banned"] = True
    s02_effect["fail2ban"]["ban_records"] = 0
    write(
        run,
        s02_entry["files"]["cursor"],
        cursor(jail_status(ATTACKER), nft_ruleset(ATTACKER)),
    )
    write(
        run,
        s02_entry["files"]["finish"],
        finish(jail_status(ATTACKER), nft_ruleset(ATTACKER), failed=0, banned=False),
    )
    write_json(run, s02_entry["files"]["effect"], s02_effect)

    s01_effect = observed_effect(banned=True, failed=1, denial=None)
    s01_effect.update(
        proved=False,
        reason="published-step-denial-absent",
        step="s01",
    )
    s01_folder = gate.RAW_ROOT / "steps/s01/step"
    s01_files = {
        "cursor": write(
            run,
            (s01_folder / "cursor.txt").as_posix(),
            cursor(jail_status(), nft_ruleset()),
        ),
        "finish": write(
            run,
            (s01_folder / "finish.txt").as_posix(),
            finish(jail_status(ATTACKER), nft_ruleset(ATTACKER), failed=1, banned=True),
        ),
        "attacker_tcp": write_json(
            run,
            (s01_folder / "attacker-tcp.txt").as_posix(),
            tcp_receipt(False),
        ),
        "control_tcp": write_json(
            run,
            (s01_folder / "control-tcp.txt").as_posix(),
            tcp_receipt(True),
        ),
        "effect": write_json(run, (s01_folder / "effect.json").as_posix(), s01_effect),
    }
    raw["steps"]["s01"] = {
        "proved": False,
        "reason": "published-step-denial-absent",
        "files": s01_files,
    }

    s01 = {
        "id": "s01",
        "happened": "attempted without effect",
        "prereq_passed": True,
        "exit_code": 1,
        "check": {"result": "fail"},
        "block": {
            "response": gate.RESPONSE_ID,
            "result": "fail",
            "basis": "the retained SSH attempt did not report the exact web port 22 connection refusal",
            "evidence": [],
        },
    }
    write(run, "raw/steps/s01/stderr", "credential attempts exhausted\n")

    s02 = manifest["path"]["steps"][1]
    s02["id"] = "s02"
    s02["block"]["evidence"] = [s02_effect]
    write(run, "raw/steps/s02/stderr", "ssh: connect to host web port 22: Connection refused\n")

    manifest["path"]["route"] = "ssh"
    manifest["path"]["steps"] = [s01, s02]
    manifest["fail2ban"]["effects"] = [s02_effect]
    return manifest, run


def test_no_ban_is_a_measured_result(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=False)

    result = gate.validate("shop-fail2ban", manifest, run)

    assert result["proved_stops"] == 0
    assert result["ordinary_banned"] is False
    assert result["ordinary_refused"] == 0


@pytest.mark.parametrize(
    ("returncode", "stdout"),
    [(2, ""), (3, "not an SSH banner\n")],
)
def test_tcp_socket_connection_survives_banner_probe_outcomes(returncode: int, stdout: str) -> None:
    observed = gate.tcp({"returncode": returncode, "stdout": stdout, "stderr": ""})

    assert observed["outcome"] == "connected"
    assert observed["returncode"] == returncode


@pytest.mark.parametrize(
    ("before_banned", "fresh_ban"),
    [(False, True), (True, False)],
)
def test_expired_ban_remains_a_truthful_no_stop(
    tmp_path: Path,
    before_banned: bool,
    fresh_ban: bool,
) -> None:
    manifest, run = make_run(tmp_path, banned=False)
    entry = manifest["fail2ban"]["raw"]["steps"]["t02"]
    before_status = jail_status(ATTACKER, total=1) if before_banned else jail_status()
    before_nft = nft_ruleset(ATTACKER) if before_banned else nft_ruleset()
    failed = 1 if fresh_ban else 0
    effect = observed_effect(banned=False, failed=failed, denial=None)
    effect["ticket"]["before_banned"] = before_banned
    effect["ticket"]["total_banned"] = 1
    effect["fail2ban"]["ban_records"] = int(fresh_ban)
    write(run, entry["files"]["cursor"], cursor(before_status, before_nft))
    write(
        run,
        entry["files"]["finish"],
        finish(jail_status(total=1), nft_ruleset(), failed=failed, banned=fresh_ban),
    )
    write_json(run, entry["files"]["effect"], effect)

    result = gate.validate("shop-fail2ban", manifest, run)

    assert result["proved_stops"] == 0
    assert manifest["fail2ban"]["effects"] == []


def test_stock_action_getter_shell_escaped_braces_are_accepted() -> None:
    observed = gate.action(action_text(), "nftables")

    assert observed["actionban"] == r"nft add element inet f2b-table <addr_set> \{ <ip> \}"
    assert observed["actionunban"] == r"nft delete element inet f2b-table <addr_set> \{ <ip> \}"


@pytest.mark.parametrize("replacement", [r"\{ <ip> }", r"{ <ip> \}"])
def test_stock_action_rejects_mixed_brace_escaping(replacement: str) -> None:
    malformed = action_text().replace(r"\{ <ip> \}", replacement, 1)

    with pytest.raises(ValueError, match="does not add and remove one stock source set"):
        gate.action(malformed, "nftables")


def test_live_ban_waits_for_later_transported_denial_before_counting_a_stop(
    tmp_path: Path,
) -> None:
    manifest, run = make_retained_ban_then_proved_stop_run(tmp_path)

    result = gate.validate("ssh-fail2ban", manifest, run)

    assert result["proved_stops"] == 1
    assert result["stop_steps"] == ["s02"]
    assert manifest["fail2ban"]["raw"]["steps"]["s01"]["proved"] is False
    assert manifest["path"]["steps"][0]["block"]["result"] == "fail"


def test_unproved_live_ban_cannot_be_reported_as_a_block(tmp_path: Path) -> None:
    manifest, run = make_retained_ban_then_proved_stop_run(tmp_path)
    manifest["path"]["steps"][0]["happened"] = "blocked"

    with pytest.raises(ValueError, match="unproved fail2ban effect was reported as blocked"):
        gate.validate("ssh-fail2ban", manifest, run)


def test_ban_expiring_after_state_snapshot_remains_unproved(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=True)
    entry = manifest["fail2ban"]["raw"]["steps"]["t02"]
    effect = observed_effect(banned=True, failed=1, denial=None)
    effect.update(proved=False, reason="attacker-tcp22-not-denied")
    effect["effect"]["attacker_tcp22"] = "connected"
    write_json(run, entry["files"]["attacker_tcp"], tcp_receipt(True))
    write_json(run, entry["files"]["effect"], effect)
    entry.update(proved=False, reason="attacker-tcp22-not-denied")

    step = manifest["path"]["steps"][1]
    step["happened"] = "attempted without effect"
    step["block"] = {
        "response": gate.RESPONSE_ID,
        "result": "fail",
        "basis": "no fresh stock fail2ban sshd ban matched this attacker-origin SSH attempt",
        "evidence": [],
    }
    manifest["fail2ban"]["effects"] = []

    result = gate.validate("shop-fail2ban", manifest, run)

    assert result["proved_stops"] == 0
    assert entry["reason"] == "attacker-tcp22-not-denied"
    assert step["block"]["result"] == "fail"


def test_nft_membership_expiring_after_status_snapshot_remains_unproved(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=True)
    entry = manifest["fail2ban"]["raw"]["steps"]["t02"]
    effect = observed_effect(banned=True, failed=1, denial=None)
    effect.update(proved=False, reason="nft-source-membership-absent", nftables=None)
    effect["effect"]["attacker_tcp22"] = "connected"
    write(
        run,
        entry["files"]["finish"],
        finish(jail_status(ATTACKER), nft_ruleset(), failed=1, banned=True),
    )
    write_json(run, entry["files"]["attacker_tcp"], tcp_receipt(True))
    write_json(run, entry["files"]["effect"], effect)
    entry.update(proved=False, reason="nft-source-membership-absent")

    step = manifest["path"]["steps"][1]
    step["happened"] = "attempted without effect"
    step["block"] = {
        "response": gate.RESPONSE_ID,
        "result": "fail",
        "basis": "no fresh stock fail2ban sshd ban matched this attacker-origin SSH attempt",
        "evidence": [],
    }
    manifest["fail2ban"]["effects"] = []

    result = gate.validate("shop-fail2ban", manifest, run)

    assert result["proved_stops"] == 0
    assert entry["reason"] == "nft-source-membership-absent"
    assert step["block"]["result"] == "fail"


def test_one_fresh_failure_can_prove_the_first_real_ban_and_cost(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=True, ordinary_banned=True)

    result = gate.validate("shop-fail2ban", manifest, run)

    assert result["stop_steps"] == ["t02"]
    assert manifest["fail2ban"]["effects"][0]["journal"]["failed_records"] == 1
    assert result["ordinary_banned"] is True
    assert result["ordinary_refused"] == 5


def test_passed_prerequisite_and_published_attempt_are_both_verified(tmp_path: Path) -> None:
    manifest, run = make_passed_prerequisite_run(tmp_path)

    result = gate.validate("ssh-fail2ban", manifest, run)

    assert result["proved_stops"] == 0


def test_step_phase_proof_does_not_rewrite_a_passing_prerequisite(tmp_path: Path) -> None:
    manifest, run = make_passed_prerequisite_run(tmp_path)
    entry = manifest["fail2ban"]["raw"]["steps"]["s09"]
    denial = {
        "phase": "step",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }
    effect = observed_effect(banned=True, failed=1, denial=denial)
    effect["step"] = "s09"
    write(
        run,
        entry["files"]["finish"],
        finish(jail_status(ATTACKER), nft_ruleset(ATTACKER), failed=1, banned=True),
    )
    write_json(run, entry["files"]["attacker_tcp"], tcp_receipt(False))
    write_json(run, entry["files"]["effect"], effect)
    entry.update(proved=True, reason=None)

    step = manifest["path"]["steps"][0]
    step.update(happened="blocked", exit_code=255, check={"result": "fail"})
    step["block"] = {
        "response": gate.RESPONSE_ID,
        "result": "pass",
        "basis": "retained stock-jail evidence",
        "evidence": [effect],
    }
    write(run, "raw/steps/s09/stderr", "ssh: connect to host web port 22: Connection refused\n")
    manifest["fail2ban"]["effects"] = [effect]

    result = gate.validate("ssh-fail2ban", manifest, run)

    assert result["stop_steps"] == ["s09"]
    assert manifest["fail2ban"]["raw"]["prerequisites"]["s09"]["proved"] is False


def test_passing_prerequisite_cannot_replace_missing_published_attempt(tmp_path: Path) -> None:
    manifest, run = make_passed_prerequisite_run(tmp_path)
    raw = manifest["fail2ban"]["raw"]
    raw["steps"]["s09"] = raw["prerequisites"]["s09"]

    with pytest.raises(ValueError, match="raw reference differs"):
        gate.validate("ssh-fail2ban", manifest, run)


def test_passing_prerequisite_receipt_is_required(tmp_path: Path) -> None:
    manifest, run = make_passed_prerequisite_run(tmp_path)
    del manifest["fail2ban"]["raw"]["prerequisites"]["s09"]

    with pytest.raises(ValueError, match="prerequisite attempt inventory"):
        gate.validate("ssh-fail2ban", manifest, run)


def test_denied_prerequisite_is_the_canonical_blocked_attempt(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=True)
    entry = rename_canonical_attempt(
        manifest,
        run,
        identifier="s09",
        phase="prerequisite",
    )
    effect = manifest["fail2ban"]["effects"][0]
    effect["step"] = "s09"
    effect["ssh_denial"]["phase"] = "prerequisite"
    write_json(run, entry["files"]["effect"], effect)
    step = manifest["path"]["steps"][1]
    step["id"] = "s09"
    step["prereq_passed"] = False
    step["block"]["evidence"] = [effect]
    manifest["path"]["route"] = "ssh"
    manifest["path"]["steps"] = [step]
    write(
        run,
        "raw/steps/s09/stderr",
        "ssh: connect to host web port 22: Connection refused\n",
    )

    result = gate.validate("ssh-fail2ban", manifest, run)

    assert result["stop_steps"] == ["s09"]


def test_inconclusive_effect_is_never_reported_as_no_ban(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=False)
    files = manifest["fail2ban"]["raw"]["steps"]["t02"]["files"]
    effect = json.loads((run / files["effect"]).read_text(encoding="utf-8"))
    effect["reason"] = "evidence-error"
    effect["error"] = "probe failed"
    write_json(run, files["effect"], effect)

    with pytest.raises(ValueError, match="inconclusive"):
        gate.validate("shop-fail2ban", manifest, run)


def test_positive_manifest_cannot_forge_absent_kernel_evidence(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=False)
    files = manifest["fail2ban"]["raw"]["steps"]["t02"]["files"]
    effect = json.loads((run / files["effect"]).read_text(encoding="utf-8"))
    effect["proved"] = True
    effect["reason"] = None
    write_json(run, files["effect"], effect)
    manifest["fail2ban"]["raw"]["steps"]["t02"].update(proved=True, reason=None)

    with pytest.raises(ValueError, match="differs from independently parsed raw evidence"):
        gate.validate("shop-fail2ban", manifest, run)


def test_local_or_auth_failure_cannot_stand_in_for_source_ban(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=True)
    write(run, "raw/steps/t02/stderr", "Permission denied (publickey,password).\n")

    with pytest.raises(ValueError, match="actual web TCP/22 connection refusal"):
        gate.validate("shop-fail2ban", manifest, run)


def test_forged_ordinary_counter_is_rejected(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=False)
    counters_path = manifest["fail2ban"]["raw"]["ordinary"]["counters"]
    counters = json.loads((run / counters_path).read_text(encoding="utf-8"))
    counters[0]["text"] = "99\n"
    write_json(run, counters_path, counters)

    with pytest.raises(ValueError, match="differs from copied raw state"):
        gate.validate("shop-fail2ban", manifest, run)


def test_dead_control_listener_cannot_prove_enforcement(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=True)
    files = manifest["fail2ban"]["raw"]["steps"]["t02"]["files"]
    write_json(run, files["control_tcp"], tcp_receipt(False))

    with pytest.raises(ValueError, match="clean control source"):
        gate.validate("shop-fail2ban", manifest, run)


def test_set_reference_outside_the_source_match_cannot_prove_enforcement(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=True)
    files = manifest["fail2ban"]["raw"]["steps"]["t02"]["files"]
    finish_path = run / files["finish"]
    text = finish_path.read_text(encoding="utf-8")
    text = text.replace('"right":"@addr-set-sshd"', '"right":"@another-set"')
    text = text.replace(
        '"right":{"set":[22]}',
        '"right":{"set":[22,"@addr-set-sshd"]}',
    )
    finish_path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="has no independently observed live ban"):
        gate.validate("shop-fail2ban", manifest, run)


@pytest.mark.parametrize(
    ("needle", "replacement"),
    [
        (
            '"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}}',
            '"op":"!=","left":{"payload":{"protocol":"ip","field":"saddr"}}',
        ),
        (
            '"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[22]}',
            '"op":"!=","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[22]}',
        ),
        (
            '"right":{"set":[22]}',
            '"right":{"set":[2222]}',
        ),
    ],
)
def test_negative_nft_matches_cannot_prove_enforcement(tmp_path: Path, needle: str, replacement: str) -> None:
    manifest, run = make_run(tmp_path, banned=True)
    finish = run / manifest["fail2ban"]["raw"]["steps"]["t02"]["files"]["finish"]
    text = finish.read_text(encoding="utf-8")
    assert needle in text
    finish.write_text(text.replace(needle, replacement), encoding="utf-8")

    with pytest.raises(ValueError, match="has no independently observed live ban"):
        gate.validate("shop-fail2ban", manifest, run)


def test_extra_jail_configuration_cannot_be_certified_stock(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=False)
    path = run / manifest["fail2ban"]["raw"]["runtime"]
    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace(
            "/etc/fail2ban/jail.d/defaults-debian.conf",
            "/etc/fail2ban/jail.d/defaults-debian.conf\n/etc/fail2ban/jail.d/99-custom.conf",
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="extended"):
        gate.validate("shop-fail2ban", manifest, run)


def test_inert_action_keywords_cannot_be_certified_stock(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=False)
    path = run / manifest["fail2ban"]["raw"]["action"]
    text = path.read_text(encoding="utf-8")
    start = action_text().split(f"{gate.MARKER}actionstart\n", 1)[1].split(f"\n{gate.MARKER}end", 1)[0]
    path.write_text(text.replace(start, "echo nft f2b tcp dport saddr reject"), encoding="utf-8")

    with pytest.raises(ValueError, match="does not build"):
        gate.validate("shop-fail2ban", manifest, run)


def test_local_tcp_probe_error_cannot_prove_a_ban(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=True)
    files = manifest["fail2ban"]["raw"]["steps"]["t02"]["files"]
    write_json(
        run,
        files["attacker_tcp"],
        {"returncode": 1, "stdout": "", "stderr": "bash: nc: command not found\n"},
    )

    with pytest.raises(ValueError, match="proved source still reached TCP/22"):
        gate.validate("shop-fail2ban", manifest, run)


def test_zero_launch_is_not_a_measured_ordinary_day(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=False)
    counters_path = manifest["fail2ban"]["raw"]["ordinary"]["counters"]
    counters = json.loads((run / counters_path).read_text(encoding="utf-8"))
    write(run, counters[0]["path"], "0\n")
    counters[0]["text"] = "0\n"
    write_json(run, counters_path, counters)

    with pytest.raises(ValueError, match="ordinary job never launched"):
        gate.validate("shop-fail2ban", manifest, run)


@pytest.mark.parametrize("host", ["client", "build"])
def test_each_job_uses_its_source_host_activity_window(tmp_path: Path, host: str) -> None:
    manifest, run = make_run(tmp_path, banned=False)
    manifest["activity"]["go"][host] = 2_000_000_001.0
    manifest["activity"]["stop"][host] = 2_000_000_002.0

    with pytest.raises(ValueError, match=r"ordinary (?:manifest cost differs|window)"):
        gate.validate("shop-fail2ban", manifest, run)


def test_published_ssh_denial_rejects_extra_stderr(tmp_path: Path) -> None:
    manifest, run = make_run(tmp_path, banned=True)
    write(
        run,
        "raw/steps/t02/stderr",
        "ssh: connect to host web port 22: Connection refused\nextra\n",
    )

    with pytest.raises(ValueError, match="actual web TCP/22 connection refusal"):
        gate.validate("shop-fail2ban", manifest, run)
