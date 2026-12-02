import copy
from pathlib import Path

import pytest
import yaml

from bluefire_lab.range import atomics, sqlmap_step
from bluefire_lab.range import spec as range_spec

SEAL_CHECK = Path(__file__).parents[1] / "range" / "seal-check.yaml"
IMAGE = "nginx:1.28.0-bookworm@sha256:" + "5" * 64
BASE_IMAGE = "ubuntu:noble@sha256:" + "6" * 64
TOOL_SNAPSHOT = "20261120T000000Z"
RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"


def a_spec(**changes) -> dict:
    document = {
        "range": "two-nets",
        "version": 1,
        "prefix": "bluefire-lab-tn",
        "docker": {"min_engine": 28},
        "networks": {"west": {}, "east": {}},
        "hosts": {
            "left": {
                "kind": "host",
                "role": "on west",
                "networks": ["west"],
                "listens": [80],
                "image": IMAGE,
            },
            "middle": {
                "kind": "host",
                "role": "on both",
                "networks": ["west", "east"],
                "listens": [80],
                "image": IMAGE,
            },
            "right": {
                "kind": "host",
                "role": "on east",
                "networks": ["east"],
                "listens": [22],
                "image": IMAGE,
            },
        },
    }
    document.update(changes)
    return document


def with_host(name: str, **settings) -> dict:
    document = a_spec()
    document["hosts"][name] = {**document["hosts"].get(name, {}), **settings}
    return document


def test_the_seal_check_spec_loads_with_pairs_that_must_connect_and_a_pair_that_must_not() -> None:
    spec = range_spec.load(SEAL_CHECK)

    assert spec.prefix == "bluefire-lab-sc"
    assert spec.container_name("left") == "bluefire-lab-sc-left"
    assert spec.hostname("left") == "left.seal-check.test"
    assert spec.network_name("west") == "bluefire-lab-sc-west"
    assert all(host.digest == spec.hosts["left"].digest for host in spec.hosts.values())
    musts = {(probe.source, probe.target, probe.must) for probe in range_spec.matrix(spec)}
    assert ("left", "middle", "connect") in musts
    assert ("left", "right", "fail") in musts
    assert ("right", "left", "fail") in musts


def test_the_matrix_tries_every_listening_port_on_every_shared_network_and_one_port_on_every_other_address() -> (
    None
):
    probes = range_spec.matrix(range_spec.parse(a_spec()))

    assert [(p.source, p.target, p.network, p.port, p.must) for p in probes] == [
        ("left", "middle", "west", 80, "connect"),
        ("left", "right", "east", 22, "fail"),
        ("middle", "left", "west", 80, "connect"),
        ("middle", "right", "east", 22, "connect"),
        ("right", "left", "west", 80, "fail"),
        ("right", "middle", "east", 80, "connect"),
    ]


def test_a_target_that_listens_on_nothing_is_probed_on_port_22_where_it_must_fail() -> None:
    document = a_spec()
    document["hosts"]["far"] = {"kind": "host", "role": "far", "networks": ["east"], "image": IMAGE}

    probes = range_spec.matrix(range_spec.parse(document))

    assert ("left", "far", "east", 22, "fail") in [
        (p.source, p.target, p.network, p.port, p.must) for p in probes
    ]
    assert not [p for p in probes if p.target == "far" and p.must == "connect"]


def test_a_spec_with_the_sections_that_later_parts_read_is_not_refused() -> None:
    document = a_spec(
        sentence="a sentence",
        executor={"reference": "redcanaryco/invoke-atomicredteam", "commit": "8af478bb" * 5},
        path={"steps": [], "goal": {"plain": "a goal"}},
    )

    spec = range_spec.parse(document)

    assert sorted(spec.hosts) == ["left", "middle", "right"]
    assert spec.steps == ()


def route_step(identifier: str, technique: str, host: str) -> dict:
    return {"id": identifier, "technique": technique, "host": host}


def tool_document(**changes) -> dict:
    document = a_spec()
    document["base"] = {"image": BASE_IMAGE, "apt_snapshot": TOOL_SNAPSHOT}
    document["hosts"].update(
        {
            "attacker": {
                "kind": "attacker",
                "role": "runs published tools",
                "networks": ["west"],
                "packages": ["sqlmap"],
            },
            "web": {
                "kind": "host",
                "role": "the planted shop",
                "networks": ["west"],
                "listens": [80],
                "image": IMAGE,
            },
        }
    )
    document["tools"] = [
        {
            "package": "sqlmap",
            "host": "attacker",
            "version": "1.8.4-1",
            "snapshot": TOOL_SNAPSHOT,
        }
    ]
    document.update(changes)
    return document


def sqlmap_route_step(identifier: str = "t01", **changes) -> dict:
    step = {
        "id": identifier,
        "tool": "sqlmap",
        "name": "Shop search with sqlmap",
        "host": "attacker",
        "to": "web",
        "account": "root",
        "workdir": "/tmp",
        "args": {"url": sqlmap_step.TARGET_URL, "table": sqlmap_step.TABLE},
        "timeout": 1200,
        "cleanup": "none",
        "plain": "The published sqlmap tool reads the planted staff table.",
        "check": {"host": "attacker", "run": sqlmap_step.EFFECT_CHECK_RUN},
        "expect": [],
    }
    step.update(changes)
    return step


def named_routes(*routes: tuple[str, list[dict]], default: str = "password-door") -> dict:
    return {
        "default_route": default,
        "routes": [{"name": name, "steps": steps} for name, steps in routes],
    }


def range_one_document() -> dict:
    return range_spec.read(RANGE_ONE.read_text(encoding="utf-8"))


def range_one_step(document: dict, step_id: str) -> dict:
    return next(
        step for route in document["path"]["routes"] for step in route["steps"] if step["id"] == step_id
    )


def test_range_one_declares_each_real_ssh_block_candidate_and_alternate_route_edge() -> None:
    spec = range_spec.load(RANGE_ONE)

    ssh_ids = ("s01", "s02", "s03", "s04", "s05a", "s05b", "s06", "s07", "s08", "s09", "s10")
    assert spec.path_edges == tuple(
        range_spec.PathEdge(step_id, "blocked", "t01", "ssh", "shop") for step_id in ssh_ids
    )
    by_id = {step.id: step for route in spec.routes for step in route.steps}
    assert by_id["s01"].blocked_by == "fail2ban-sshd"
    assert by_id["s02"].blocked_by == ("ssh-account", "fail2ban-sshd")
    assert all(by_id[step_id].blocked_by == "fail2ban-sshd" for step_id in ssh_ids[2:])
    assert by_id["t01"].blocked_by == "web-firewall"
    assert by_id["t03"].blocked_by == ("ssh-account", "fail2ban-sshd")
    assert all(
        by_id[f"t{suffix}"].blocked_by == "fail2ban-sshd"
        for suffix in ("02", "04", "05a", "05b", "06", "07", "08", "09", "10")
    )


def test_blocked_by_rejects_an_unknown_response_and_the_wrong_door() -> None:
    unknown = range_one_document()
    range_one_step(unknown, "s02")["blocked_by"] = "some-mode-flag"
    with pytest.raises(range_spec.SpecError, match="must use only ssh-account, fail2ban-sshd, web-firewall"):
        range_spec.parse(unknown)

    wrong_ssh_step = range_one_document()
    range_one_step(wrong_ssh_step, "s03")["blocked_by"] = "ssh-account"
    with pytest.raises(range_spec.SpecError, match="only s02's declared webadmin password-list hop"):
        range_spec.parse(wrong_ssh_step)

    wrong_t03_credential = range_one_document()
    range_one_step(wrong_t03_credential, "t03")["transport"]["credential"]["from_step"] = "t02"
    with pytest.raises(range_spec.SpecError, match="t03's declared release-manager password hop"):
        range_spec.parse(wrong_t03_credential)

    wrong_web_response = range_one_document()
    range_one_step(wrong_web_response, "t01")["blocked_by"] = "ssh-account"
    with pytest.raises(range_spec.SpecError, match="only the closed t01 sqlmap request"):
        range_spec.parse(wrong_web_response)


@pytest.mark.parametrize("blocked_by", [[], ["fail2ban-sshd"], ["fail2ban-sshd", "fail2ban-sshd"]])
def test_multiple_block_candidates_must_be_a_unique_list_of_at_least_two(blocked_by: list[str]) -> None:
    document = range_one_document()
    range_one_step(document, "s02")["blocked_by"] = blocked_by

    with pytest.raises(range_spec.SpecError, match="blocked_by"):
        range_spec.parse(document)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda document: document["path"]["edges"][0].update(outcome="failed"), "outcome must be blocked"),
        (lambda document: document["path"]["edges"][0].update(to_step="missing"), "unknown step"),
        (lambda document: document["path"]["edges"][0].update(to_step="t02"), "first step"),
        (lambda document: document["path"]["edges"][0].update(to_step="s01"), "another route"),
        (
            lambda document: document["path"]["edges"].append(copy.deepcopy(document["path"]["edges"][0])),
            "duplicate outcome route",
        ),
        (
            lambda document: document["path"]["edges"].append(
                {"from_step": "t01", "outcome": "blocked", "to_step": "s01"}
            ),
            "must not form a cycle",
        ),
    ],
)
def test_blocked_edges_fail_closed(change, message: str) -> None:
    document = range_one_document()
    change(document)

    with pytest.raises(range_spec.SpecError, match=message):
        range_spec.parse(document)


def test_a_blocked_edge_requires_a_response_bound_source_step() -> None:
    document = range_one_document()
    del range_one_step(document, "s02")["blocked_by"]

    with pytest.raises(range_spec.SpecError, match="source step s02 has no blocked_by"):
        range_spec.parse(document)


def test_edges_are_not_available_on_a_legacy_unnamed_path() -> None:
    document = a_spec(
        path={
            "steps": [route_step("s01", "T1000", "left")],
            "edges": [{"from_step": "s01", "outcome": "blocked", "to_step": "s01"}],
        }
    )

    with pytest.raises(range_spec.SpecError, match="available only on a path with named routes"):
        range_spec.parse(document)


def test_named_routes_are_typed_and_all_their_atomic_steps_are_collected_for_fetching() -> None:
    document = a_spec(
        path=named_routes(
            ("password-door", [route_step("s01", "T1000", "left")]),
            ("web-door", [route_step("s02", "T2000.001", "middle")]),
        )
    )

    spec = range_spec.parse(document)

    assert spec.default_route == "password-door"
    assert [(route.name, route.step_ids, route.atomics) for route in spec.routes] == [
        ("password-door", ("s01",), (("T1000", "left"),)),
        ("web-door", ("s02",), (("T2000.001", "middle"),)),
    ]
    assert spec.steps == (("T1000", "left"), ("T2000.001", "middle"))
    assert atomics.single_files(spec) == [
        "LICENSE.txt",
        "atomics/T1000/T1000.yaml",
        "atomics/T2000.001/T2000.001.yaml",
    ]


def test_named_routes_keep_exact_sqlmap_and_atomic_steps_in_one_typed_order() -> None:
    sqlmap = sqlmap_route_step()
    document = tool_document(
        path=named_routes(
            ("password-door", [route_step("s01", "T1000", "left")]),
            (
                "shop",
                [
                    sqlmap,
                    route_step("t02", "T2000.001", "web"),
                ],
            ),
            default="shop",
        )
    )

    spec = range_spec.parse(document)

    password, shop = spec.routes
    assert password.steps == (range_spec.AtomicRouteStep("s01", "T1000", "left"),)
    assert shop.step_ids == ("t01", "t02")
    assert shop.atomics == (("T2000.001", "web"),)
    assert spec.steps == (("T1000", "left"), ("T2000.001", "web"))
    assert spec.path_hosts == {"left", "web", "attacker"}
    tool = shop.steps[0]
    assert isinstance(tool, range_spec.ToolRouteStep)
    assert tool.id == "t01"
    assert tool.tool == "sqlmap"
    assert tool.name == "Shop search with sqlmap"
    assert tool.host == "attacker"
    assert tool.to == ("web",)
    assert (tool.account, tool.workdir, tool.timeout, tool.cleanup) == ("root", "/tmp", 1200, "none")
    assert tool.args == sqlmap["args"]
    assert tool.check == sqlmap["check"]
    assert tool.expect == ()
    assert tool.plain == "The published sqlmap tool reads the planted staff table."
    assert tool.invocation == sqlmap_step.parse("sqlmap", sqlmap["args"])
    assert shop.steps[1] == range_spec.AtomicRouteStep("t02", "T2000.001", "web")


def test_a_tool_only_named_route_needs_no_atomic_fetch_entry() -> None:
    document = tool_document(
        path=named_routes(
            ("shop", [sqlmap_route_step()]),
            default="shop",
        )
    )

    spec = range_spec.parse(document)

    assert spec.steps == ()
    assert spec.routes[0].step_ids == ("t01",)
    assert spec.routes[0].atomics == ()
    assert isinstance(spec.routes[0].steps[0], range_spec.ToolRouteStep)
    assert spec.path_hosts == {"attacker"}


def test_a_named_tool_step_requires_one_matching_pin_and_its_host_package() -> None:
    def one() -> dict:
        return tool_document(
            path=named_routes(
                ("shop", [sqlmap_route_step()]),
                default="shop",
            )
        )

    missing = one()
    del missing["tools"]
    with pytest.raises(range_spec.SpecError, match="exactly one top-level tools declaration"):
        range_spec.parse(missing)

    wrong_host = one()
    wrong_host["tools"][0]["host"] = "web"
    with pytest.raises(range_spec.SpecError, match="exactly one top-level tools declaration"):
        range_spec.parse(wrong_host)

    repeated = one()
    repeated["tools"].append(dict(repeated["tools"][0]))
    with pytest.raises(range_spec.SpecError, match="exactly one top-level tools declaration"):
        range_spec.parse(repeated)

    missing_package = one()
    missing_package["hosts"]["attacker"]["packages"] = []
    with pytest.raises(range_spec.SpecError, match="package sqlmap in hosts.attacker.packages"):
        range_spec.parse(missing_package)

    wrong_kind = one()
    wrong_kind["hosts"]["attacker"]["kind"] = "host"
    with pytest.raises(range_spec.SpecError, match="must run on an attacker host"):
        range_spec.parse(wrong_kind)


def test_named_routes_refuse_duplicate_names_and_step_ids_across_routes() -> None:
    duplicate_names = a_spec(
        path=named_routes(
            ("password-door", [route_step("s01", "T1000", "left")]),
            ("password-door", [route_step("s02", "T2000", "middle")]),
        )
    )
    with pytest.raises(range_spec.SpecError, match="lists route 'password-door' twice"):
        range_spec.parse(duplicate_names)

    duplicate_steps = a_spec(
        path=named_routes(
            ("password-door", [route_step("same", "T1000", "left")]),
            ("web-door", [route_step("same", "T2000", "middle")]),
        )
    )
    with pytest.raises(range_spec.SpecError, match="another route has the same id"):
        range_spec.parse(duplicate_steps)

    duplicate_kinds = tool_document(
        path=named_routes(
            ("password-door", [route_step("same", "T1000", "left")]),
            ("shop", [sqlmap_route_step("same")]),
        )
    )
    with pytest.raises(
        range_spec.SpecError,
        match="another route has the same id",
    ):
        range_spec.parse(duplicate_kinds)


def test_a_named_route_can_have_a_title_and_one_plain_sentence_for_a_recording() -> None:
    titled = named_routes(("password-door", [route_step("s01", "T1000", "left")]))
    titled["routes"][0].update(title="The password door", plain="Guess a password, then work inward.")

    assert range_spec.parse(a_spec(path=titled)).routes[0].name == "password-door"

    for key, words in (("title", ""), ("plain", "Two\nlines."), ("title", 7)):
        refused = named_routes(("password-door", [route_step("s01", "T1000", "left")]))
        refused["routes"][0][key] = words
        with pytest.raises(
            range_spec.SpecError, match=f"route password-door: {key} must be one line of text"
        ):
            range_spec.parse(a_spec(path=refused))


def test_named_routes_require_a_declared_default_that_exists() -> None:
    missing = named_routes(("password-door", [route_step("s01", "T1000", "left")]))
    del missing["default_route"]
    with pytest.raises(range_spec.SpecError, match="must have default_route and routes"):
        range_spec.parse(a_spec(path=missing))

    unknown = named_routes(("password-door", [route_step("s01", "T1000", "left")]), default="missing")
    with pytest.raises(range_spec.SpecError, match="default_route must name one of the routes"):
        range_spec.parse(a_spec(path=unknown))


@pytest.mark.parametrize(
    ("changes", "match"),
    [
        ({"tool": "curl"}, "supports only sqlmap"),
        (
            {
                "args": {
                    "url": sqlmap_step.TARGET_URL,
                    "table": sqlmap_step.TABLE,
                    "command": "id",
                }
            },
            "args must map exactly url and table",
        ),
        ({"args": {"url": sqlmap_step.TARGET_URL, "table": "users"}}, "sealed shop search"),
        ({"host": "missing"}, "hosts does not declare"),
        ({"to": "missing"}, "hosts does not declare"),
        ({"to": "right"}, "shares no network"),
        ({"to": "left"}, "host in sqlmap's sealed target"),
        ({"to": ["web", "left"]}, "host in sqlmap's sealed target"),
        ({"check": {}}, "check must be a non-empty mapping"),
        (
            {"check": {"host": "attacker", "run": f"test -s {sqlmap_step.PASSWORD_FILE}"}},
            "regular, non-empty mode-0600 credential file",
        ),
        ({"account": "www-data"}, "must run as root"),
        ({"workdir": "/root"}, "workdir must be /tmp"),
        ({"cleanup": "after_check"}, "cleanup must be none"),
        ({"name": " SQLMap "}, "name must be canonical"),
        ({"name": "SQLMap\u202e"}, "name must be canonical"),
        ({"plain": " padded "}, "plain must be canonical"),
        ({"plain": "tool\x00step"}, "plain must be canonical"),
        ({"check_of": "t00"}, "unknown keys: check_of"),
    ],
)
def test_named_route_tool_steps_fail_closed(changes: dict, match: str) -> None:
    step = sqlmap_route_step(**changes)
    document = tool_document(
        path=named_routes(
            ("shop", [step]),
            default="shop",
        )
    )

    with pytest.raises(range_spec.SpecError, match=match):
        range_spec.parse(document)


@pytest.mark.parametrize("technique", [None, "T1000"])
def test_a_step_with_tool_and_technique_keys_is_refused_by_key_presence(
    technique: object,
) -> None:
    step = sqlmap_route_step(technique=technique)
    document = tool_document(
        path=named_routes(
            ("shop", [step]),
            default="shop",
        )
    )

    with pytest.raises(range_spec.SpecError, match="exactly one of technique or tool"):
        range_spec.parse(document)


def test_a_named_tool_step_without_args_uses_the_adapters_closed_refusal() -> None:
    step = sqlmap_route_step()
    del step["args"]
    document = tool_document(
        path=named_routes(
            ("shop", [step]),
            default="shop",
        )
    )

    with pytest.raises(range_spec.SpecError, match="args must map exactly url and table"):
        range_spec.parse(document)


def test_a_named_step_without_tool_or_technique_is_refused() -> None:
    step = sqlmap_route_step()
    del step["tool"]
    document = tool_document(
        path=named_routes(
            ("shop", [step]),
            default="shop",
        )
    )

    with pytest.raises(range_spec.SpecError, match="has no technique"):
        range_spec.parse(document)


def test_the_legacy_path_still_refuses_published_tool_steps() -> None:
    document = tool_document(path={"steps": [sqlmap_route_step()]})

    with pytest.raises(range_spec.SpecError, match="no narrow tool-step adapter is installed"):
        range_spec.parse(document)


def test_tools_accept_only_a_bounded_list_of_exact_string_mappings() -> None:
    pin = {
        "package": "sqlmap",
        "host": "left",
        "version": "1.8.4-1",
        "snapshot": "20261120T000000Z",
    }
    range_spec.parse(a_spec(tools=[pin]))

    with pytest.raises(range_spec.SpecError, match="non-empty list of at most 16"):
        range_spec.parse(a_spec(tools=[]))
    with pytest.raises(range_spec.SpecError, match="non-empty list of at most 16"):
        range_spec.parse(a_spec(tools=[pin] * 17))
    with pytest.raises(range_spec.SpecError, match="unknown keys: extra"):
        range_spec.parse(a_spec(tools=[{**pin, "extra": "no"}]))
    with pytest.raises(range_spec.SpecError, match="map package, host, version and snapshot to strings"):
        range_spec.parse(a_spec(tools=[{**pin, "version": 184}]))


def test_executor_commit_chunks_reassemble_to_the_exact_scalar() -> None:
    commit = "01234567" * 5
    document = a_spec(
        executor={
            "reference": "redcanaryco/invoke-atomicredteam",
            "commit": [commit[place : place + 8] for place in range(0, 40, 8)],
        }
    )

    range_spec.parse(document)

    assert range_spec.executor_commit(document["executor"]) == commit


@pytest.mark.parametrize(
    "commit",
    [
        ["01234567"] * 4,
        ["01234567"] * 4 + ["ABCDEFGH"],
        ["01234567"] * 4 + ["0123456"],
        ["01234567"] * 4 + [12345678],
    ],
)
def test_executor_commit_chunks_are_strict(commit: list[object]) -> None:
    document = a_spec(executor={"reference": "redcanaryco/invoke-atomicredteam", "commit": commit})

    with pytest.raises(range_spec.SpecError, match="executor.commit must be a full commit id"):
        range_spec.parse(document)


SMALL = Path(__file__).parent / "fixtures" / "range" / "small" / "small.yaml"
RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"


def small(change=None) -> dict:
    document = range_spec.read(SMALL.read_text())
    if change:
        change(document)
    return document


def test_the_small_spec_has_a_manager_and_two_agent_hosts_that_share_its_network() -> None:
    spec = range_spec.load(SMALL)

    assert spec.prefix == "bluefire-lab-sm"
    assert spec.manager == "manager"
    assert spec.agents == ["web", "db"]
    assert spec.wazuh.version == "4.14.10"
    # The bare word off is a key, not the boolean YAML 1.1 would read.
    assert spec.wazuh.off == ("command_monitoring", "sca", "rootcheck", "syscollector")
    assert [log.path for log in spec.watch_for("web").logs] == [
        "/var/log/auth.log",
        "/var/log/snoopy.log",
        "/var/log/dpkg.log",
    ]
    assert ("web", "manager", "connect") in {(p.source, p.target, p.must) for p in range_spec.matrix(spec)}


def test_the_plants_of_the_small_spec_are_read_as_written() -> None:
    web = range_spec.load(SMALL).hosts["web"]

    assert web.account("admin").password == "admin"  # pragma: allowlist secret
    assert web.account("admin").sudo == ("/usr/bin/id",)
    assert web.account("admin").listed.file == "atomics/T1110.004/src/credstuffuserpass.txt"
    assert web.account("app").password is None
    key = web.keys[0]
    assert (key.name, key.type, key.private, key.file_name, key.authorized) == (
        "deploy",
        "rsa",
        "admin",
        "id_rsa",
        ("app", "web"),
    )
    assert [(d.path, d.owner, d.group, d.mode) for d in web.dirs] == [("/srv/drop", "app", "app", "0750")]
    assert [(f.path, f.owner, f.group, f.mode) for f in web.files] == [
        ("/etc/app/secret.env", "root", "app", "0640"),
        ("/srv/app/page.txt", "root", "root", "0644"),
    ]
    assert web.sshd == range_spec.Sshd(password_auth=True, permit_root=False, pam_nodelay=True)


def test_only_hosts_built_from_base_get_an_agent_unless_they_say_otherwise() -> None:
    def add(document: dict) -> None:
        document["hosts"]["db2"] = {**document["hosts"]["db"], "role": "no agent", "agent": False}
        document["hosts"]["bare"] = {"kind": "host", "role": "pinned", "networks": ["mgmt"], "image": IMAGE}

    spec = range_spec.parse(small(add))

    assert spec.agents == ["web", "db"]
    assert not spec.hosts["bare"].built


def test_range_one_loads_with_seven_hosts_on_three_networks() -> None:
    spec = range_spec.load(RANGE_ONE)

    assert list(spec.hosts) == ["attacker", "inet", "client", "web", "db", "build", "manager"]
    assert spec.networks == ("edge", "inside", "mgmt")
    assert spec.agents == ["web", "db", "build"]
    assert spec.path_hosts == {"attacker", "web"}
    assert spec.atomics.commit == "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"  # pragma: allowlist secret
    assert spec.hosts["web"].capture == "packets"
    assert "tcpdump" in spec.hosts["web"].packages
    assert spec.hosts["web"].account("siteadmin").password == "SiteAdmin-2026"  # pragma: allowlist secret
    assert spec.hosts["web"].account("shoparchive") is not None
    assert spec.hosts["build"].account("monitor") is not None
    assert "netcat-openbsd" in spec.hosts["build"].packages
    assert spec.wazuh.ssh_response == range_spec.SshResponse("ssh-account", 40112, "webadmin")
    assert spec.ssh_response_host == "web"
    assert range_spec.ACTIVE_RESPONSE_LOG in {log.path for log in spec.watch_for("web").logs}
    for account in ("staff1", "staff2", "staff3"):
        holder, key = spec.key(f"{account}-login")
        assert holder == "client"
        assert key.private == account
        assert key.authorized == (account, "web")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda response, document: response.update(id="source-block"), "id must be ssh-account"),
        (lambda response, document: response.update(rule_id=5763), "rule_id must be the stock"),
        (lambda response, document: response.update(account="root"), "must be a non-root Unix account"),
        (lambda response, document: response.update(account="missing"), "must belong to exactly one host"),
        (
            lambda response, document: document["defense"]["watch"]["logs"].pop(),
            "active-responses.log in the guarded host's watched logs",
        ),
    ],
)
def test_the_ssh_response_declaration_is_bounded_and_retains_its_raw_log(change, message: str) -> None:
    document = range_spec.read(RANGE_ONE.read_text(encoding="utf-8"))
    response = document["defense"]["wazuh"]["ssh_response"]
    change(response, document)

    with pytest.raises(range_spec.SpecError, match=message):
        range_spec.parse(document, folder=RANGE_ONE.parent)


def test_range_one_monitor_proves_every_port_was_attempted_before_completion() -> None:
    spec = range_spec.load(RANGE_ONE)
    monitor = next(job for job in spec.activity.jobs if job.name == "monitor")
    run = monitor.run

    assert monitor.targets == ("web", "db")
    assert 'nc -4 -zv -w 1 "$target" "$first-$last"' in run
    assert "*succeeded*)" in run
    assert '*failed:*|*"timed out"*)' in run
    verified = '[ "$outcomes" -eq "$expected" ] || return 1;'
    attempted = "printf 'attempted %s %s %s\\n'"
    completed = "printf 'complete %s 65535 %s\\n'"
    assert run.index(verified) < run.index(attempted) < run.index("first=$((last + 1))")
    assert run.index("first=$((last + 1)); sleep 0.125; done;") < run.index(completed)
    assert 'wait "$web_pid" || status=1; wait "$db_pid" || status=1;' in run
    assert run.index('[ "$status" -eq 0 ] || exit 1;') < run.index("cat /run/bluefire/job-monitor/web.ports")


def test_the_matrix_of_range_one_connects_every_pair_that_shares_a_network_and_fails_every_other() -> None:
    probes = range_spec.matrix(range_spec.load(RANGE_ONE))
    connect: dict[tuple[str, str], set[tuple[str, int]]] = {}
    fail: dict[tuple[str, str], set[tuple[str, int]]] = {}
    for probe in probes:
        found = connect if probe.must == "connect" else fail
        found.setdefault((probe.source, probe.target), set()).add((probe.network, probe.port))

    outside, inside = {"attacker", "inet", "client"}, {"build", "db", "manager"}
    assert set(fail) == {(a, b) for a in outside for b in inside} | {(b, a) for a in outside for b in inside}
    # A pair that shares no network is tried on the target's first port, at each of its addresses.
    assert fail[("attacker", "db")] == {("inside", 3306), ("mgmt", 3306)}
    assert fail[("db", "attacker")] == {("edge", 22)}
    assert fail[("client", "manager")] == {("mgmt", 1514)}
    # A pair that shares networks is tried on every port the target listens on, on each shared network.
    assert connect[("attacker", "web")] == {("edge", 22), ("edge", 80)}
    assert connect[("client", "inet")] == {("edge", 80), ("edge", 443)}
    assert connect[("web", "db")] == {("inside", 3306), ("mgmt", 3306)}
    assert connect[("web", "build")] == {("inside", 22), ("mgmt", 22)}
    assert connect[("db", "manager")] == {("mgmt", 1514), ("mgmt", 1515)}
    assert connect[("manager", "web")] == {("mgmt", 22), ("mgmt", 80)}
    assert connect[("web", "inet")] == {("edge", 80), ("edge", 443)}
    # Nothing connects to a host that listens on nothing.
    assert not [pair for pair in connect if pair[1] in ("attacker", "client")]
    assert len(probes) == sum(len(v) for v in connect.values()) + sum(len(v) for v in fail.values())


def drop(*path: str):
    def change(document: dict) -> None:
        target = document
        for key in path[:-1]:
            target = target[key]
        del target[path[-1]]

    return change


def put(value, *path: str):
    def change(document: dict) -> None:
        target = document
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value

    return change


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (drop("base"), "host web has no image, so the lab builds it from base, and the spec has no base"),
        (put("ubuntu:noble", "base", "image"), "base.image must be pinned by digest"),
        (put(20261120, "base", "apt_snapshot"), "base.apt_snapshot must be a moment of the Ubuntu snapshot"),
        (put("x", "base", "mirror"), "base has unknown keys: mirror"),
        (drop("defense", "wazuh", "agent_deb"), "defense.wazuh lacks: agent_deb"),
        (
            put("wazuh/wazuh-manager:4.14.10", "defense", "wazuh", "manager_image"),
            "defense.wazuh.manager_image must be pinned by digest",
        ),
        (
            put("4.14.9-1", "defense", "wazuh", "agent_deb", "version"),
            "the agent package 4.14.9-1 and the manager",
        ),
        (
            put("abc", "defense", "wazuh", "agent_deb", "sha512"),
            "agent_deb.sha512 must be the SHA-512",
        ),
        (
            put(["01234567"] * 15, "defense", "wazuh", "agent_deb", "sha512"),
            "agent_deb.sha512 must be the SHA-512",
        ),
        (
            put(["01234567"] * 15 + ["ABCDEFGH"], "defense", "wazuh", "agent_deb", "sha512"),
            "agent_deb.sha512 must be the SHA-512",
        ),
        (
            put(["01234567"] * 15 + ["0123456"], "defense", "wazuh", "agent_deb", "sha512"),
            "agent_deb.sha512 must be the SHA-512",
        ),
        (put(20, "defense", "wazuh", "alert_level"), "alert_level must be a Wazuh rule level from 1 to 16"),
        (
            put(["vulnerability"], "defense", "wazuh", "off"),
            "defense.wazuh.off may list only these agent features",
        ),
        (
            put([{"path": "var/log/auth.log", "format": "syslog"}], "defense", "watch", "logs"),
            "must be an absolute path without spaces or commas",
        ),
        (
            put([{"path": "/var/log/x.log", "format": "eventchannel"}], "defense", "watch", "logs"),
            "the format of /var/log/x.log must be one of syslog",
        ),
        (
            lambda d: [d["hosts"][h].update(agent=False) for h in ("web", "db")],
            "a spec with defense.wazuh needs at least one host built from base with an agent",
        ),
        (
            put(["/etc,/home"], "defense", "watch", "fim_realtime"),
            "must be an absolute path without spaces or commas",
        ),
        (
            put(["/tmp", "/tmp"], "defense", "watch", "fim_realtime"),
            "defense.watch.fim_realtime lists a folder twice",
        ),
        (
            put([{"path": "/var/log/snoopy.log", "format": "syslog"}], "defense", "watch", "logs"),
            "the agent on host web does not collect /var/log/auth.log: add each to defense.watch.logs",
        ),
        (
            put([], "defense", "watch", "logs"),
            "does not collect /var/log/auth.log, /var/log/snoopy.log",
        ),
        (put([1514], "hosts", "manager", "listens"), "must list 1514 and 1515 in listens"),
        (put(IMAGE, "hosts", "manager", "image"), "host manager runs the Wazuh manager"),
        (
            put(["telnetd"], "hosts", "web", "services"),
            "the lab cannot start service 'telnetd' yet; it can start sshd, nginx, php-fpm, mariadb, cron, inet-server",
        ),
        (put([], "hosts", "web", "packages"), "service sshd needs the package openssh-server in packages"),
        (
            put(["Not A Package"], "hosts", "web", "packages"),
            "packages must be a list of Ubuntu package names",
        ),
        (
            put("traffic", "hosts", "web", "capture"),
            "host web: capture must be packets when the host records its network traffic",
        ),
        (
            put("packets", "hosts", "web", "capture"),
            "host web: capture packets needs the package tcpdump in packages",
        ),
        (put("yes", "hosts", "web", "agent"), "host web: agent must be true or false"),
        (put(IMAGE, "hosts", "web", "image"), "host web runs the pinned image unchanged, so it cannot have"),
        (drop("defense"), "host manager is of kind defense, and the spec has no defense.wazuh"),
    ],
)
def test_the_loader_refuses_a_defense_or_a_built_host_with_the_reason(change, message: str) -> None:
    with pytest.raises(range_spec.SpecError) as refused:
        range_spec.parse(small(change))

    assert message in str(refused.value)


def test_an_agent_on_a_network_without_the_manager_is_refused() -> None:
    def apart(document: dict) -> None:
        document["networks"]["inside"] = {}
        document["hosts"]["far"] = {**document["hosts"]["db"], "role": "apart", "networks": ["inside"]}
        document["hosts"]["far2"] = {**document["hosts"]["db"], "role": "beside far", "networks": ["inside"]}

    with pytest.raises(
        range_spec.SpecError, match="host far has an agent and shares no network with the manager"
    ):
        range_spec.parse(small(apart))


def change_web(key: str, value):
    """A change to one key of the small spec's web host."""

    return put(value, "hosts", "web", key)


def change_entry(key: str, index: int, **values):
    def change(document: dict) -> None:
        document["hosts"]["web"][key][index].update(values)

    return change


@pytest.mark.parametrize(
    ("change", "message"),
    [
        # accounts
        (change_entry("accounts", 1, name="root"), "host web: accounts: 'root' must be a new account name"),
        (
            change_entry("accounts", 0, password="two words"),  # pragma: allowlist secret
            "account admin: password must be letters, digits",
        ),
        (change_entry("accounts", 0, sudo=["id"]), "sudo lists 'id', and takes commands by full path"),
        (
            change_web("packages", ["openssh-server", "openssh-client", "php-mysql"]),
            "host web: account admin may run commands with sudo, so host web needs the package sudo",
        ),
        (
            change_entry("accounts", 1, listed={"file": "atomic:T1110.004/src/x.txt", "line": 1}),
            "account app is listed in a published file and has no password",
        ),  # fmt: skip
        (
            change_entry("accounts", 0, listed={"file": "/etc/passwd", "line": 1}),
            "listed.file must be a published file",
        ),
        # keys
        (change_entry("keys", 0, type="dsa"), "host web: key deploy: type must be one of rsa, ed25519"),
        (change_entry("keys", 0, private="admin@db"), "a key is held on the host that lists it"),
        (change_entry("keys", 0, authorized="app@inet"), "authorized names app@inet, and inet runs no sshd"),
        (
            change_entry("keys", 0, authorized="nobody@web"),
            "authorized names nobody@web, and web has no such account",
        ),
        (change_entry("keys", 0, authorized="app at web"), "authorized must be <account>@<host>"),
        (
            lambda d: d["hosts"]["db"].update(keys=[{"name": "lost", "authorized": "app@web"}]),
            "host db: key lost: no host holds the private half of lost",
        ),
        # known_hosts
        (change_entry("known_hosts", 0, hosts=["db"]), "known_hosts of admin names db, which runs no sshd"),
        (change_entry("known_hosts", 0, account="nobody"), "'nobody' is not an account of host web"),
        # dirs
        (change_entry("dirs", 0, mode=750), 'mode must be octal digits in quotes, as in "0640"'),
        (change_entry("dirs", 0, path="srv/drop"), "must be an absolute path of letters"),
        (change_entry("dirs", 0, path="/srv/../etc"), "must be an absolute path of letters"),
        (change_entry("dirs", 0, owner="nobody"), "'nobody' is not an account of host web"),
        # files
        (
            change_entry("files", 0, **{"from": "page.txt"}),
            "file /etc/app/secret.env needs either text or from",
        ),
        (change_entry("files", 1, **{"from": "../page.txt"}), "from must be a file beside the spec"),
        (
            change_entry("files", 1, **{"from": "repo:site"}),
            "is a git repository, so host web needs the package git",
        ),
        (change_entry("files", 1, path="/srv/drop"), "host web plants /srv/drop twice"),
        # database
        (
            lambda d: d["hosts"]["web"].update(database=d["hosts"]["db"]["database"]),
            "host web: database needs the service mariadb",
        ),
        (lambda d: d["hosts"]["db"]["database"].update({"from": "web"}), 'from must be "%"'),
        (
            lambda d: d["hosts"]["db"]["database"].update(password="it's"),
            "database: password must be letters",
        ),
        (
            lambda d: d["hosts"]["db"]["database"].update(bind_address="any"),
            "bind_address must be an IPv4 address",
        ),
        (lambda d: d["hosts"]["db"]["database"].pop("log_error"), "host db: database lacks: log_error"),
        # sshd
        (
            lambda d: d["hosts"]["db"].update(sshd={"password_auth": False, "permit_root": False}),
            "host db: sshd sets the SSH server, and the host's services do not run sshd",
        ),
        (
            change_web("sshd", {"password_auth": "yes", "permit_root": False}),  # pragma: allowlist secret
            "sshd.password_auth must be true or false",
        ),
        # serve
        (change_web("serve", {"/x": "atomic:T1105/src/atomic.sh"}), "the host does not run inet-server"),
        (
            lambda d: d["hosts"]["inet"].update(serve={"/x": "https://example.com/x"}),
            "/x must be served from a published file",
        ),
        # atomics_src
        (change_web("atomics_src", ["1110"]), "atomics_src must list technique ids once each"),
        (drop("atomic_red_team"), "host web carries published files, and the spec has no atomic_red_team"),
        (put("a0e3f9bc", "atomic_red_team", "commit"), "atomic_red_team.commit must be a full commit id"),
        (
            put(["01234567"] * 4, "atomic_red_team", "commit"),
            "atomic_red_team.commit must be a full commit id",
        ),
        (
            put(["01234567"] * 4 + ["ABCDEFGH"], "atomic_red_team", "commit"),
            "atomic_red_team.commit must be a full commit id",
        ),
        (
            put(["01234567"] * 4 + ["0123456"], "atomic_red_team", "commit"),
            "atomic_red_team.commit must be a full commit id",
        ),
        # what a host lists against what its services listen on
        (
            change_web("listens", [22, 80]),
            "host web lists [22, 80] in listens, and its services listen on [22]",
        ),
        (change_web("shell", "/bin/sh"), "host web has unknown keys: shell"),
    ],
)
def test_the_loader_refuses_a_plant_with_the_reason(change, message: str) -> None:
    with pytest.raises(range_spec.SpecError) as refused:
        range_spec.parse(small(change), folder=SMALL.parent)

    assert message in str(refused.value)


def defended(change=None) -> dict:
    """The small spec with a public rule set and two named defenses, as range one's spec names its own."""

    document = small()
    document["rule_sets"] = {
        "made-up": {
            "kind": "sigma",
            "repo": "example/rules",
            "commit": "b" * 40,
            "folders": ["rules/linux/process_creation", "rules/web"],
            "licence": "LICENSE",
            "lock": "made-up.lock",
        }
    }
    document["defenses"] = [
        {
            "id": "wazuh-stock",
            "name": "Wazuh with its stock rules",
            "sensors": ["wazuh-agent"],
            "rules": ["wazuh"],
        },
        {
            "id": "made_up",
            "name": "Rules made up for the tests",
            "sensors": ["wazuh-agent"],
            "rules": ["made-up"],
        },
    ]
    if change:
        change(document)
    return document


def manifest_defended(change=None) -> dict:
    """The small spec with a tracked Suricata manifest and the packet capture it reads."""

    document = small()
    document["rule_sets"] = {
        "published": {
            "kind": "suricata",
            "source": "lab/rules/published/SHA256SUMS",
            "sha256": "a" * 64,
            "version": "7",
            "repository_authored": False,
        }
    }
    document["defenses"] = [
        {
            "id": "packets",
            "name": "Packets with published rules",
            "sensors": ["packet-capture"],
            "rules": ["published"],
        }
    ]
    document["hosts"]["web"]["packages"].append("tcpdump")
    document["hosts"]["web"]["capture"] = "packets"
    if change:
        change(document)
    return document


def test_lower_case_hex_pins_can_be_exact_eight_character_chunks() -> None:
    document = defended()
    atomics = document["atomic_red_team"]["commit"]
    rule_set = document["rule_sets"]["made-up"]["commit"]
    sha512 = document["defense"]["wazuh"]["agent_deb"]["sha512"]
    document["atomic_red_team"]["commit"] = [atomics[place : place + 8] for place in range(0, 40, 8)]
    document["rule_sets"]["made-up"]["commit"] = [rule_set[place : place + 8] for place in range(0, 40, 8)]
    document["defense"]["wazuh"]["agent_deb"]["sha512"] = [
        sha512[place : place + 8] for place in range(0, 128, 8)
    ]

    found = range_spec.parse(document)

    assert found.atomics.commit == atomics
    assert found.rule_sets[0].commit == rule_set
    assert found.wazuh.agent_sha512 == sha512


def test_a_spec_names_its_rule_sets_and_its_defenses_in_order() -> None:
    spec = range_spec.parse(defended())

    assert spec.rule_sets == (
        range_spec.RuleSet(
            "made-up",
            "sigma",
            "example/rules",
            "b" * 40,
            ("rules/linux/process_creation", "rules/web"),
            "LICENSE",
            "made-up.lock",
        ),
    )
    selected = range_spec.parse(
        defended(
            change_set(
                rule_paths=["rules/linux/process_creation"],
                include="rules",
                exclude=["rules/linux/process_creation/retired.yml"],
                pipelines=["rules/web/placeholders.yml"],
            )
        )
    ).rule_sets[0]
    assert selected.rule_paths == ("rules/linux/process_creation",)
    assert selected.include == "rules"
    assert selected.exclude == ("rules/linux/process_creation/retired.yml",)
    assert selected.pipelines == ("rules/web/placeholders.yml",)
    assert selected.hash_files == ()
    # The first defense is the baseline; a defense that only records runs no rules.
    assert spec.defenses == (
        range_spec.Defense("wazuh-stock", "Wazuh with its stock rules", ("wazuh-agent",), ("wazuh",)),
        range_spec.Defense("made_up", "Rules made up for the tests", ("wazuh-agent",), ("made-up",)),
    )
    only_records = defended(
        lambda d: d["defenses"].append(
            {"id": "records", "name": "x", "sensors": ["wazuh-agent"], "rules": []}
        )
    )
    assert range_spec.parse(only_records).defenses[2].rules == ()
    assert range_spec.parse(small()).defenses == () and range_spec.parse(small()).rule_sets == ()


def test_a_tracked_manifest_rule_set_keeps_the_repository_sets_positional_fields() -> None:
    found = range_spec.parse(manifest_defended()).rule_sets[0]

    assert found == range_spec.RuleSet(
        "published",
        "suricata",
        source_file="lab/rules/published/SHA256SUMS",
        sha256="a" * 64,
        version="7",
        repository_authored=False,
    )


def test_a_tracked_manifest_can_publish_sigma_rules() -> None:
    document = manifest_defended()
    document["rule_sets"]["published"]["kind"] = "sigma"
    document["defenses"][0]["sensors"] = ["wazuh-agent"]

    found = range_spec.parse(document).rule_sets[0]

    assert found == range_spec.RuleSet(
        "published",
        "sigma",
        source_file="lab/rules/published/SHA256SUMS",
        sha256="a" * 64,
        version="7",
        repository_authored=False,
    )


def test_a_tracked_manifest_can_name_the_publishers_archive_beside_it() -> None:
    document = manifest_defended(lambda d: d["rule_sets"]["published"].update(archive="published.tar.gz"))

    assert range_spec.parse(document).rule_sets[0].archive == "published.tar.gz"
    assert range_spec.parse(manifest_defended()).rule_sets[0].archive == ""


def test_a_tracked_manifest_sha256_can_be_written_as_eight_short_chunks() -> None:
    chunks = ["01234567", "89abcdef"] * 4
    document = manifest_defended(lambda d: d["rule_sets"]["published"].update(sha256=chunks))

    assert range_spec.parse(document).rule_sets[0].sha256 == "".join(chunks)


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"source": "lab/rules/published.tar.gz"}, "source must be a SHA256SUMS manifest"),
        ({"source": "../SHA256SUMS"}, "source must be a SHA256SUMS manifest"),
        ({"sha256": "A" * 64}, "sha256 must be 64 lower-case hex digits"),
        ({"sha256": "a" * 63}, "sha256 must be 64 lower-case hex digits"),
        ({"sha256": ["01234567"] * 7}, "sha256 must be 64 lower-case hex digits"),
        ({"sha256": ["01234567"] * 7 + ["ABCDEFGH"]}, "sha256 must be 64 lower-case hex digits"),
        ({"version": "two\nlines"}, "version must be one short line"),
        ({"version": 7}, "version must be one short line"),
        ({"repository_authored": "yes"}, "repository_authored must be true or false"),
        ({"archive": "elsewhere/published.tar.gz"}, "archive must name a .tar.gz file beside the manifest"),
        ({"archive": "published.zip"}, "archive must name a .tar.gz file beside the manifest"),
        ({"archive": ["published.tar.gz"]}, "archive must name a .tar.gz file beside the manifest"),
    ],
)
def test_a_tracked_manifest_pin_is_strict(values: dict, message: str) -> None:
    document = manifest_defended(lambda d: d["rule_sets"]["published"].update(values))

    with pytest.raises(range_spec.SpecError, match=message):
        range_spec.parse(document)


def test_an_older_tracked_manifest_without_authorship_is_neutral() -> None:
    document = manifest_defended()
    del document["rule_sets"]["published"]["repository_authored"]

    assert range_spec.parse(document).rule_sets[0].repository_authored is None


def test_a_repository_rule_set_cannot_claim_tracked_authorship() -> None:
    document = defended(change_set(repository_authored=True))

    with pytest.raises(range_spec.SpecError, match="unknown keys: repository_authored"):
        range_spec.parse(document)


def change_set(**values):
    def change(document: dict) -> None:
        document["rule_sets"]["made-up"].update(values)

    return change


def change_defense(index: int, **values):
    def change(document: dict) -> None:
        document["defenses"][index].update(values)

    return change


def rename_set(name):
    def change(document: dict) -> None:
        document["rule_sets"] = {name: document["rule_sets"]["made-up"]}
        document["defenses"][1]["rules"] = [name]

    return change


@pytest.mark.parametrize(
    ("change", "message"),
    [
        # rule_sets
        (put({}, "rule_sets"), "rule_sets must name at least one rule set"),
        (put(["made-up"], "rule_sets"), "rule_sets must name at least one rule set"),
        (rename_set("Made Up"), "rule_sets: the name 'Made Up' must be lower-case letters"),
        (rename_set("a" * 65), "from 1 to 64 characters"),
        (rename_set("wazuh"), "rule_sets: wazuh is the name of the rules the Wazuh manager runs live"),
        (rename_set("pinned"), "rule_sets: a recording names a detector of its own pinned"),
        (rename_set("lab"), "rule_sets: a recording names a detector of its own lab"),
        (drop("rule_sets", "made-up", "commit"), "rule_sets: made-up lacks: commit"),
        (change_set(url="https://example.com/rules.zip"), "rule_sets: made-up has unknown keys: url"),
        (change_set(repo="https://github.com/example/rules"), "repo must be a GitHub repository"),
        (change_set(commit="552f3fee"), "rule_sets: made-up: commit must be a full commit id"),
        (
            change_set(commit=["01234567"] * 4),
            "rule_sets: made-up: commit must be a full commit id",
        ),
        (
            change_set(commit=["01234567"] * 4 + ["ABCDEFGH"]),
            "rule_sets: made-up: commit must be a full commit id",
        ),
        (
            change_set(commit=["01234567"] * 4 + ["0123456"]),
            "rule_sets: made-up: commit must be a full commit id",
        ),
        (change_set(include="yaml"), "rule_sets: made-up: include must be all or rules"),
        (change_set(rule_paths="rules/*"), "rule_paths must list relative source folders once each"),
        (change_set(rule_paths=["rules/**/sigma"]), "rule_paths must list relative source folders once each"),
        (change_set(rule_paths=["tests/*/sigma"]), "rule_paths names tests/*/sigma, outside"),
        (change_set(exclude="rules/retired.yml"), "exclude must list repository file paths once each"),
        (change_set(exclude=["../retired.yml"]), "exclude must list repository file paths once each"),
        (
            change_set(exclude=["rules/web/retired.yml", "rules/web/retired.yml"]),
            "exclude must list repository file paths once each",
        ),
        (change_set(exclude=["tests/rule.yml"]), "outside the folders the rule set takes"),
        (change_set(pipelines="rules/web/pipeline.yml"), "pipelines must list repository file paths"),
        (change_set(pipelines=["../pipeline.yml"]), "pipelines must list repository file paths"),
        (
            change_set(pipelines=["rules/web/pipeline.yml", "rules/web/pipeline.yml"]),
            "pipelines must list repository file paths once each",
        ),
        (change_set(pipelines=["tests/pipeline.yml"]), "pipelines names tests/pipeline.yml, outside"),
        (
            change_set(pipelines=["rules/web/pipeline.yml"], exclude=["rules/web/pipeline.yml"]),
            "pipelines names rules/web/pipeline.yml, which exclude also names",
        ),
        (change_set(hash_files="rules/web/hashes.md5"), "hash_files must list repository"),
        (change_set(hash_files=["../hashes.md5"]), "hash_files must list repository"),
        (change_set(hash_files=["rules/web/hashes.txt"]), "hash_files must list repository"),
        (
            change_set(hash_files=["rules/web/hashes.md5", "rules/web/hashes.md5"]),
            "hash_files must list repository",
        ),
        (change_set(hash_files=["rules/web/hashes.md5"]), "hash_files is only for suricata rule sets"),
        (
            change_set(kind="suricata", hash_files=["tests/hashes.md5"]),
            "hash_files names tests/hashes.md5, outside",
        ),
        (
            change_set(
                kind="suricata",
                hash_files=["rules/web/hashes.md5"],
                exclude=["rules/web/hashes.md5"],
            ),
            "hash_files names rules/web/hashes.md5, which exclude also names",
        ),
        (change_set(folders=[]), "folders must list folders of the repository"),
        (change_set(folders=["/rules/linux"]), "folders must list folders of the repository"),
        (change_set(folders=["rules", "rules/linux"]), "once each and none inside another"),
        (change_set(folders=["rules/linux", "rules/linux"]), "once each and none inside another"),
        (change_set(licence="../LICENSE"), "licence must be the licence file of the repository"),
        (change_set(licence="rules/web/LICENSE"), "licence names rules/web/LICENSE, which is inside"),
        (change_set(lock="locks/../made-up.lock"), "lock must be a file beside the spec"),
        (change_set(lock="small.lock"), "lock names small.lock, the lock of atomic_red_team's files"),
        (
            lambda d: d["defenses"].pop(1),
            "rule_sets: no defense runs made-up: name it under a defense's rules, or leave it out",
        ),
        (drop("defenses"), "rule_sets: no defense runs made-up"),
        # defenses
        (put([], "defenses"), "defenses must be a list of 1 to 8 defenses"),
        (put({"wazuh-stock": {}}, "defenses"), "defenses must be a list of 1 to 8 defenses"),
        (change_defense(1, id="two words"), "defenses: the id 'two words' must be 1 to 64 letters"),
        (change_defense(1, id="wazuh-stock"), "defenses lists the id wazuh-stock twice"),
        (change_defense(1, name=""), "defenses: made_up: name must say in a few plain words"),
        (change_defense(1, name="made\tup"), "name must say in a few plain words"),
        (change_defense(1, responses=["block"]), "defenses has unknown keys: responses"),
        (drop("defenses", 1, "rules"), "defenses lacks: rules"),
        (
            change_defense(1, sensors=["pcap"]),
            "defenses: made_up: sensors must list at least one kind of sensor, once each, of: "
            "wazuh-agent, packet-capture",
        ),
        (change_defense(1, sensors=[]), "sensors must list at least one kind of sensor"),
        (
            change_defense(0, rules=["suricata"]),
            "defenses: wazuh-stock: rules names 'suricata', which is neither wazuh (the rules the Wazuh "
            "manager runs live) nor a rule set of rule_sets (made-up)",
        ),
        (
            change_defense(0, rules=["wazuh", "wazuh"]),
            "rules must list at most 4 rule sets by name, once each",
        ),
        (change_defense(0, rules="wazuh"), "rules must list at most 4 rule sets by name, once each"),
    ],
)
def test_the_loader_refuses_a_rule_set_or_a_defense_with_the_reason(change, message: str) -> None:
    with pytest.raises(range_spec.SpecError) as refused:
        range_spec.parse(defended(change))

    assert message in str(refused.value)


def test_a_defense_that_names_the_agents_needs_a_spec_with_wazuh() -> None:
    document = a_spec(
        defenses=[{"id": "wazuh-stock", "name": "Wazuh", "sensors": ["wazuh-agent"], "rules": ["wazuh"]}]
    )

    with pytest.raises(
        range_spec.SpecError,
        match="the sensor wazuh-agent is the agent of defense.wazuh, and the spec has none",
    ):
        range_spec.parse(document)


def test_a_packet_capture_defense_needs_a_host_that_captures_packets() -> None:
    document = a_spec(
        defenses=[
            {
                "id": "packets",
                "name": "Recorded packets",
                "sensors": ["packet-capture"],
                "rules": [],
            }
        ]
    )

    with pytest.raises(
        range_spec.SpecError,
        match="a defense with sensor packet-capture needs at least one host with capture: packets",
    ):
        range_spec.parse(document)


def test_a_packet_capture_defense_needs_the_manager_logs_that_scoring_starts_from() -> None:
    document = a_spec(
        base={"image": IMAGE, "apt_snapshot": "20261120T000000Z"},
        defenses=[
            {
                "id": "packets",
                "name": "Recorded packets",
                "sensors": ["packet-capture"],
                "rules": [],
            }
        ],
    )
    middle = document["hosts"]["middle"]
    middle.pop("image")
    middle.update(capture="packets", packages=["tcpdump"], listens=[])

    with pytest.raises(
        range_spec.SpecError,
        match=(
            "a defense with sensor packet-capture also needs defense.wazuh, because scoring starts "
            "from the manager's copied logs"
        ),
    ):
        range_spec.parse(document)


def test_every_network_interface_of_a_capture_host_needs_a_peer() -> None:
    document = small()
    document["networks"]["alone"] = {}
    document["hosts"]["web"]["networks"].append("alone")
    document["hosts"]["web"]["packages"].append("tcpdump")
    document["hosts"]["web"]["capture"] = "packets"

    with pytest.raises(
        range_spec.SpecError,
        match="host web: capture packets needs a peer on network alone, so capture_ready can mark that interface",
    ):
        range_spec.parse(document)


def test_a_step_of_the_path_on_a_host_the_spec_does_not_declare_is_refused() -> None:
    document = small(put({"steps": [{"id": "s01", "technique": "T1082", "host": "nowhere"}]}, "path"))

    with pytest.raises(range_spec.SpecError, match="step s01 of the path runs on nowhere"):
        range_spec.parse(document)


@pytest.mark.parametrize(
    ("document", "message"),
    [
        (a_spec(colour="blue"), "unknown key at the top of the spec: colour"),
        ({k: v for k, v in a_spec().items() if k != "networks"}, "the spec lacks: networks"),
        (a_spec(version=2), "version must be 1"),
        (a_spec(prefix="range-tn"), "prefix must start with bluefire-lab-"),
        (a_spec(docker={"min_engine": 27}), "docker.min_engine must be 28 or later"),
        (a_spec(docker={"min_engine": 28, "rootless": True}), "docker must be {min_engine"),
        (
            a_spec(networks={"west": {"internal": False}, "east": {}}),
            "network west has settings, and networks take none",
        ),
        (a_spec(networks={"west": {}, "east": {}, "north": {}}), "network north has no host"),
        (
            with_host("left", networks=["south"]),
            "host left joins network south, which networks does not declare",
        ),
        (with_host("left", networks=["west", "west"]), "host left lists a network twice"),
        (with_host("left", networks=[["west"]]), "host left: networks must list network names"),
        (with_host("left", networks=[{"west": 1}]), "host left: networks must list network names"),
        (with_host("left", image="nginx:1.28.0-bookworm"), "host left: image must be pinned by digest"),
        (with_host("left", privileged=True), "host left has unknown keys: privileged"),
        (
            with_host("left", kind="router"),
            "host left: kind must be one of attacker, internet, host, defense",
        ),
        (with_host("left", role=""), "host left: role must say in words what the host is"),
        (with_host("left", listens=["80"]), "host left: listens must be a list of TCP ports"),
        (with_host("left", listens=[70000]), "host left: listens must be a list of TCP ports"),
        (with_host("middle", listens=[]), "host left shares a network with no host that listens"),
    ],
)
def test_the_loader_refuses_with_the_reason(document: dict, message: str) -> None:
    with pytest.raises(range_spec.SpecError) as refused:
        range_spec.parse(document)

    assert message in str(refused.value)


def test_a_file_that_is_not_yaml_is_refused(tmp_path: Path) -> None:
    broken = tmp_path / "broken.yaml"
    broken.write_text("hosts: [unclosed\n")

    with pytest.raises(range_spec.SpecError, match="not valid YAML"):
        range_spec.load(broken)


def test_a_file_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    latin = tmp_path / "latin.yaml"
    latin.write_bytes("range: caf\xe9\n".encode("latin-1"))

    with pytest.raises(range_spec.SpecError, match="must be UTF-8 text"):
        range_spec.load(latin)


def test_the_spec_text_travels_with_it_for_the_manifest(tmp_path: Path) -> None:
    path = tmp_path / "range.yaml"
    path.write_text(yaml.safe_dump(a_spec()))

    spec = range_spec.load(path)

    assert spec.text == path.read_text()
    assert len(spec.sha256) == 64
