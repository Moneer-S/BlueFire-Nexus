"""A run that raises stock Wazuh rules: what the file may hold, where it goes, and what the run is called.

Nothing here starts a manager. The small range's published files are stand-ins, as in test_range_build.
"""

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
import range_raised_rules as counts

from bluefire_lab import __main__ as cli
from bluefire_lab.range import atomics, build, engine, wazuh
from bluefire_lab.range import spec as range_spec

SMALL = Path(__file__).parent / "fixtures" / "range" / "small" / "small.yaml"
RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
RAISED = Path(__file__).parents[1] / "rules" / "wazuh-raised" / "raised_rules.xml"
PUBLISHED = {
    "LICENSE.txt": b"The MIT License, a stand-in\n",
    "atomics/T1105/src/atomic.sh": b"#!/bin/sh\necho hello\n",
    "atomics/T1110.004/src/credstuffuserpass.txt": b"root:toor\nadmin:admin\n",
}
RULE = '<rule id="{}" level="{}"{}><if_sid>31100</if_sid><description>made up</description></rule>'


def fake_get(url: str) -> bytes:
    return PUBLISHED[url.split("/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/", 1)[1]]


def small() -> range_spec.Spec:
    return range_spec.parse(range_spec.read(SMALL.read_text()), folder=SMALL.parent)


def rules(*found: str) -> bytes:
    return ('<group name="web,">' + "".join(found) + "</group>\n").encode()


def test_the_labs_file_raises_the_two_rules_that_matched_sqlmap_and_adds_none() -> None:
    data = RAISED.read_bytes()

    assert wazuh.raised_rules(data) == {
        "sha256": hashlib.sha256(data).hexdigest(),
        "file": "/var/ossec/etc/rules/bluefire_raised_rules.xml",
        "rules": ["31106", "31171"],
        "level": 12,
        "defense": {"id": "wazuh-raised", "name": "Wazuh with 2 of its rules raised to level 12"},
    }


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (rules(RULE.format(31106, 12, "")), 'rule 31106 of the raised rules has no overwrite="yes"'),
        (
            rules(RULE.format(31106, 12, ' overwrite="no"')),
            'rule 31106 of the raised rules has no overwrite="yes"',
        ),
        (
            rules(RULE.format(31106, 12, ' overwrite="yes"'), RULE.format(31171, 10, ' overwrite="yes"')),
            "one same level",
        ),
        (
            rules(RULE.format(31106, 12, ' overwrite="yes"'), RULE.format(31106, 12, ' overwrite="yes"')),
            "different rules",
        ),
        (rules(), "one or more different rules"),
        (rules("<decoder>x</decoder>"), "something other than rules"),
        (b'<var name="x">y</var>\n', "outside a rule group"),
        (b"<group><rule", "not readable as XML"),
    ],
)
def test_a_file_that_does_anything_but_raise_stock_rules_to_one_level_is_refused(
    data: bytes, message: str
) -> None:
    with pytest.raises(wazuh.RaisedRulesError, match=message):
        wazuh.raised_rules(data)


def test_only_a_run_that_asks_for_them_bakes_raised_rules_into_the_manager(tmp_path: Path) -> None:
    spec = small()
    data = RAISED.read_bytes()
    fetched = atomics.fetch(spec, fake_get)

    stock = build.files(spec, fetched)
    raised = build.files(spec, fetched, raised_rules=data)

    copy = "COPY files/bluefire_raised_rules.xml /wazuh-config-mount/etc/rules/bluefire_raised_rules.xml"
    assert copy not in stock[build.DOCKERFILE].decode() and build.RAISED_RULES_IN_CONTEXT not in stock
    assert raised[build.RAISED_RULES_IN_CONTEXT] == data
    manager = raised[build.DOCKERFILE].decode().split(f" AS host-{spec.manager}\n", 1)[1]
    assert copy in manager.splitlines()
    # Nothing else of the context changes: the same hosts, the same stock configuration.
    assert {
        name: content for name, content in raised.items() if name in stock and stock[name] != content
    } == {build.DOCKERFILE: raised[build.DOCKERFILE]}
    assert set(raised) - set(stock) == {build.RAISED_RULES_IN_CONTEXT}


def test_a_built_context_is_bound_to_the_raised_rules_it_was_rendered_with(tmp_path: Path) -> None:
    spec = small()
    data = RAISED.read_bytes()
    rendered = build.render(spec, tmp_path / "raised", fake_get, raised_rules=data)

    assert build.load_rendered(spec, rendered.folder, fake_get, raised_rules=data).tags == rendered.tags
    with pytest.raises(range_spec.SpecError, match="does not match the spec and guard modes"):
        build.load_rendered(spec, rendered.folder, fake_get)
    other = data.replace(b'level="12"', b'level="13"')
    with pytest.raises(range_spec.SpecError, match="does not match the spec and guard modes"):
        build.load_rendered(spec, rendered.folder, fake_get, raised_rules=other)
    stock = build.render(spec, tmp_path / "stock", fake_get)
    with pytest.raises(range_spec.SpecError, match="does not match the spec and guard modes"):
        build.load_rendered(spec, stock.folder, fake_get, raised_rules=data)


def test_a_run_records_the_raised_rules_and_what_its_defense_is_then_called(tmp_path: Path) -> None:
    spec = range_spec.load(RANGE_ONE)
    data = RAISED.read_bytes()

    stock = engine.Run(spec, "range-one.yaml", tmp_path / "stock", None, 0)
    raised = engine.Run(spec, "range-one.yaml", tmp_path / "raised", None, 0, raised_rules=data)

    assert "raised_rules" not in stock.manifest["defense"]
    assert stock.manifest["defense"]["manager_files"] == list(build.MANAGER_FILES)
    assert raised.manifest["defense"]["raised_rules"] == wazuh.raised_rules(data)
    assert raised.manifest["defense"]["manager_files"] == [
        *build.MANAGER_FILES,
        {
            "label": "lab addition",
            "file": "/var/ossec/etc/rules/bluefire_raised_rules.xml",
            "change": "a local rules file that raises the stock rules 31106, 31171 to level 12 with overwrite, "
            "and adds no rule",
        },
    ]
    renamed = wazuh.raised_defenses(spec.defenses, raised.manifest["defense"]["raised_rules"], "wazuh-stock")
    assert [(defense.id, defense.name) for defense in renamed][:2] == [
        ("wazuh-raised", "Wazuh with 2 of its rules raised to level 12"),
        ("sigma-public", "Public Sigma rules on host logs"),
    ]
    assert [defense.id for defense in renamed][1:] == [defense.id for defense in spec.defenses][1:]


STOCK = range_spec.Defense("wazuh-stock", "Wazuh with its stock rules", ("wazuh-agent",), ("wazuh",))
BOTH = range_spec.Defense("both", "The stock rules and a rule set", ("wazuh-agent",), ("wazuh", "sigma"))
OTHER = range_spec.Defense("sigma-public", "Public Sigma rules on host logs", ("wazuh-agent",), ("sigma",))


def test_every_defense_that_runs_the_raised_rules_keeps_an_id_of_its_own_and_says_so() -> None:
    raised = wazuh.raised_rules(RAISED.read_bytes())

    renamed = wazuh.raised_defenses((STOCK, BOTH, OTHER), raised, "wazuh-stock")

    assert [(defense.id, defense.name) for defense in renamed] == [
        ("wazuh-raised", "Wazuh with 2 of its rules raised to level 12"),
        ("both", "The stock rules and a rule set, with 2 of the manager's rules raised to level 12"),
        ("sigma-public", "Public Sigma rules on host logs"),
    ]
    # Sensors and rules stay as the spec has them.
    assert [(d.sensors, d.rules) for d in renamed] == [(d.sensors, d.rules) for d in (STOCK, BOTH, OTHER)]


def test_a_spec_whose_defenses_would_share_an_id_with_raised_rules_is_refused_before_a_run() -> None:
    raised = wazuh.raised_rules(RAISED.read_bytes())
    taken = range_spec.Defense("wazuh-raised", "Another defense", ("wazuh-agent",), ("sigma",))
    refusal = (
        "a run with raised rules records the defense wazuh-stock under the id wazuh-raised, and the spec "
        "gives that id to another defense: give that one another id"
    )

    with pytest.raises(wazuh.RaisedRulesError, match=refusal):
        wazuh.raised_defenses((STOCK, taken), raised, "wazuh-stock")
    # Reading the file for a run or a render refuses the same spec, and its own spec it accepts.
    spec = range_spec.load(RANGE_ONE)
    assert engine.read_raised_rules(spec, RAISED) == RAISED.read_bytes()
    with pytest.raises(wazuh.RaisedRulesError, match=refusal):
        engine.read_raised_rules(replace(spec, defenses=(*spec.defenses, taken)), RAISED)


def test_a_name_too_long_to_also_say_that_rules_were_raised_is_refused() -> None:
    raised = wazuh.raised_rules(RAISED.read_bytes())
    added = len(", with 2 of the manager's rules raised to level 12")
    fits = replace(BOTH, name="n" * (range_spec.MAX_NAME - added))

    (renamed,) = wazuh.raised_defenses((fits,), raised, "wazuh-stock")
    assert len(renamed.name) == range_spec.MAX_NAME
    with pytest.raises(wazuh.RaisedRulesError, match="the defense both runs the manager's rules.*shorten"):
        wazuh.raised_defenses((replace(fits, name=fits.name + "n"),), raised, "wazuh-stock")


def test_the_file_is_refused_before_anything_is_created(tmp_path: Path, capsys) -> None:
    bad = tmp_path / "bad.xml"
    bad.write_bytes(rules(RULE.format(31106, 12, "")))

    assert engine.run(RANGE_ONE, tmp_path / "run", wazuh_raised_rules=bad) == engine.EXIT_REFUSED
    assert engine.render(RANGE_ONE, tmp_path / "build", wazuh_raised_rules=tmp_path / "none.xml") == (
        engine.EXIT_REFUSED
    )

    said = capsys.readouterr().out
    assert 'rule 31106 of the raised rules has no overwrite="yes"' in said
    assert "the raised rules file none.xml is not a regular file" in said
    assert not (tmp_path / "run").exists() and not (tmp_path / "build").exists()


def test_the_command_line_hands_the_file_to_the_render_and_to_the_run(monkeypatch, tmp_path: Path) -> None:
    received = {}

    def render(*args, **kwargs):
        received["render"] = kwargs
        return 0

    def run(*args, **kwargs):
        received["run"] = kwargs
        return 0

    monkeypatch.setattr(cli.range_engine, "render", render)
    monkeypatch.setattr(cli.range_engine, "run", run)
    spec, out = str(tmp_path / "range.yaml"), str(tmp_path / "out")

    assert cli.main(["range", "run", spec, "--out", out]) == 0
    assert "wazuh_raised_rules" not in received["run"]
    assert cli.main(["range", "render", spec, "--out", out, "--wazuh-raised-rules", str(RAISED)]) == 0
    assert cli.main(["range", "run", spec, "--out", out, "--wazuh-raised-rules", str(RAISED)]) == 0

    assert received["render"]["wazuh_raised_rules"] == RAISED
    assert received["run"]["wazuh_raised_rules"] == RAISED


def test_the_local_rules_copied_out_of_the_manager_show_whether_the_raised_rules_were_in_place(
    tmp_path: Path,
) -> None:
    spec = range_spec.load(RANGE_ONE)
    data = RAISED.read_bytes()
    run = engine.Run(spec, "range-one.yaml", tmp_path, None, 0, raised_rules=data)
    local = tmp_path / "raw" / "hosts" / spec.manager / "var" / "ossec" / "etc" / "rules"
    local.mkdir(parents=True)
    (local / "local_rules.xml").write_bytes(b"<!-- the stock example -->\n")
    (local / "bluefire_raised_rules.xml").write_bytes(data)

    run.analyse()

    defense = json.loads(json.dumps(run.manifest["defense"]))
    assert defense["local_rules"] == {
        "bluefire_raised_rules.xml": hashlib.sha256(data).hexdigest(),
        "local_rules.xml": hashlib.sha256(b"<!-- the stock example -->\n").hexdigest(),
    }
    assert defense["raised_rules"]["observed_sha256"] == hashlib.sha256(data).hexdigest()
    assert defense["raised_rules"]["in_place"] is True

    (local / "bluefire_raised_rules.xml").unlink()
    run.analyse()

    assert run.manifest["defense"]["raised_rules"]["observed_sha256"] is None
    assert run.manifest["defense"]["raised_rules"]["in_place"] is False


def alert(rule: str, level: int, origin: str, **labels: str) -> dict:
    return {
        "wazuh": {"rule": {"id": rule, "level": level, "description": f"rule {rule}"}},
        "labels": {"origin": origin, **labels},
    }


def one_run(defense: dict, first_outcome: str, alerts: list[dict], raised: dict | None = None) -> tuple:
    first_alert = None
    if first_outcome == "alerted":
        first_alert = {"rule": "31106", "title": "rule 31106", "level": 12, "moment": "2026-12-02T00:00:02Z"}
    manifest = {
        "result": "sealed",
        "run_url": "https://github.com/example/lab/actions/runs/1",
        "spec": {"sha256": "a" * 64},
        "path": {"route": "shop"},
        "defense": {"raised_rules": raised} if raised else {},
        "score": {
            "alert_level": 12,
            "defenses": [
                {
                    **defense,
                    "judged": True,
                    "steps": [
                        {"id": "t01", "outcome": first_outcome, "first_alert": first_alert},
                        {"id": "t02", "outcome": "seen", "first_alert": None},
                    ],
                    "race": {"goal_seconds": 600.5, **({"first_alert_seconds": 2.1} if first_alert else {})},
                    "ordinary": {"false alerts": 0, "events": 9000},
                }
            ],
        },
    }
    return manifest, alerts


def a_pair() -> tuple[tuple, tuple]:
    raised = {**wazuh.raised_rules(RAISED.read_bytes()), "in_place": True}
    before = one_run(
        {"id": "wazuh-stock", "name": "Wazuh with its stock rules"},
        "seen",
        [
            alert("31106", 6, "step", step_id="t01"),
            alert("31171", 6, "step", step_id="t01"),
            alert("550", 7, "ordinary", job="build"),
        ],
    )
    after = one_run(
        raised["defense"],
        "alerted",
        [
            alert("31106", 12, "step", step_id="t01"),
            alert("31171", 12, "step", step_id="t01"),
            alert("31171", 12, "ordinary", job="browse"),
            alert("550", 7, "ordinary", job="build"),
        ],
        raised,
    )
    return before, after


def test_the_pair_is_counted_from_each_runs_own_alerts_and_no_outcome_is_asked_for() -> None:
    found = counts.measure(*a_pair())

    assert found["change"]["rules"] == ["31106", "31171"] and found["change"]["level"] == 12
    assert found["before"]["first_step"] == {"id": "t01", "outcome": "seen", "first_alert": None}
    assert found["before"]["ordinary_alerts_at_the_alert_level"] == 0
    assert found["before"]["alerts_of_the_raised_rules"] == {
        "rule 31106 at level 6 on t01": 1,
        "rule 31171 at level 6 on t01": 1,
    }
    assert found["after"]["defense"]["id"] == "wazuh-raised"
    assert found["after"]["first_step"]["outcome"] == "alerted" and found["after"]["steps_alerted"] == ["t01"]
    assert found["after"]["first_alert_seconds"] == 2.1
    assert found["after"]["alerts_at_the_alert_level"] == {"ordinary": 1, "step": 2}
    assert found["after"]["ordinary_rules_at_the_alert_level"] == {"31171 rule 31171": 1}
    # A raised rule that also fires on ordinary work is the change's price, and is counted as such.
    assert found["ordinary_alerts_added_at_the_alert_level"] == 1
    said = counts.words(found)
    assert "| First step | t01: seen | t01: alerted, first by rule 31106 (rule 31106, level 12) |" in said
    assert (
        "On ordinary work the run with the change has 1 alerts at level 12 or higher and the run without it 0: "
        "1 more."
    ) in said


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (
            lambda before, after: after[0].update(run_url="https://github.com/example/lab/actions/runs/2"),
            "not one",
        ),
        (lambda before, after: after[0]["path"].update(route="ssh"), "different routes"),
        (lambda before, after: after[0]["spec"].update(sha256="b" * 64), "different specs"),
        (lambda before, after: after[0]["defense"]["raised_rules"].update(in_place=False), "not in place"),
        (
            lambda before, after: before[0]["defense"].update(raised_rules={}),
            "the before run raised rules too",
        ),
        (lambda before, after: after[0].update(result="invalid"), "the after run did not end sealed"),
        (
            lambda before, after: after[0]["score"]["defenses"][0].update(id="wazuh-stock"),
            "does not name its defense for the change",
        ),
    ],
)
def test_two_runs_that_are_not_one_change_of_one_route_are_not_compared(change, message: str) -> None:
    before, after = a_pair()
    change(before, after)

    with pytest.raises(ValueError, match=message):
        counts.measure(before, after)
