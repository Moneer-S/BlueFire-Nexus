"""Count what raising stock Wazuh rules did, from the records of two hosted runs of one route.

The first run is the route with the manager's stock rules, the second the same route with the lab's
file of raised rules. Both must be cases of one workflow run of one spec. The counts come from each
run's own alerts.ecs.ndjson and manifest.json; nothing here asks for an outcome.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path


def need(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def read(folder: Path) -> tuple[dict, list[dict]]:
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    need(isinstance(manifest, dict), "manifest.json is not an object")
    with (folder / "alerts.ecs.ndjson").open(encoding="utf-8") as lines:
        alerts = [json.loads(line) for line in lines if line.strip()]
    return manifest, alerts


def side(manifest: dict, alerts: list[dict], raised: list[str]) -> dict:
    """What one run's records hold: its first defense, the first step under it, and its alerts by place."""

    score = manifest.get("score") or {}
    level = score.get("alert_level")
    need(isinstance(level, int), "the run has no alert level")
    defenses = score.get("defenses")
    need(isinstance(defenses, list) and bool(defenses), "the run has no scored defense")
    first = defenses[0]
    need(first.get("judged") is True and bool(first.get("steps")), "the first defense did not judge the run")
    step = first["steps"][0]
    race = first.get("race") or {}
    counting: Counter[str] = Counter()
    ordinary_rules: Counter[str] = Counter()
    of_raised: Counter[str] = Counter()
    for alert in alerts:
        labels = alert.get("labels") or {}
        rule = (alert.get("wazuh") or {}).get("rule") or {}
        origin = str(labels.get("origin"))
        where = (
            str(labels.get("step_id") or labels.get("job") or origin)
            if origin in ("step", "ordinary")
            else origin
        )
        if str(rule.get("id")) in raised:
            of_raised[f"rule {rule.get('id')} at level {rule.get('level')} on {where}"] += 1
        if isinstance(rule.get("level"), int) and rule["level"] >= level:
            counting[origin] += 1
            if origin == "ordinary":
                ordinary_rules[f"{rule.get('id')} {rule.get('description')}"] += 1
    return {
        "defense": {"id": first.get("id"), "name": first.get("name")},
        "alert_level": level,
        "first_step": {
            "id": step.get("id"),
            "outcome": step.get("outcome"),
            "first_alert": step.get("first_alert"),
        },
        "first_alert_seconds": race.get("first_alert_seconds"),
        "goal_seconds": race.get("goal_seconds"),
        "steps_alerted": [found.get("id") for found in first["steps"] if found.get("outcome") == "alerted"],
        "alerts_at_the_alert_level": dict(sorted(counting.items())),
        "ordinary_alerts_at_the_alert_level": counting["ordinary"],
        "ordinary_rules_at_the_alert_level": dict(sorted(ordinary_rules.items())),
        "false_alerts": (first.get("ordinary") or {}).get("false alerts"),
        "ordinary_events": (first.get("ordinary") or {}).get("events"),
        "alerts_of_the_raised_rules": dict(sorted(of_raised.items())),
    }


def measure(before: tuple[dict, list[dict]], after: tuple[dict, list[dict]]) -> dict:
    (stock, stock_alerts), (changed, changed_alerts) = before, after
    for name, manifest in (("before", stock), ("after", changed)):
        need(manifest.get("result") == "sealed", f"the {name} run did not end sealed")
    need(
        bool(stock.get("run_url")) and stock.get("run_url") == changed.get("run_url"), "not one workflow run"
    )
    need(
        (stock.get("spec") or {}).get("sha256") == (changed.get("spec") or {}).get("sha256"),
        "the two runs ran different specs",
    )
    need(
        (stock.get("path") or {}).get("route") == (changed.get("path") or {}).get("route"),
        "the two runs ran different routes",
    )
    need("raised_rules" not in (stock.get("defense") or {}), "the before run raised rules too")
    raised = (changed.get("defense") or {}).get("raised_rules")
    need(isinstance(raised, dict) and raised.get("in_place") is True, "the raised rules were not in place")
    found = {
        "run_url": stock.get("run_url"),
        "route": (stock.get("path") or {}).get("route"),
        "change": {key: raised.get(key) for key in ("file", "sha256", "rules", "level")},
        "before": side(stock, stock_alerts, raised["rules"]),
        "after": side(changed, changed_alerts, raised["rules"]),
    }
    need(
        found["after"]["defense"] == raised.get("defense"),
        "the after run does not name its defense for the change",
    )
    need(found["before"]["defense"]["id"] != found["after"]["defense"]["id"], "both runs name one defense")
    found["ordinary_alerts_added_at_the_alert_level"] = (
        found["after"]["ordinary_alerts_at_the_alert_level"]
        - found["before"]["ordinary_alerts_at_the_alert_level"]
    )
    return found


def words(found: dict) -> str:
    """The counts as Markdown, for the job's summary."""

    change = found["change"]
    lines = [
        "### Raised Wazuh rules: the two runs' own counts",
        "",
        f"Route `{found['route']}`. The change: rules {', '.join(change['rules'])} raised to level "
        f"{change['level']}. One pair of runs, each on a runner of its own.",
        "",
        "| | Before | After |",
        "|---|---|---|",
    ]
    before, after = found["before"], found["after"]

    def row(label: str, make) -> None:
        lines.append(f"| {label} | {make(before)} | {make(after)} |")

    def first_step(found: dict) -> str:
        step, alert = found["first_step"], found["first_step"]["first_alert"]
        said = f"{step['id']}: {step['outcome']}"
        if isinstance(alert, dict):
            said += f", first by rule {alert.get('rule')} ({alert.get('title')}, level {alert.get('level')})"
        return said

    def seconds(value: object, none: str) -> str:
        return none if value is None else f"{value} s"

    row("First defense", lambda s: f"{s['defense']['name']} (`{s['defense']['id']}`)")
    row("First step", first_step)
    row("Steps alerted on", lambda s: ", ".join(s["steps_alerted"]) or "none")
    row("First alert, after the first step started", lambda s: seconds(s["first_alert_seconds"], "no alert"))
    row("Goal, after the first step started", lambda s: seconds(s["goal_seconds"], "not reached"))
    level = after["alert_level"]
    row(
        f"Alerts at level {level} or higher on ordinary work",
        lambda s: s["ordinary_alerts_at_the_alert_level"],
    )
    row(
        "Rules behind them",
        lambda s: (
            "; ".join(f"{rule} ({count})" for rule, count in s["ordinary_rules_at_the_alert_level"].items())
            or "none"
        ),
    )
    row("False alerts, as the score counts them", lambda s: s["false_alerts"])
    row("Ordinary events", lambda s: s["ordinary_events"])
    row(
        f"Alerts at level {level} or higher, by origin",
        lambda s: (
            ", ".join(f"{origin} {count}" for origin, count in s["alerts_at_the_alert_level"].items())
            or "none"
        ),
    )
    row(
        "Alerts of the raised rules",
        lambda s: (
            "; ".join(f"{count} of {what}" for what, count in s["alerts_of_the_raised_rules"].items())
            or "none"
        ),
    )
    lines += [
        "",
        f"On ordinary work the run with the change has {after['ordinary_alerts_at_the_alert_level']} alerts at "
        f"level {level} or higher and the run without it {before['ordinary_alerts_at_the_alert_level']}: "
        f"{found['ordinary_alerts_added_at_the_alert_level']} more.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: range_raised_rules.py BEFORE_RUN_FOLDER AFTER_RUN_FOLDER OUTPUT_JSON", file=sys.stderr)
        return 2
    try:
        found = measure(read(Path(argv[0])), read(Path(argv[1])))
        Path(argv[2]).write_text(json.dumps(found, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError, KeyError, TypeError) as error:
        print(f"raised rules comparison failed: {error}", file=sys.stderr)
        return 1
    print(words(found))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
