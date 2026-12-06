"""Write the scoreboard of the cases of one workflow run of a range: what stopped the attacker in each.

A scoreboard (`bluefire.scoreboard/1`, docs/RECORDING.md) is one small file.
For every case, and for every run of it, it says what stopped the attacker and
where, whether the attacker reached its goal, what happened at each step and
what each defense made of it, which planned steps were never reached, what
each guard cost ordinary work, and what each defense wrote at each level.
Where a case ran more than once it says where the runs agreed and where they
did not, in plain sentences. At its top it has what the runs share: the stages,
the defenses, the goal in its own words and every planned step. A case that is
another case with one change to a defense says so (`change`).

It never replaces a recording. Every run in it names its run id and the
SHA-256 of its recording, and every value of a run is the recording's own: a
run's entry is a few keys of its recording, laid beside the other runs'. A
run that wrote no recording has what its manifest alone says, with no
defense's verdict. A run that did not end sealed is not a result: it is
listed under `left_out` with the reason, and nothing of it is counted.

The scoreboard is made from run folders, of which it reads `manifest.json` and
`recording.json` alone, and from scoreboards made earlier, which it joins. So
a workflow has each case's job make the scoreboard of its one run, a few
kilobytes, and a last job join them.

A run's place among the runs of its case is its repeat index, the number the
workflow gave the job that made it ("run 2 of 3"), which the job hands to its
part of the scoreboard (`repeat`). The runs of a case are in that order, and a
sentence that says "run 2" means that run, wherever the scoreboard is read.
"""

from __future__ import annotations

import hashlib
import json
from itertools import pairwise
from pathlib import Path

from .. import recording as lab
from . import recording
from .spec import SpecError, read

SCHEMA = "bluefire.scoreboard/1"
FILE = "scoreboard.json"
SCHEMA_FILE = Path(__file__).with_name("scoreboard.schema.json")
# The result of a run that held: any other run is not a result about the range.
SEALED = "sealed"
# How deep a folder is searched for run folders and scoreboards: a download holds one folder for each artifact.
DEPTH = 2
NUMBERS = "no one two three four five six seven eight nine ten eleven twelve".split()
# The words of a case, which the first of its runs that has them gives.
CASE_WORDS = ("title", "plain", "first_stage", "guards", "change")


class ScoreboardError(ValueError):
    """The run folders and scoreboards given do not make one scoreboard; the message says why."""


def _load(path: Path) -> dict:
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ScoreboardError(f"{path} cannot be read as JSON: {error}") from error
    if not isinstance(found, dict):
        raise ScoreboardError(f"{path} is not a JSON object")
    return found


def outline(manifest: dict) -> dict:
    """What a run's manifest alone says of the run, in the keys a recording has.

    It is for a run that wrote no recording: its case, stages, guards, plan
    and steps come from the functions a recording is written with, and it has
    no defense's verdict on anything.
    """

    spec = read(manifest["spec"]["text"])
    path = manifest.get("path") or {}
    recording.selected_path_steps(spec, path)
    entered, stage_of = recording.stages(spec, path)
    guarded = recording.guards(manifest)
    named = {guard.get("id"): guard for guard in guarded}
    return lab.known(
        id=manifest.get("run_id"),
        attacker=lab.known(goal=(path.get("goal") or {}).get("plain")),
        case=recording.case(manifest, entered, guarded),
        stages=entered,
        guards=guarded,
        plan=recording.planned(spec, path, entered),
        steps=[
            lab.known(
                id=record["id"],
                stage=stage_of.get(record["id"]),
                happened={"answer": record["happened"]},
                stopped_by=recording.stopped_by(record, named),
            )
            for record in path.get("steps") or []
        ],
        score={"goal_reached": (path.get("goal") or {}).get("passed") is True},
        defenses=[],
    )


def _moment(text: str) -> tuple[str, str]:
    """A recording's time as something that sorts: the second, then its fraction to six digits."""

    whole, _, fraction = text.rstrip("Z").partition(".")
    return whole, fraction.ljust(6, "0")


def first_alert_step(view: dict, steps: list[dict]) -> str | None:
    """The step of a defense's first alert: the one whose `first_alert` is the earliest, and of two
    at one moment the one that ran first. None when the defense alerted on no step.

    The step can be one a guard stopped. Its outcome is then `stopped`, not `alerted`, so a
    defense can have a first alert beside `alerted` 0.
    """

    found = [
        (_moment(view["steps"][step["id"]]["first_alert"]), place, step["id"])
        for place, step in enumerate(steps)
        if view["steps"][step["id"]].get("first_alert")
    ]
    return min(found)[2] if found else None


def run_entry(
    told: dict, sha256: str | None, plain: str | None = None, own: bool = False, repeat: int = 1
) -> dict:
    """One run of a case as the scoreboard holds it, from its recording (`told`).

    `repeat` is the run's place among the runs of its case, the repeat index of
    the job that made it. `sha256` is the recording file's. For a run that wrote
    none it is None, `told` is the run's outline and `plain` says why there is no
    recording. With `own`, each of the run's defenses carries its `name` and how
    it judged: the run is of a case whose defenses are not those of the others.
    """

    steps = told.get("steps") or []
    views = told.get("defenses") or []
    score = told.get("score") or {}
    made: dict = {"repeat": repeat, "run_id": told["id"], "recording_sha256": sha256}
    if plain:
        made["plain"] = plain
    comparison = ((told.get("source") or {}).get("setup") or {}).get("time_comparison")
    if comparison:
        made["time_comparison"] = comparison
    # A recording made before goal_reached says that the goal was reached by the seconds it took.
    made["goal_reached"] = bool(score.get("goal_reached", "goal_seconds" in score))
    made["goal_seconds"] = score.get("goal_seconds")
    made["stops"] = [
        lab.known(
            step=step["id"],
            stage=step.get("stage"),
            # The guard, the host where the step was refused and one sentence, each where the run says it.
            **{key: (step.get("stopped_by") or {}).get(key) for key in ("guard", "at", "plain")},
        )
        for step in steps
        if step["happened"]["answer"] == "blocked"
    ]
    made["steps"] = [
        {
            **lab.known(id=step["id"], stage=step.get("stage"), happened=step["happened"]["answer"]),
            "verdicts": {view["id"]: view["steps"][step["id"]]["outcome"] for view in views},
        }
        for step in steps
    ]
    if "plan" in told:
        ran = {step["id"] for step in steps}
        made["not_reached"] = [entry["id"] for entry in told["plan"] if entry["id"] not in ran]
    # What a guard cost ordinary work where the run measured it. A cost with no line under `ordinary` is
    # the run's sentence that it was not measured: it is no cost, and is not written as one.
    made["guard_costs"] = [
        {"guard": guard["id"], **guard["cost"]}
        for guard in told.get("guards") or []
        if isinstance(guard.get("cost"), dict) and guard["cost"].get("ordinary")
    ]
    made["defenses"] = [
        {
            "id": view["id"],
            **(lab.known(name=view.get("name"), judged=view.get("judged")) if own else {}),
            **{word: view["score"][word] for word in ("alerted", "seen", "unseen")},
            "false_alerts": view["score"].get("false_alerts"),
            "first_alert_seconds": view["score"].get("first_alert_seconds"),
            "first_alert_step": first_alert_step(view, steps),
            **({"alert_cost": view["alert_cost"]} if "alert_cost" in view else {}),
        }
        for view in views
    ]
    return made


def change_of(manifest: dict, against: str | None) -> dict | None:
    """What makes a run's case another case with one change to a defense, or None for a case of its own.

    A run whose manager ran raised rules says so in its manifest: which stock
    rules, and the one level they were raised to. `against` is the case that
    is the same but for the change; only the workflow knows it.
    """

    raised = (manifest.get("defense") or {}).get("raised_rules")
    if not isinstance(raised, dict):
        if against is not None:
            raise ScoreboardError(
                f"a case is compared against {against} only when its run changed a defense, and this "
                "run's manifest records no change"
            )
        return None
    rules = [str(rule) for rule in raised["rules"]]
    number = NUMBERS[len(rules)] if len(rules) < len(NUMBERS) else str(len(rules))
    listed = ", ".join(rules[:-1]) + (" and " if len(rules) > 1 else "") + rules[-1]
    return lab.known(
        plain=f"{number.capitalize()} stock Wazuh {'rule' if len(rules) == 1 else 'rules'} ({listed}) "
        f"raised to level {raised['level']}.",
        against=against,
    )


def from_run(folder: Path, against: str | None = None, repeat: int = 1) -> dict:
    """The scoreboard of one run folder: one case with one run, or a run left out with the reason.

    `against` names the case that the run's case is compared with, for a run
    that changed a defense (`change_of`). `repeat` is the run's place among the
    runs of its case, the repeat index the workflow gave its job.
    """

    manifest = _load(folder / "manifest.json")
    name, run_id = manifest.get("case"), manifest.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise ScoreboardError(f"{folder}: the manifest names no run")
    if not recording.valid_case(name):
        raise ScoreboardError(
            f"{folder}: the run was given no case, so the scoreboard cannot place it: give a run its case "
            "(range run --case), or name it when the folder is scored again (range score --case)"
        )
    part: dict = {
        "schema": SCHEMA,
        "range": manifest.get("range"),
        "source": lab.known(run_url=manifest.get("run_url")),
        "stages": [],
        "defenses": [],
        "cases": [],
        "left_out": [],
    }
    if manifest.get("result") != SEALED or manifest.get("exit_code") != 0:
        why = f": {manifest['reason']}" if manifest.get("reason") else ""
        part["left_out"].append(
            {
                "case": name,
                "repeat": repeat,
                "run_id": run_id,
                "plain": f"The run ended {manifest.get('result')} (exit code {manifest.get('exit_code')}){why}. "
                "It is not a result, and nothing of it is counted.",
            }
        )
        return part
    file = folder / recording.FILE
    try:
        if file.is_file():
            data = file.read_bytes()
            told, sha256, plain = json.loads(data), hashlib.sha256(data).hexdigest(), None
            if not isinstance(told, dict) or told.get("id") != run_id:
                raise ScoreboardError(f"{file} is not the recording of the run {run_id}")
        else:
            why = (manifest.get("recording") or {}).get("error") or "its path did not start"
            told, sha256 = outline(manifest), None
            plain = (
                f"The run wrote no recording ({why}), so this is what its manifest says, with no verdicts."
            )
        case = told.get("case") or {}
        if case.get("id") != name:
            raise ScoreboardError(
                f"{file} does not name the case {name}: score the folder again (range score --case {name})"
            )
        change = change_of(manifest, against)
        # The defenses of a case with a change are its own: its runs name them.
        entry = run_entry(told, sha256, plain, own=change is not None, repeat=repeat)
    except ScoreboardError:
        raise
    except (KeyError, TypeError, ValueError, SpecError) as error:
        raise ScoreboardError(f"{folder}: the run's files do not say how it went: {error!r}") from error
    source = told.get("source") or {}
    part["source"].update(lab.known(started=source.get("started"), finished=source.get("finished")))
    part["stages"] = list(told.get("stages") or [])
    part["defenses"] = [
        lab.known(id=view["id"], name=view.get("name"), judged=view.get("judged"))
        for view in told.get("defenses") or []
    ]
    goal = (told.get("attacker") or {}).get("goal")
    if goal:
        part["goal"] = {"plain": goal}
    if told.get("plan"):
        part["plan"] = [
            lab.known(id=step["id"], stage=step.get("stage"), title=step.get("title"))
            for step in told["plan"]
        ]
    part["cases"].append(
        lab.known(
            id=name,
            title=case.get("title"),
            plain=case.get("plain"),
            first_stage=(told.get("stages") or [{}])[0].get("id"),
            # What a guard cost is a run's, and is in the run's entry.
            guards=[
                {key: value for key, value in guard.items() if key != "cost"}
                for guard in told.get("guards") or []
            ],
            change=change,
            runs=[entry],
        )
    )
    return part


def _runs(numbers: list[int]) -> str:
    listed = [str(number) for number in numbers]
    if len(listed) == 1:
        return f"run {listed[0]}"
    return "runs " + ", ".join(listed[:-1]) + " and " + listed[-1]


def _said(lead: str, values: dict[int, object], words) -> str | None:
    """One sentence for a thing that differed between runs, or None when it was the same in all of them.

    `values` has the thing by the number of each run it is known of; `words`
    puts one value in words.
    """

    groups: dict[str, tuple[object, list[int]]] = {}
    for number, value in values.items():
        groups.setdefault(json.dumps(value, sort_keys=True), (value, []))[1].append(number)
    if len(groups) < 2:
        return None
    each = "; ".join(f"{words(value)} in {_runs(numbers)}" for value, numbers in groups.values())
    return f"{lead}: {each}."


def _stops(entry: dict) -> list:
    return [[stop["step"], stop.get("guard"), stop.get("at")] for stop in entry["stops"]]


def _listed(items: list[str]) -> str:
    return ", ".join(items[:-1]) + (" and " if len(items) > 1 else "") + items[-1]


class Names:
    """The names a reader knows, for the sentences of a scoreboard: its keys hold the ids.

    A defense and a guard are called by their names. A step is called by its
    number within its stage and the stage's title, as the plan gives them:
    "step 3 at the SSH door". Where the scoreboard has no name for an id, as
    for a step of a scoreboard without a plan, the id stands in.
    """

    def __init__(self, plan=(), stages=(), defenses=(), guards=()):
        titles = {stage["id"]: stage.get("title") for stage in stages}
        places: dict[str | None, int] = {}
        self.steps: dict[str, str] = {}
        for step in plan:
            stage = step.get("stage")
            places[stage] = places.get(stage, 0) + 1
            title = titles.get(stage)
            # A title such as "The SSH door" stands inside a sentence: "at the SSH door".
            where = (
                f" at {title[0].lower() + title[1:] if title.startswith('The ') else title}" if title else ""
            )
            self.steps[step["id"]] = f"step {places[stage]}{where}"
        self.defenses = {entry["id"]: entry["name"] for entry in defenses if entry.get("name")}
        self.guards = {entry["id"]: entry["name"] for entry in guards if entry.get("name")}

    def step(self, identifier: str) -> str:
        return self.steps.get(identifier) or f"step {identifier}"

    def defense(self, identifier: str) -> str:
        return self.defenses.get(identifier) or identifier

    def guard(self, identifier: str) -> str:
        return self.guards.get(identifier) or identifier

    def stopped_at(self, stops: list) -> str:
        """Where a run was stopped, from `_stops`: each step with the guard that stopped it and the host."""

        if not stops:
            return "nowhere"
        said = []
        for step, guard, at in stops:
            by = ", ".join(
                part
                for part in (f"by {self.guard(guard)}" if guard else "", f"at {at}" if at else "")
                if part
            )
            said.append(f"{self.step(step)} ({by})" if by else self.step(step))
        return _listed(said)


def case_names(plan: list[dict], stages: list[dict], defenses: list[dict], case: dict) -> Names:
    """The names for the sentences of one case: the scoreboard's plan, stages and defenses, the
    case's own guards, and the defenses its runs name themselves when it is a case with a change."""

    own = [view for run in case.get("runs") or [] for view in run["defenses"] if view.get("name")]
    return Names(plan, stages, [*defenses, *own], case.get("guards") or [])


def _level(found: dict | None, nouns: dict[str, str]) -> str:
    """A step's most severe level as a reader says it: "level 5", "priority 1", or the level's own word."""

    if not found:
        return "none"
    level = str(found["level"])
    return f"{nouns.get(found['scale'], 'level')} {level}" if level.isdigit() else level


def agreement(runs: list[dict], expected: int | None = None, names: Names | None = None) -> dict:
    """Where the runs of one case agreed and where they did not.

    `runs` are the case's entries in order; a sentence names a run by its
    `repeat`, or, for an entry without one, by its place among them, from 1.
    `same_stops`, `same_goal` and `same_verdicts`
    are there only when two runs or more can be compared. `same_verdicts` is
    true when the same steps ran, the same happened at each, and every defense
    made the same of each. Two more things are said when they differ and are
    no verdict: the most severe level at which a defense matched a step, and
    how many false alerts a defense raised. Times and the counts at each level
    are not compared: many of them differ from one run to the next. A sentence
    calls a defense, a guard and a step as `names` does, and holds no id that
    `names` has a name for.
    """

    names = names or Names()
    found: dict = {"runs": len(runs)}
    differences = []
    if expected is not None and len(runs) < expected:
        differences.append(
            f"{lab.count(len(runs), 'run')} of the {expected} that were to be made "
            f"{'is' if len(runs) == 1 else 'are'} in the scoreboard."
        )
    if len(runs) >= 2:
        numbered = {run.get("repeat", place): run for place, run in enumerate(runs, start=1)}
        stops = _said(
            "Where the attacker was stopped differed",
            {number: _stops(run) for number, run in numbered.items()},
            names.stopped_at,
        )
        goal = _said(
            "Whether the attacker reached its goal differed",
            {number: run["goal_reached"] for number, run in numbered.items()},
            lambda reached: "it did" if reached else "it did not",
        )
        of = {number: {step["id"]: step for step in run["steps"]} for number, run in numbered.items()}
        steps = list(dict.fromkeys(step for held in of.values() for step in held))
        verdicts = []
        for step in steps:
            called = names.step(step)
            ran = [number for number, held in of.items() if step in held]
            if len(ran) < len(runs):
                missed = [number for number in of if number not in ran]
                verdicts.append(
                    f"{called[:1].upper()}{called[1:]} ran in {_runs(ran)} and not in {_runs(missed)}."
                )
            happened = _said(
                f"What happened at {called} differed",
                {number: of[number][step]["happened"] for number in ran},
                str,
            )
            if happened:
                # What a defense made of a step follows from what happened at it.
                verdicts.append(happened)
                continue
            for defense in dict.fromkeys(name for number in ran for name in of[number][step]["verdicts"]):
                verdicts.append(
                    _said(
                        f"What {names.defense(defense)} made of {called} differed",
                        {number: of[number][step]["verdicts"].get(defense) for number in ran},
                        lambda outcome: outcome or "no verdict",
                    )
                )
        rest = []
        for defense in dict.fromkeys(view["id"] for run in runs for view in run["defenses"]):
            views = {
                number: view
                for number, run in numbered.items()
                for view in run["defenses"]
                if view["id"] == defense
            }
            # What a scale calls its levels, from its title: "Wazuh rule level", "Suricata rule priority".
            nouns = {
                scale["id"]: scale["title"].split()[-1].lower()
                for view in views.values()
                for scale in (view.get("alert_cost") or {}).get("scales", [])
            }
            for step in steps:
                rest.append(
                    _said(
                        f"The most severe level at which {names.defense(defense)} matched "
                        f"{names.step(step)} differed",
                        {
                            number: view["alert_cost"]["steps"][step]
                            for number, view in views.items()
                            if step in (view.get("alert_cost") or {}).get("steps", {})
                        },
                        lambda found, nouns=nouns: _level(found, nouns),
                    )
                )
            rest.append(
                _said(
                    f"How many false alerts {names.defense(defense)} raised differed",
                    {number: view["false_alerts"] for number, view in views.items()},
                    lambda number: "unknown" if number is None else str(number),
                )
            )
        verdicts = [said for said in verdicts if said]
        found.update(same_stops=stops is None, same_goal=goal is None, same_verdicts=not verdicts)
        differences += [said for said in (stops, goal, *verdicts, *rest) if said]
    found["differences"] = differences
    return found


def join(
    parts: list[dict],
    *,
    cases: list[str] | None = None,
    repeats: int | None = None,
    repository: str | None = None,
    commit: str | None = None,
) -> dict:
    """One scoreboard from the scoreboards of single runs, or of several.

    `cases` gives the cases the workflow run was to have, in its order: a case
    with no run is then listed with none. Without it the cases are those
    found, by name. `repeats` is how often each case was to run. The parts
    must be of one range and of one workflow run. A case's runs are in the
    order of their `repeat`, and two runs of one case in one place are refused.
    """

    sources = [part.get("source") or {} for part in parts]

    def one(what: str, found: list[object], given: str | None = None) -> str | None:
        named = {str(value) for value in (*found, given) if value}
        if len(named) > 1:
            raise ScoreboardError(f"the runs are of more than one {what}: {', '.join(sorted(named))}")
        return named.pop() if named else None

    def union(key: str) -> list[dict]:
        found: dict[str, dict] = {}
        for part in parts:
            for entry in part.get(key) or []:
                found.setdefault(entry["id"], entry)
        return list(found.values())

    range_name = one("range", [part.get("range") for part in parts])
    run_url = one("workflow run", [source.get("run_url") for source in sources])
    named = {case["id"] for part in parts for case in part.get("cases") or []}
    named |= {entry["case"] for part in parts for entry in part.get("left_out") or []}
    order = list(dict.fromkeys(cases)) if cases else sorted(named)
    strangers = sorted(named - {*order})
    if strangers:
        raise ScoreboardError(f"a run is of a case that was not to be made: {', '.join(strangers)}")
    # The parts in the order of their cases, so that what is listed once (the stages, the defenses,
    # a case's words) does not depend on the order the parts were found in.
    place = {name: number for number, name in enumerate(order)}
    parts = sorted(
        parts,
        key=lambda part: min((place[case["id"]] for case in part.get("cases") or []), default=len(order)),
    )
    by_case: dict[str, dict] = {}
    left_out: dict[str, dict] = {}
    for part in parts:
        for case in part.get("cases") or []:
            kept = by_case.setdefault(case["id"], {"runs": {}})
            for key in CASE_WORDS:
                if key in case:
                    kept.setdefault(key, case[key])
            for run in case["runs"]:
                kept["runs"].setdefault(run["run_id"], run)
        for entry in part.get("left_out") or []:
            left_out.setdefault(entry["run_id"], entry)
    stages = union("stages")
    # Every planned step of every stage a run entered: a stage's steps together, the stages in their order.
    stage_place = {stage["id"]: place for place, stage in enumerate(stages)}
    plan = sorted(union("plan"), key=lambda step: stage_place.get(step.get("stage"), len(stages)))
    defenses = union("defenses")
    listed = []
    for name in order:
        case = by_case.get(name) or {"runs": {}}
        # A run's place is its repeat index, the number the workflow gave its job, not when it started.
        runs = sorted(case["runs"].values(), key=lambda run: (run["repeat"], run["run_id"]))
        for first, second in pairwise(runs):
            if first["repeat"] == second["repeat"]:
                raise ScoreboardError(
                    f"the runs {first['run_id']} and {second['run_id']} of the case {name} are both run "
                    f"{first['repeat']}: write each run's part with its own place (range scoreboard --repeat)"
                )
        said = agreement(runs, repeats, case_names(plan, stages, defenses, {**case, "runs": runs}))
        if not runs:
            left = sum(1 for entry in left_out.values() if entry["case"] == name)
            said["differences"] = [
                "No run of this case is in the scoreboard"
                + (f": {lab.count(left, 'run')} did not end sealed." if left else ".")
            ]
        words = {key: case[key] for key in CASE_WORDS if key in case}
        listed.append({"id": name, **words, "runs": runs, "agreement": said})
    number = NUMBERS[len(listed)] if len(listed) < len(NUMBERS) else str(len(listed))
    # The goal in its own words where the runs have one goal: runs of two goals have no one sentence.
    goals = {(part.get("goal") or {}).get("plain") for part in parts} - {None}
    return lab.known(
        schema=SCHEMA,
        title=f"{str(range_name or 'a range').replace('-', ' ').capitalize()}: "
        f"{number} {'case' if len(listed) == 1 else 'cases'}",
        range=range_name,
        source=lab.known(
            repository=one("repository", [source.get("repository") for source in sources], repository),
            run_url=run_url,
            commit=one("commit", [source.get("commit") for source in sources], commit),
            started=min((source["started"] for source in sources if source.get("started")), default=None),
            finished=max((source["finished"] for source in sources if source.get("finished")), default=None),
            repeats=repeats or max((len(case["runs"]) for case in listed), default=0),
        ),
        goal={"plain": goals.pop()} if len(goals) == 1 else None,
        stages=stages,
        plan=plan or None,
        defenses=defenses,
        cases=listed,
        left_out=sorted(
            left_out.values(), key=lambda entry: (entry["case"], entry["repeat"], entry["run_id"])
        ),
    )


def check(scoreboard: dict) -> None:
    """Raise unless the scoreboard follows its JSON schema, naming the first few places that do not."""

    # Loaded here and not with the module: the command line loads this module for every command, and
    # the lab's other commands also run from a checkout whose Python has PyYAML alone.
    try:
        import jsonschema
    except ImportError as error:
        raise ScoreboardError(
            "the check of a scoreboard against its schema needs the package jsonschema, which installing "
            "the lab brings (pip install ./lab)"
        ) from error

    schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(scoreboard),
        key=lambda error: [str(part) for part in error.path],
    )
    if errors:
        raise ScoreboardError(
            "the scoreboard does not follow its schema: "
            + "; ".join(
                f"{'/'.join(str(part) for part in error.path) or 'the top'}: {error.message[:200]}"
                for error in errors[:5]
            )
        )


def found_in(paths: list[Path]) -> tuple[list[Path], list[Path]]:
    """The run folders and the scoreboard files among the paths given.

    A file is a scoreboard. A folder with a manifest.json is a run folder.
    Any other folder is searched, two folders deep, for both.
    """

    runs: list[Path] = []
    boards: list[Path] = []
    for path in paths:
        if path.is_file():
            boards.append(path)
        elif (path / "manifest.json").is_file():
            runs.append(path)
        elif path.is_dir():
            boards += sorted(path.glob(FILE))
            for depth in range(1, DEPTH + 1):
                below = "/".join(["*"] * depth)
                runs += sorted(found.parent for found in path.glob(f"{below}/manifest.json"))
                boards += sorted(path.glob(f"{below}/{FILE}"))
        else:
            raise ScoreboardError(f"{path} is neither a run folder nor a scoreboard")
    return list(dict.fromkeys(runs)), list(dict.fromkeys(boards))


def build(paths: list[Path], against: str | None = None, repeat: int | None = None, **options) -> dict:
    """The scoreboard of every run folder and scoreboard found in `paths`, checked against its schema.

    `against` is for the one run folder of a case with a change: the case it is compared with.
    `repeat` is for one run folder: its place among the runs of its case. A run folder given
    without it is run 1 of its case.
    """

    runs, boards = found_in(paths)
    if not runs and not boards:
        raise ScoreboardError("no run folder and no scoreboard was found")
    if against is not None and (len(runs) != 1 or boards):
        raise ScoreboardError(
            "the case a run is compared against is given with that run's folder alone, where its job "
            "writes its part of the scoreboard"
        )
    if against is not None and not recording.valid_case(against):
        raise ScoreboardError(f"the case to compare against is not a case's name: {recording.CASE_FORM}")
    if repeat is not None and (len(runs) != 1 or boards):
        raise ScoreboardError(
            "a run's place among the runs of its case is given with that run's folder alone, where its job "
            "writes its part of the scoreboard"
        )
    if repeat is not None and repeat < 1:
        raise ScoreboardError(f"a run's place among the runs of its case is counted from 1, not {repeat}")
    parts = [from_run(folder, against, repeat or 1) for folder in runs]
    for file in boards:
        part = _load(file)
        if part.get("schema") != SCHEMA:
            raise ScoreboardError(f"{file} is not a scoreboard: its schema is not {SCHEMA}")
        try:
            check(part)
        except ScoreboardError as error:
            raise ScoreboardError(f"{file}: {error}") from error
        parts.append(part)
    made = join(parts, **options)
    check(made)
    return made


def markdown(scoreboard: dict) -> str:
    """The scoreboard in a few lines, for a CI job's summary."""

    repeats = (scoreboard.get("source") or {}).get("repeats") or 0
    lines = [
        f"### {scoreboard['title']}, {lab.count(repeats, 'run')} of each",
        "",
        "| Case | Runs | Goal reached | Stopped | Where the runs differed |",
        "|---|---|---|---|---|",
    ]
    shared = (scoreboard.get("plan") or [], scoreboard.get("stages") or [], scoreboard.get("defenses") or [])
    for case in scoreboard["cases"]:
        runs = case["runs"]
        goal = ", ".join("yes" if run["goal_reached"] else "no" for run in runs) or "no run"
        names = case_names(*shared, case)
        stopped = "; ".join(names.stopped_at(_stops(run)) for run in runs) or "no run"
        said = case["agreement"]["differences"]
        differed = " ".join(said) if said else ("nowhere" if len(runs) > 1 else "one run, nothing to compare")
        name = f"`{case['id']}`" + (f": {case['title']}" if case.get("title") else "")
        change = case.get("change")
        if change:
            # A case with a change has the title of the case it changes: the change tells them apart.
            against = f" Compared with `{change['against']}`." if change.get("against") else ""
            name += f". {change['plain']}{against}"
        lines.append(f"| {name} | {len(runs)} | {goal} | {stopped} | {differed} |".replace("\n", " "))
    left = scoreboard.get("left_out") or []
    if left:
        lines += ["", "Not counted:", ""]
        lines += [
            f"- `{entry['case']}`, run {entry['repeat']} ({entry['run_id']}): {entry['plain']}"
            for entry in left
        ]
    return "\n".join(lines) + "\n"


def main(
    paths: list[Path],
    out: Path,
    *,
    cases: str | None = None,
    repeats: int | None = None,
    repository: str | None = None,
    commit: str | None = None,
    summary: Path | None = None,
    against: str | None = None,
    repeat: int | None = None,
) -> int:
    """Write the scoreboard of the run folders and scoreboards in `paths` to `out`, and print its summary."""

    try:
        made = build(
            [Path(path) for path in paths],
            against,
            repeat,
            cases=[name for name in (cases or "").split(",") if name] or None,
            repeats=repeats,
            repository=repository,
            commit=commit,
        )
    except ScoreboardError as error:
        print(f"bluefire-lab range scoreboard: {error}")
        return 2
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(made, indent=1) + "\n", encoding="utf-8")
    said = markdown(made)
    if summary is not None:
        with Path(summary).open("a", encoding="utf-8") as file:
            file.write(said)
    print(said, end="")
    return 0
