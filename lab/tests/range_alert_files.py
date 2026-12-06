"""Judge kept range runs from plain files of their own alerts, beside what each run's own judging said.

For each run folder and each defense that judged it, the lab's two commands write the defense's alerts as
plain files, every alert and only the alerts at a level that its judging counts, and judge the run from
each:

    bluefire-lab range alerts RUN --defense ID [--counting] --out FILE
    bluefire-lab range alert-file RUN FILE --defense ID --out REPORT

What they answer is laid beside the run's own judging in two flat tables: a row for each file, and a row
for each step under each defense. Nothing here asks the two ways of judging to agree. Three things fail
it, because they would mean the tools are broken: a command that refuses, a file of counting alerts with
no line on a step that the run's judging counted as alerted, and a file of every alert with another
number of lines than the caller gave.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from pathlib import Path

from bluefire_lab import __main__ as cli
from bluefire_lab.range import alert_file
from bluefire_lab.report import count

# What a run's own judging made of a step, by the word its manifest has for it.
FULL = {
    "alert": "alerted",
    "telemetry only": "seen without an alert",
    "no telemetry": "not seen",
    "not applicable": "not run",
}
# The two plain files of a defense: what each is called, its name in a row, and the converter's flag.
FILES = (("every alert", "every_alert", ()), ("counting alerts", "counting_alerts", ("--counting",)))
# What the run's own judging had tied a placed line to, as the command names it and as a row does.
TIES = {
    "same step": "placed_and_tied_to_that_step",
    "another step": "placed_and_tied_to_another_step",
    "ordinary activity": "placed_and_tied_to_ordinary_activity",
    "neither": "placed_and_tied_to_neither",
}


def need(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def lab(*arguments: str) -> None:
    """One command of the lab's command line. What it prints goes to standard error, into the job's log."""

    with contextlib.redirect_stdout(sys.stderr):
        code = cli.main(["range", *arguments])
    need(code == 0, f"`bluefire-lab range {' '.join(arguments)}` refused, with exit code {code}")


def judged(run: Path, work: Path) -> tuple[dict, list[dict], list[dict]]:
    """One run folder: what it is, a row for each plain file of each defense, and a row for each step
    under each defense."""

    manifest = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
    case = manifest.get("case")
    need(isinstance(case, str) and bool(case), f"{run}: the manifest names no case")
    folder = work / case
    need(not folder.exists(), f"{run}: {folder} is there already, from another run of the case {case}")
    folder.mkdir(parents=True)
    files: list[dict] = []
    steps: list[dict] = []
    for defense in manifest["score"]["defenses"]:
        if defense.get("judged") is not True:
            continue
        name = defense["id"]
        rows = {
            step["id"]: {
                "case": case,
                "defense": name,
                "step": step["id"],
                "full_judging": FULL[step["visibility"]],
            }
            for step in defense["steps"]
        }
        for title, key, flags in FILES:
            plain, told = folder / f"{name}.{key}.jsonl", folder / f"{name}.{key}.json"
            lab("alerts", str(run), "--defense", name, *flags, "--out", str(plain))
            lab("alert-file", str(run), str(plain), "--defense", name, "--out", str(told))
            report = json.loads(told.read_text(encoding="utf-8"))
            # The command says what the run tied each placed line to when the file is the run's own.
            # A file with no line has none placed.
            ties = report.get("lines_placed_by_native_tie")
            need(
                ties is not None or report["alert_lines"] == 0,
                f"{case}, {name}: the command did not take the file of {title} for the run's own",
            )
            files.append(
                {
                    "case": case,
                    "defense": name,
                    "file": title,
                    "lines": report["alert_lines"],
                    "placed_on_a_step": report["lines_placed_on_a_step"],
                    "ambiguous": len(report["ambiguous_alert_lines"]),
                    "outside_every_window": report["lines_outside_every_window"],
                    "on_a_host_no_step_has": report["lines_on_no_step_host"],
                    **{column: (ties or {}).get(tie, 0) for tie, column in TIES.items()},
                }
            )
            for step in report["steps"]:
                rows[step["step"]].update(
                    {
                        key: step["alert_file"],
                        f"{key}_lines_placed": step["lines_placed_by_host_and_time"],
                        f"{key}_lines_placed_and_tied_to_the_step": step.get(
                            "lines_placed_native_same_step", 0
                        ),
                    }
                )
        steps += rows.values()
    about = {
        "case": case,
        "run_id": manifest.get("run_id"),
        "run_url": manifest.get("run_url"),
        "steps": len(manifest["path"]["steps"]),
    }
    return about, files, steps


def measure(runs: list[Path], work: Path) -> dict:
    """The two tables of some run folders, which must be different cases of one hosted run."""

    cases, files, steps = [], [], []
    for run in runs:
        about, some, more = judged(Path(run), Path(work))
        cases.append(about)
        files += some
        steps += more
    urls = {about.pop("run_url") for about in cases}
    need(len(urls) == 1 and all(urls), "the run folders are not cases of one hosted run")
    return {
        "source_run": urls.pop(),
        "method": alert_file.METHOD,
        "limitation": alert_file.LIMITATION,
        "cases": cases,
        "files": files,
        "steps": steps,
    }


def problems(found: dict, expected: dict[str, list[int]]) -> list[str]:
    """What would mean the tools are broken. A difference between the two ways of judging is not one."""

    said = [
        f"{row['case']}, {row['defense']}: the file of counting alerts has no line on {row['step']}, which "
        "the run's own judging counted as alerted"
        for row in found["steps"]
        if row["full_judging"] == "alerted" and row["counting_alerts"] == "not alerted"
    ]
    for case, lines in expected.items():
        got = [row["lines"] for row in found["files"] if (row["case"], row["file"]) == (case, "every alert")]
        if got != lines:
            said.append(f"{case}: the files of every alert have {got} lines, and {lines} were expected")
    return said


def cell(steps: list[dict], column: str) -> str:
    """The steps that one way of judging calls alerted, and the steps it leaves undecided."""

    alerted = [step["step"] for step in steps if step[column] == "alerted"]
    undecided = [step["step"] for step in steps if step[column] == "undecided"]
    said = f"{len(alerted)}: {', '.join(alerted)}" if alerted else "0"
    return said + (f"; undecided {len(undecided)}: {', '.join(undecided)}" if undecided else "")


def listed(rows: list[dict]) -> str:
    """Some steps, each under its defense: how many, and which."""

    if not rows:
        return "no step"
    under: dict[str, list[str]] = {}
    for row in rows:
        under.setdefault(row["defense"], []).append(row["step"])
    return (
        f"{count(len(rows), 'step')} ("
        + "; ".join(f"`{name}` {', '.join(steps)}" for name, steps in under.items())
        + ")"
    )


def words(found: dict) -> str:
    """The tables as Markdown, for the job's summary: one table a case, and under it what it adds up to."""

    lines = []
    for about in found["cases"]:
        steps = [row for row in found["steps"] if row["case"] == about["case"]]
        every, counting = (
            [row for row in found["files"] if (row["case"], row["file"]) == (about["case"], title)]
            for title, _, _ in FILES
        )
        lines += [
            f"### Plain alert files beside the full judging: `{about['case']}`",
            "",
            f"Range run `{about['run_id']}` with {count(about['steps'], 'step')}, read from the hosted run "
            f"{found['source_run']}. The full judging is the run's own: it read the run's events, tied each "
            "alert to a step on evidence, and counted only an alert at a level that counts (the range's alert "
            "level for the manager's rules, high or critical for a rule set's). Each plain file holds one "
            "defense's alerts of the same run: every alert, or only the alerts at such a level. A line of a "
            "file is placed on a step by its host and time alone.",
            "",
            "| Defense | Steps alerted: full judging | Steps alerted: file of every alert | Steps alerted: file "
            "of counting alerts | Lines of the file of every alert placed on a step | Of those, tied to that "
            "step by the full judging |",
            "|---|---|---|---|---|---|",
        ]
        for row in every:
            mine = [step for step in steps if step["defense"] == row["defense"]]
            lines.append(
                f"| `{row['defense']}` | {cell(mine, 'full_judging')} | {cell(mine, 'every_alert')} | "
                f"{cell(mine, 'counting_alerts')} | {row['placed_on_a_step']} of {row['lines']} | "
                f"{row['placed_and_tied_to_that_step']} |"
            )
        more = [row for row in steps if row["every_alert"] == "alerted" and row["full_judging"] != "alerted"]
        differing = [
            row
            for row in steps
            if row["counting_alerts"] != "undecided"
            and (row["counting_alerts"] == "alerted") != (row["full_judging"] == "alerted")
        ]
        total = {column: sum(row[column] for row in every) for column in ("placed_on_a_step", *TIES.values())}
        full = {word: sum(row["full_judging"] == word for row in steps) for word in FULL.values()}
        lines += [
            "",
            f"- The files of every alert said alerted on {listed(more)} that the full judging did not count "
            f"as alerted. On {sum(row['counting_alerts_lines_placed'] == 0 for row in more)} of them the file "
            "of counting alerts placed no line, so every line placed there is below the level that counts. On "
            f"{sum(row['every_alert_lines_placed_and_tied_to_the_step'] == 0 for row in more)} of them the "
            "full judging had tied none of the placed lines to that step.",
            f"- Of the {total['placed_on_a_step']} lines that the files of every alert placed on a step, the "
            f"full judging had tied {total['placed_and_tied_to_that_step']} to that step, "
            f"{total['placed_and_tied_to_another_step']} to another step, "
            f"{total['placed_and_tied_to_ordinary_activity']} to ordinary activity and "
            f"{total['placed_and_tied_to_neither']} to neither (the engine's own work, a cleanup, or nothing).",
            f"- The files of counting alerts hold {sum(row['lines'] for row in counting)} lines, "
            f"{sum(row['placed_on_a_step'] for row in counting)} of them placed on a step and "
            f"{sum(row['placed_and_tied_to_that_step'] for row in counting)} of those tied to that step by "
            f"the full judging. They differ from the full judging on {listed(differing)}.",
            "- Left undecided, with no line but ambiguous ones: by the files of every alert "
            f"{listed([row for row in steps if row['every_alert'] == 'undecided'])}, by the files of counting "
            f"alerts {listed([row for row in steps if row['counting_alerts'] == 'undecided'])}.",
            f"- Under the {count(len(every), 'defense')} the full judging has {full['alerted']} step answers as "
            f"alerted, {full['seen without an alert']} as seen without an alert, {full['not seen']} as not seen "
            f"and {full['not run']} as not run. A file of alerts cannot tell the middle two apart: neither is "
            "an alert.",
            "",
        ]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Judge kept range runs from plain files of their own alerts."
    )
    parser.add_argument("out", type=Path, help="the JSON file to write")
    parser.add_argument(
        "work", type=Path, help="a folder to make for the plain files and the reports the command writes"
    )
    parser.add_argument("runs", type=Path, nargs="+", help="run folders: different cases of one hosted run")
    parser.add_argument(
        "--every-alert-lines",
        action="append",
        default=[],
        metavar="CASE=N,N,...",
        help="the lines that the files of every alert of a case must have, one number a defense, in the "
        "run's order",
    )
    options = parser.parse_args(argv)
    try:
        expected = {
            case: [int(number) for number in numbers.split(",")]
            for case, _, numbers in (given.partition("=") for given in options.every_alert_lines)
        }
        found = measure(options.runs, options.work)
        options.out.write_text(json.dumps(found, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"plain alert files could not be judged: {error}", file=sys.stderr)
        return 1
    print(words(found))
    wrong = problems(found, expected)
    for problem in wrong:
        print(problem, file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
