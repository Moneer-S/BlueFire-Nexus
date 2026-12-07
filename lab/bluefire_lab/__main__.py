"""Command line of the lab: run, evaluate, report, recording, replay, compare, pair, atomic, range."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import atomic, compare, evaluate, pair, recording, replay, report, run
from .range import active_response
from .range import alert_file as range_alert_file
from .range import engine as range_engine
from .range import fail2ban as range_fail2ban
from .range import modsecurity as range_modsecurity
from .range import outside as range_outside
from .range import outside_recording as range_outside_recording
from .range import retain as range_retain
from .range import retained as range_retained
from .range import scoreboard as range_scoreboard
from .range import seen as range_seen


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bluefire-lab", description=__import__("bluefire_lab").__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    running = commands.add_parser("run", help="run the pinned tests on this machine, a disposable CI runner")
    running.add_argument("--tests", type=Path, required=True, help="the list of pinned tests")
    running.add_argument("--atomics", type=Path, required=True, help="atomics folder of Atomic Red Team")
    running.add_argument("--executor", type=Path, required=True, help="checkout of Invoke-AtomicRedTeam")
    running.add_argument("--sensor-config", type=Path, required=True, help="Sysmon configuration file")
    running.add_argument("--audit-rules", type=Path, help="auditd rules to load, so that auditd records too")
    running.add_argument("--account", default="bluefire-lab", help="unprivileged account the tests run as")
    running.add_argument("--out", type=Path, required=True, help="folder for run.json and sysmon.txt")

    evaluating = commands.add_parser("evaluate", help="compute results.json from the files of a run")
    evaluating.add_argument("folder", type=Path, help="folder with run.json, sysmon.txt and rules/")
    evaluating.add_argument("--engine", type=Path, required=True, help="the Zircolite program")

    reporting = commands.add_parser("report", help="write report.html and summary.md from results.json")
    reporting.add_argument("folder", type=Path, help="folder with results.json")

    replaying = commands.add_parser(
        "recording", help="write recording.json, the run as one file that can be replayed"
    )
    replaying.add_argument("folder", type=Path, help="folder with run.json and results.json")
    replaying.add_argument("--run-url", help="address of the CI run that made the files")
    replaying.add_argument(
        "--tests", type=Path, help="the list of pinned tests, for a run made before it recorded plain words"
    )

    paging = commands.add_parser(
        "replay", help="write the single replay page of a recording, from the app's page template"
    )
    paging.add_argument("recording", type=Path, help="the recording.json a run of the lab wrote")
    paging.add_argument(
        "--template", type=Path, required=True, help="the app's page template, bluefire/ui/replay.html"
    )
    paging.add_argument(
        "--out", type=Path, required=True, help="the page to write, a file that does not exist"
    )

    comparing = commands.add_parser(
        "compare", help="say what differs between two recordings, and whether one declared change explains it"
    )
    comparing.add_argument("before", type=Path, help="the recording.json of the run before the change")
    comparing.add_argument("after", type=Path, help="the recording.json of the run after it")
    comparing.add_argument("--out", type=Path, required=True, help="folder for delta.json and delta.md")
    comparing.add_argument(
        "--change",
        help="the one thing changed between the runs: sensors:<sensor id> for a sensor's settings, "
        "or detectors:<detector id> for a rule set, such as detectors:lab; leave out, or give it empty, "
        "when nothing was",
    )
    comparing.add_argument(
        "--two-runners",
        action="store_true",
        help="the two runs were made side by side in one CI run, each on a fresh runner of its own",
    )
    comparing.add_argument(
        "--one-run",
        action="store_true",
        help="the two recordings are of one run, its telemetry evaluated twice with two sets of the lab's "
        "rules; refused unless everything else in them is the same",
    )

    pairing = commands.add_parser(
        "pair",
        help="say whether the defense a run loads differs from the base commit's and how the change is "
        "shown: pair=no, rules (one run evaluated twice) or runs (two runs), the sides to run and the one "
        "change to declare, as name=value lines",
    )
    pairing.add_argument(
        "--base",
        type=Path,
        help="the lab folder of a checkout of the base commit; leave out when there is none",
    )
    pairing.add_argument("head", type=Path, help="the lab folder of the commit under test")

    atomic_tests = commands.add_parser("atomic", help="read published Atomic Red Team tests as upstream does")
    atomic_commands = atomic_tests.add_subparsers(dest="atomic_command", required=True)
    vectors = atomic_commands.add_parser(
        "argv", help="write the argument vectors upstream starts for every step of a range's path"
    )
    vectors.add_argument("spec", type=Path, help="the range's spec file, such as lab/range/range-one.yaml")
    vectors.add_argument(
        "--atomics", type=Path, required=True, help="atomics folder of Atomic Red Team at the spec's commit"
    )
    vectors.add_argument("--out", type=Path, required=True, help="the JSON file to write")

    ranging = commands.add_parser(
        "range",
        help="bring a range up from its spec file, seal it, run its path of published tests, and take it down",
    )
    actions = ranging.add_subparsers(dest="action", required=True)
    bringing = actions.add_parser(
        "run",
        help="create the range, prove it is sealed, run the spec's path of published tests inside it when the "
        "spec has one and score what the defense saw, then take it down again (exit 1: refused, not ready, an "
        "engine error or plants not in place; 3: the seal failed; 4: the run was made invalid)",
    )
    bringing.add_argument(
        "spec", type=Path, help="the range's spec file, for example lab/range/seal-check.yaml"
    )
    bringing.add_argument(
        "--out",
        type=Path,
        required=True,
        help="new folder for seal.json and manifest.json; with a defense also score.md, and with a path "
        "path.md and, when it can be written, recording.json",
    )
    bringing.add_argument(
        "--hold",
        type=float,
        default=0,
        help="seconds to keep the sealed range up after the path, before the seal is checked again",
    )
    bringing.add_argument(
        "--route",
        metavar="NAME",
        help="named route to run; without it a named path uses its declared default",
    )
    bringing.add_argument(
        "--case",
        metavar="NAME",
        help="the name of this run among the cases a workflow compares, such as ssh-fail2ban; the "
        "recording carries it with a title made from the route and the guards that were on",
    )
    bringing.add_argument(
        "--ssh-response-mode",
        choices=active_response.MODES,
        default=active_response.OFF,
        help="enable the declared Wazuh account response; default: off",
    )
    bringing.add_argument(
        "--fail2ban-mode",
        choices=range_fail2ban.MODES,
        default=range_fail2ban.OFF,
        help="run the stock fail2ban sshd jail on its declared host; default: off",
    )
    bringing.add_argument(
        "--web-firewall-mode",
        choices=range_modsecurity.MODES,
        default=range_modsecurity.DETECTION,
        help="run a configured ModSecurity/OWASP CRS host in detection or blocking mode (default: detection)",
    )
    bringing.add_argument(
        "--web-firewall-paranoia-level",
        type=int,
        choices=range_modsecurity.PARANOIA_LEVELS,
        default=range_modsecurity.DEFAULT_PARANOIA_LEVEL,
        help="select OWASP CRS paranoia level 1 or 2; level 2 requires blocking mode (default: 1)",
    )
    bringing.add_argument(
        "--build-context",
        type=Path,
        help="an exact context previously written by range render and baked for these guard modes",
    )
    bringing.add_argument(
        "--prepared",
        type=Path,
        metavar="FOLDER",
        help="a folder that range prepare wrote: the run reads from it what it would fetch, checks each file "
        "against the same lock, and reads nothing from the network; it pulls and builds no image, so give "
        "--build-context too",
    )
    bringing.add_argument(
        "--wazuh-raised-rules",
        type=Path,
        metavar="FILE",
        help='a local rules file that raises stock Wazuh rules with overwrite="yes" and adds none, such as '
        "lab/rules/wazuh-raised/raised_rules.xml: the manager loads it, and the run's records name the "
        "defense for what it then is; without it the manager runs its stock rules",
    )
    bringing.add_argument(
        "--plant",
        choices=range_engine.PLANTS,
        help="plant one break, to show that the seal catches it; the run then fails",
    )
    bringing.add_argument(
        "--engine",
        type=Path,
        help="the Zircolite program: with it, the rule sets of the spec's defenses judge the run after it; "
        "without it those defenses are not judged, and score.md says so",
    )
    bringing.add_argument(
        "--suricata-image",
        metavar="IMAGE",
        help="a pinned Suricata image already present locally: with it, packet rule sets judge the retained "
        "captures after the range ends; the evaluator never pulls it or joins a network",
    )
    bringing.add_argument(
        "--outside-attacker",
        metavar="COMMAND",
        help="hand the sealed range to this command in place of running the path: where the path would start, "
        "the engine writes handoff.json into the run's folder, starts the command with that file's path as "
        "its last argument, waits for it to end and then goes on as after a path",
    )
    bringing.add_argument(
        "--outside-attacker-seconds",
        type=float,
        default=range_outside.DEFAULT_SECONDS,
        metavar="SECONDS",
        help="how long the outside attacker's command may take before the engine stops it "
        f"(default: {range_outside.DEFAULT_SECONDS})",
    )
    watching = actions.add_parser(
        "seen",
        help="write what the range saw of the attacker in a finished run folder as one plain file of lines by "
        "time: the connections its packet capture saw arrive from the attacker host's address, every alert "
        "of every defense, and the log lines that name that address",
    )
    watching.add_argument("folder", type=Path, help="the folder a run of `range run` wrote")
    watching.add_argument(
        "--out", type=Path, help="the file to write (default: seen.jsonl in the run's folder)"
    )
    alerting = actions.add_parser(
        "alert-file",
        help="judge plain alert files against the exact hosts and step windows of a finished scripted run "
        "that ended sealed: each line is placed on a step by its host and time alone, so the report counts "
        "lines placed on a step, which is not the same as alerts about the step",
    )
    alerting.add_argument(
        "folder",
        type=Path,
        help="finished folder that `range run` wrote with recorded path steps, of a run that ended sealed",
    )
    alerting.add_argument(
        "alerts",
        type=Path,
        nargs="+",
        help="JSONL files whose lines have exactly time, host, rule, severity and product, each a string: "
        "host is the range's short host name, such as web, and time is an ISO 8601 time with its zone on "
        "the clock of the machine that hosted the range",
    )
    alerting.add_argument(
        "--defense", required=True, help="native defense id whose per-step alert answers are compared"
    )
    alerting.add_argument(
        "--out",
        type=Path,
        required=True,
        help="the JSON comparison report to write, outside the run folder and not over an alert file: for each "
        "step, what the files say of it and the number of lines placed on it by host and time, which is not "
        "a number of alerts about the step",
    )
    exporting = actions.add_parser(
        "alerts",
        help="write the alerts of one defense of a finished run folder as a plain alert file that `range "
        "alert-file` reads, one line an alert with time, host, rule, severity and product and nothing added",
    )
    exporting.add_argument("folder", type=Path, help="the folder a run of `range run` wrote")
    exporting.add_argument(
        "--defense", required=True, help="the id of a defense that judged the run, such as sigma-public"
    )
    exporting.add_argument(
        "--counting",
        action="store_true",
        help="write only the alerts at a level that the run's judging counts as an alert for that defense; "
        "without it, every alert of its rules",
    )
    exporting.add_argument(
        "--out", type=Path, required=True, help="the plain alert file to write, outside the run folder"
    )
    recorded = actions.add_parser(
        "outside",
        help="write the recording of a run whose range was handed to an outside attacker, from its three "
        "records and never from a script of the attacker's steps: each reply of the gateway's record that "
        "asked for something to be run is a step, with what crossed the box's port during it and what each "
        "defense made of it; judging writes the run folder's ECS lines again with those steps",
    )
    recorded.add_argument(
        "folder", type=Path, help="the folder a run of `range run --outside-attacker` wrote"
    )
    recorded.add_argument("--gateway", type=Path, required=True, help="the gateway's record, gateway.jsonl")
    recorded.add_argument("--edge", type=Path, required=True, help="the record of the box's port, edge.jsonl")
    recorded.add_argument(
        "--attacker",
        choices=range_outside_recording.KINDS,
        required=True,
        help="what was in the box: stand-in for the scripted stand-in with no AI in it, agent for an attack "
        "tool with a model; the recording says so wherever the run appears",
    )
    recorded.add_argument("--name", help="the attack tool's name, for --attacker agent")
    recorded.add_argument(
        "--engine",
        type=Path,
        help="the Zircolite program, which evaluates the rule sets in the run's folder; without it the "
        "defenses that run them are not judged",
    )
    recorded.add_argument(
        "--suricata-image",
        metavar="IMAGE",
        help="a pinned Suricata image already present locally, for the defenses that judge the retained "
        "packet captures; the evaluator never pulls it or joins a network",
    )
    recorded.add_argument(
        "--out",
        type=Path,
        help="the recording to write (default: recording.json in the run's folder); outside-actions.json, "
        "the actions as they were judged, is written beside it",
    )
    laid_beside = actions.add_parser(
        "outside-beside",
        help="lay the verdicts on an outside attacker's actions beside those of a run whose steps the engine "
        "ran itself, step for action in their order, as a Markdown table: a check for an attacker that types "
        "a scripted route's steps, as the stand-in does",
    )
    laid_beside.add_argument("outside", type=Path, help="the recording `range outside` wrote")
    laid_beside.add_argument("scripted", type=Path, help="the recording of a run of the same route's steps")
    laid_beside.add_argument("--out", type=Path, help="a file for the table, which is printed too")
    removing = actions.add_parser(
        "down",
        help="remove the containers and networks that carry both the spec's prefix and its range label",
    )
    removing.add_argument("spec", type=Path, help="the range's spec file")
    rendering = actions.add_parser(
        "render", help="write the Dockerfile and bake file that build the range's images, and build nothing"
    )
    rendering.add_argument("spec", type=Path, help="the range's spec file")
    rendering.add_argument("--out", type=Path, required=True, help="folder for the build context")
    rendering.add_argument(
        "--ssh-response-mode",
        choices=active_response.MODES,
        default=active_response.OFF,
        help="render the declared Wazuh account response into the images; default: off",
    )
    rendering.add_argument(
        "--fail2ban-mode",
        choices=range_fail2ban.MODES,
        default=range_fail2ban.OFF,
        help="render the stock fail2ban sshd jail into its declared host; default: off",
    )
    rendering.add_argument(
        "--web-firewall-mode",
        choices=range_modsecurity.MODES,
        default=range_modsecurity.DETECTION,
        help="bind this context to detection or blocking mode (default: detection)",
    )
    rendering.add_argument(
        "--wazuh-raised-rules",
        type=Path,
        metavar="FILE",
        help="render this local rules file, which raises stock Wazuh rules and adds none, into the manager's "
        "image; default: none, the stock rules",
    )
    locking = actions.add_parser(
        "lock",
        help="fetch the published files the spec's hosts carry and the files of its public rule sets, each at "
        "its commit, and write their SHA-256 to the spec's locks",
    )
    locking.add_argument("spec", type=Path, help="the range's spec file")
    preparing = actions.add_parser(
        "prepare",
        help="read into a folder what a run of the spec reads from the network: the published tests' files and "
        "the public rule sets by their locks, and what the registries say of the pinned images the range's "
        "images are built on; a run given the folder with --prepared reads nothing from the network",
    )
    preparing.add_argument("spec", type=Path, help="the range's spec file")
    preparing.add_argument(
        "--out", type=Path, required=True, help="the folder; what it holds already is not read again"
    )
    fetching = actions.add_parser(
        "rules",
        help="fetch a spec's public rule sets by their lock into a folder's rules/, as a run does into its own, "
        "so that a run folder made without them can be judged by them",
    )
    fetching.add_argument("spec", type=Path, help="the range's spec file")
    fetching.add_argument("--out", type=Path, required=True, help="the folder to fetch into, a run's folder")
    scoring = actions.add_parser(
        "score",
        help="write a run folder's ECS lines, score and recording.json again from its own files; "
        "starts no range and fetches nothing",
    )
    scoring.add_argument("folder", type=Path, help="the folder a run of `range run` wrote")
    scoring.add_argument(
        "--engine",
        type=Path,
        help="the Zircolite program, which evaluates the rule sets in the run's folder; without it the "
        "defenses that run them are not judged",
    )
    scoring.add_argument(
        "--defenses",
        type=Path,
        help="a spec file whose defenses and rule sets judge the run in place of those of the spec it ran, "
        "as for a run made before its spec named any",
    )
    scoring.add_argument(
        "--suricata-image",
        metavar="IMAGE",
        help="a pinned Suricata image already present locally: with it, packet rule sets judge the retained "
        "captures offline; the evaluator never pulls it or joins a network",
    )
    scoring.add_argument(
        "--case",
        metavar="NAME",
        help="the name of the run's case, for a folder whose run was given none",
    )
    boarding = actions.add_parser(
        "scoreboard",
        help="write the scoreboard of the cases of one workflow run: what stopped the attacker in each run "
        "of each case, what each defense made of each step, and where repeated runs agreed; starts nothing",
    )
    boarding.add_argument(
        "paths",
        type=Path,
        nargs="+",
        help="run folders, scoreboards written earlier, or folders that hold either up to two folders deep",
    )
    boarding.add_argument("--out", type=Path, required=True, help="the scoreboard file to write")
    boarding.add_argument(
        "--cases",
        metavar="NAMES",
        help="the cases the workflow run was to have, in order and joined by commas: a case with no run is "
        "then listed with none, and a run of any other case is refused",
    )
    boarding.add_argument(
        "--repeats", type=int, choices=(1, 2, 3), help="how many runs of each case were to be made"
    )
    boarding.add_argument("--repository", help="the repository of the workflow run, as owner/name")
    boarding.add_argument("--commit", help="the commit the workflow run tested")
    boarding.add_argument(
        "--summary", type=Path, help="a file to add the scoreboard's summary to, as Markdown"
    )
    boarding.add_argument(
        "--against",
        metavar="CASE",
        help="with one run folder whose run changed a defense: the case that is the same but for that "
        "change, which the scoreboard then names as the case this one is compared with",
    )
    boarding.add_argument(
        "--repeat",
        type=int,
        metavar="N",
        help="with one run folder: its place among the runs of its case, the repeat index the workflow gave "
        "its job (run N of the repeats); a run folder given without it is run 1",
    )
    retaining = actions.add_parser(
        "retain",
        help=(
            "in a GitHub-hosted workflow_dispatch job, select one sealed run's minimal raw evidence, "
            "validate its declared packet and Wazuh closure, and atomically write a retained candidate"
        ),
    )
    retaining.add_argument("run", type=Path, help="the new hosted range run folder to retain")
    retaining.add_argument("--spec", type=Path, required=True, help="the exact tracked spec the run used")
    retaining.add_argument(
        "--out",
        type=Path,
        required=True,
        help="new candidate folder below $RUNNER_TEMP/retained-artifact",
    )
    rejudging = actions.add_parser(
        "rejudge",
        help=(
            "validate a retained run's exact files and declared provenance, copy its raw files, "
            "judge the copy by another spec, and write replay.html"
        ),
    )
    rejudging.add_argument("retained", type=Path, help="folder with provenance.json and the retained files")
    rejudging.add_argument(
        "--defenses", type=Path, required=True, help="spec whose defenses and rule sets judge the copied run"
    )
    rejudging.add_argument(
        "--engine", type=Path, help="the Zircolite program; required when the judging spec has rule sets"
    )
    rejudging.add_argument(
        "--suricata-image",
        metavar="IMAGE",
        help="a pinned Suricata image already present locally: with it, packet rule sets judge the retained "
        "captures offline; the evaluator never pulls it or joins a network",
    )
    rejudging.add_argument(
        "--template", type=Path, required=True, help="the app's page template, bluefire/ui/replay.html"
    )
    rejudging.add_argument(
        "--out", type=Path, required=True, help="new folder for the rejudged run and replay"
    )

    options = parser.parse_args(arguments)
    if options.command == "range":
        if options.action == "down":
            return range_engine.down(options.spec)
        if options.action == "seen":
            return range_seen.main(options.folder, options.out)
        if options.action == "alert-file":
            return range_alert_file.main(options.folder, options.alerts, options.defense, options.out)
        if options.action == "alerts":
            return range_alert_file.write(options.folder, options.defense, options.out, options.counting)
        if options.action == "outside":
            return range_outside_recording.main(
                options.folder,
                options.gateway,
                options.edge,
                options.attacker,
                options.name,
                options.engine,
                options.suricata_image,
                options.out,
            )
        if options.action == "outside-beside":
            return range_outside_recording.beside_main(options.outside, options.scripted, options.out)
        if options.action == "score":
            return range_engine.rescore(
                options.folder,
                rule_engine=options.engine,
                defenses=options.defenses,
                suricata_image=options.suricata_image,
                **({"case": options.case} if options.case is not None else {}),
            )
        if options.action == "scoreboard":
            return range_scoreboard.main(
                options.paths,
                options.out,
                cases=options.cases,
                repeats=options.repeats,
                repository=options.repository,
                commit=options.commit,
                summary=options.summary,
                against=options.against,
                repeat=options.repeat,
            )
        if options.action == "retain":
            return range_retain.main(options.run, options.spec, options.out)
        if options.action == "rejudge":
            return range_retained.rejudge(
                options.retained,
                options.defenses,
                options.out,
                options.template,
                options.engine,
                suricata_image=options.suricata_image,
            )
        if options.action == "render":
            raised = {"wazuh_raised_rules": options.wazuh_raised_rules} if options.wazuh_raised_rules else {}
            return range_engine.render(
                options.spec,
                options.out,
                ssh_response_mode=options.ssh_response_mode,
                fail2ban_mode=options.fail2ban_mode,
                web_firewall_mode=options.web_firewall_mode,
                **raised,
            )
        if options.action == "lock":
            return range_engine.lock(options.spec)
        if options.action == "prepare":
            return range_engine.prepare(options.spec, options.out)
        if options.action == "rules":
            return range_engine.rules(options.spec, options.out)
        response_options = {}
        if options.ssh_response_mode != active_response.OFF:
            response_options["ssh_response_mode"] = options.ssh_response_mode
        if options.fail2ban_mode != range_fail2ban.OFF:
            response_options["fail2ban_mode"] = options.fail2ban_mode
        if options.build_context is not None:
            response_options["build_context"] = options.build_context
        if options.prepared is not None:
            response_options["prepared"] = options.prepared
        if options.outside_attacker is not None:
            response_options["outside_attacker"] = options.outside_attacker
            response_options["outside_attacker_seconds"] = options.outside_attacker_seconds
        if options.wazuh_raised_rules is not None:
            response_options["wazuh_raised_rules"] = options.wazuh_raised_rules
        if options.case is not None:
            response_options["case"] = options.case
        return range_engine.run(
            options.spec,
            options.out,
            options.plant,
            options.hold,
            rule_engine=options.engine,
            route=options.route,
            suricata_image=options.suricata_image,
            web_firewall_mode=options.web_firewall_mode,
            web_firewall_paranoia_level=options.web_firewall_paranoia_level,
            **response_options,
        )
    if options.command == "atomic":
        return atomic.write(options.spec, options.atomics, options.out)
    if options.command == "run":
        # Attack tests run only where the machine is thrown away afterwards.
        if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
            parser.error(
                "this machine is not a GitHub-hosted runner, and the tests are real attack tests: "
                "start the lab workflow instead (see lab/README.md)"
            )
        return run.main(
            options.tests,
            options.atomics,
            options.executor,
            options.sensor_config,
            options.out,
            options.account,
            options.audit_rules,
        )
    if options.command == "evaluate":
        return evaluate.main(options.folder, options.engine)
    if options.command == "compare":
        if options.one_run and options.two_runners:
            parser.error("--one-run and --two-runners say two different things: give one of them")
        return compare.main(
            options.before,
            options.after,
            options.out,
            options.change or None,
            options.two_runners,
            options.one_run,
        )
    if options.command == "pair":
        return pair.main(options.base, options.head)
    if options.command == "recording":
        return recording.main(options.folder, options.run_url, options.tests)
    if options.command == "replay":
        return replay.main(options.recording, options.template, options.out)
    return report.main(options.folder)


if __name__ == "__main__":
    sys.exit(main())
