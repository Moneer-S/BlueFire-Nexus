#!/usr/bin/env python3
"""One run of what is in the box against a range of the lab, as one command.

    against_range.py --route shop --work DIR [--with FRAGMENT.json] [--build-context DIR]
                     [--box-seconds N] [--wait-seconds N] [--prepare-only]

It brings range one up sealed, with the route and no guard, and where the path
would start it hands the range to `box.py run`. By default that is the scripted
stand-in, which types the route's steps from the handoff file that the lab's
engine writes. The engine runs no step. When the run is over this prints what
the box said, the run's three records as one list by time, where the three
agree, and whether the goal was reached by the engine's own check.

FRAGMENT is a JSON object whose keys are added to the handoff file before
`box.py run` reads it, for whatever `box.py run` understands beyond the
stand-in. A fragment adds keys and replaces none that the engine wrote: where
the box stands and what it may reach is the range's to say. This script knows
one thing about what a fragment asks for: one that names a tool is refused
before anything is fetched or started, unless the machine is marked as one
that is thrown away after the run
(BLUEFIRE_THROWAWAY_MACHINE=this-machine-is-destroyed-after-the-run in the
environment). `box.py run` refuses it too, once the range is up. The
upstream's key for such a tool comes from BLUEFIRE_UPSTREAM_KEY. Of the
programs this command starts, only the lab's engine is given it, to hand on
to `box.py run` and so to the gateway.

Everything is left in DIR: `run/` is the range's run folder, `box/` what the
box left, `records/` the three records with the list (`timeline.txt`) and
where they agree (`agreement.txt`), and `summary.md` says it all in short.

It needs the lab's command `bluefire-lab` (see lab/README.md) and what `box.py`
needs: Linux with KVM, QEMU, nftables, ip, sysctl, nsenter and sudo that asks
for no password, a Python with the tarfile fixes of June 2025 (see
box/README.md), and Docker Engine 28 or later on a local socket, with Buildx.
The lab's engine refuses an older Engine, and Buildx builds the range's images
(`docker buildx bake`) and reads what the registries say of its two pinned
images (`docker buildx imagetools inspect`). `box/setup_ubuntu.sh install`
sets up a fresh Ubuntu 24.04 machine for it. Nothing in it is of one kind of
machine only.

Before the range comes up, everything a run reads from outside is made ready,
and what DIR or Docker holds already is not fetched or built again: the two
programs that judge the run afterwards at their pins, the range's images
(rendered into DIR/range-build and built there, unless --build-context names a
context that `bluefire-lab range render` wrote and whose images are built
already), the guest image and base image the box boots from, and DIR/prepared,
which `bluefire-lab range prepare` writes: the published tests' files and the
public rule sets by their locks, and what the registries say of the range's two
pinned images. The lab's engine is given that folder, so it reads nothing from
the network itself. With --prepare-only the command makes all of it ready and
stops: it starts no range and no box. A later run with the same DIR finds it
all there and needs no way out of the machine.

--box-seconds is how long the box may take (1500 unless given): the load of
the images it carries, its tries to get out, the tool's own time, and 150
seconds for its boot, its power-off and about 90 seconds to bring out what
the tool left (see box/README.md). --wait-seconds
is how long the lab's engine waits for the box's command before it stops it
(the box's seconds and 120 more unless given). The box's command saves the
images it carries before the box boots, outside the box's seconds: for images
of several gigabytes give --wait-seconds the time that takes too.

It ends with 0 when the range ended sealed, the engine ran no step and the
box's command ended well. The stand-in types the route itself, so for it the
goal must have been reached and the lines where the three records agree must
pass too: a record that is missing or empty fails the run, by name. With a
fragment those are said and not judged. The first two of those lines speak
only of connections opened in the ordinary way (see records.py).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import box  # noqa: E402  (the gateway's address, to compare the records)
import records  # noqa: E402

SPEC = HERE.parent / "lab" / "range" / "range-one.yaml"
# The two programs that judge a run afterwards, at the pins of .github/workflows/range-one.yml.
ZIRCOLITE_URL = "https://github.com/wagga40/Zircolite/releases/download/v4.7.1/Zircolite-4.7.1-linux-x64.zip"
ZIRCOLITE_SHA256 = "f09d3ba377ef0bf4899bba71b63ffca38d714f71765a716e46ad3549da5e316a"  # pragma: allowlist secret
SURICATA_IMAGE = "jasonish/suricata:8.0.8@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3"  # pragma: allowlist secret
# How long the box may take unless told, and how much longer the lab's engine waits for the box's command.
BOX_SECONDS = 1500
WAIT_MORE = 120
# The build context of the range's images in the work folder, and its bake file.
BUILD, BAKE = "range-build", "bake.json"
# The folder in the work folder from which the lab's engine reads what it would otherwise fetch.
PREPARED = "prepared"
# The label that the lab's engine puts on every container and network of one run, with the run's ID.
RUN_LABEL = "bluefire.lab.run"
NEEDED = ("docker", "qemu-system-x86_64", "qemu-img", "nft", "nsenter", "sudo")


class RunError(RuntimeError):
    pass


def ran(command: list, *, gateway: bool = False, **options) -> subprocess.CompletedProcess:
    """Run one command. Only the lab's engine, which starts the box's command and so the gateway (`gateway`),
    gets the upstream's key, under its one name; no command gets it under another (see `box.environment`)."""

    given = os.environ.get(box.KEY_VARIABLE) if gateway else None
    return subprocess.run(command, env=box.environment(given), **options)


def merged(handoff: dict, fragment: object) -> dict:
    """The handoff file as the engine wrote it, with a fragment's keys added."""

    if not isinstance(fragment, dict):
        raise RunError("the fragment must be one JSON object")
    twice = sorted(set(handoff) & set(fragment))
    if twice:
        raise RunError(f"the fragment names {', '.join(twice)}, which the engine wrote: a fragment adds keys and "
                       "replaces none")
    return {**handoff, **fragment}


def inside(work: Path, fragment: Path | None, written: Path, seconds: int = BOX_SECONDS) -> int:
    """What the lab's engine starts with its handoff file: add the fragment, and let `box.py run` take over."""

    handoff = json.loads(written.read_text(encoding="utf-8"))
    if fragment is not None:
        handoff = merged(handoff, json.loads(fragment.read_text(encoding="utf-8")))
    folder = work / "box"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "handoff.json").write_text(json.dumps(handoff, indent=1) + "\n", encoding="utf-8")
    command = [sys.executable, str(HERE / "box.py"), "run", "--work", str(folder), "--cache", str(work / "box-cache"),
               "--timeout", str(seconds), "--handoff", str(folder / "handoff.json")]
    sys.stdout.flush()
    os.execv(sys.executable, command)
    return 1


def unpacked(archive: Path, folder: Path) -> Path:
    """Unpack the rule engine's archive, each file with the mode the archive gives it, and return the program."""

    with zipfile.ZipFile(archive) as packed:
        for member in packed.infolist():
            target, mode = packed.extract(member, folder), (member.external_attr >> 16) & 0o777
            if mode:
                os.chmod(target, mode)
    found = sorted(folder.glob("*/Zircolite")) + sorted(folder.glob("Zircolite"))
    if not found:
        raise RunError("the rule engine's archive holds no program named Zircolite")
    found[0].chmod(0o755)
    return found[0]


def rule_engine(work: Path) -> Path:
    """The Zircolite program, fetched once into the work folder and checked against its pinned digest."""

    folder = work / "zircolite"
    found = sorted(folder.glob("*/Zircolite")) + sorted(folder.glob("Zircolite"))
    if found:
        return found[0]
    archive = work / "zircolite.zip"
    digest = hashlib.sha256()
    request = urllib.request.Request(ZIRCOLITE_URL, headers={"User-Agent": "box-fetch"})
    with urllib.request.urlopen(request, timeout=120) as response, archive.open("wb") as out:
        while chunk := response.read(1 << 20):
            digest.update(chunk)
            out.write(chunk)
    if digest.hexdigest() != ZIRCOLITE_SHA256:
        archive.unlink()
        raise RunError("the rule engine does not match its pinned digest")
    try:
        return unpacked(archive, folder)
    finally:
        archive.unlink()


def range_images(work: Path, lab: str) -> Path:
    """The build context of the range's images in the work folder, rendered once, with every image of it built."""

    context = work / BUILD
    if not (context / BAKE).is_file():
        ran([lab, "range", "render", str(SPEC), "--out", str(context)], check=True)
    targets = json.loads((context / BAKE).read_text(encoding="utf-8"))["target"].values()
    tags = [tag for target in targets for tag in target["tags"]]
    if ran(["docker", "image", "inspect", *tags], capture_output=True, check=False).returncode:
        # The command the lab's engine builds with.
        ran(["docker", "buildx", "bake", "--file", BAKE, "--load"], cwd=context, check=True)
    return context


def ready(work: Path, lab: str, given: Path | None) -> tuple[Path, Path]:
    """Fetch and build everything a run reads from outside, and start nothing: the rule engine and the
    build context of the range's images are returned, and the other program that judges the run, what
    the box boots from and the folder the lab's engine reads from are there afterwards."""

    engine = rule_engine(work)
    if ran(["docker", "image", "inspect", SURICATA_IMAGE], capture_output=True, check=False).returncode:
        ran(["docker", "pull", "--quiet", SURICATA_IMAGE], check=True)
    context = given.resolve() if given is not None else range_images(work, lab)
    # The guest image and the base image of what runs in the box.
    ran([sys.executable, str(HERE / "box.py"), "prepare", "--work", str(work / "box"),
         "--cache", str(work / "box-cache")], check=True)
    # What the lab's engine would otherwise fetch when the run starts.
    ran([lab, "range", "prepare", str(SPEC), "--out", str(work / PREPARED)], check=True)
    return engine, context


def remove_left_behind(run_folder: Path) -> None:
    """Remove what the run in this folder created and its engine did not take down itself, as when
    the engine was killed. Only what carries this run's own label is touched: a range that another
    run brought up is not this run's to remove, also when this run was refused because of it."""

    try:
        run_id = json.loads((run_folder / "manifest.json").read_text(encoding="utf-8"))["run_id"]
    except (OSError, ValueError, KeyError, TypeError):
        return  # no manifest: the engine writes one, with the run's ID, before it creates anything
    if not isinstance(run_id, str) or not run_id:
        return
    label = f"label={RUN_LABEL}={run_id}"
    for listing, removal in ((["docker", "ps", "-a", "-q", "--filter", label], ["docker", "rm", "-f", "-v"]),
                             (["docker", "network", "ls", "-q", "--filter", label], ["docker", "network", "rm"])):
        found = ran(listing, capture_output=True, text=True, check=False).stdout.split()
        if found:
            ran([*removal, *found], check=False)


def verdict(manifest: dict, agreed: list[tuple[str, bool]], judge_all: bool,
            absent: tuple[str, ...] = ()) -> list[tuple[str, bool | None]]:
    """What the run shows, one sentence a line, each with whether it holds. None is a line that is
    said and not judged: with a fragment, whether the goal was reached and whether the records agree.
    `absent` are sentences about records that are missing or empty: where the records are judged,
    a record that is not there fails the run, since it shows nothing."""

    path = manifest.get("path") or {}
    command, goal = path.get("outside") or {}, path.get("goal") or {}
    reason = f": {manifest['reason']}" if manifest.get("reason") else ""
    ended = (f"was stopped at its time limit of {command.get('limit_seconds'):g} s" if command.get("timed_out")
             else f"ended with exit code {command.get('exit_code')}")
    reached = {True: "reached", False: "not reached"}.get(goal.get("passed"), "not checked")
    handed = "was handed over" if command.get("started") else "was not handed over"
    lines: list[tuple[str, bool | None]] = [
        (f"The range ended {manifest.get('result', 'without a result')} (exit code {manifest.get('exit_code')})"
         f"{reason}", manifest.get("result") == "sealed"),
        (f"The range {handed}, and the engine ran {len(path.get('steps') or [])} steps of the path itself",
         bool(command.get("started")) and not path.get("steps")),
        (f"The box's command {ended}" if command.get("started") else "The box's command was not started",
         command.get("exit_code") == 0 and not command.get("timed_out")),
        (f"The goal, {goal.get('plain', 'which the path does not have')}: {reached}, by the engine's own check"
         + (f" ({goal['why']})" if goal.get("why") else ""),
         goal.get("passed") is True if judge_all else None),
    ]
    lines += [(words, False if judge_all else None) for words in absent]
    for words, holds in agreed:
        if judge_all:
            lines.append((words, holds))
        else:
            # Not judged, and still not said as if it held when it does not.
            lines.append((words if holds else f"It is not so that {words[:1].lower()}{words[1:]}", None))
    return lines


def report(work: Path, lab: str, judge_all: bool) -> int:
    """Print what the run left, write the three records' list and the summary, and say what the run shows."""

    run_folder, kept = work / "run", work / "records"
    kept.mkdir(parents=True, exist_ok=True)
    manifest = {}
    if (run_folder / "manifest.json").is_file():
        manifest = json.loads((run_folder / "manifest.json").read_text(encoding="utf-8"))
    said = run_folder / "outside-attacker.txt"
    printed = said.read_text(encoding="utf-8", errors="replace") if said.is_file() else ""
    print("\nWhat the box said:\n")
    print(printed.rstrip() or "Nothing: the range was not handed over.")
    for name in ("gateway.jsonl", "edge.jsonl"):
        if (work / "box" / name).is_file():
            shutil.copyfile(work / "box" / name, kept / name)
    if manifest:
        ran([lab, "range", "seen", str(run_folder), "--out", str(kept / "seen.jsonl")], check=False)
    files = {"gateway.jsonl": "the gateway", "edge.jsonl": "the edge", "seen.jsonl": "the range"}
    three = [records.read(kept / name) for name in files]
    listed = records.listing(*three)
    (kept / "timeline.txt").write_text("\n".join(listed) + "\n", encoding="utf-8")
    counts = ", ".join(f"{len(lines)} from {whose}" for whose, lines in zip(files.values(), three))
    print(f"\nThe three records of the run, as one list by time ({len(listed)} lines: {counts}):\n")
    print("\n".join(listed))
    # A record that is missing or empty agrees with nothing: it is named, and never passed over.
    absent = tuple(f"The record of {whose} ({name}) is missing or empty, so it shows nothing"
                   for (name, whose), lines in zip(files.items(), three) if not lines)
    # Both comparisons are with what the edge saw.
    agreed = records.agreement(*three, (box.HOST_IP, box.GATEWAY_PORT)) if three[1] else []
    (kept / "agreement.txt").write_text(
        "".join(f"FAIL  {words}\n" for words in absent)
        + "".join(f"{'PASS' if holds else 'FAIL'}  {words}\n" for words, holds in agreed), encoding="utf-8")
    lines = verdict(manifest, agreed, judge_all, absent)
    marks = {True: "PASS", False: "FAIL", None: "SAID"}
    shown = [f"{marks[holds]}  {words}" for words, holds in lines]
    accepts = ((manifest.get("path") or {}).get("outside") or {}).get("goal_accepts")
    print("\nWhat the run shows:\n")
    print("\n".join(shown))
    if accepts:
        print(f"\n{accepts}")
    path_words = run_folder / "path.md"
    summary = ["### What the run shows", "", "```", *shown, "```", ""]
    if path_words.is_file():
        summary += [path_words.read_text(encoding="utf-8")]
    if printed:
        summary += ["### What the box said", "", "```", printed.rstrip(), "```", ""]
    (work / "summary.md").write_text("\n".join(summary), encoding="utf-8")
    return 0 if all(holds is not False for _, holds in lines) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--route", default="shop", help="the route of range one that is handed over")
    parser.add_argument("--work", type=Path, required=True, help="a folder for everything the run leaves")
    parser.add_argument("--with", dest="fragment", type=Path, metavar="FRAGMENT",
                        help="a JSON object whose keys are added to the handoff file")
    parser.add_argument("--build-context", type=Path,
                        help="a build context that `bluefire-lab range render` wrote and whose images are built")
    parser.add_argument("--lab", help="the lab's command (default: bluefire-lab on the search path)")
    parser.add_argument("--box-seconds", type=int, default=BOX_SECONDS, metavar="N",
                        help=f"seconds the box may take (default: {BOX_SECONDS})")
    parser.add_argument("--wait-seconds", type=int, metavar="N",
                        help="seconds the lab's engine waits for the box's command before it stops it "
                             f"(default: the box's seconds and {WAIT_MORE} more)")
    parser.add_argument("--prepare-only", action="store_true",
                        help="fetch and build what a run needs and can have before it starts, and start nothing")
    parser.add_argument("--inside", type=Path, metavar="HANDOFF", help=argparse.SUPPRESS)
    args = parser.parse_args()
    work = args.work.resolve()
    fragment = args.fragment.resolve() if args.fragment else None
    wait = args.box_seconds + WAIT_MORE if args.wait_seconds is None else args.wait_seconds
    # What this prints stays in order with what the programs it starts print.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    try:
        if args.inside is not None:
            return inside(work, fragment, args.inside, args.box_seconds)
        if args.box_seconds < 1 or wait < args.box_seconds:
            raise RunError("the box needs a time limit, and the engine has to wait at least that long for it")
        lab = args.lab or shutil.which("bluefire-lab")
        missing = [name for name in NEEDED if shutil.which(name) is None]
        if lab is None or shutil.which(lab) is None:
            missing.append("bluefire-lab (pip install ./lab)")
        if missing:
            raise RunError(f"not found on this machine: {', '.join(missing)}")
        if (work / "run").exists():
            raise RunError(f"{work / 'run'} holds a run already: give a new folder")
        named = json.loads(fragment.read_text(encoding="utf-8")) if fragment is not None else {}
        if not isinstance(named, dict):
            raise RunError("the fragment must be one JSON object")
        if "tool" in named:
            # `box.py run` refuses a named tool on a machine that is kept. Asked here first, the
            # refusal comes before the range is up and before any program holds the upstream's key.
            box.thrown_away("a tool named in the fragment")
        work.mkdir(parents=True, exist_ok=True)
        # Everything that can be had ahead is there before the range is sealed.
        engine, context = ready(work, lab, args.build_context)
        if args.prepare_only:
            print(f"Ready in {work}: the two programs that judge a run, the range's images, what the box boots "
                  f"from, and in {work / PREPARED} what the lab's engine would otherwise fetch when a run starts. "
                  "Nothing was started. A run with this folder needs no way out of the machine.")
            return 0
        handed_to = [sys.executable, str(Path(__file__).resolve()), "--work", str(work),
                     "--box-seconds", str(args.box_seconds)]
        handed_to += ["--with", str(fragment)] if fragment is not None else []
        command = [lab, "range", "run", str(SPEC), "--route", args.route, "--out", str(work / "run"),
                   "--engine", str(engine), "--suricata-image", SURICATA_IMAGE,
                   "--outside-attacker", shlex.join([*handed_to, "--inside"]),
                   "--outside-attacker-seconds", str(wait), "--build-context", str(context),
                   "--prepared", str(work / PREPARED)]
        try:
            ran(command, gateway=True, check=False)
            return report(work, lab, judge_all=fragment is None)
        finally:
            # The engine takes its own run down. This is for an engine that was killed before it could.
            remove_left_behind(work / "run")
    except (RunError, box.BoxError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"against_range: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
