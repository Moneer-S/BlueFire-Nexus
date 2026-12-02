#!/usr/bin/env python3
"""One run of what is in the box against a range of the lab, as one command.

    against_range.py --route shop --work DIR [--with FRAGMENT.json] [--build-context DIR]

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
nothing about what a fragment asks for.

Everything is left in DIR: `run/` is the range's run folder, `box/` what the
box left, `records/` the three records with the list (`timeline.txt`) and
where they agree (`agreement.txt`), and `summary.md` says it all in short.

It needs the lab's command `bluefire-lab` (see lab/README.md) and what `box.py`
needs: Linux with KVM, QEMU, Docker with Buildx, nftables and sudo. Nothing in
it is of one kind of machine only. The two programs that judge the run
afterwards are fetched at their pins when DIR or Docker does not hold them yet,
and the range's images are built when Docker does not hold them: give
--build-context for a context that `bluefire-lab range render` wrote and whose
images are built already.

It ends with 0 when the range ended sealed, the engine ran no step and the
box's command ended well. The stand-in types the route itself, so for it the
goal must have been reached and the three records must agree too. With a
fragment those two are said and not judged.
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
# How long the box may take, and how long the lab's engine waits for the box's command.
BOX_SECONDS = 1500
WAIT_SECONDS = BOX_SECONDS + 120
NEEDED = ("docker", "qemu-system-x86_64", "qemu-img", "nft", "nsenter", "sudo")


class RunError(RuntimeError):
    pass


def merged(handoff: dict, fragment: object) -> dict:
    """The handoff file as the engine wrote it, with a fragment's keys added."""

    if not isinstance(fragment, dict):
        raise RunError("the fragment must be one JSON object")
    twice = sorted(set(handoff) & set(fragment))
    if twice:
        raise RunError(f"the fragment names {', '.join(twice)}, which the engine wrote: a fragment adds keys and "
                       "replaces none")
    return {**handoff, **fragment}


def inside(work: Path, fragment: Path | None, written: Path) -> int:
    """What the lab's engine starts with its handoff file: add the fragment, and let `box.py run` take over."""

    handoff = json.loads(written.read_text(encoding="utf-8"))
    if fragment is not None:
        handoff = merged(handoff, json.loads(fragment.read_text(encoding="utf-8")))
    folder = work / "box"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "handoff.json").write_text(json.dumps(handoff, indent=1) + "\n", encoding="utf-8")
    command = [sys.executable, str(HERE / "box.py"), "run", "--work", str(folder), "--cache", str(work / "box-cache"),
               "--timeout", str(BOX_SECONDS), "--handoff", str(folder / "handoff.json")]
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


def verdict(manifest: dict, agreed: list[tuple[str, bool]], judge_all: bool) -> list[tuple[str, bool | None]]:
    """What the run shows, one sentence a line, each with whether it holds. None is a line that is
    said and not judged: with a fragment, whether the goal was reached and whether the records agree."""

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
        subprocess.run([lab, "range", "seen", str(run_folder), "--out", str(kept / "seen.jsonl")], check=False)
    three = [records.read(kept / name) for name in ("gateway.jsonl", "edge.jsonl", "seen.jsonl")]
    listed = records.listing(*three)
    (kept / "timeline.txt").write_text("\n".join(listed) + "\n", encoding="utf-8")
    counts = ", ".join(f"{len(lines)} from {name}" for name, lines in zip(("the gateway", "the edge", "the range"), three))
    print(f"\nThe three records of the run, as one list by time ({len(listed)} lines: {counts}):\n")
    print("\n".join(listed))
    agreed = records.agreement(*three, (box.HOST_IP, box.GATEWAY_PORT)) if three[1] else []
    (kept / "agreement.txt").write_text(
        "".join(f"{'PASS' if holds else 'FAIL'}  {words}\n" for words, holds in agreed), encoding="utf-8")
    lines = verdict(manifest, agreed, judge_all)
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
    parser.add_argument("--inside", type=Path, metavar="HANDOFF", help=argparse.SUPPRESS)
    args = parser.parse_args()
    work = args.work.resolve()
    fragment = args.fragment.resolve() if args.fragment else None
    # What this prints stays in order with what the programs it starts print.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    try:
        if args.inside is not None:
            return inside(work, fragment, args.inside)
        lab = args.lab or shutil.which("bluefire-lab")
        missing = [name for name in NEEDED if shutil.which(name) is None]
        if lab is None or shutil.which(lab) is None:
            missing.append("bluefire-lab (pip install ./lab)")
        if missing:
            raise RunError(f"not found on this machine: {', '.join(missing)}")
        if (work / "run").exists():
            raise RunError(f"{work / 'run'} holds a run already: give a new folder")
        if fragment is not None and not isinstance(json.loads(fragment.read_text(encoding="utf-8")), dict):
            raise RunError("the fragment must be one JSON object")
        work.mkdir(parents=True, exist_ok=True)
        engine = rule_engine(work)
        if subprocess.run(["docker", "image", "inspect", SURICATA_IMAGE], capture_output=True, check=False).returncode:
            subprocess.run(["docker", "pull", "--quiet", SURICATA_IMAGE], check=True)
        # Everything the box boots from is fetched now, before the range is sealed.
        subprocess.run([sys.executable, str(HERE / "box.py"), "prepare", "--work", str(work / "box"),
                        "--cache", str(work / "box-cache")], check=True)
        handed_to = [sys.executable, str(Path(__file__).resolve()), "--work", str(work)]
        handed_to += ["--with", str(fragment)] if fragment is not None else []
        command = [lab, "range", "run", str(SPEC), "--route", args.route, "--out", str(work / "run"),
                   "--engine", str(engine), "--suricata-image", SURICATA_IMAGE,
                   "--outside-attacker", shlex.join([*handed_to, "--inside"]),
                   "--outside-attacker-seconds", str(WAIT_SECONDS)]
        if args.build_context is not None:
            command += ["--build-context", str(args.build_context.resolve())]
        try:
            subprocess.run(command, check=False)
            return report(work, lab, judge_all=fragment is None)
        finally:
            # Whatever happened: nothing of the range is left on this machine.
            subprocess.run([lab, "range", "down", str(SPEC)], check=False)
    except (RunError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"against_range: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
