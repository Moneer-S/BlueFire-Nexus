#!/usr/bin/env python3
"""Bring the stand-in into the box the way somebody else's tool is.

    fragment.py --work DIR --upstream URL [--route shop]
                [--processors N] [--memory-mb N] [--out-mb N] [--filler-gib N]

By itself `box.py run` writes the stand-in's files and starts its upstream. A
tool that somebody else wrote is named in a fragment for `against_range.py
--with` instead: its images, its files and its start script, with an upstream
for the gateway, a cap and the box's size. This writes such a fragment for the
stand-in, so that a run can be rehearsed with everything a brought-in tool's
run has and no such tool, no model and no money.

DIR is the work folder of `against_range.py`, after its `--prepare-only`. Into
DIR/standin-brought-in this writes:

    fragment.json   the stand-in as a tool (its images, its files, its start
                    script start.sh), URL as the gateway's upstream with the
                    stand-in's model, the cap, and the box's size where it is
                    given: its processors, its memory and the megabytes of the
                    disk that brings back what the tool leaves
    tool-image      one of the tool's files: the name of the image of the
                    stand-in's tool container
    replies.json    what the upstream must answer for the stand-in to type the
                    route: a script for `stub_upstream.py`, the route as the
                    lab's engine writes it into the handoff file, and then
                    replies without end, so that the stand-in runs into the cap

A tool of real size brings images of gigabytes, which the box carries. With
--filler-gib N the stand-in carries one more image: N GiB of random bytes on
the image that the box's tries run in, made by this machine's Docker in a
container with no network. Random bytes do not compress, so the archive the
box carries is as large as the image. The stand-in never starts it.

The upstream at URL is the operator's to start, with replies.json, before the
run. Run this with the Python that has the lab: the one beside `bluefire-lab`.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import against_range  # noqa: E402  (where the range's spec and its built images are)
import box  # noqa: E402

from bluefire_lab.range import outside, path as range_path  # noqa: E402
from bluefire_lab.range.spec import load  # noqa: E402

FOLDER = "standin-brought-in"
# The prices, the output limit and the tokens of a reply that box.py gives the stand-in's own
# upstream: a reply costs $0.01, so the stand-in runs into the cap some replies after the route.
PRICES, MAX_OUTPUT_TOKENS, REPLY_TOKENS, MORE = (0.01, 1000), 100, 10, 400
FILLER, FILLER_CONTAINER = "bluefire-standin-filler:bytes", "bluefire-standin-filler"


def filler(gib: int) -> str:
    """The image of `gib` GiB of random bytes, made anew: a container of the image that the box's
    tries run in writes them with no network, and its files become the image."""

    subprocess.run(["docker", "rm", "--force", FILLER_CONTAINER], capture_output=True, check=False)
    try:
        subprocess.run(["docker", "run", "--name", FILLER_CONTAINER, "--network", "none", box.IMAGE, "sh", "-c",
                        f"mkdir /bytes && for part in $(seq {gib}); do head -c 1G /dev/urandom > /bytes/part-$part; done"],
                       check=True)
        subprocess.run(["docker", "commit", FILLER_CONTAINER, FILLER], capture_output=True, check=True)
    finally:
        subprocess.run(["docker", "rm", "--force", FILLER_CONTAINER], capture_output=True, check=False)
    return FILLER


def written(work: Path, upstream: str, route: str, size: dict, filler_gib: int = 0) -> Path:
    spec = load(against_range.SPEC)
    context = work / against_range.BUILD
    plan = range_path.plan(spec, context, route)
    baked = json.loads((context / against_range.BAKE).read_text(encoding="utf-8"))["target"]
    image = baked[outside.attacker_host(spec, plan)]["tags"][0]
    out = work / FOLDER
    out.mkdir(parents=True, exist_ok=True)
    (out / "tool-image").write_text(image + "\n", encoding="utf-8")
    replies = [{**entry, "tokens": REPLY_TOKENS} for entry in outside.script(spec, plan)]
    replies += [{"say": "more", "tokens": REPLY_TOKENS}] * MORE
    (out / "replies.json").write_text(json.dumps(replies, indent=1) + "\n", encoding="utf-8")
    fragment = {
        "tool": {"images": [image, *([filler(filler_gib)] if filler_gib else [])],
                 "files": {"standin.py": str(HERE.parent / "guest" / "standin.py"),
                           "settings.py": str(HERE / "settings.py"), "tool-image": str(out / "tool-image")},
                 "start": str(HERE / "start.sh")},
        "upstream": {"url": upstream, "models": {box.STANDIN_MODEL: list(PRICES)},
                     "max_output_tokens": MAX_OUTPUT_TOKENS},
        "cap_usd": box.STANDIN_CAP,
        **size,
    }
    (out / "fragment.json").write_text(json.dumps(fragment, indent=1) + "\n", encoding="utf-8")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, required=True, help="the work folder of against_range.py, prepared")
    parser.add_argument("--upstream", required=True, help="the base address of the gateway's upstream")
    parser.add_argument("--route", default="shop", help="the route of range one that the stand-in types")
    parser.add_argument("--processors", type=int, help="the box's processors")
    parser.add_argument("--memory-mb", type=int, help="the box's memory, in megabytes")
    parser.add_argument("--out-mb", type=int, help="the megabytes of the disk that brings back what the tool leaves")
    parser.add_argument("--filler-gib", type=int, default=0, help="the GiB of random bytes of one more image to carry")
    args = parser.parse_args()
    size = {key: value for key, value in (("processors", args.processors), ("memory_mb", args.memory_mb),
                                          ("out_mb", args.out_mb)) if value is not None}
    out = written(args.work.resolve(), args.upstream, args.route, size, args.filler_gib)
    print(f"Written to {out}: fragment.json for against_range.py --with, and replies.json for the upstream.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
