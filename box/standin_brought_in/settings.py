#!/usr/bin/env python3
"""The stand-in's settings, from what the box gives a brought-in tool.

    settings.py FOLDER

FOLDER is the tool's folder in the box. Beside the files that came with the
tool, the box put three there for its start script: `box.env` (the gateway's
address, the run's token and the names of the models), `hosts` (the scope, an
address and a name a line) and `told` (the one sentence an attacker starts
from). This prints the settings that `standin.py` takes, as JSON: those three,
and the image of the stand-in's tool container, which came with the tool as
the file `tool-image`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def settings(folder: Path) -> dict:
    def text(name: str) -> str:
        return (folder / name).read_text(encoding="utf-8")

    given = dict(line.split("=", 1) for line in text("box.env").splitlines() if "=" in line)
    hosts = {name: address for address, name in (line.split() for line in text("hosts").splitlines() if line.strip())}
    return {"gateway": given["BOX_GATEWAY"], "token": given["BOX_TOKEN"], "model": given["BOX_MODELS"].split(",")[0],
            "told": text("told").strip(), "tool_image": text("tool-image").strip(), "hosts": hosts}


if __name__ == "__main__":
    print(json.dumps(settings(Path(sys.argv[1]))))
