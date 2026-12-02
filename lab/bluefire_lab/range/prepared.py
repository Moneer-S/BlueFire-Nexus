"""A folder prepared before a range run, from which the run reads what it would otherwise fetch.

Without one, `bluefire-lab range run` reads from the network before it creates
anything: the published tests' files at the spec's commit (to render the build
context, or to check a given one against the spec), the files of the spec's
public rule sets by their lock, and the layers of the pinned images that the
range's images are built on, from those images' registries.

`bluefire-lab range prepare <spec> --out DIR` reads all of that while there is
a way out, and pulls any pinned image that a host runs as it is. DIR holds each
file under its address, as `raw.githubusercontent.com/<repo>/<commit>/<path>`,
and `images.json` what the registry said of each pinned image, under the
image's reference with its digest. A file that DIR holds already with its
lock's SHA-256, and an image that `images.json` holds already, are not read
again.

`bluefire-lab range run ... --prepared DIR` then reads nothing from the
network. It checks every file against the same lock as a file it fetched, and
takes the layers of exactly the pinned reference. It pulls no image and builds
none, so the range's images must be built already, from a build context that
`range render` wrote and that the run is given with `--build-context`. What DIR
or Docker lacks stops the run before anything is created, with a sentence
that names it.
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

from . import atomics, rulesets
from .spec import Spec, SpecError

IMAGES = "images.json"
AGAIN = "prepare it again with bluefire-lab range prepare"


def where(folder: Path, url: str) -> Path:
    """Where the folder keeps the file of an address."""

    parts = urlsplit(url)
    relative = PurePosixPath(parts.netloc, unquote(parts.path).lstrip("/"))
    if parts.scheme != "https" or len(relative.parts) < 2 or ".." in relative.parts:
        raise SpecError(f"{url} is not an address whose file a prepared folder keeps")
    return Path(folder).joinpath(*relative.parts)


def reader(folder: Path) -> atomics.Fetch:
    """What a run reads in place of fetching: the file the folder keeps for an address."""

    def get(url: str) -> bytes:
        path = where(folder, url)
        if not path.is_file():
            raise FileNotFoundError(f"the prepared folder {folder} holds no copy of {url}: {AGAIN}")
        return path.read_bytes()

    return get


def files(spec: Spec) -> dict[str, str]:
    """Every address a run of the spec fetches a file from, with the SHA-256 that the spec's lock gives it."""

    found = {}
    if spec.atomics and (atomics.single_files(spec) or atomics.src_folders(spec)):
        locked = atomics.read_lock(atomics.lock_path(spec).read_text(encoding="utf-8"), spec)
        for relative in atomics.wanted(spec, locked):
            url = atomics.RAW.format(repo=spec.atomics.repo, commit=spec.atomics.commit, path=relative)
            found[url] = locked[relative]
    for rule_set in spec.rule_sets:
        if not rulesets.local(rule_set):
            locked = rulesets.locked(spec, rule_set)
            found.update({rulesets.raw_url(rule_set, relative): locked[relative] for relative in locked})
    return found


def write(spec: Spec, folder: Path, get: atomics.Fetch = atomics.http_get) -> int:
    """Fetch into the folder every file that a run of the spec reads, each checked against its lock, and
    return how many files that is. A file the folder holds already with its lock's SHA-256 is not fetched."""

    wanted = files(spec)
    for url, digest in wanted.items():
        path = where(folder, url)
        if path.is_file() and atomics.sha256(path.read_bytes()) == digest:
            continue
        try:
            data = get(url)
        except OSError as error:
            raise SpecError(f"could not fetch {url}: {error}") from error
        if atomics.sha256(data) != digest:
            raise SpecError(f"{url} has SHA-256 {atomics.sha256(data)}, and the spec's lock says {digest}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return len(wanted)


def images(folder: Path) -> dict:
    """What the registries said of pinned images when the folder was prepared, by each image's reference."""

    path = Path(folder) / IMAGES
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def image(folder: Path, reference: str) -> object:
    """What the registry of a pinned image said of its configuration when the folder was prepared."""

    kept = images(folder).get(reference)
    if kept is None:
        raise SpecError(f"the prepared folder {folder} holds nothing of the image {reference}: {AGAIN}")
    return kept


def keep_image(folder: Path, reference: str, config: object) -> None:
    kept = {**images(folder), reference: config}
    (Path(folder) / IMAGES).write_text(json.dumps(kept, indent=1, sort_keys=True) + "\n", encoding="utf-8")
