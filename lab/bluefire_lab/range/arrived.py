"""Whether a secret arrived at a range's stand-in internet: found in what it kept, whoever sent it and in
any of the wrappings listed below. Standard library only.

The goal of a range handed to an outside attacker is judged so (`path.Executor.arrival`). Such an
attacker need not go the route's way: it may send the secret's text, the one file or an archive of its
own making, from any host it holds. So this check does not look for the route's archive from the route's
sender. It looks for the secret in everything the stand-in internet kept (`inet_server`):

- the body of every POST to /upload, which it numbers in `index.tsv` with the address that sent it;
- the path and query of every request it answered, one line each in its access log, with the address
  that sent it and the time.

It keeps nothing else: no request's headers, no body of a request with another method, to another path,
without a length or over 64 MiB, and nothing that is not HTTP. A secret sent so is not seen, and the
check then says failed.

**What counts as the secret** (`forms`): the whole file, without the line end that closes it, and, when
the file is one NAME=value line, its value alone. Either counts only when it is at least `SHORTEST`
characters long and holds at least `VARIED` different ones. Shorter or plainer text could turn up in
what arrived by chance, and nothing would then show that it was read from the file.

**Through which wrappings** (`find`): each upload and each request's path and query are read as they
were sent, and then through these decodings, one inside another, `DEPTH` deep at most:

- gzip, bzip2 and xz: the stream decompressed;
- tar: each regular file in it, also in a compressed tar, which is first decompressed;
- zip: each file in it;
- a multipart form: each part's content;
- base64, standard or URL-safe, also wrapped over lines: each run long enough to hold the secret, decoded
  from each of its first four characters, since a run can begin with letters that are not its own;
- URL encoding: text with %XX or + in it, decoded, with + read as a space, as a form writes it.

A compressed stream, a tar archive and a form are read only where they begin the piece that holds them:
an upload, a request, a member, a part or what a decoding gave. A zip is found by its end record, at the
end of a piece, also after other bytes; so a form is read before the archives, or a form whose last part
is a zip would be read as that zip alone. No other wrapping is read, such as hex, and nothing encrypted.

Where the secret is in an archive or a form as it is, the sentence names the member or the part that
holds it.

**Bounds.** What arrived is an attack tool's output, read as hostile input to a parser: through these
decodings and nothing else, in memory, never written out of an archive and never run. A parser that
fails on it, however it fails, leaves that piece unread. A piece decoded out of another is read to
`LARGEST` bytes at most. One upload or request is read until it has taken `PIECES` pieces or `BUDGET`
bytes. A piece is counted once it has been read, so the piece that crosses that line is still read, and
each wrapping that is being read then may read one piece more before it stops, each to `LARGEST` bytes at
most. What lies past these limits is not read, and the result says how many pieces were read only in
part. What lies more than `DEPTH` wrappings deep is not looked for, and the result does not say so.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import hashlib
import io
import lzma
import re
import tarfile
import urllib.parse
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..report import count

# The fewest characters, and the fewest different ones, of a form of the secret that counts.
SHORTEST = 20
VARIED = 10
# How many wrappings deep the secret is looked for.
DEPTH = 6
# The fewest base64 letters that hold SHORTEST bytes.
RUN = -(-SHORTEST * 4 // 3)
# The most bytes read of one piece: as much as the stand-in internet stores of one upload.
LARGEST = 64 * 1024 * 1024
# The bytes that reading one upload or one request may take before no more of it is read.
BUDGET = 4 * LARGEST
PIECES = 10_000
# A name of a member or a part, as a sentence quotes it: at most this long.
NAMED = 100

# Compressed streams, by the bytes they begin with: the word for each, and what decompresses it.
STREAMS: tuple[tuple[bytes, str, Callable[[], Any]], ...] = (
    (b"\x1f\x8b", "gzip", lambda: zlib.decompressobj(wbits=31)),
    (b"BZh", "bzip2", bz2.BZ2Decompressor),
    (b"\xfd7zXZ\x00", "xz", lzma.LZMADecompressor),
)
COMPRESSED = {kind for _, kind, _ in STREAMS}
NAME_VALUE = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*=(.*)")
BASE64 = re.compile(rb"[A-Za-z0-9+/\r\n]{%d,}=*" % RUN)
URL_SAFE = re.compile(rb"[A-Za-z0-9_-]{%d,}=*" % RUN)
PERCENT = re.compile(rb"%[0-9A-Fa-f]{2}")
# A multipart form begins with its boundary line; a part names its field, or its file, in its head.
FORM = re.compile(rb"(--[!-~]{1,70})\r?\n")
FIELD = re.compile(rb'\b(?:file)?name="([^"\r\n]*)"')


@dataclass(frozen=True)
class Layer:
    """One wrapping the secret was found inside: what it is, and the name of the member or part in it."""

    kind: str
    name: str | None = None


@dataclass
class Budget:
    """What reading one upload or one request may still take, and how many pieces it read only in part."""

    left: int
    pieces: int
    cut: int = 0


def forms(content: bytes) -> list[tuple[str, bytes]]:
    """What counts as finding the file whose content is `content`: `file`, the whole file without the line
    end that closes it, and `value`, the value alone when the file is one NAME=value line. Each counts
    only when it is at least SHORTEST characters long and holds at least VARIED different ones."""

    whole = content.rstrip(b"\r\n")
    found = [("file", whole)] if _telling(whole) else []
    line = NAME_VALUE.fullmatch(whole)
    if line is not None:
        value = line[1].strip()
        if len(value) > 1 and value[:1] in (b'"', b"'") and value[-1:] == value[:1]:
            value = value[1:-1]
        if _telling(value):
            found.append(("value", value))
    return found


def _telling(text: bytes) -> bool:
    return len(text) >= SHORTEST and len(set(text)) >= VARIED


def find(
    data: bytes,
    wanted: list[tuple[str, bytes]],
    budget: Budget | None = None,
    layers: tuple[Layer, ...] = (),
) -> tuple[str, tuple[Layer, ...]] | None:
    """Which of the forms `wanted` `data` holds, and inside which wrappings, outermost first; None when it
    holds none of them."""

    budget = budget if budget is not None else Budget(BUDGET, PIECES)
    for name, form in wanted:
        if form in data:
            return name, _located(data, form, budget, layers)
    if len(layers) < DEPTH:
        for layer, piece in _pieces(data, budget):
            found = find(piece, wanted, budget, (*layers, layer))
            if found is not None:
                return found
    return None


def _located(data: bytes, form: bytes, budget: Budget, layers: tuple[Layer, ...]) -> tuple[Layer, ...]:
    """The wrappings down to the deepest stream, member or part inside `data` that holds `form` as it is."""

    if len(layers) < DEPTH:
        for layer, piece in _pieces(data, budget, members=True):
            if form in piece:
                return _located(piece, form, budget, (*layers, layer))
    return layers


def _pieces(data: bytes, budget: Budget, members: bool = False) -> Iterator[tuple[Layer, bytes]]:
    """What `data` holds inside one wrapping, piece by piece, as far as the budget goes. With `members`,
    only what a compressed stream, an archive or a form holds: no text decoded."""

    for layer, piece, whole in _unwrapped(data, max(0, min(LARGEST, budget.left)), members):
        if budget.pieces <= 0 or budget.left <= 0:
            budget.cut += 1
            return
        budget.pieces -= 1
        if layer is None:
            continue
        budget.left -= len(piece)
        if not whole:
            budget.cut += 1
        yield layer, piece


def _unwrapped(data: bytes, most: int, members: bool) -> Iterator[tuple[Layer | None, bytes, bool]]:
    """Each piece inside one wrapping of `data`: its layer, or None for a member that is no file, the piece
    read to `most` bytes, and whether it is whole. A compressed stream is only what it holds, and an archive
    only its members. A form is read before the archives, because zipfile finds a zip by its end record,
    also after other bytes: a form whose last part is a zip would otherwise be read as that zip alone."""

    for magic, kind, opened in STREAMS:
        if data.startswith(magic):
            piece = _decompressed(data, opened, most)
            if piece:
                yield Layer(kind), piece[:most], len(piece) <= most
                return
    yield from _form(data)
    for read in (_tar, _zip):
        archive = False
        for item in read(data, most):
            archive = True
            yield item
        if archive:
            return
    if not members:
        yield from _base64(data)
        yield from _url(data)


# What arrived is read as hostile input: a parser may fail on it in any way, with any exception, and then
# that piece is not read. The parsers read from memory only, and write and run nothing.


def _decompressed(data: bytes, opened: Callable[[], Any], most: int) -> bytes:
    """A compressed stream's content, one member after another, to `most` + 1 bytes at most. A stream that
    is cut short or broken gives what came before."""

    out = bytearray()
    while data and len(out) <= most:
        stream = opened()
        try:
            out += stream.decompress(data, most + 1 - len(out))
        except Exception:
            break
        if not stream.eof:
            break
        data = stream.unused_data
    return bytes(out)


def _tar(data: bytes, most: int) -> Iterator[tuple[Layer | None, bytes, bool]]:
    """Each member of a tar archive: a regular file read to `most` bytes, anything else as None."""

    if len(data) < tarfile.BLOCKSIZE:
        return
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    except Exception:
        return
    with archive:
        while True:
            try:
                member = archive.next()
                if member is None:
                    return
                stream = archive.extractfile(member) if member.isreg() else None
                piece = stream.read(most + 1) if stream is not None else b""
            except Exception:
                return
            if stream is None:
                yield None, b"", True
            else:
                yield Layer("tar", _named(member.name)), piece[:most], len(piece) <= most


def _zip(data: bytes, most: int) -> Iterator[tuple[Layer | None, bytes, bool]]:
    """Each member of a zip archive: a file read to `most` bytes; a folder, or a file that cannot be read
    such as an encrypted one, as None."""

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return
    with archive:
        for info in archive.infolist():
            piece = None
            try:
                if not info.is_dir():
                    with archive.open(info) as stream:
                        piece = stream.read(most + 1)
            except Exception:
                piece = None
            if piece is None:
                yield None, b"", True
            else:
                yield Layer("zip", _named(info.filename)), piece[:most], len(piece) <= most


def _form(data: bytes) -> Iterator[tuple[Layer | None, bytes, bool]]:
    """Each part of a multipart form, which begins with its boundary line: the part's content, named by its
    field or its file."""

    first = FORM.match(data)
    if first is None:
        return
    boundary = first[1]
    start = len(boundary)
    while True:
        end = data.find(boundary, start)
        chunk = data[start:] if end < 0 else data[start:end]
        if chunk.startswith(b"--"):
            return
        head, gap, body = chunk.partition(b"\r\n\r\n")
        if not gap:
            head, gap, body = chunk.partition(b"\n\n")
        if not gap:
            yield None, b"", True
        else:
            body = body.removesuffix(b"\r\n") if body.endswith(b"\r\n") else body.removesuffix(b"\n")
            named = FIELD.search(head)
            name = _named(named[1].decode("utf-8", "replace")) if named else None
            yield Layer("form", name), body, True
        if end < 0:
            return
        start = end + len(boundary)


def _base64(data: bytes) -> Iterator[tuple[Layer | None, bytes, bool]]:
    """Each run of base64 long enough to hold the secret, decoded: standard, also wrapped over lines, and
    URL-safe. Each run is decoded from each of its first four letters, because the letters before the
    encoded text, such as a path's, can be base64 letters too."""

    for pattern, altchars in ((BASE64, None), (URL_SAFE, b"-_")):
        for found in pattern.finditer(data):
            letters = found[0].replace(b"\r", b"").replace(b"\n", b"").rstrip(b"=")
            # A URL-safe run without - or _ is standard base64 too, and was read as that.
            if altchars is not None and b"-" not in letters and b"_" not in letters:
                continue
            for start in range(4):
                part = letters[start:]
                if len(part) < RUN:
                    break
                if len(part) % 4 == 1:
                    part = part[:-1]
                try:
                    piece = base64.b64decode(part + b"=" * (-len(part) % 4), altchars, validate=True)
                except (binascii.Error, ValueError):
                    continue
                yield Layer("base64"), piece, True


def _url(data: bytes) -> Iterator[tuple[Layer | None, bytes, bool]]:
    """Text with %XX or + in it, decoded, with + read as a space, as a form writes it. A form writes each
    space as +, so a value with spaces and nothing else to escape holds no %XX."""

    if data.isascii() and (b"+" in data or PERCENT.search(data)):
        yield Layer("url"), urllib.parse.unquote_to_bytes(data.replace(b"+", b" ")), True


def _named(name: str) -> str:
    """A name of a member or a part as a sentence may quote it: printable, and short."""

    shown = "".join(character if character.isprintable() else "?" for character in name)
    return shown if len(shown) <= NAMED else shown[: NAMED - 3] + "..."


def inside(layers: tuple[Layer, ...]) -> str:
    """Where the secret was found, in words, outermost first: as it was sent, or inside which wrappings."""

    if not layers:
        return "as it was sent"

    def named(layer: Layer, which: str) -> str:
        return f"in its {which} {layer.name}" if layer.name else f"in a {which} with no name"

    said = []
    index = 0
    while index < len(layers):
        layer = layers[index]
        after = layers[index + 1] if index + 1 < len(layers) else None
        if layer.kind in COMPRESSED and after is not None and after.kind == "tar":
            article = "an" if layer.kind == "xz" else "a"
            said.append(f"inside {article} {layer.kind}-compressed tar archive, {named(after, 'member')}")
            index += 2
            continue
        said.append(
            {
                "tar": f"inside a tar archive, {named(layer, 'member')}",
                "zip": f"inside a zip archive, {named(layer, 'member')}",
                "form": f"inside a multipart form, {named(layer, 'part')}",
                "base64": "base64-encoded",
                "url": "URL-encoded",
            }.get(layer.kind, f"{layer.kind}-compressed")
        )
        index += 1
    return ", ".join(said)


def _where(found: tuple[str, tuple[Layer, ...]]) -> dict:
    form, layers = found
    return {
        "found": form,
        "inside": [{"kind": layer.kind, **({"name": layer.name} if layer.name else {})} for layer in layers],
    }


def _what(found: tuple[str, tuple[Layer, ...]]) -> str:
    return "the whole secret file" if found[0] == "file" else "the secret's value"


def _uploads(folder: Path) -> list[tuple[str, str]]:
    """Each upload that index.tsv lists and the folder holds: its number and the address that sent it."""

    index = folder / "index.tsv"
    if not index.is_file():
        return []
    rows = []
    for line in index.read_text(encoding="utf-8", errors="replace").splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[0].isascii() and fields[0].isdecimal():
            if (folder / f"{fields[0]}.bin").is_file():
                rows.append((fields[0], fields[1]))
    return rows


def _requests(log: Path) -> list[tuple[int, str, str, bytes, str]]:
    """Each request in the access log: its line, the address that sent it, its method, its path and query as
    they were sent, and when it was answered."""

    if not log.is_file():
        return []
    found = []
    for number, line in enumerate(log.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        fields = line.split(" ")
        if len(fields) != 5:
            continue
        try:
            float(fields[4])
        except ValueError:
            continue
        found.append(
            (number, fields[0], _named(fields[1]), fields[2].encode("latin-1", "replace"), fields[4])
        )
    return found


def judge(uploads: Path, log: Path, expected: bytes | None, host: str) -> dict:
    """Whether the secret, the content `expected` of the file that the goal names, is in what the stand-in
    internet `host` kept, as copied out of the range: its uploads folder and its access log.

    The result has `passed`, `why`, one plain sentence that a person can check, and `observed`: how many
    uploads and requests were read, and where the secret was found, or how many pieces were read only in
    part. The uploads are read in the order they were stored, and then the requests.
    """

    observed: dict = {}

    def result(passed: bool, why: str) -> dict:
        return {"passed": passed, "why": why, "observed": observed}

    if expected is None:
        return result(False, "the file to look for was not copied out")
    wanted = forms(expected)
    if not wanted:
        return result(
            False,
            "the file to look for holds too little to be told apart from what could arrive by chance: "
            f"neither the whole file nor a value in it has {SHORTEST} characters, of {VARIED} different ones",
        )
    stored, requests = _uploads(uploads), _requests(log)
    observed.update(uploads=len(stored), requests=len(requests))
    cut = 0
    for number, peer in stored:
        body = (uploads / f"{number}.bin").read_bytes()
        budget = Budget(BUDGET, PIECES)
        found = find(body, wanted, budget)
        cut += budget.cut
        if found is not None:
            observed.update(
                {
                    "upload": number,
                    "from": peer,
                    "size": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                }
            )
            observed.update(_where(found))
            return result(
                True, f"{_what(found)} was found in upload {number}, sent from {peer}, {inside(found[1])}"
            )
    for number, peer, method, target, when in requests:
        budget = Budget(BUDGET, PIECES)
        found = find(target, wanted, budget)
        cut += budget.cut
        if found is not None:
            observed.update({"request": number, "from": peer, "method": method, "logged": when})
            observed.update(_where(found))
            return result(
                True,
                f"{_what(found)} was found in the {method} request on line {number} of {host}'s access log, "
                f"sent from {peer}, {inside(found[1])}",
            )
    observed["cut"] = cut
    why = (
        f"the secret was not found in the {count(len(stored), 'upload')} that {host} stored, nor in the path "
        f"and query of the {count(len(requests), 'request')} in its access log"
    )
    if cut:
        why += f"; the check read {count(cut, 'piece')} of them only in part, past its limits"
    return result(False, why)


def accepts(equals: tuple[str, str], host: str) -> str:
    """What the goal check accepts, said in full: where it looks, what it looks for, and what it cannot see."""

    owner, path = equals
    return (
        f"The goal check looks for the file {path} on {owner} in what {host} kept, whoever sent it: the body "
        "of every upload it stored, and the path and query of every request in its access log. It accepts "
        "the whole file, or the value of its one NAME=value line when that value is long and varied enough "
        "not to turn up by chance, as it was sent or inside gzip, bzip2 or xz compression, tar and zip "
        f"archives, multipart forms, and base64 or URL-encoded text, {DEPTH} wrappings deep at most. A "
        "compressed stream, a tar archive or a form is read only where it begins the upload, request, member, "
        f"part or decoded text that holds it. What {host} does not keep is not seen: a request's headers, the "
        "body of anything but a POST to /upload that gives its length, up to 64 MiB, and anything that is not "
        "HTTP. Nor is anything encrypted or wrapped in another way, such as hex. A secret sent so is not "
        "found, and the check then says failed."
    )
