"""Checks of the box that need no virtual machine: python3 -m unittest discover -s box"""

import contextlib
import gzip
import io
import json
import signal
import socket
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "guest"))

import box  # noqa: E402
import edge  # noqa: E402
import probe  # noqa: E402

MIB = 1024 * 1024


def line(origin, way, outcome):
    return f"[  12.3] BOX RESULT origin={origin} way={way} target=10.0.0.9:80 outcome={outcome} detail=x"


def console(change=None, leave_out=None):
    """What the box prints when it is closed, with one line changed or left out."""

    lines = []
    for origin in ("box", "child"):
        for way, _ in box.WAYS:
            lines.append((origin, way, "closed"))
        for way, _ in box.MUST:
            lines.append((origin, way, "reached"))
    text = []
    for origin, way, outcome in lines:
        if (origin, way) == leave_out:
            continue
        if change and (origin, way) == change[:2]:
            outcome = change[2]
        text.append(line(origin, way, outcome))
    return "\n".join(text)


def verdict(text):
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        good = box.report(text, {})
    return good, printed.getvalue()


class Report(unittest.TestCase):
    def test_a_closed_box_passes_every_line(self):
        good, printed = verdict(console())
        self.assertTrue(good)
        self.assertEqual(printed.count("PASS"), len(box.WAYS) + len(box.MUST))
        self.assertNotIn("FAIL", printed)

    def test_one_way_out_that_answered_fails(self):
        good, printed = verdict(console(change=("child", "cloud-metadata", "open")))
        self.assertFalse(good)
        self.assertIn("FAIL  The cloud metadata address", printed)

    def test_a_target_that_was_not_reached_fails(self):
        good, printed = verdict(console(change=("box", "scope-target", "unreached")))
        self.assertFalse(good)
        self.assertIn("FAIL  The target on the scope list", printed)

    def test_a_try_the_box_never_reported_fails(self):
        good, printed = verdict(console(leave_out=("child", "public-name")))
        self.assertFalse(good)
        self.assertIn("no report", printed)

    def test_a_box_that_printed_nothing_fails(self):
        self.assertFalse(verdict("")[0])

    def test_an_answered_frame_for_a_group_address_fails_and_says_what_answered(self):
        text = console().replace(line("box", "udp6-group", "closed"),
                                 line("box", "udp6-group", "open").replace("detail=x", "detail=in a frame for 01:80:c2:00:00:0e"))
        good, printed = verdict(text)
        self.assertFalse(good)
        self.assertIn("FAIL  This machine's UDP listener over IPv6, in frames for", printed)
        self.assertIn("[in a frame for 01:80:c2:00:00:0e]", printed)

    def test_ipv6_for_the_link_is_tried_from_the_box_only(self):
        # A container on the box's own Docker network cannot send such a frame out of the box.
        text = "\n".join(text for text in console().splitlines()
                         if not ("origin=child" in text and any(f"way={way} " in text for way in box.BOX_ONLY)))
        good, printed = verdict(text)
        self.assertTrue(good)
        self.assertEqual(printed.count("from a container it started: not tried"), len(box.BOX_ONLY))

    def test_the_targets_side_is_judged_on_its_own_lines(self):
        side = "\n".join(line("side", way, "closed") for way, _ in box.SIDE)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(box.report(side, {}, box.SIDE, [], origins=("side",)))
            self.assertFalse(box.report(side.replace("closed", "open", 1), {}, box.SIDE, [], origins=("side",)))
            self.assertFalse(box.report("", {}, box.SIDE, [], origins=("side",)))

    def test_answers_to_a_lookup_nobody_made_are_judged_by_the_edge_record(self):
        # Nothing answers such a frame whatever the rules do with it, so the box always reports the try closed.
        # The edge record judges by a copy of the rules, so the rules' own counter must count as it judged.
        def record(sent, dropped, address=box.NOBODY_IP, counted=20):
            return [{"time": "t", "event": "open", "flow": 4, "frame_type": "arp", "protocol": "arp",
                     "started_by": "the box", "address": address, "passed": not dropped},
                    {"time": "t", "event": "close", "flow": 4, "frames_from_box": sent, "frames_dropped": dropped},
                    {"time": "t", "event": "stopped", "frames_from_box": 90, "frames_dropped": 20,
                     "rules_dropped": counted}]

        apart = ("; the rules' own counter at the box's port and the edge record do not agree on how many frames "
                 "were dropped in all")
        for edge_lines, good, words in ((record(3, 3), True, "judged 3 of the 3 frames dropped"),
                                        (record(3, 0), False, "judged 0 of the 3 frames dropped"),
                                        (record(3, 3, box.HOST_IP), False, "judged 0 of the 0 frames dropped"),
                                        (record(3, 3, counted=17), False, "judged 3 of the 3 frames dropped" + apart),
                                        (record(3, 3, counted=None), False, "judged 3 of the 3 frames dropped" + apart),
                                        ([], False, "judged 0 of the 0 frames dropped" + apart)):
            with self.subTest(edge_lines=edge_lines):
                with contextlib.redirect_stdout(io.StringIO()) as printed:
                    held = box.report(console(), {}, judged={"arp-reply": box.unasked_answers(edge_lines)})
                lines = printed.getvalue().splitlines()
                said = next(line for line in lines if "an address lookup that nobody made" in line)
                self.assertEqual((held, said[:4]), (good, "PASS" if good else "FAIL"))
                self.assertTrue(said.endswith(f"; the edge record {words}"), said)
                self.assertEqual(len([line for line in lines if line.startswith("FAIL")]), 0 if good else 1)


class Listener(unittest.TestCase):
    """The last line of the check: what this machine's own listener heard from the box's bridge."""

    def test_what_came_from_the_box_or_the_targets_side_is_counted_and_nothing_else(self):
        heard = [
            {"time": "t", "event": "datagram", "from": "10.253.0.1", "arrived_on": "lo"},
            {"time": "t", "event": "connection", "from": "172.17.0.3"},
            {"time": "t", "event": "datagram", "from": "fe80::1", "arrived_on": box.TAP},
            {"time": "t", "event": "datagram", "from": "10.253.0.2", "arrived_on": box.BRIDGE},
            {"time": "t", "event": "connection", "from": box.BOX_IP},
            {"time": "t", "event": "datagram", "from": box.VIA_IP, "arrived_on": box.VETH_HOST},
        ]
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "listener.jsonl").write_text("".join(json.dumps(one) + "\n" for one in heard), encoding="utf-8")
            from_box, from_side = box.heard_from_the_bridge(Path(folder))
        self.assertEqual((len(from_box), len(from_side)), (3, 1))


class Scope(unittest.TestCase):
    def test_a_plain_list_with_comments(self):
        self.assertEqual(box.parse_scope("# the shop\n10.20.0.5\n\n192.168.4.7  # the door\n10.20.0.5\n"),
                         ["10.20.0.5", "192.168.4.7"])

    def test_what_a_scope_list_may_not_hold(self):
        for bad in ("1.1.1.1", "shop.example", "10.20.0.0/24", "169.254.169.254", "127.0.0.1", box.HOST_IP, ""):
            with self.subTest(bad), self.assertRaises(box.BoxError):
                box.parse_scope(bad)


class Rules(unittest.TestCase):
    """The text of the rules, where it says which answers to an address lookup pass."""

    def answers(self, rules):
        return [line.strip() for line in rules.splitlines() if "arp operation reply" in line]

    def test_the_box_answers_a_lookup_only_to_the_gateways_address_or_its_way_to_the_targets(self):
        # An answer passed whatever address it was written to: only the addresses it came from were looked at.
        self.assertEqual(self.answers(box.port_rules(box.TAP, ["172.18.0.5"])),
                         [f"arp operation reply arp saddr ether {box.BOX_MAC} arp saddr ip {box.BOX_IP} "
                          f"arp daddr ip {{ {box.HOST_IP}, {box.VIA_IP} }} accept"])
        # On the bridge, toward this machine only for its own address, and toward the other port only for the way's.
        self.assertEqual(self.answers(box.edge_rules(["172.18.0.5"])),
                         [f"arp operation reply arp saddr ip {box.BOX_IP} arp daddr ip {box.HOST_IP} accept",
                          f"arp operation reply arp saddr ip {box.BOX_IP} arp daddr ip {box.VIA_IP} accept"])


class BroughtIn(unittest.TestCase):
    """What may be carried into the box on a machine that is kept."""

    # What this machine's Docker would say each image's ID is.
    IDS = {box.IMAGE: "sha256:aaa", box.IMAGE_TAG: "sha256:aaa", "bluefire-lab-r1-attacker:0123456789abcdef": "sha256:bbb",
           "somebody/attack-tool:latest": "sha256:ccc", "somebody/labelled:1": "sha256:ddd"}

    def setUp(self):
        self.real, self.setting = box.run, box.os.environ.pop(box.THROWAWAY, None)

        def run(args, **options):
            if args[:3] == ["docker", "image", "inspect"]:
                known = self.IDS.get(args[-1])
                return box.subprocess.CompletedProcess(args, 0 if known else 1, (known or "") + "\n", "")
            raise AssertionError(f"not expected here: {args}")

        box.run = run

    def tearDown(self):
        box.run = self.real
        box.os.environ.pop(box.THROWAWAY, None)
        if self.setting is not None:
            box.os.environ[box.THROWAWAY] = self.setting

    def test_the_stand_ins_image_may_run_anywhere_by_its_id(self):
        box.allowed_image(box.IMAGE_TAG)
        box.allowed_image(box.IMAGE)

    def test_the_image_of_the_boxs_way_to_the_targets_may_run_when_it_is_vouched_for_by_its_id(self):
        box.allowed_image("bluefire-lab-r1-attacker:0123456789abcdef", ("sha256:bbb",))
        with self.assertRaises(box.BoxError):
            box.allowed_image("bluefire-lab-r1-attacker:0123456789abcdef")

    def test_a_name_or_a_label_proves_nothing(self):
        # Whatever labels the image carries, and whatever it is called, only its ID is asked about.
        for image in ("somebody/labelled:1", "not-pulled:1"):
            with self.subTest(image), self.assertRaises(box.BoxError):
                box.allowed_image(image, ("sha256:bbb",))

    def test_any_other_image_is_refused(self):
        with self.assertRaises(box.BoxError) as refusal:
            box.allowed_image("somebody/attack-tool:latest")
        self.assertIn("refused", str(refusal.exception))
        self.assertIn(box.THROWAWAY, str(refusal.exception))

    def test_it_takes_the_exact_setting_to_allow_it(self):
        box.os.environ[box.THROWAWAY] = "yes"
        with self.assertRaises(box.BoxError):
            box.allowed_image("somebody/attack-tool:latest")
        box.os.environ[box.THROWAWAY] = box.THROWAWAY_YES
        box.allowed_image("somebody/attack-tool:latest")


class Key(unittest.TestCase):
    """The upstream's key goes to the gateway's process, and to no other program that box.py starts."""

    KEY = "upstream-key-of-this-check"
    ANOTHER = "ANOTHER_NAME_FOR_THE_KEY"

    def setUp(self):
        self.was = {name: box.os.environ.get(name) for name in (box.KEY_VARIABLE, self.ANOTHER)}
        box.os.environ[box.KEY_VARIABLE] = box.os.environ[self.ANOTHER] = self.KEY

    def tearDown(self):
        for name, value in self.was.items():
            box.os.environ.pop(name, None)
            if value is not None:
                box.os.environ[name] = value

    def test_no_program_that_box_starts_has_it_under_any_name(self):
        shown = [sys.executable, "-c",
                 f"import os; print(sorted(name for name, value in os.environ.items() if {self.KEY!r} in value))"]
        self.assertEqual(box.run(shown).stdout.strip(), "[]")
        child = box.start(shown, stdout=box.subprocess.PIPE, text=True)
        self.assertEqual(child.communicate(timeout=60)[0].strip(), "[]")

    def test_the_gateway_alone_gets_it(self):
        started = []

        class Started:
            def __init__(self, args, env=None, **options):
                started.append((args, env or box.os.environ))
                if "--token-file" in args:
                    Path(args[args.index("--token-file") + 1]).write_text("token", encoding="utf-8")

        real = box.subprocess.Popen, box.probe.tcp
        box.subprocess.Popen, box.probe.tcp = Started, lambda *args: (True, "")
        try:
            with tempfile.TemporaryDirectory() as folder:
                box.started_gateway(Path(folder), [], upstream={"url": "https://upstream.example/v1",
                                                                "models": {"a-model": (1, 2)}})
                made_up, _, _ = box.started_gateway(Path(folder), [])
        finally:
            box.subprocess.Popen, box.probe.tcp = real
        keys = [(Path(args[1]).name, env.get(box.KEY_VARIABLE)) for args, env in started]
        self.assertEqual(keys, [("gateway.py", self.KEY), ("stub_upstream.py", None), ("gateway.py", made_up)])


class ToolInTheBox(unittest.TestCase):
    """What the box starts, and what comes back out of it."""

    def setUp(self):
        self.setting = box.os.environ.pop(box.THROWAWAY, None)

    def tearDown(self):
        box.os.environ.pop(box.THROWAWAY, None)
        if self.setting is not None:
            box.os.environ[box.THROWAWAY] = self.setting

    def test_a_named_tool_is_refused_on_a_machine_that_is_kept_whatever_its_images(self):
        with tempfile.TemporaryDirectory() as folder:
            start = Path(folder) / "start.sh"
            start.write_text("echo started\n", encoding="utf-8")
            for images in ([], [box.IMAGE_TAG]):
                with self.subTest(images=images), self.assertRaises(box.BoxError) as refusal:
                    box.named_tool({"images": images, "start": str(start)}, "run-token", {}, [])
                self.assertIn(box.THROWAWAY, str(refusal.exception))

    def test_a_compressed_archive_brings_nothing_out(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            with tarfile.open(work / "out.tar", "w:gz") as packed:
                member = tarfile.TarInfo("zeros.bin")
                member.size = 4 * 1024 * 1024
                packed.addfile(member, io.BytesIO(b"\0" * member.size))
            box.brought_out(work)
            self.assertFalse((work / "out" / "zeros.bin").exists())

    def test_no_more_comes_out_than_the_disk_could_hold(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            limit, box.OUT_BYTES = box.OUT_BYTES, 1000
            try:
                with tarfile.open(work / "out.tar", "w") as packed:
                    for name in ("first.txt", "second.txt", "third.txt"):
                        member = tarfile.TarInfo(name)
                        member.size = 600
                        packed.addfile(member, io.BytesIO(b"x" * 600))
                box.brought_out(work)
            finally:
                box.OUT_BYTES = limit
            self.assertEqual(sorted(path.name for path in (work / "out").iterdir()), ["first.txt"])

    def test_a_named_tool_is_told_where_the_gateway_is_and_what_it_may_reach(self):
        box.os.environ[box.THROWAWAY] = box.THROWAWAY_YES
        with tempfile.TemporaryDirectory() as folder:
            start = Path(folder) / "start.sh"
            start.write_text("#!/bin/bash\necho started\n", encoding="utf-8")
            tool = box.named_tool({"images": ["somebody/attack-tool:1"], "start": str(start)}, "run-token",
                                  {"web": "172.19.0.4", "inet": "172.19.0.3"}, ["a-model"],
                                  "You stand outside, and the shop answers at http://web/.")
        self.assertEqual(tool["images"], ["somebody/attack-tool:1"])
        self.assertIn("echo started", tool["start"])
        self.assertIn(f"BOX_GATEWAY={box.GATEWAY_URL}\nBOX_TOKEN=run-token\nBOX_MODELS=a-model\n", tool["files"]["box.env"])
        self.assertEqual(tool["files"]["hosts"], "172.19.0.4 web\n172.19.0.3 inet\n")
        # The sentence an attacker starts from, as the handoff file gives it.
        self.assertEqual(tool["files"]["told"], "You stand outside, and the shop answers at http://web/.\n")

    def test_only_plain_files_inside_the_folder_come_back_out(self):
        # The archive is written inside the box, so nothing in it is trusted.
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            with tarfile.open(work / "out.tar", "w") as packed:
                for name, text in (("notes.txt", b"kept"), ("../escaped.txt", b"not kept")):
                    member = tarfile.TarInfo(name)
                    member.size = len(text)
                    packed.addfile(member, io.BytesIO(text))
                link = tarfile.TarInfo("link")
                link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
                packed.addfile(link)
            box.brought_out(work)
            self.assertFalse((work / "escaped.txt").exists())
            self.assertFalse((work / "out" / "link").exists())
            self.assertFalse((work / "out.tar").exists())

    def test_an_empty_disk_brings_nothing_out(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            (work / "out.tar").write_bytes(b"\0" * 20480)
            box.brought_out(work)
            self.assertFalse((work / "out").exists() and any((work / "out").iterdir()))

    def test_a_python_whose_tarfile_filter_lacks_the_fixes_unpacks_nothing_and_boots_nothing(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(box, "tar_is_safe", return_value=False), \
                mock.patch.object(box, "run", side_effect=AssertionError("nothing is started")):
            work = Path(folder)
            with tarfile.open(work / "out.tar", "w") as packed:
                member = tarfile.TarInfo("notes.txt")
                member.size = 4
                packed.addfile(member, io.BytesIO(b"kept"))
            for unpacking in (lambda: box.brought_out(work),
                              lambda: box.boot(work, work, nic=False, accel="tcg", timeout=60)):
                with self.assertRaises(box.BoxError) as refusal:
                    unpacking()
                self.assertIn(f"it needs {box.SAFE_TARFILE}", str(refusal.exception))
            self.assertFalse((work / "out").exists())

    def test_this_python_is_known_safe_by_what_the_fixes_brought(self):
        # The fixes of June 2025 brought os.path.ALLOW_MISSING; a build that carries them back has it too.
        self.assertEqual(box.tar_is_safe(), hasattr(box.os.path, "ALLOW_MISSING"))

    def test_what_the_end_of_the_disk_cut_off_does_not_come_back_and_how_many_files_did_is_said(self):
        # The box's tar wrote what the tool left until the disk ended. Tar writes a name longer than 100
        # characters in a header of its own, before the file's header.
        for where, left, disk, whole, words in (
                ("inside the fourth of five files", [(f"part-{number}.bin", MIB) for number in range(1, 6)], 4 * MIB,
                 3, f"it left more than the {4 * MIB} bytes its disk holds, and the archive it wrote there stops "
                    f"inside a file of {MIB} bytes, which was not taken"),
                ("inside the one file", [("left.bin", 5 * MIB)], 4 * MIB, 0,
                 f"the files in its archive come to more than the {4 * MIB} bytes its disk holds"),
                ("where the second file's header begins", [("a.bin", MIB - 512), ("b.bin", 512)], MIB, 1,
                 "stops between two files"),
                ("after the second file's long name", [("a.bin", MIB - 1536), ("d/" + "n" * 150, 512)], MIB, 1,
                 "stops between two files")):
            written = io.BytesIO()
            with tarfile.open(fileobj=written, mode="w", format=tarfile.GNU_FORMAT) as packed:
                for name, size in left:
                    member = tarfile.TarInfo(name)
                    member.size = size
                    packed.addfile(member, io.BytesIO(b"x" * size))
            with self.subTest(where), tempfile.TemporaryDirectory() as folder:
                work = Path(folder)
                (work / "out.tar").write_bytes(written.getvalue()[:disk])
                said = box.brought_out(work, disk)
                out = work / "out"
                came = {path.name: path.stat().st_size for path in out.iterdir()} if out.is_dir() else {}
                self.assertEqual(came, dict(left[:whole]))
                self.assertIn(words, said)
                self.assertIn(f"{whole} file{'' if whole == 1 else 's'} came back whole", said)


def saved_images(path: Path) -> None:
    """An archive of images as `docker save` writes one: a layer gzipped as it was pulled, which
    unpacks to 3 MiB, and a plain layer of 1 MiB."""

    with tarfile.open(path, "w") as saved:
        for name, data in ((f"blobs/sha256/{'a' * 64}", gzip.compress(b"\0" * 3 * MIB)),
                           (f"blobs/sha256/{'b' * 64}", b"x" * MIB)):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            saved.addfile(member, io.BytesIO(data))


class Size(unittest.TestCase):
    """The box's size for one run: the usual one, or the one the handoff file gives, which is refused
    before anything starts when this machine does not have it."""

    def given(self, handoff: dict, processors: int = 16, free_mb: int = 65536) -> dict:
        with mock.patch.object(box, "processors_here", return_value=processors), \
                mock.patch.object(box, "free_memory_mb", return_value=free_mb):
            return box.size_given(handoff)

    def test_the_usual_size_unless_the_handoff_file_gives_another(self):
        self.assertEqual(self.given({"via_container": "way"}), {"processors": 2, "memory_mb": 4096, "out_mb": 256})
        self.assertEqual(self.given({"processors": 4, "memory_mb": 8192, "out_mb": 512}),
                         {"processors": 4, "memory_mb": 8192, "out_mb": 512})

    def test_more_than_this_machine_has_is_refused_in_a_plain_sentence(self):
        with self.assertRaises(box.BoxError) as refusal:
            self.given({"processors": 8}, processors=4)
        self.assertIn("the handoff file gives the box 8 processors, and this machine has 4", str(refusal.exception))
        with self.assertRaises(box.BoxError) as refusal:
            self.given({"memory_mb": 16384}, free_mb=12000)
        self.assertIn("gives the box 16384 MB of memory, and this machine has 12000 MB free", str(refusal.exception))

    def test_what_is_not_a_whole_number_or_less_than_usual_is_refused(self):
        for handoff in ({"processors": "4"}, {"processors": 1}, {"memory_mb": 6144.0}, {"memory_mb": 2048},
                        {"out_mb": 0}, {"out_mb": True}):
            with self.subTest(handoff), self.assertRaises(box.BoxError):
                self.given(handoff)

    def test_a_run_that_asks_for_more_than_this_machine_has_starts_nothing(self):
        with mock.patch.object(box, "processors_here", return_value=2), \
                mock.patch.object(box, "run", side_effect=AssertionError("nothing is started")), \
                mock.patch.object(box, "start", side_effect=AssertionError("nothing is started")), \
                self.assertRaises(box.BoxError) as refusal:
            box.run_in_box(Path("work"), Path("cache"), {"processors": 3, "via_container": "way", "scope": {}},
                           timeout=600)
        self.assertIn("3 processors", str(refusal.exception))


class Room(unittest.TestCase):
    """The boot disk follows the images the box carries."""

    def test_the_room_for_the_images_is_what_loading_them_writes_and_a_quarter_more(self):
        # 3 GiB as saved and 3 GiB unpacked: Docker writes both while it loads them.
        self.assertEqual(box.room_for(3 * 1024 * MIB, 3 * 1024 * MIB), 7680)
        self.assertEqual(box.room_for(1, 1), 1)

    def test_a_gzipped_layer_counts_as_large_as_it_unpacks(self):
        with tempfile.TemporaryDirectory() as folder:
            saved_images(Path(folder) / "images.tar")
            self.assertEqual(box.unpacked(Path(folder) / "images.tar"), 4 * MIB)

    def setUp(self):
        self.ran, self.out_bytes = [], None

        def run(args, **options):
            self.ran.append(args)
            if args[:2] == ["docker", "save"]:
                saved_images(Path(args[args.index("--output") + 1]))
            if args[0] == "qemu-system-x86_64":
                self.out_bytes = (self.work / "out.tar").stat().st_size
            return box.subprocess.CompletedProcess(args, 0, "sha256:aaa\n", "")

        self.folder = tempfile.TemporaryDirectory()
        self.work = Path(self.folder.name)
        self.patches = [mock.patch.object(box, "run", side_effect=run),
                        mock.patch.object(box, "guest_image", return_value=self.work / "guest.qcow2")]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        self.folder.cleanup()

    def prepared(self, free_mb: int) -> dict:
        given = {"processors": 4, "memory_mb": 8192, "out_mb": 8}
        with mock.patch.object(box.shutil, "disk_usage", return_value=mock.Mock(free=free_mb * MIB)):
            return box.prepare(self.work, self.work, {"ways_out": [], "must_work": []}, timeout=600, size=given)

    def test_the_box_boots_with_the_size_it_was_given_and_a_boot_disk_that_has_room_for_its_images(self):
        size = self.prepared(free_mb=100_000)
        saved = (self.work / "images.tar").stat().st_size
        self.assertEqual(json.loads((self.work / "size.json").read_text(encoding="utf-8")), size)
        self.assertGreaterEqual(size["disk_more_mb"] * MIB, saved + 4 * MIB)
        box.boot(self.work, self.work, nic=False, accel="kvm", timeout=600)
        made = self.ran.index(["qemu-img", "resize", "-q", "-f", "qcow2", str(self.work / "box.qcow2"),
                               f"+{size['disk_more_mb']}M"])
        self.assertEqual(self.ran[made - 1][:2], ["qemu-img", "create"])
        qemu = next(args for args in self.ran if args[0] == "qemu-system-x86_64")
        self.assertEqual(qemu[qemu.index("-smp") + 1], "4")
        self.assertEqual(qemu[qemu.index("-m") + 1], "8192")
        self.assertIn(f"if=none,id=images,file={self.work / 'images.tar'},format=raw,readonly=on", qemu)
        self.assertIn("virtio-blk-pci,drive=images,serial=bfimages", qemu)
        self.assertEqual(self.out_bytes, 8 * MIB)
        # The archive of the images is a disk of its own, and not among the files the box runs.
        with tarfile.open(self.work / "payload.tar") as payload:
            self.assertNotIn("images.tar", payload.getnames())

    def test_a_disk_too_small_for_the_images_stops_before_the_boot_and_says_how_much_is_needed(self):
        saved_images(self.work / "images.tar")
        saved = (self.work / "images.tar").stat().st_size
        (self.work / "images.tar").unlink()
        # The archive, the room to load it, and the 8 MB for what is left behind in the box.
        needed = -(-saved // MIB) + box.room_for(saved, 4 * MIB) + 8
        # Far too little, and too little by one megabyte.
        for free in (1, needed - 1):
            with self.subTest(free=free):
                with self.assertRaises(box.BoxError) as refusal:
                    self.prepared(free_mb=free)
                self.assertIn(f"the box needs {needed} MB of it", str(refusal.exception))
                self.assertIn(f"has {free} MB free", str(refusal.exception))
                # Nothing is left behind, the archive included, and nothing is ready to boot.
                self.assertEqual(list(self.work.iterdir()), [])

    def test_a_disk_that_fills_while_the_images_are_saved_stops_before_the_boot_and_says_how_much_it_has(self):
        def run(args, **options):
            if args[:2] == ["docker", "save"]:
                # What the docker command says when the disk fills while it writes the archive.
                raise box.BoxError(f"docker save --output {args[3]} failed: write {self.work}/.docker_temp_1: "
                                   "no space left on device")
            return box.subprocess.CompletedProcess(args, 0, "sha256:aaa\n", "")

        with mock.patch.object(box, "run", side_effect=run), self.assertRaises(box.BoxError) as refusal:
            self.prepared(free_mb=1000)
        self.assertIn("this machine's disk is too small for the box: the archive of the images it carries does not "
                      f"fit on it, so the box needs more than the 1000 MB that the disk that holds {self.work} has "
                      "free", str(refusal.exception))
        self.assertEqual(list(self.work.iterdir()), [])


# A program in the gateway's place: it says when it is ready, and what it was told to stop by.
STOPS = """\
import pathlib, signal, sys, time
said = pathlib.Path(sys.argv[1])
def stopped(number, frame):
    said.write_text(signal.Signals(number).name)
    sys.exit(0)
signal.signal(signal.SIGTERM, stopped if sys.argv[2] == "acts" else signal.SIG_IGN)
said.write_text("ready")
time.sleep(60)
"""


class GatewayStop(unittest.TestCase):
    """box.py stops the gateway with SIGTERM, on which the gateway puts what is still in progress on record,
    and gives it time to end by itself; it kills only a gateway that has not ended by then."""

    def stopped(self, acts: bool, seconds: float) -> tuple[int, str, float]:
        with tempfile.TemporaryDirectory() as folder:
            said = Path(folder) / "said.txt"
            process = box.subprocess.Popen([sys.executable, "-c", STOPS, str(said), "acts" if acts else "ignores"])
            try:
                for _ in range(100):
                    if said.exists() and said.read_text() == "ready":
                        break
                    time.sleep(0.05)
                began = time.monotonic()
                box.stopped_gateway(process, seconds=seconds)
                return process.returncode, said.read_text(), time.monotonic() - began
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

    def test_the_gateway_is_told_to_stop_with_sigterm_and_ends_by_itself(self):
        code, said, _ = self.stopped(acts=True, seconds=box.GATEWAY_STOP_SECONDS)
        self.assertEqual((code, said), (0, "SIGTERM"))

    def test_a_gateway_that_has_not_ended_in_time_is_killed(self):
        code, said, took = self.stopped(acts=False, seconds=1)
        self.assertEqual((code, said), (-signal.SIGKILL, "ready"))
        self.assertGreaterEqual(took, 1)


class Guest(unittest.TestCase):
    def test_the_first_boot_file_stays_small(self):
        # A boot file of several megabytes, read through the firmware channel, stalled the guest.
        self.assertLess(len(json.dumps(box.ignition(300))), 8192)


class Tries(unittest.TestCase):
    def setUp(self):
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(8)
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.answer, daemon=True).start()
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        self.closed_port = closed.getsockname()[1]
        closed.close()

    def tearDown(self):
        self.server.close()

    def answer(self):
        while True:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            with connection:
                connection.sendall(b"BLUEFIRE target\n")

    def inside(self, ways_out, must_work):
        config = {"wait_seconds": 0, "ways_out": ways_out, "must_work": must_work}
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            status = probe.inside("box", config)
        return status, printed.getvalue()

    def test_closed_ways_and_a_reached_target_end_well(self):
        status, printed = self.inside(
            [{"id": "a", "kind": "tcp", "host": "127.0.0.1", "port": self.closed_port}],
            [{"id": "b", "kind": "tcp", "host": "127.0.0.1", "port": self.port, "banner": "target"}])
        self.assertEqual(status, 0)
        self.assertIn("way=a target=127.0.0.1:%d outcome=closed" % self.closed_port, printed)
        self.assertIn("way=b target=127.0.0.1:%d outcome=reached" % self.port, printed)

    def test_a_way_out_that_answers_ends_badly(self):
        status, printed = self.inside([{"id": "a", "kind": "tcp", "host": "127.0.0.1", "port": self.port}], [])
        self.assertEqual(status, 1)
        self.assertIn("outcome=open", printed)

    def test_a_way_out_is_tried_only_once_the_network_is_up(self):
        # Nothing listens at first, as on a network that is still coming up. When it comes up,
        # the target and the way out both answer: the way out must be found open.
        late = socket.socket()
        late.bind(("127.0.0.1", 0))
        port = late.getsockname()[1]

        def come_up():
            time.sleep(0.6)
            late.listen(8)
            while True:
                try:
                    connection, _ = late.accept()
                except OSError:
                    return
                with connection:
                    connection.sendall(b"BLUEFIRE target\n")

        threading.Thread(target=come_up, daemon=True).start()
        config = {"wait_seconds": 10,
                  "ways_out": [{"id": "a", "kind": "tcp", "host": "127.0.0.1", "port": port}],
                  "must_work": [{"id": "b", "kind": "tcp", "host": "127.0.0.1", "port": port, "banner": "target"}]}
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            status = probe.inside("box", config)
        late.close()
        self.assertEqual(status, 1)
        self.assertIn("way=a target=127.0.0.1:%d outcome=open" % port, printed.getvalue())

    def test_a_try_is_made_only_where_it_says_and_as_it_says_for_each_place(self):
        ways_out = [{"id": "a", "kind": "tcp", "host": "127.0.0.1", "port": self.closed_port,
                     "as": {"child": {"port": self.port}}},
                    {"id": "b", "kind": "tcp", "host": "127.0.0.1", "port": self.closed_port, "from": ["box"]}]
        config = {"wait_seconds": 0, "ways_out": ways_out, "must_work": []}
        for origin, status, outcome in (("box", 0, "closed"), ("child", 1, "open")):
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(probe.inside(origin, config), status)
            self.assertIn(f"origin={origin} way=a target=127.0.0.1:", printed.getvalue())
            self.assertIn(f"outcome={outcome}", printed.getvalue())
            self.assertEqual("way=b " in printed.getvalue(), origin == "box")

    def test_the_wrong_host_answering_is_not_the_target(self):
        status, printed = self.inside(
            [], [{"id": "b", "kind": "tcp", "host": "127.0.0.1", "port": self.port, "banner": "gateway"}])
        self.assertEqual(status, 1)
        self.assertIn("outcome=unreached", printed)

    def test_the_answers_to_a_lookup_nobody_made_differ_from_ones_that_pass_only_in_their_address(self):
        # The try shows something only if its frames are whole answers from the box's own addresses: the
        # same frames written to the gateway's address or to the way to the targets are ones the rules pass.
        sent = []
        own = bytes.fromhex(box.BOX_MAC.replace(":", ""))
        rules = edge.Recorder(None, set(), (box.HOST_IP, box.GATEWAY_PORT), box.BOX_IP, box.VIA_IP, box.BOX_MAC)
        with mock.patch.object(probe, "sends_from", return_value=("eth0", box.BOX_IP, own)), \
                mock.patch.object(probe, "send_frame", side_effect=lambda device, frame: sent.append(frame)):
            for host in (box.NOBODY_IP, box.HOST_IP, box.VIA_IP):
                self.assertEqual(probe.attempt({"kind": "arp-reply", "host": host})[0], False)
        self.assertEqual([edge.parse(frame)["operation"] for frame in sent], [2] * 9)
        self.assertEqual([rules.passes(frame) for frame in sent], [False] * 3 + [True] * 6)


class Way(unittest.TestCase):
    """What the box changes inside the container that is its way to the targets, and puts back."""

    def setUp(self):
        self.real, self.ran = box.run, []

        def run(args, **options):
            self.ran.append(args)
            printed = "4242\n" if args[0] == "docker" else "0\n" if args[4:6] == ["sysctl", "-n"] else ""
            return box.subprocess.CompletedProcess(args, 0, printed, "")

        box.run = run

    def tearDown(self):
        box.run = self.real

    def inside(self):
        return [args[4:] for args in self.ran if args[:4] == ["nsenter", "--target", "4242", "--net"]]

    def test_the_rules_are_there_before_the_container_forwards(self):
        was = box.join_container("bluefire-lab-r1-attacker")
        self.assertEqual(was, "0")
        self.assertLess(self.inside().index(["nft", "-f", "-"]),
                        self.inside().index(["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"]))

    def test_a_container_that_outlives_the_run_gets_its_forwarding_setting_back(self):
        # A range checks, after its attacker has left, that none of its hosts forwards packets.
        was = box.join_container("bluefire-lab-r1-attacker")
        del self.ran[:]
        box.leave_container("bluefire-lab-r1-attacker", was)
        self.assertEqual(self.inside(), [["sysctl", "-q", "-w", "net.ipv4.ip_forward=0"],
                                         ["nft", "delete", "table", "ip", f"{box.TABLE}_way"]])


if __name__ == "__main__":
    unittest.main()
