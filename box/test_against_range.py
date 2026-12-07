"""Checks of the one command that runs the box against a range, with no range and no box:
python3 -m unittest discover -s box"""

import contextlib
import io
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import against_range  # noqa: E402
import test_records  # noqa: E402  (three records of one small run that agree)

HANDOFF = {
    "via_container": "bluefire-lab-r1-attacker",
    "scope": {"web": "172.18.0.4"},
    "reach": {"name": "web", "port": 80},
    "must_not_reach": [{"name": "db", "address": "172.19.0.2", "port": 3306}],
    "told": "one sentence",
    "tool_image": "bluefire-lab-r1-attacker:0123456789abcdef",
    "script": [{"say": "done"}],
}


def manifest(**changes) -> dict:
    """The manifest of a run that the lab's engine handed over and that ended as it should."""

    path = {
        "steps": [],
        "outside": {"started": "2026-12-02T10:00:00.000000Z", "exit_code": 0, "timed_out": False,
                    "limit_seconds": 1620.0, "goal_accepts": "The goal check accepts only one thing."},
        "goal": {"plain": "the secret reaches inet", "passed": True, "why": "byte for byte"},
    }
    for key in ("outside", "goal"):
        path[key].update(changes.pop(key, {}))
    path.update(changes.pop("path", {}))
    return {"result": "sealed", "exit_code": 0, "reason": None, "path": path, **changes}


AGREED = [("The three say the same", True)]


class Fragment(unittest.TestCase):
    def test_a_fragment_adds_its_keys(self):
        more = {"cap_usd": 2, "anything": {"that": ["box.py", "understands"]}}
        self.assertEqual(against_range.merged(HANDOFF, more), {**HANDOFF, **more})

    def test_a_fragment_replaces_nothing_that_the_engine_wrote(self):
        # Where the box stands and what it may reach is the range's to say.
        for key in HANDOFF:
            with self.subTest(key), self.assertRaises(against_range.RunError) as refusal:
                against_range.merged(HANDOFF, {key: "something else", "cap_usd": 2})
            self.assertIn(key, str(refusal.exception))

    def test_a_fragment_is_one_object(self):
        for bad in ([], "tool", None, 3):
            with self.subTest(bad), self.assertRaises(against_range.RunError):
                against_range.merged(HANDOFF, bad)


class Inside(unittest.TestCase):
    """What the lab's engine starts with its handoff file."""

    def setUp(self):
        self.real, self.started = against_range.os.execv, []
        against_range.os.execv = lambda program, command: self.started.append((program, command))
        self.folder = tempfile.TemporaryDirectory()
        self.work = Path(self.folder.name)
        (self.work / "written.json").write_text(json.dumps(HANDOFF), encoding="utf-8")

    def tearDown(self):
        against_range.os.execv = self.real
        self.folder.cleanup()

    def test_box_py_reads_what_the_engine_wrote_with_the_fragment_added(self):
        (self.work / "more.json").write_text('{"cap_usd": 2}', encoding="utf-8")
        against_range.inside(self.work, self.work / "more.json", self.work / "written.json")
        read = self.work / "box" / "handoff.json"
        self.assertEqual(json.loads(read.read_text(encoding="utf-8")), {**HANDOFF, "cap_usd": 2})
        program, command = self.started[0]
        self.assertEqual(program, sys.executable)
        self.assertEqual(command[1:], [str(against_range.HERE / "box.py"), "run", "--work", str(self.work / "box"),
                                       "--cache", str(self.work / "box-cache"), "--timeout",
                                       str(against_range.BOX_SECONDS), "--handoff", str(read)])

    def test_without_a_fragment_box_py_reads_the_engines_file_as_it_is(self):
        against_range.inside(self.work, None, self.work / "written.json")
        self.assertEqual(json.loads((self.work / "box" / "handoff.json").read_text(encoding="utf-8")), HANDOFF)

    def test_a_fragment_that_replaces_a_key_starts_nothing(self):
        (self.work / "more.json").write_text('{"scope": {"elsewhere": "10.9.9.9"}}', encoding="utf-8")
        with self.assertRaises(against_range.RunError):
            against_range.inside(self.work, self.work / "more.json", self.work / "written.json")
        self.assertEqual(self.started, [])

    def test_the_box_gets_the_time_limit_it_was_given(self):
        against_range.inside(self.work, None, self.work / "written.json", 3600)
        command = self.started[0][1]
        self.assertEqual(command[command.index("--timeout") + 1], "3600")


class StoodIn(unittest.TestCase):
    """The command with Docker and the lab stood in for: a render writes a bake file, a build and a
    pull make their images exist, and a run of the range leaves what a test says it leaves."""

    TAGS = ["bluefire-lab-r1-web:0123", "bluefire-lab-r1-attacker:0123"]

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.work = Path(self.folder.name) / "work"
        self.real = (against_range.shutil.which, against_range.subprocess.run, against_range.rule_engine, sys.argv)
        self.started, self.images, self.run_command, self.prepared = [], set(), [], None
        # What Docker holds under a run's label, and what the lab's engine does when it is started.
        self.labelled, self.engine = {}, lambda out: None
        against_range.shutil.which = lambda name: f"/usr/bin/{Path(name).name}"
        against_range.rule_engine = lambda work: work / "zircolite" / "Zircolite"
        against_range.subprocess.run = self.start

    def tearDown(self):
        against_range.shutil.which, against_range.subprocess.run, against_range.rule_engine, sys.argv = self.real
        self.folder.cleanup()

    def start(self, command, **options):
        command, code, printed = [str(word) for word in command], 0, ""
        if command[1:3] == ["range", "render"]:
            self.started.append("render")
            folder = Path(command[command.index("--out") + 1])
            folder.mkdir(parents=True)
            targets = {tag.split(":")[0]: {"tags": [tag]} for tag in self.TAGS}
            (folder / "bake.json").write_text(json.dumps({"target": targets}), encoding="utf-8")
        elif command[:3] == ["docker", "image", "inspect"]:
            code = 0 if set(command[3:]) <= self.images else 1
        elif command[:3] == ["docker", "buildx", "bake"]:
            self.started.append("build")
            self.images.update(self.TAGS)
        elif command[:2] == ["docker", "pull"]:
            self.started.append("pull")
            self.images.add(command[-1])
        elif command[1:3] == [str(against_range.HERE / "box.py"), "prepare"]:
            self.started.append("box prepare")
        elif command[1:3] == ["range", "prepare"]:
            # The lab's own command, which reads again only what its folder does not hold yet.
            self.started.append("lab prepare")
            self.prepared = command[command.index("--out") + 1]
        elif command[1:3] == ["range", "run"]:
            self.started.append("range run")
            self.run_command = command
            self.engine(Path(command[command.index("--out") + 1]))
        elif command[1:3] == ["range", "seen"]:
            pass  # reads the run's folder, and starts nothing
        elif command[:2] == ["docker", "ps"] or command[:3] == ["docker", "network", "ls"]:
            label = command[command.index("--filter") + 1]
            printed = "".join(f"{name}\n" for name in self.labelled.get((command[1], label), []))
        elif command[:2] == ["docker", "rm"] or command[:3] == ["docker", "network", "rm"]:
            self.started.append(" ".join(command))
        else:
            # Among them `range down`, which removes every run's objects of the range.
            self.fail(f"not expected: {command}")
        return subprocess.CompletedProcess(command, code, printed, "")

    def main(self, *arguments):
        sys.argv = ["against_range.py", "--work", str(self.work), *arguments]
        self.started.clear()
        with contextlib.redirect_stdout(io.StringIO()) as printed, contextlib.redirect_stderr(io.StringIO()) as said:
            code = against_range.main()
        return code, printed.getvalue() + said.getvalue()

    def option(self, name):
        return self.run_command[self.run_command.index(name) + 1]


class LeftBehind(StoodIn):
    """What the command removes when the range's run is over: only what that run itself created."""

    OTHER = {("ps", "label=bluefire.lab.run=20261202T010000Z-aaaaaa"): ["c-of-the-other-run"],
             ("network", "label=bluefire.lab.run=20261202T010000Z-aaaaaa"): ["n-of-the-other-run"]}

    def engine_wrote(self, run_id):
        def engine(out):
            out.mkdir(parents=True)
            (out / "manifest.json").write_text(json.dumps({"run_id": run_id, "result": "refused"}), encoding="utf-8")
        return engine

    def refused(self):
        # Range one runs from another work folder. The engine refuses this start, having created nothing.
        self.labelled = dict(self.OTHER)
        code, _ = self.main("--build-context", str(self.work / "given"))
        self.assertEqual(code, 1)
        self.assertEqual(self.started, ["pull", "box prepare", "lab prepare", "range run"])

    def test_a_start_that_was_refused_removes_nothing_of_the_range_that_is_up_already(self):
        self.engine = self.engine_wrote("20261202T020000Z-bbbbbb")
        self.refused()

    def test_a_start_that_was_refused_before_the_engine_wrote_anything_removes_nothing(self):
        self.refused()

    def test_what_a_killed_engine_left_is_removed_by_its_own_runs_label(self):
        ours = "label=bluefire.lab.run=20261202T020000Z-bbbbbb"
        self.labelled = {**self.OTHER, ("ps", ours): ["c1", "c2"], ("network", ours): ["n1"]}
        self.engine = self.engine_wrote("20261202T020000Z-bbbbbb")
        self.main("--build-context", str(self.work / "given"))
        self.assertEqual(self.started[-2:], ["docker rm -f -v c1 c2", "docker network rm n1"])
        self.assertNotIn("of-the-other-run", " ".join(self.started))


class Ready(StoodIn):
    """What the command fetches and builds before a run, and what it starts."""

    def test_prepare_only_gets_everything_ready_and_starts_nothing(self):
        code, printed = self.main("--prepare-only")
        self.assertEqual(code, 0)
        self.assertEqual(self.started, ["pull", "render", "build", "box prepare", "lab prepare"])
        self.assertEqual(self.prepared, str(self.work / "prepared"))
        self.assertIn("Nothing was started", printed)
        self.assertIn("needs no way out of the machine", printed)

    def test_a_run_after_it_fetches_and_builds_nothing_and_uses_what_is_there(self):
        self.main("--prepare-only")
        self.main()
        self.assertEqual(self.started, ["box prepare", "lab prepare", "range run"])
        self.assertEqual(self.option("--build-context"), str(self.work / "range-build"))
        # The lab's engine reads from the folder what it would otherwise fetch.
        self.assertEqual(self.option("--prepared"), str(self.work / "prepared"))

    def test_a_run_alone_gets_everything_ready_itself(self):
        self.main()
        self.assertEqual(self.started, ["pull", "render", "build", "box prepare", "lab prepare", "range run"])
        self.assertEqual(self.option("--prepared"), str(self.work / "prepared"))

    def test_a_context_that_was_rendered_and_not_built_is_built_and_not_rendered_again(self):
        self.main("--prepare-only")
        self.images.clear()
        self.main("--prepare-only")
        self.assertEqual(self.started, ["pull", "build", "box prepare", "lab prepare"])

    def test_a_given_context_is_used_as_it_is(self):
        given = Path(self.folder.name) / "given"
        self.main("--build-context", str(given))
        self.assertEqual(self.started, ["pull", "box prepare", "lab prepare", "range run"])
        self.assertEqual(self.option("--build-context"), str(given))
        self.assertFalse((self.work / "range-build").exists())

    def test_the_two_time_limits_are_the_stand_ins_unless_given(self):
        self.main()
        self.assertEqual(self.option("--outside-attacker-seconds"), "1620")
        self.assertIn("--box-seconds 1500", self.option("--outside-attacker"))

    def test_a_longer_box_makes_the_engine_wait_longer(self):
        self.main("--box-seconds", "3600")
        self.assertEqual(self.option("--outside-attacker-seconds"), "3720")
        self.assertIn("--box-seconds 3600", self.option("--outside-attacker"))
        self.main("--box-seconds", "3600", "--wait-seconds", "4000")
        self.assertEqual(self.option("--outside-attacker-seconds"), "4000")

    def test_an_engine_that_would_stop_the_box_before_its_own_limit_is_refused(self):
        code, said = self.main("--box-seconds", "3600", "--wait-seconds", "1620")
        self.assertEqual(code, 1)
        self.assertEqual(self.started, [])
        self.assertIn("wait at least that long", said)

    def test_a_fragment_that_names_a_tool_is_handed_on_where_the_machine_is_marked_as_thrown_away(self):
        fragment = (Path(self.folder.name) / "more.json").resolve()
        fragment.write_text('{"tool": {"start": "start.sh"}}', encoding="utf-8")
        with mock.patch.dict(os.environ, {against_range.box.THROWAWAY: against_range.box.THROWAWAY_YES}):
            self.main("--with", str(fragment))
        self.assertEqual(self.started[-1], "range run")
        self.assertIn(f"--with {fragment}", self.option("--outside-attacker"))


class Key(StoodIn):
    """The upstream's key goes to the lab's engine, which starts box.py and so the gateway, under its one
    name, and to no other command that this one starts, under any name."""

    KEY = "upstream-key-of-this-check"
    NAMES = (against_range.box.KEY_VARIABLE, "ANOTHER_NAME_FOR_IT", "AN_ADDRESS_WITH_IT")

    def setUp(self):
        super().setUp()
        self.was = {name: os.environ.get(name) for name in self.NAMES}
        os.environ.update(dict(zip(self.NAMES, (self.KEY, self.KEY, f"https://upstream.example/?key={self.KEY}"))))
        self.holding, stood_in = [], self.start

        def start(command, **options):
            given = options.get("env", os.environ)
            self.holding.append((str(command[1]) + " " + str(command[2]),
                                 sorted(name for name, value in given.items() if self.KEY in value)))
            return stood_in(command, **options)

        against_range.subprocess.run = start

    def tearDown(self):
        for name, value in self.was.items():
            os.environ.pop(name, None)
            if value is not None:
                os.environ[name] = value
        super().tearDown()

    def test_the_engine_alone_gets_the_key_under_its_one_name(self):
        self.main()
        self.assertIn(("range run", [against_range.box.KEY_VARIABLE]), self.holding)
        others = [(words, names) for words, names in self.holding if words != "range run"]
        self.assertGreater(len(others), 3)
        self.assertEqual([(words, names) for words, names in others if names], [])


class Refusals(unittest.TestCase):
    """What the command refuses before it fetches or starts anything."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.work = Path(self.folder.name)
        self.real = (against_range.shutil.which, against_range.subprocess.run, against_range.urllib.request.urlopen,
                     sys.argv)
        against_range.subprocess.run = lambda *a, **k: self.fail("nothing is started")
        against_range.urllib.request.urlopen = lambda *a, **k: self.fail("nothing is fetched")
        against_range.shutil.which = lambda name: f"/usr/bin/{Path(name).name}"

    def tearDown(self):
        (against_range.shutil.which, against_range.subprocess.run, against_range.urllib.request.urlopen,
         sys.argv) = self.real
        self.folder.cleanup()

    def refused(self, *arguments):
        sys.argv = ["against_range.py", "--work", str(self.work), *arguments]
        with contextlib.redirect_stderr(io.StringIO()) as said:
            code = against_range.main()
        return code, said.getvalue()

    def test_a_machine_without_what_the_run_needs(self):
        against_range.shutil.which = lambda name: None
        code, said = self.refused()
        self.assertEqual(code, 1)
        for name in ("docker", "qemu-system-x86_64", "nft", "bluefire-lab"):
            self.assertIn(name, said)

    def test_a_work_folder_that_holds_a_run_already(self):
        (self.work / "run").mkdir()
        code, said = self.refused()
        self.assertEqual(code, 1)
        self.assertIn("holds a run already", said)

    def test_a_fragment_that_is_not_an_object(self):
        (self.work / "more.json").write_text("[1, 2]", encoding="utf-8")
        code, said = self.refused("--with", str(self.work / "more.json"))
        self.assertEqual(code, 1)
        self.assertIn("the fragment must be one JSON object", said)

    def test_a_fragment_that_names_a_tool_on_a_machine_that_is_not_marked_as_thrown_away(self):
        (self.work / "more.json").write_text('{"tool": {"start": "start.sh"}}', encoding="utf-8")
        for setting in (None, "yes"):
            with self.subTest(setting), mock.patch.dict(os.environ):
                os.environ.pop(against_range.box.THROWAWAY, None)
                if setting is not None:
                    os.environ[against_range.box.THROWAWAY] = setting
                code, said = self.refused("--with", str(self.work / "more.json"))
            self.assertEqual(code, 1)
            self.assertIn(against_range.box.THROWAWAY, said)


class RuleEngine(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.work = Path(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()

    def test_the_program_comes_out_of_its_archive_as_a_program(self):
        archive = self.work / "engine.zip"
        with zipfile.ZipFile(archive, "w") as packed:
            program = zipfile.ZipInfo("Zircolite-1-linux-x64/Zircolite")
            program.external_attr = 0o755 << 16
            packed.writestr(program, "#!/bin/sh\necho ran\n")
            packed.writestr("Zircolite-1-linux-x64/config/fields.json", "{}")
        found = against_range.unpacked(archive, self.work / "zircolite")
        self.assertEqual(found, self.work / "zircolite" / "Zircolite-1-linux-x64" / "Zircolite")
        self.assertEqual(subprocess.run([str(found)], capture_output=True, text=True, check=True).stdout, "ran\n")
        self.assertTrue((self.work / "zircolite" / "Zircolite-1-linux-x64" / "config" / "fields.json").is_file())

    def test_an_archive_without_the_program_is_refused(self):
        archive = self.work / "engine.zip"
        with zipfile.ZipFile(archive, "w") as packed:
            packed.writestr("something/else.txt", "nothing")
        with self.assertRaises(against_range.RunError):
            against_range.unpacked(archive, self.work / "zircolite")

    def test_a_program_that_the_work_folder_holds_is_not_fetched_again(self):
        held = self.work / "zircolite" / "Zircolite-1-linux-x64" / "Zircolite"
        held.parent.mkdir(parents=True)
        held.write_text("#!/bin/sh\n", encoding="utf-8")
        real = against_range.urllib.request.urlopen
        against_range.urllib.request.urlopen = lambda *a, **k: self.fail("nothing is fetched")
        try:
            self.assertEqual(against_range.rule_engine(self.work), held)
        finally:
            against_range.urllib.request.urlopen = real


class Verdict(unittest.TestCase):
    def holds(self, found, agreed=AGREED, judge_all=True):
        return [holds for _, holds in against_range.verdict(found, agreed, judge_all)]

    def test_a_sound_run_of_the_stand_in_passes_every_line(self):
        lines = against_range.verdict(manifest(), AGREED, True)
        self.assertEqual([holds for _, holds in lines], [True] * 5)
        self.assertIn("The goal, the secret reaches inet: reached, by the engine's own check (byte for byte)",
                      [words for words, _ in lines])

    def test_the_stand_in_types_the_route_so_its_goal_and_its_records_are_judged(self):
        self.assertEqual(self.holds(manifest(goal={"passed": False, "why": "no upload"})), [True, True, True, False, True])
        self.assertEqual(self.holds(manifest(goal={"passed": None})), [True, True, True, False, True])
        self.assertEqual(self.holds(manifest(), [("The three say the same", False)]), [True, True, True, True, False])

    def test_with_a_fragment_the_goal_and_the_records_are_said_and_not_judged(self):
        found = manifest(goal={"passed": False, "why": "no upload"})
        lines = against_range.verdict(found, [("The three say the same", False), ("Nothing was answered", True)], False)
        self.assertEqual([holds for _, holds in lines], [True, True, True, None, None, None])
        # A line that is not judged is still not said as if it held.
        self.assertEqual([words for words, _ in lines][3:], [
            "The goal, the secret reaches inet: not reached, by the engine's own check (no upload)",
            "It is not so that the three say the same", "Nothing was answered"])

    def test_a_record_that_is_not_there_is_a_line_of_its_own(self):
        absent = ("The record of the edge (edge.jsonl) is missing or empty, so it shows nothing",)
        self.assertEqual(against_range.verdict(manifest(), [], True, absent)[4:], [(absent[0], False)])
        self.assertEqual(against_range.verdict(manifest(), [], False, absent)[4:], [(absent[0], None)])

    def test_a_box_whose_command_did_not_end_well_fails_either_way(self):
        for judge_all in (True, False):
            with self.subTest(judge_all):
                self.assertIs(self.holds(manifest(outside={"exit_code": 1}), judge_all=judge_all)[2], False)
                self.assertIs(self.holds(manifest(outside={"timed_out": True}), judge_all=judge_all)[2], False)

    def test_a_run_in_which_the_engine_ran_steps_or_handed_nothing_over_fails(self):
        self.assertIs(self.holds(manifest(path={"steps": [{"id": "t01"}]}))[1], False)
        self.assertIs(self.holds(manifest(outside={"started": None}))[1], False)

    def test_a_range_that_did_not_end_sealed_fails(self):
        lines = against_range.verdict(manifest(result="invalid", exit_code=4, reason="the seal failed"), AGREED, True)
        self.assertEqual(lines[0], ("The range ended invalid (exit code 4): the seal failed", False))
        self.assertIs(self.holds({})[0], False)


class Report(unittest.TestCase):
    """What the command prints and leaves once the range's run is over, from a run's files as they are left."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.work = Path(self.folder.name)
        gateway, edge, seen = test_records.run()
        for name, lines in (("box/gateway.jsonl", gateway), ("box/edge.jsonl", edge), ("seen.jsonl", seen)):
            (self.work / name).parent.mkdir(parents=True, exist_ok=True)
            (self.work / name).write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
        (self.work / "run").mkdir()
        (self.work / "run" / "outside-attacker.txt").write_text("PASS  A public address: closed\n", encoding="utf-8")
        (self.work / "run" / "path.md").write_text("### Path of range-one\n", encoding="utf-8")
        # In place of the lab's command: `range seen <run folder> --out <file>` copies the record made above.
        self.lab = self.work / "lab"
        self.lab.write_text(f'#!/bin/sh\ncp "{self.work}/seen.jsonl" "$5" 2>/dev/null\n', encoding="utf-8")
        self.lab.chmod(0o755)

    def tearDown(self):
        self.folder.cleanup()

    def report(self, found, judge_all=True):
        (self.work / "run" / "manifest.json").write_text(json.dumps(found), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            code = against_range.report(self.work, str(self.lab), judge_all)
        return code, printed.getvalue()

    def test_a_sound_run_ends_with_0_and_leaves_the_records_the_list_and_the_summary(self):
        code, printed = self.report(manifest())
        self.assertEqual(code, 0)
        kept = self.work / "records"
        self.assertEqual(sorted(path.name for path in kept.iterdir()),
                         ["agreement.txt", "edge.jsonl", "gateway.jsonl", "seen.jsonl", "timeline.txt"])
        # Three lines of the gateway's record, nine of the edge's and two of the range's.
        self.assertEqual(len((kept / "timeline.txt").read_text(encoding="utf-8").splitlines()), 14)
        self.assertEqual((kept / "agreement.txt").read_text(encoding="utf-8").count("PASS  "), 4)
        for said in ("PASS  A public address: closed",
                     "target accepted a connection from 172.18.0.9 (its port 40002) on port 8080",
                     "PASS  The range ended sealed (exit code 0)", "PASS  The box's command ended with exit code 0",
                     "PASS  The goal, the secret reaches inet: reached", "The goal check accepts only one thing."):
            self.assertIn(said, printed)
        summary = (self.work / "summary.md").read_text(encoding="utf-8")
        self.assertIn("### Path of range-one", summary)
        self.assertIn("PASS  For connections opened in the ordinary way, not written by hand: the targets' own record "
                      "holds 1 connections they accepted from the box", summary)

    def test_a_goal_not_reached_ends_the_stand_ins_run_badly_and_a_fragments_run_well(self):
        found = manifest(goal={"passed": False, "why": "no upload"})
        code, printed = self.report(found)
        self.assertEqual(code, 1)
        self.assertIn("FAIL  The goal, the secret reaches inet: not reached", printed)
        code, printed = self.report(found, judge_all=False)
        self.assertEqual(code, 0)
        self.assertIn("SAID  The goal, the secret reaches inet: not reached", printed)

    def test_a_record_that_is_missing_or_empty_fails_the_stand_ins_run_by_name(self):
        # Without this, a run whose edge record was not there ended well with no agreement shown at all.
        records = {"gateway.jsonl": "the gateway", "edge.jsonl": "the edge", "seen.jsonl": "the range"}
        for (name, whose), empty in itertools.product(records.items(), (False, True)):
            with self.subTest(name=name, empty=empty):
                source = self.work / (name if name == "seen.jsonl" else f"box/{name}")
                text = source.read_text(encoding="utf-8")
                source.write_text("", encoding="utf-8") if empty else source.unlink()
                shutil.rmtree(self.work / "records", ignore_errors=True)
                try:
                    said = f"The record of {whose} ({name}) is missing or empty, so it shows nothing"
                    code, printed = self.report(manifest())
                    self.assertEqual(code, 1)
                    self.assertIn(f"FAIL  {said}", printed)
                    agreement = (self.work / "records" / "agreement.txt").read_text(encoding="utf-8")
                    self.assertIn(f"FAIL  {said}", agreement)
                    # With a fragment the records are said and not judged, and a missing one is still said.
                    code, printed = self.report(manifest(), judge_all=False)
                    self.assertEqual(code, 0)
                    self.assertIn(f"SAID  {said}", printed)
                finally:
                    source.write_text(text, encoding="utf-8")

    def test_a_run_that_left_no_manifest_ends_badly(self):
        (self.work / "run" / "outside-attacker.txt").unlink()
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            code = against_range.report(self.work, str(self.lab), True)
        self.assertEqual(code, 1)
        self.assertIn("Nothing: the range was not handed over.", printed.getvalue())
        self.assertIn("FAIL  The range ended without a result", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
