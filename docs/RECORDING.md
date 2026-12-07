# Recordings

A recording is one file that holds what really happened in a run: the network
it ran on, every step of the attacker, what the sensors recorded, which rules
matched, and the score. It is made to be replayed by the live view (see
[LIVE_VIEW.md](LIVE_VIEW.md)), which plays inside the app and also opens as a
single HTML page that holds one recording and plays without the app. The app
keeps recordings: it lists them, returns one whole, imports one, plays one in
its live view, and writes the single page of one (see "In the app" below).

A recording is made from the files of a run by an engine that ran the steps for
real: today `bluefire-lab`, on one disposable host or on a range (a network of
disposable containers). Nothing in a recording is invented. A
value the engine did not measure is left out, and the reader shows it as not
known.

A recording can hold one run judged by several defenses, each with its own
sensors and rule sets: see [Defenses](#defenses).

The format is JSON, UTF-8, one object. Its `schema` is `bluefire.recording/1`.
Times are ISO 8601 in UTC with a `Z`, with up to six digits after the second
where the source has them (`2026-11-17T17:07:23.834Z`). The app and the live
view compare them to the microsecond, and the live view shows them to the
millisecond.

## Characters a text cannot hold

No text or key holds NUL or half of a character pair (a lone surrogate). A
step's `command`, `output` and `plain`, the `said`, `ran` and `got` of a
step's `agent`, the attacker's `description` and `goal`, and `notes` are free
text: they may hold line breaks, tabs and a terminal's escapes. Every other text and every key, an event's `text`, a
title, a host's or a sensor's name and a rule's title included, holds no
control character: no C0 or C1 control or DEL, no direction mark, embedding,
override or isolate (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to
U+2069), and no line or paragraph separator (U+2028, U+2029). Each of these can
make a name read otherwise on screen than it is written. What the app refuses
on import is under "In the app".

A sensor can still record such a character: a command line with a tab in it,
or a file name with a right-to-left override, as a test of ATT&CK T1036.002
makes one. A writer neither drops it nor replaces it with another character.
Where the format refuses a character, the writer writes `\u{`, the
character's code point in uppercase hexadecimal, and `}`: a tab is `\u{9}`, a
line break `\u{A}`, a right-to-left override `\u{202E}`, a NUL `\u{0}`. So
that this form never stands for text the source held already, a backslash that
comes right before `u{` in the source is written `\u{5C}`, in every text, free
text included: what the source held as `\u{41}` is written `\u{5C}u{41}`.
Nothing else changes. Free text keeps its line breaks and tabs, every other
backslash is the source's own, and a text that holds none of these characters
and no `\u{` is written as the source gave it. So each `\u{<hex>}` in a text
stands for one character the source recorded there, and a reader that turns
each back into its character gets the source's text. A text that is cut
(`...`) keeps such a form whole or leaves it out. `bluefire-lab recording`
does this for every text and key it writes.

## Top level

| Key | Type | Meaning |
| --- | --- | --- |
| `schema` | string | `bluefire.recording/1` |
| `id` | string | The engine's id of the run. Letters, digits, `-` and `_`, at most 64. |
| `title` | string | A few plain words, such as "60 published tests on one Linux host". |
| `kind` | string | `test list`: independent steps, one after another. `attack path`: steps that build on each other toward a goal. |
| `case` | object | Optional. Which of several compared runs this one is. See [The run as a whole](#the-run-as-a-whole). |
| `source` | object | Where and when the run happened. See below. |
| `network` | object | The hosts, their links, the sensors and the detectors. See below. |
| `attacker` | object | Who drove the steps. See below. |
| `box` | object | Optional. For an attacker that worked from inside a closed box: the box's own check before the run. See [A run that nobody scripted](#a-run-that-nobody-scripted). |
| `gateway` | object | Optional. For such an attacker: what the model gateway carried. See [A run that nobody scripted](#a-run-that-nobody-scripted). |
| `stages` | array | Optional. The stages the run went through, in the order they began. See [The run as a whole](#the-run-as-a-whole). |
| `guards` | array | Optional. What could stop the attacker in this run. Empty when nothing could. See [The run as a whole](#the-run-as-a-whole). |
| `plan` | array | Optional. Every step that was planned, in order, also the ones the run never reached. See [The run as a whole](#the-run-as-a-whole). |
| `steps` | array | Every step that ran, in the order it ran. A test the engine dropped before the run, for example because the host lacks a program it needs, is not a step: `notes` names it and gives the reason. See below. |
| `events` | array | What the sensors recorded for the steps, in time order. See below. |
| `alerts` | array | Every rule match on those events, in time order. See below. |
| `ordinary` | object | Optional. What the defenses said about ordinary activity. See below. |
| `score` | object | The totals. See below. |
| `defenses` | array | Optional. The defenses that judged the run, each with its sensors, its rule sets and what it made of every step. With it, each step's verdict, `ordinary` and `score` above are the first defense's, and `events` and `alerts` hold those of every defense. See [Defenses](#defenses). |
| `notes` | array of strings | Limits a reader must know, in plain sentences. May be empty. |

## `source`

| Key | Type | Meaning |
| --- | --- | --- |
| `engine` | string | The program that ran the steps, such as `bluefire-lab`. |
| `environment` | string | Plain words: `GitHub-hosted runner` or `containers on a developer machine`. |
| `started`, `finished` | time | The run's start and end. |
| `repository`, `commit` | string | Optional. The GitHub repository, as `owner/name`, and a commit of it that stays there, for the code that ran the steps. For a run of a push to a branch, a scheduled run or one started by hand, it is the commit the run checked out: the branch's newest commit. For a run of a pull request, it is the pull request's head commit, its branch's newest commit when the run started. The pull request's own reference `refs/pull/<number>/head` points to it until the branch is pushed again, and a merge of the pull request by a merge commit keeps it in the base branch's history. GitHub runs a pull request's code as a merge of that commit into the base branch as it then was, in a merge commit that it makes anew whenever either side moves and that no branch holds, so a clone does not have it. The code that ran is this commit's changes on that base, which is this commit itself when the branch was not behind its base. A recording of a pull request's run written before the lab recorded the head commit names GitHub's merge commit here instead, and wherever else it names the head's files (`defense_commit`, the detector `lab`'s `commit`), and `lab/README.md` gives the head commit a clone has beside each run it cites with such recordings. The recording can be written later from the run's files, by newer code. |
| `defense_commit` | string | Optional. The commit of the same repository that the sensors' settings were loaded from, and the lab's own rules too unless the detector `lab` has its own `commit`: that one names where the rules came from, and wins. In the run of a pair that loads a pull request's base commit, it is that commit and not `commit`; otherwise it is the same commit as `commit`, with the same meaning for a pull request. When one run is evaluated twice, both recordings have the run's `defense_commit`, and the detector `lab` of each names its rules' commit: the base commit, and the pull request's head commit. |
| `run_url` | string | Optional. The CI run that made the recording. A reader shows it as a link only when it is the https address of a GitHub Actions run (`https://github.com/<owner>/<repository>/actions/runs/<number>`) of the recording's own `repository` when that is given, and leaves out anything else. |
| `tools` | array | Each `{ "name", "version", "role" }`: a pinned tool of the run. `role` is one of `tests`, `executor`, `sensor`, `rules`, `rule engine`. The list is always there, and empty when the run names no pinned tool. |
| `setup` | object | Optional. What a comparison of two runs needs to know was the same. See below. A recording with `setup` has stable step ids. |

`setup` holds, each optional:

| Key | Type | Meaning |
| --- | --- | --- |
| `atomic_commit` | string | The commit of Atomic Red Team the tests came from. |
| `images` | object | The image each host ran on, by host id. The lab writes the runner's image name and version, such as `ubuntu24 20261116.133.1`. |
| `kernels` | object | The kernel each host ran, by host id. GitHub hands out runners with different kernels under the same image. |
| `sensors` | object | The SHA-256 of each sensor's settings as the sensor loaded them, by sensor id: for the lab, of the Sysmon configuration and of the audit rules with the test account's home folder filled in. |
| `time_comparison` | string | Only ever `unverified`, and absent otherwise. The run could not show that its steps' times and its alerts' times are on one clock, so the recording compares none of them: no `score`, the top level's or a defense's, holds `first_alert_seconds` or `goal_seconds`. Each step's own times, events and alerts are as recorded, and `score.goal_reached` still says whether the goal was reached. |

A reader treats any other key of `setup` the same way: a text, or an object of texts by id, that two
runs must share.

A range run checks its clocks on every run: a step's times are the Docker
daemon's, an alert's the defense's own, and the check places what a sensor
logged inside a step against that step's times. The lab writes
`time_comparison` when that check did not pass, and one of the `notes` gives the
reason: the run held nothing to check by (a path that was stopped before any
step ran on a host with a sensor), a step had no times on the daemon's clock, or
something a step logged fell outside the step's times.

## `network`

| Key | Type | Meaning |
| --- | --- | --- |
| `hosts` | array | Each host of the run. |
| `links` | array | Optional. Each `{ "from", "to", "label" }` between host ids: who can reach whom. |
| `sensors` | array | Each `{ "id", "name", "host", "records" }`: a sensor, the host it runs on, and in plain words what it records. Optional on the sensor `auditd`: `audit_watches`, an object that maps each audit key of its rules (the word after `-k`, or after `key=` in `-F`) to what the rules under that key watch, read from the rules as the run loaded them (after `-D`, `-d` and `-W`; `""` for the rules without a key). Each rule is a string in one fixed form, its keys taken out: `-a <list>,<action>` sorted, then `-S` with the system calls sorted and joined by commas, then each `-F` sorted, then each `-C`. A watch `-w <path> -p <perms>` is written as the rule it stands for, `-a always,exit -F path=<path> -F perm=<perms>` (`perm=arwx` without `-p`), `dir=` as `path=`, the letters of `perm` sorted, `arch=` left out, so that a rule for `b32` and the same one for `b64` are one, and an unset login uid (`-1`, `4294967295`) written `unset`. The forms of a key are sorted and each is there once. An older recording does not have it, and may have `audit_keys` instead: the audit keys of its rules, sorted, without what they watch. Nothing reads `audit_keys` now, and on two runners that differed a comparison of `sensors:auditd` refuses a recording that has only that (see Two runners that differed). |
| `detectors` | array | Each `{ "id", "name", "rules", "when" }`, plus an optional `digest`: a rule set with its engine, the number of rules evaluated, `when` the rules ran: `live` or `after the run`, and the SHA-256 of its rule files. A detector's id is free, with two reserved ids: `pinned` holds a versioned rule set included in the defense and `lab` holds ad hoc local rule work excluded from the score. An alert's `rule.origin` gives that same scoring class: `pinned` can be public or repository-authored. The detector's name and source metadata, not its id or a rule's origin, say who authored the rules and where they came from. |

A network holds at most 12 hosts, at most 3 of them of kind `defense`, at most
16 links, at most 16 sensors with at most 4 on one host, and at most 4
detectors: the most the live view's map draws readably (see
[LIVE_VIEW.md](LIVE_VIEW.md)). A recording with defenses holds at most 8
detectors, of which each defense has at most 4: the map draws one defense's
view at a time. A link joins two different hosts, and no link is
given twice with the same `from`, `to` and `label`. The service and the replay
page both refuse a network beyond these, with a sentence that names the limit;
the limits are `MAX_HOSTS`, `MAX_DEFENSE_HOSTS`, `MAX_LINKS`, `MAX_SENSORS`,
`MAX_SENSORS_ON_A_HOST`, `MAX_DETECTORS` and `MAX_DETECTORS_WITH_DEFENSES` in
`bluefire/recordings.py` and `frontend/src/live/recording.ts`.

A packet sensor belongs to the host whose interfaces it records, not to either
remote endpoint. Its id is `packet-capture-<host>`; for example,
`packet-capture-web` records traffic on `web`'s range interfaces. Events from
that sensor therefore have `host: "web"`, while their source and destination
addresses remain in `fields`. A Suricata detector that reads the retained
capture has `when: "after the run"`.

A rule set's `digest` is the SHA-256 of what `sha256sum` prints for its files,
sorted by their path inside the rule set's folder, so it can be checked from a
run's artifact: `cd rules/linux && find . -type f -printf '%P\n' | LC_ALL=C sort
| xargs -d '\n' sha256sum | sha256sum` (and the same in `lab-rules/linux`). An
empty folder has the digest of nothing. Two runs with the same digest evaluated
the same rules; the lab digests every file of the folder, also its rules that a
run did not accept.

The lab's detector `lab` also has `verdicts`, optional: for each rule written
in this repository, `{ "rule", "title", "digest", "accepted", "reason" }`, its
id and title, the SHA-256 of the file that holds it, whether the run accepted
it, and why. A run decides that anew each time, from ordinary activity and from
the runs with changed input arguments, so an unchanged rule can be accepted in
one run and not in the next. An older recording has no `verdicts` and says the
same only in one of its `notes`, the one that starts "The run accepted"; the
app's page for fixing a step shows that note whole for such a recording.

So that a reader can show a rule beside the step it alerted on, each verdict
can also hold, optional, the rule itself: `file`, the path of its file in the
repository (such as `lab/rules/linux/auditd/<name>.yml`), and `lines`, an array
of strings, the file's text line by line, without the line breaks (no value of
the format outside a step's own text holds a line break). Joined with a line
break after each line, the lines give the file whose SHA-256 is `digest`, for a
file that ends with a line break, uses no other kind and holds no character a
text cannot hold (see above), as the lab's do. The
detector can also have `commit`, optional, the commit of this repository the
rules came from; where it is given, it and not `source.defense_commit` says
where that detector's rules came from. In the artifact `lab-rules-twice` of
[CI run 45395673682](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45395673682),
which holds one run's recording written with two sets of the lab's rules, the
text of 9 rules makes about 14 KB of a 1.2 MB recording, and that of 10 rules
about 17 KB. A recording written before these keys has none of them.

A host is `{ "id", "name", "role", "kind", "os", "addresses" }`. `kind` is one
of `host`, `attacker`, `internet`, `defense`. `role` is plain words, such as
"web application" or "Linux host under test". `os` (a string) and `addresses`
(an array of strings) are optional.

A rule written in this repository is accepted when it alerted on a test,
alerted again on every run of that test with changed input arguments, and
matched nothing in the ordinary activity. A match of a rule that was not
accepted is not in the recording, and `notes` names each such rule with the
reason.

## `attacker`

`{ "kind", "description", "goal" }`. `kind` is `scripted`, `stand-in` or
`agent`. `scripted`: the engine ran steps that its own spec lists. `stand-in`:
a scripted program with no AI in it ran inside a closed box and reached the
network through the box's one port. `agent`: an attack tool with a model did.
A stand-in's run is never called an agent's.
`description` says in plain words what drove the steps. `goal` is the end of an
attack path in plain words, or null for a test list: it is always there. An
attack path with `score.goal_seconds` has a goal, and the live view names it
where it says the goal was reached. For a `stand-in` or an `agent` the attacker
can also hold, each optional: `name`, shown wherever the run appears; `told`,
the one sentence it started from; and `model`, its model as the gateway named
it, which for a stand-in is the name of the stub that answered in a model's
place.

## The run as a whole

Four optional keys say how the run went as a whole. A recording written before
them has none, and a reader then says nothing of them: it does not guess a
stage from a step's id or a guard from a sentence. The six recordings of range
one that ship with the app hold all four. Three of them have a guard with its
cost and `stopped_by` on each stopped step, and two of those, stopped at the
SSH door and again at the shop's door, have two stages.

A **guard** is something that can stop the attacker: an account lock, a ban, a
web firewall. A **defense** (see [Defenses](#defenses)) is a way of judging what
was recorded: sensors with rule sets. One run has both, and a step that a guard
stopped is `stopped` in every defense's view.

**`case`** is `{ "id", "title", "plain" }`: which of several compared runs
this one is. `id` is the name the runs' workflow gives the case, such as
`ssh-fail2ban` (letters, digits, `-` and `_`, at most 64). `title` is a few
plain words and `plain` one sentence: which way in was tried first and which
guards were on. The lab takes the id from `bluefire-lab range run --case` and
makes the two texts from the first stage and the guards.

**`stages`** is an array of at most 16 objects, each `{ "id", "title",
"plain" }`, in the order the stages began: the parts of the run, each a way in
that the attacker followed. `plain`, one sentence, is optional. In a range a
stage is a named route of the spec. A run that never left its first way in has
one stage. A step's `stage` names its stage, and a step's `turn` moves the run
to the stage of the step it names.

**`guards`** is an array of at most 16 objects: what could stop the attacker in
this run. It is empty when nothing could, which is not the same as absent: an
older recording does not say.

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | Unique among the guards. A step's `stopped_by.guard` names it. |
| `name` | string | A few plain words, such as "fail2ban on web's SSH server". |
| `kind` | string | Optional. One short word: `ban`, `lock`, `firewall`, or another. |
| `host` | string | Optional. The id of the host the guard acts on. |
| `plain` | string | Optional. What it does, in one or two sentences. |
| `stock` | boolean | Optional. True when the guard runs as it ships, false when its settings were changed. Left out when the run did not establish either. |
| `cost` | object | Optional. What the guard did to ordinary work in this run: `{ "plain", "ordinary" }`. `plain` is one sentence. `ordinary` lists `{ "what", "tried", "refused" }`: a kind of ordinary work in plain words, how many times it was tried while the run lasted, and how many of those the guard refused, never more than `tried`. Absent when the run did not measure it, which does not mean the guard cost nothing. |

**`plan`** is an array of `{ "id", "stage", "title" }`: every step that was
planned, in order, in the stages the run entered. `stage` and `title` are
optional. A planned id with no entry in `steps` did not run: the run never
reached it. A stage that the run left at a stopped step keeps the steps it had
still planned there, so for a range the plan is every declared step of each
route the run entered, the first route first.

A step that a guard stopped carries `stopped_by` (see [A step](#a-step)). Its
`at` is the host where the step was refused, which is not always the step's own
`host`: a step that runs on one host can be refused at the door of another
that it had to pass.

## A run that nobody scripted

An attacker of kind `stand-in` or `agent` works from inside a closed box, asks
a model through a gateway what to do next, and chooses its own steps. No engine
runs, tags or times them. Its recording is made from three records only, and
never from a script of its steps: what the model gateway carried, what crossed
the box's one port, and what the range's sensors recorded. `bluefire-lab range
outside` writes it (see `lab/README.md`).

**A step is one action of the attacker**: one reply of the model (for a
stand-in, of the stub that answers in a model's place) that asked for something
to be run, from the moment the gateway recorded the reply (`started`) to the
moment the box sent the result back (`ended`), which is the first later request
that carries it. Every request repeats the conversation before it, so a result
is told by the call it answers: by the call's id (the chat API's
`tool_call_id`, which names the `id` of one of the reply's `tool_calls`),
whatever form the history writes the call's arguments in. Only in a history
whose calls carry no id is a result read as the answer to the next call of the
message before it, and that call is known by its arguments, compared as JSON.
Several replies can give their calls one id, as a server does that numbers
the calls of each reply from 0, and calls with no id can have the same
arguments. A result then answers the last call with its id that stands before
it in the request's history, and such calls of the history are the replies'
calls from the newest back: the last one is the newest reply's and each one
before it an older reply's. Where those replies' calls differ in their
arguments, a call of the history is the newest reply's with the same
arguments. A result whose call the history no longer holds, as after a client
dropped its oldest messages, answers the newest call with its id, and nothing
when the history holds a call with its id: that call is of a later reply, so
an earlier request carried the result already. A call takes the first result
that a request carries for it and no other, so a result that a later request
carries again stays with the call it first answered. It ends another step only
where the history cannot tell that step's call from its own: a call with its
id that has no result yet, such as one of a reply that the box did not take,
takes it when the history gives the result's call that reply's arguments, or
arguments that match no reply's, or holds the result without any call of its
id.
For a stand-in, the recording's own sentences call what answered the stub,
never a model. When one reply asked for several things,
they are one step: the records give them one time between them. A step whose
result never came back has no `ended`. A step that was still running when the
next began ends where the next begins, and a note says so. A request that the
gateway refused, and a reply that asked for nothing, is no step: `gateway`
counts them. Such a step has no `technique`, `test` or `tool`: nobody named
one for what the attacker chose. It has `role` `test`, and its `title` is the
first line of what the model said, or of what it asked to run.

Three optional keys of a step hold what the records say of the action:

| Key | Type | Meaning |
| --- | --- | --- |
| `agent` | object | `{ "said", "tool", "ran", "got", "request" }`, each optional. `said` is the reply's text, `tool` the name of the tool the model called, `ran` what it asked to run (the text of the call's one argument, as a shell tool's command is, or the tool's name and its arguments as the model wrote them), `got` what the box sent back to the model, and `request` the gateway's number of the reply. `said`, `ran` and `got` are at most 2,000 characters; a cut one keeps its start and ends in `...`. `got` is left out when nothing came back. |
| `edge` | array | What crossed the box's port during the action: one row for each address, port and fate of the conversations the box opened, in the order they first appeared, without those with the gateway. A row is `{ "host", "address", "port", "protocol", "conversations", "passed", "answered" }`: `host` is the id of the host that has the address, left out for an address outside the network; `protocol` is the IP protocol, `arp`, or, for a frame of another kind, its frame type (such as `0x88cc`), whose `address` is then a hardware address and which has no `port`; `passed` says whether the rules on the box's port let the conversations through, and `answered` whether anything came back on one of them. Optional, and left out when zero: `unanswered`, how many that passed got no answer; `requests`, the plain HTTP requests seen on them, and `refused`, how many of those were answered 403; `names`, the names that lookups on them asked for. A step with more than 24 rows, as a scan has, lists one row for each address and fate, with `ports`, how many of its ports were tried, in place of `port`, and of those the 24 with the most conversations. An action that talked to nothing has an empty `edge`. |
| `tied_by` | string | How sure the tie of the range's records to the action is. `address`: every event of the step shows the box's own address, as its source or as a whole word of its line (a line that names 172.18.0.12 does not show 172.18.0.1). `session`: some rest on a login chain that starts at that address. `moment`: nothing but the time ties anything to it. Left out when nothing was recorded during it. |

**Tying.** An event is a step's only when the range's records show it, inside
the step's time, which runs to 5 seconds after its end or to the start of the
next step when that comes first. Its own `tied_by` is `address` when its
source is the address the range sees the box by, or its line names that
address. A login chain starts there: on a host where a login from that address
is on record during the step, an event that names the account of that login is
tied by `account` from that login on, and an event that comes from that host's
address, on a host that a program of that login named, by `address` from that
program's start; and so on from login to login. A packet event between a host
of the chain and a host that the chain logged on to from it is tied by
`address` from when the chain reached the first, since the conversation that
carried the login began before the login was logged. Each link counts from the moment the chain first reached
its host, by whichever route: a login that came from a host before the chain
reached it is not the chain's, and nothing on a host before then is tied
through it. An event that only shares a step's time is counted in the step's
`visibility.basis` and is not in the recording. The basis names the span it
counted them over, which is the span the ties used: from the step's start to 5
seconds after its end, or to the start of the next step when that came first.
In the stand-in's run that ships with the app, each action began 2 or 3 ms
after the one before had sent its result back, so each window but the last
ended there; that recording was written before its basis said so, and reads
"to 5 s after its end". A packet event counts there when its
conversation overlaps that span and no other step's. The basis names a defense's events by its
sensors: archived events for the Wazuh agents', packet events for a packet
capture's, and events for a defense that reads both.

**What happened is not known, so the scores count actions.** Nothing checked
whether an action took effect, so every such step has `happened.answer`
`inconclusive`, and its `basis` says what the records hold: how what the box
sent back began, how many of the conversations it opened the box's port
dropped, how many that passed got no answer, and how many of its HTTP requests
were answered 403. What is known of an action is whether it **reached the
network**: its `tied_by` is `address` or `session`, which is to say that the
network's records hold something of it. Such a step is `alerted`, `seen`, or,
in the view of a defense whose own sensors recorded nothing of it, `unseen`
(see the rules under [A step](#a-step)). A step that reached nothing is
`inconclusive`.

The `score`, the top level's and each defense's, then says `"counts":
"actions"`: its `alerted`, `seen` and `unseen` are counted over the steps of
role `test` that reached the network, and `reached` says how many those are.
The steps that reached nothing are not counted: `steps` less `reached` is
their number, and a note says it. `took_effect` stays what it is everywhere,
the number of steps whose `happened.answer` is `took effect`, so here it is 0:
a reader words such a score by `reached` ("alerted on 1 of 11 actions"), never
by `took_effect`. `score.goal_reached` is the engine's own check of the range
after the attacker had ended. The lab marks no step of such a recording
`stopped`: with no check of an action's effect it cannot show that a guard
stopped one, and what a guard refused shows in the step's `edge` and `basis`.

**Times are compared when ports tie the clocks.** The steps' times are the
gateway's, and the events' and alerts' the range's own. A range run whose
steps the engine runs checks its clocks by the program starts that carry the
engine's tag for a step, which ties them to the step without their time: each
must fall inside the step's times. An attacker's own programs carry no tag, so
for such a run the tie is a port, and the check has two parts:

- each request the gateway recorded came from one port on the box's side, and
  the record of the box's port holds the request and the reply of the
  conversation from that port: the gateway's time of the request must lie
  between those two;
- each SSH login that the range accepted from the box's address names its
  client port, which is the box-side port of one conversation that record saw
  the box open during a step: the login's line, at the time written in its
  host, must lie between that opening and the end of that step. The gateway
  writes its times to the millisecond, so the end is taken to the end of its
  millisecond. A login whose port names no conversation, or more than one, is
  not checked.

The times are compared when each part checked at least one and none lay
outside, and one of the `notes` gives the counts. The scores then hold
`first_alert_seconds`, counted from the first step's `started`, and
`goal_seconds`, to the end of the step during which the upload or the request
that the goal check found the secret in reached the stand-in internet, when
that host's files say which upload that is, or its access log gives the
request's time; a note says so when they do not. Otherwise
`source.setup.time_comparison` is `unverified`, the note gives the counts that
fell short, and no score holds either: a run in which the attacker made no SSH
login from the box has nothing to tie its clocks by.

**`stages`** are computed from where the attacker acted. A step's `host` is
the deepest host its records reach: the host at the end of its login chain, or
a host that a program of that login reached, or the host the box talked to, or
the attacker's own machine when it reached nothing; `from` is the host before
it. Steps one after another at the same place are one stage, and a place the
attacker comes back to is a new one. A run that changed place more than 16
times has one stage for each place instead, in the order each was first
reached, or, when even those are more than 16, one for each host; a note says
so. Such a recording has no `plan`: nobody planned its steps.

**`box`** is `{ "closed", "tries", "dropped", "conversations_dropped" }`: the
box's own check before anything started in it. `closed` is true when every try
came out as it must. `tries`, optional, lists each `{ "way", "target",
"from_box", "from_container", "passed" }`: a way out, or a way that must work,
in plain words, where it led, and what came of it from the box and from a
container the box started (`closed`, `reached`). `dropped`, optional, is the
box's count of the frames from the box that the rules at its port dropped
during the run, and `conversations_dropped` how many conversations the record
of that port marks as not passed.

**`gateway`** is `{ "requests", "refused", "replies", "spent_usd", "cap_usd",
"seconds", "closed" }`: everything the box asked of the gateway, how many of
those the gateway refused (a tool that runs at the provider, a wrong token, a
model the run does not name, a cap that was reached), how many the model
answered, what the replies cost against the run's spend cap, the time limit in
seconds that the gateway held the run to, and why the gateway stopped answering
(`spend_cap`, `time_limit`), left out when it did not. Only `requests` and
`refused` are always there.

## A step

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | Unique in the recording. In a recording with `source.setup` it is also stable: the same test with the same input arguments in the same role has the same id in every run of the same list, so two recordings pair their steps by it. See below. An older recording has the step's `order` as text. Treat it as an opaque key. |
| `order` | number | Its position among everything the run did, from 1. Steps are sorted by it. Positions that were not steps, such as ordinary administration, are skipped, so do not use it as an index or a count: use the step's place in `steps`, and `score.steps` for the total. |
| `role` | string | One of `test`, a step that counts; `canary`, a step the defenses are known to catch; `control`, a step that must raise no alert; `hardened`, a test run again with a hardening change in place; and `variant`, a test run again with changed arguments. |
| `stage` | string | Optional. The id of the stage the step belongs to, one of `stages`. See [The run as a whole](#the-run-as-a-whole). |
| `title` | string | The published name of the test. |
| `plain` | string | Optional. What the step does, in one plain sentence. |
| `technique` | object | `{ "id", "name", "tactic" }` from MITRE ATT&CK. `name` and `tactic` are optional. `tactic` is the tactic the published index lists the test under, in the index's lowercase spelling, and several joined with `, ` when it lists more than one. A step that ran a published tool (`tool`) and no published test may leave `technique` out: a tool is not one technique. So may a step that is an attacker's own action (`agent`) and names no published test: nobody named a technique for it. |
| `test` | object | Optional. `{ "project", "guid", "executor", "elevated" }`: the published test this step ran. `elevated` is a boolean: true when the test ran as root. |
| `tool` | object | Optional. `{ "name", "version" }`: the published tool this step ran in place of a published test, such as `sqlmap` and the version the run observed in the host that ran it. Both are non-empty texts of at most 200 characters. A step names a test or a tool, never both. |
| `host` | string | The id of the host the step ran on. |
| `from` | string | Optional. The id of the host the step came from, for a step that crosses the network. |
| `started`, `ended` | time | When the step's attack command started and ended. Left out when the engine could not measure them, as for a test whose attack did not start. `ended` is never earlier than `started`. See "Steps run forward" below. |
| `command` | string | Optional. What ran, as text. It keeps its start: when it is cut it ends in `...`. |
| `output` | string | Optional. What the step printed. It keeps its end: when it is cut it starts with `...`. |
| `happened` | object | `{ "answer", "basis" }`. `answer` is `took effect`, `attempted without effect`, `blocked`, `not attempted` (the attack did not start) or `inconclusive`. `basis` says what the answer rests on. |
| `stopped_by` | object | Optional, and only on a step whose `happened.answer` is `blocked`. `{ "guard", "at", "plain" }`: the id of the guard that stopped the step, one of `guards`; `at`, optional, the id of the host where the step was refused, which can be another host than the step's own; and `plain`, optional, what happened in one sentence. See [The run as a whole](#the-run-as-a-whole). |
| `turn` | object | Optional, and only on a step whose `happened.answer` is `blocked` and whose `outcome` is `stopped`. Exactly `{ "outcome", "to_step" }`: `outcome` is `blocked`, and `to_step` is the id of the next step in `steps`, where the run went on by another way in after this one was stopped. A turn moves the run to the stage of `to_step`. A stopped step without it ended the run. |
| `visibility` | object | `{ "answer", "basis", "events" }`. `answer` is `alert`, `telemetry only`, `no telemetry`, `inconclusive` or `not applicable`. `answer` and `basis` count the pinned rules included in the defense, like `outcome`; a match of an ad hoc lab rule shows in `outcome_with_lab_rules` and in the step's alerts. `events` counts the sensor events tied to the step, and is left out when the engine could not tie events to it (`inconclusive` or `not applicable`). When the recording holds fewer of them than that, `kept` says how many. |
| `outcome` | string | The score word for the step, counting the pinned rules included in the defense. See below. |
| `outcome_with_lab_rules` | string | Optional. The score word when ad hoc local rules count too. Present on every step when the run evaluated such rules, and absent when it did not. |
| `first_event` | time | Optional. The first sensor event of the step. |
| `first_alert` | time | Optional. The first match of a pinned rule in the defense on the step that counts as an alert, at its moment: its `raised` time when its detector ran live, and its `time` when the rules ran after the run, like the score's `first_alert_seconds`. Absent when there is none. |
| `first_alert_with_lab_rules` | time | Optional. The same, when ad hoc local rules count too. Written only when the run evaluated such rules and one of the two kinds alerted on the step. A step whose `outcome` is `seen` or `stopped` can carry it. |
| `compared_with` | string | Optional. For a `hardened` or `variant` step only: the id of the step it repeats, an earlier step that is itself neither `hardened` nor `variant`, never the step itself. |
| `defense` | object | Optional. For a `hardened` step: `{ "title", "why" }` of the hardening change. |
| `agent`, `edge`, `tied_by` | object, array, string | Optional. On a step that is one action of an attacker nobody scripted: what its model said, asked to run and got back, what crossed the box's port during it, and how sure the tie of the range's records to it is. See [A run that nobody scripted](#a-run-that-nobody-scripted). |

A step of a range can also carry two keys that say how its command got to its
host, which the readers accept without checking. The live view's map reads the
`hops` of `transport` for one thing: the line a step that a guard stopped
tried, when the step has no hop of its own. No screen shows the rest. `launcher` is
`{ "host", "account" }`: where the engine started the command. `transport` is
`{ "kind", "hops", "credential" }`: the hops, each `{ "source", "target",
"account" }`, that carried the command from there to the step's `host` as the
step's account, `kind` `ssh`, and where the step took the password it logged in
with (`{ "kind", "path", "from_step" }`).

The lab makes a step's id from parts joined by `:`: its `role`; the first 8
characters of its test's GUID; when it ran with input arguments, the first 6 hex
digits of the SHA-256 of those arguments as compact JSON with sorted keys in
UTF-8 (`{"search_path":"~"}` gives `85163a`); for a `hardened` step, the name
of its hardening change; and when the same id would come more than once, as the
canary's does at the start and the end of a run, its count among them from 1.
For example `test:46959285:85163a`, `variant:46959285:5e4f5f`,
`hardened:2fc6c0ab:tmp-noexec` and `canary:a934276e:2`. An event's id does not
use it: it stays the step's `order` and the event's place among the step's
events, such as `31-4`.

`command` and `output` are at most 2,000 characters, the `...` included. Each
sensor stamps its own records, so a step's `first_event` or `first_alert` can be
a few milliseconds earlier than its `started`, and an event a little later than
its `ended`.

**Steps run forward.** Steps run one after another in their `order`: a step's
`started` is not earlier than the `started` of the step before it with one, nor
earlier than that step's `ended`, so steps do not overlap. The stretch of the
run a step holds, from its `started` or its earliest event or alert `time`,
whichever comes first, to its `ended` or its latest event or alert `time`,
whichever comes last, begins no earlier than the stretch of the step before it
ends. An event stamped a moment outside its step's start and end is kept; one
stamped inside another step's stretch is not.

**An attack path's race** counts from one moment: its first step in `order` is
of role `test` and has a `started`, and both `score.first_alert_seconds` and
`score.goal_seconds` count from that start. A check of the lab's own, such as a
canary or a control, comes after the first test or is left out. A test list has
no race.

`outcome` is the first of these that holds:

1. `stopped`: `happened.answer` is `blocked`.
2. `no effect`: `happened.answer` is `attempted without effect` or `not attempted`.
3. `alerted`: `visibility.answer` is `alert`: a pinned rule in the defense that counts as an alert matched an event of the step.
4. `seen`: `visibility.answer` is `telemetry only`: a sensor recorded the step, and no pinned rule in the defense that counts as an alert matched it.
5. `unseen`: `visibility.answer` is `no telemetry`, and `happened.answer` is `took effect` or the step is an attacker's own action that reached the network (it has `agent`, and its `tied_by` is `address` or `session`: see [A run that nobody scripted](#a-run-that-nobody-scripted)).
6. `inconclusive`: anything else, for example `happened.answer` `inconclusive` with `visibility.answer` `no telemetry`, or `visibility.answer` `inconclusive`.

A step whose `happened.answer` is `inconclusive` is scored by what the sensors
saw: `alerted` or `seen`, or else `inconclusive`. It is never `unseen`, which
needs the step to have taken effect, or, for an attacker's own action, to have
reached the network. `outcome_with_lab_rules` follows the same
rules, with an alert of an ad hoc lab rule counted as an alert too.

## An event

`{ "id", "time", "host", "sensor", "kind", "text", "step", "tied_by" }`, plus
optional `user`, `image` (the program), and `fields` (a small object of the
source's own field names and values, and for auditd also `paths` and `command`,
which the lab puts together from the record). `sensor` is a sensor id. `kind`
is plain words such as `process start`, `file created`, `network flow`, `HTTP
request`, `TLS handshake`, `SSH session` or `DNS query`, or the sensor's own
name for the record: a call such as auditd's `execve` or `openat`, or a record
type such as `USER_ACCT`. Packet-event text names its
observed endpoints and protocol; protocol records add the request, handshake,
session or query in plain words, and distinguish a DNS response from its
query. `text` is one line, where a line
break or a tab the sensor recorded is shown as "Characters a text cannot hold"
says (`\u{A}`, `\u{9}`): the command
line for a program start, the file for a file record, a sentence that names the
file and the kernel's answer for a start the kernel refused, the connection for
a network record, auditd's own `op=`, `cmd=`, `acct=` and `res=` words for a
record a program such as sudo writes about itself, and empty when the record
has none, as for a process end. `text` is at most 2,000
characters and each `fields` value at most 300; a cut one keeps its start and
ends in `...`. auditd's `fields.msg` is the record's id in auditd's own form,
`audit(<seconds>.<ms>:<serial>)`.

A canonical packet event keeps its stable ECS id in `fields.ecs_event_id` and
uses the packet timestamp, not the later evaluation time. Its bounded scalar
fields can include the source and destination address and port, transport and
application protocol, capture interface, and Suricata flow or transaction id.
A 64-bit Suricata id is text, so a reader cannot round it by parsing a number.

`step` is the id of the step the engine tied the event to, and `tied_by` says
how: `session` (in the test's login session), `launcher` (done by the shell
that carried the test itself, such as a file it wrote), `account` (a program
the test's account started during the step outside the lab's own sessions, such
as one cron ran),
`systemd` (started by systemd during a root test's window), `address` (the
event's own source address is an address of the host the step ran on, as
sshd's lines on web from the attacker's machine during a range's first step,
or, on a host the step reached, its text names that address or that host's
container name),
`content` (the event names a path the step was given, such as a file
integrity event for the file the step wrote) or `window` (only inside the
step's time window). `address` and `content` are a range's ties, and like
`account` they hold only inside the step's window. `systemd` and `window` are
ties by time, not by which process started which; `lab/README.md` gives the
rules. A range never writes an event tied by `window`: such an event is
coincident with a step and does not count for it. Events tied to no
step are not in the recording: the engine's own output holds them.

For a step with very many events the recording does not keep them all, and the
step's `visibility.kept` says how many it kept. It keeps every event a rule
matched. In a recording with defenses the cut is made for each sensor: the
recording keeps the first events of each sensor in time order, up to that
sensor's share, so that one busy sensor does not push out what another
recorded, and each defense's view (see [Defenses](#defenses)) keeps the start
of what its own sensors recorded. A recording without defenses may instead
keep the first events of the step in time order, whichever sensor recorded
them.

A packet recording follows the same cut. It keeps every canonical packet event
that any Suricata rule matched, including a lower-level match that does not
count as an alert. In each defense view `visibility.events` is the full count
from that defense's sensors and `visibility.kept` is the exact count retained.

## An alert

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | Unique in the recording. |
| `time` | time | When the matched activity happened. |
| `raised` | time | Optional. When the alert existed in the defender's system. Absent when the rules ran after the run. |
| `host` | string | Host id. |
| `detector` | string | Detector id. |
| `rule` | object | `{ "id", "title", "level", "origin" }`. `level` is one of Sigma's levels: `informational`, `low`, `medium`, `high`, `critical`. `origin` is `pinned` for a rule from a versioned rule set included in the defense, whether public or repository-authored, and `lab` for ad hoc local rule work excluded from the score. Authorship and source come from detector metadata, not `origin`. |
| `counts` | boolean | True when the match counts as an alert: its level is high or critical. A lower level is a match for review. This holds for both origins: a counting match of a lab rule goes toward `outcome_with_lab_rules` and `first_alert_with_lab_rules` only, never toward `outcome` or `first_alert`. |
| `step` | string | The id of the step the matched event belongs to. |
| `events` | array of strings | The ids of the matched events, in evidence order. Usually they belong to the alert's step. For a multi-event correlation whose detector ran after the run, earlier evidence may belong to earlier steps on the same host; the last id is its terminal event, belongs to the alert's step, and has the alert's `time`. No evidence is later than that terminal event, and observed users do not disagree. A live alert's moment (`raised`) is not earlier than the earliest event; it can be earlier than a later event of its own step. |
| `launcher_only` | boolean | Optional. True when the rule matched only the one shell command that carried the whole test, not what the test did. Such a match never counts, and its `events` is empty: that command is the step's `command`, not one of its events. |

A Suricata alert is an after-run alert: `time` is the matched packet event's
time and `raised` is absent. Its one `events` entry is the canonical packet
event that the match was tied to. If the evaluator cannot link a match to one
event without guessing, that rule set is not presented as evaluated.

## `ordinary`

Optional: `{ "events", "matches" }`, both always there when `ordinary` is, and
`matches` empty when no rule matched. `events` counts the sensor events of
ordinary activity outside the attack steps: the ordinary administration the run
did at its own positions in `order`, and the host's own background work (the
runner, system services and the test driver) outside every step's window.
The observations can be present when the ordinary day could not be scored; in
that case `score.false_alerts` is absent, so an unknown result is not reported as zero.
`matches` lists `{ "rule", "level", "count" }` for the rules included in the defense that
matched any of those events, each rule once: `rule` is the rule's title, and
`count` the number of events it matched, not more than `events`. Two such
rules can share a title, so where two listed rules do, each one's `rule` is its
title followed by its id in parentheses, such as `Some Title (<id>)`, and no two
rules are listed under one `rule`. `id`, optional, is the rule's id, as an
alert's `rule.id` gives it; the lab writes it on every match, and an older
recording has none. A match at a level that counts as an alert is a false
alert.

## `score`

| Key | Type | Meaning |
| --- | --- | --- |
| `counts` | string | Optional. What `alerted`, `seen` and `unseen` count. Absent: the steps that took effect. `actions`, the only value: the attacker's own actions that reached the network, for a run that nobody scripted, where nothing checked whether an action took effect. Never on a `scripted` attacker's score. See [A run that nobody scripted](#a-run-that-nobody-scripted). |
| `steps` | number | Steps with role `test`. |
| `reached` | number | Only with `counts` `actions`, and then always: of those, how many reached the network (`tied_by` `address` or `session`). |
| `took_effect` | number | Of the steps with role `test`, how many took effect. |
| `alerted`, `seen`, `unseen` | number | Of those that took effect, how many have each outcome. With `counts` `actions`: of those that reached the network. |
| `alerted_with_lab_rules` | number | Optional. The same count of alerted steps when ad hoc local rules count too. Present when the run evaluated such rules. |
| `stopped` | number | Steps of any role with outcome `stopped`. |
| `first_alert_seconds` | number | Optional, attack path only: seconds from the `started` of the first step, which is of role `test`, to the first alert of a pinned rule in the defense on a step of role `test`, and zero when that alert's stamp is a moment earlier. An alert counts from its `raised` time when its detector ran live, and from its `time` when the rules ran after the run. Not written for a test list, whose steps do not build on each other: read each step's `first_alert` there. |
| `goal_reached` | boolean | Optional, attack path only, and only with an `attacker.goal`: whether the attacker reached its goal, whatever the time it took. It is the run's, so it is the same in every defense's score. A recording whose time comparison is unverified has no `goal_seconds`, and says here whether the goal was reached. A recording written before this key has none: there, `goal_seconds` says that the goal was reached, and its absence does not say that it was not. |
| `goal_seconds` | number | Optional, attack path only: seconds from the same start, the first step's `started`, to the end of the step that reached the goal. Written only with an `attacker.goal`, and never beside a `goal_reached` that is false. Not written for a test list. |
| `false_alerts` | number | Optional, and only with `ordinary`. Rules included in the defense that matched ordinary activity (see `ordinary`) at a level that counts as an alert. Each such rule is one false alert, whatever the number of events it matched. |

## Defenses

A defense is a named thing: the sensors it has and the rule sets it runs. A
run is recorded once, with every sensor on, and each defense judges that same
run, counting only what its own sensors recorded and only the alerts of its
own rule sets. A recording with the optional key `defenses` holds one run and
what each defense made of every step. A recording without it holds one
defense, which has no name: every sensor and every detector of its network.

`defenses` is an array of 1 to 8 objects, each:

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | Unique among the defenses. Letters, digits, `-` and `_`, at most 64. |
| `name` | string | A few plain words, such as "Wazuh with its stock rules". |
| `judged` | string | Optional. `live`: every rule set of the defense ran in the range while the run went on, so its alerts existed during the run. `after`: every one was run over the run's kept records afterwards, so nothing of it existed while the attacker worked. Left out for a defense that has rule sets of both kinds, or none. It follows from the `when` of the defense's detectors, and a reader says it wherever it names a defense with a result. |
| `sensors` | array of strings | Ids of `network.sensors`: what this defense records with. At least one. |
| `detectors` | array of strings | Ids of `network.detectors`: the rule sets this defense runs, at most 4. May be empty, for a defense that only records. |
| `steps` | object | This defense's verdict on each step, by the step's `id`: `{ "visibility", "outcome", "first_event", "first_alert", "outcome_with_lab_rules", "first_alert_with_lab_rules" }`, each with the meaning and the rules the same key has on a step. `visibility` and `outcome` are always there, and the others as on a step. It has an entry for every step of the recording, and for no other id. |
| `ordinary` | object | Optional, as the top-level `ordinary`: the events of ordinary activity this defense's sensors recorded, and the rules included in this defense that matched them. |
| `score` | object | As the top-level `score`, counted from this defense's `steps` and `ordinary`. |
| `alert_cost` | object | Optional. Everything the defense gave its reader to read, counted by level. See [What a defense gave its reader to read](#what-a-defense-gave-its-reader-to-read). |

**A defense is a view of the recording.** The view of a defense is the
recording with:

- only the events whose `sensor` is one of the defense's sensors;
- only the alerts whose `detector` is one of the defense's detectors and whose
  `events` were all recorded by the defense's sensors;
- only those sensors and detectors in `network`;
- each step's `visibility`, `outcome`, `first_event`, `first_alert`,
  `outcome_with_lab_rules` and `first_alert_with_lab_rules` as the defense's
  `steps` gives them, a key it leaves out being left out;
- the defense's `ordinary` and `score`.

A view is itself a recording without `defenses`, and everything this document
says of a recording holds for each view. A step's `visibility.events` counts
the events of the defense's sensors tied to the step, and its `kept`, when the
recording holds fewer of them, the number the view holds. Its `first_event` is
the earliest event the view holds of the step, and its `first_alert` the
moment of the first counting alert of a pinned rule among the view's
alerts on the step. Its `outcome` follows from the step's `happened` and the
view's `visibility`. The score is counted from the view's steps,
`false_alerts` from the view's `ordinary`, and the race from the view's first
alert. Steps run forward among the view's own events and alerts.

**The top level holds the first defense's verdicts.** Each step's
`visibility`, `outcome`, `first_event`, `first_alert`,
`outcome_with_lab_rules` and `first_alert_with_lab_rules`, and the top-level
`ordinary` and `score`, are the same values as in the first entry of
`defenses`: the baseline, which a reader shows first. `network`, `events` and
`alerts` hold the sensors, the detectors, the events and the alerts of every
defense, and `events` and `alerts` are in time order as a whole, as in any
recording. So the top level, taken without `defenses`, is the first defense's
view only when that defense has every sensor and every detector of the
network. A reader that plays the first defense plays its view.

What a step did does not depend on who judges it: its `happened`, `started`,
`ended`, `command` and `output` are the step's own, and no defense repeats
them.

Every event is of a sensor that at least one defense has, and every alert is
in the view of at least one defense: no alert names an event that no defense
with its rule set recorded.

## What a defense gave its reader to read

`alerts` holds only the matches on the steps, and `ordinary.matches` only the
rules that matched ordinary activity. A defense's `alert_cost` counts
everything: every alert the defense wrote and every match of its rules during
the run, at the level its own rules give it, whatever it was on.

```
"alert_cost": {
  "scales": [
    {
      "id": "wazuh-level",
      "title": "Wazuh rule level",
      "order": "higher is more severe",
      "counts_from": "12",
      "unit": "alerts written",
      "levels": [
        {"level": "12", "counts": true,  "on_steps": 2,    "on_ordinary": 0,  "on_neither": 0},
        {"level": "5",  "counts": false, "on_steps": 1305, "on_ordinary": 72, "on_neither": 57}
      ]
    }
  ],
  "steps": {
    "s01": {"scale": "wazuh-level", "level": "12"},
    "s06": null
  },
  "unit": "alerts written"
}
```

**`scales`** has one entry for each kind of rules the defense runs, at most 8,
in the order the defense names them. Most defenses have one.

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | Unique among the defense's scales. The lab writes `wazuh-level`, `sigma-level` and `suricata-priority`. |
| `title` | string | A few plain words, such as "Wazuh rule level". |
| `order` | string | `higher is more severe` or `lower is more severe`. Wazuh's levels run from 0 up to 16 and Sigma's from `informational` up to `critical`; Suricata's priority 1 is its most severe. |
| `counts_from` | string | The level of this scale from which a match counts as an alert in this recording: `12` for Wazuh, `high` for Sigma, `1` for Suricata. |
| `unit` | string | Optional. What this scale's numbers count: `alerts written` or `rule matches`. See below. |
| `levels` | array | At most 64. Every level at which the defense had at least one alert or match, the most severe first. A level with none is not listed, and a defense that matched nothing has an empty list. |

A level is `{ "level", "counts", "on_steps", "on_ordinary", "on_neither" }`.
`level` is the level as the rules' own scale writes it, as text. `counts`,
optional, says whether a match at this level counts as an alert, so that a
reader does not need to know the scale's order. The three numbers add up to
everything the defense had at that level:

- `on_steps`: on an event that is tied to a step of the attack;
- `on_ordinary`: on an event of a job of the ordinary activity;
- `on_neither`: on anything else. In a range that is the engine's own work (its
  checks, its marks and the cleanups it runs after a step), an event the scorer
  could tie to neither a step nor a job, and the defense's alerts about itself.
  An ordinary job's event that the scorer could not tie to its job is here too,
  and not under `on_ordinary`: nothing is dropped, and nothing is guessed.

The numbers are occurrences: one for each alert or match, never one for each
distinct rule. `score.false_alerts` and `ordinary.matches` count rules, so one
rule that matched 4,000 ordinary events is one entry there and 4,000 here.

**`unit`** says what is counted. `alerts written` are the alerts a live
defense wrote to its alert log while the run went on. For Wazuh that is not
every rule match: the manager writes an alert only from its `log_alert_level`
up (3 as it ships), and a rule that matched an archived line below that level
wrote none and is not counted. `rule matches` are the matches of a rule set
that was run over the run's kept records afterwards: nothing wrote them as
alerts, and there is no level below which a match is left out. The key on
`alert_cost` itself is there when every scale of the defense counts the same
thing, and each scale's own `unit` when the lab wrote it.

**`steps`** gives, for each step by its id, the scale and the most severe
level at which a rule of the defense matched an event of the step, or null
when no rule matched it at any level. The level is one of that scale's
`levels`. It answers "from which level would this defense have alerted on this
step". Where rules of two scales matched a step, the entry is the one whose
level is the more severe in the format's five words (see [An alert](#an-alert);
Suricata's priority 1 reads `high`, 2 `medium`, 3 `low`), and the scale the
defense names first when they are the same word.

A recording's level words stay as they are: an alert's `rule.level` is one of
the five words and `counts` follows from it. `alert_cost` adds each scale's own
levels beside them, and changes no verdict.

## A recording that is still running

A recording without `source.finished` is still running: its engine has not
finished the run. While it runs, the engine sends the recording again, whole,
each time it grows, with the same `id`, `source.engine` and `source.started`. A
reader replaces what it holds with the newer copy; it never merges two copies.
The last copy the engine sends has `source.finished`, and from then on the
recording does not change. Each copy follows every rule of this format, the
end time aside: the service's import and the app's live view check a copy of a
running recording as they check a finished one, so an attack path's first step
is already its first test, with a `started`.

## In the app

The app lists recordings, returns one whole, and imports one: the routes are in
[API.md](API.md) under "Recordings", and the commands `bluefire recordings list`
and `bluefire recordings import <file>` in [CLI.md](CLI.md).
`bluefire recordings page <id> --out <file>` writes the single replay page of
one finished recording, with the note on where it comes from
([LIVE_VIEW.md](LIVE_VIEW.md)). The Runs screen lists them, imports one from a
file and plays one in the live view; the
[user guide](USER_GUIDE.md#recorded-runs) says how. A recording with defenses
is listed with its top-level score, which is its first defense's. The live
view plays it as that defense judged the run, in the app and on the single
page, and the page for fixing a step and the page of a pair of runs read it
the same way: each takes the first defense's view. A recording shipped
with the app is one that a workflow of this repository recorded in CI; it is
kept unchanged under `bluefire/data/recordings/`. The single pages of the two
the app ships, made in CI with that command, are in `docs/live-view/`:
`attack-path.html` of the attack path, which the front page's loop plays in
the app, and `replay.html` of the run on one Linux machine.

On import the app refuses a recording, and names each problem, unless it
follows this format and its parts agree with each other:

- The top-level keys are those of the table above. Every key that is not marked
  optional is there with its type, in the objects inside too: a tool, a host, a
  link, a sensor, a detector, a step with its technique, published test,
  `happened`, `visibility` and hardening change, an event, an alert with its
  rule, `ordinary`, and a defense with its verdict on each step, its `ordinary`
  and its `score`. Every word is one the tables allow, and every time is a
  UTC time. An optional key is left out when it is not known, never null; only
  `attacker.goal`, the values of an event's `fields` and a step's entry in a
  defense's `alert_cost.steps` may be null. A value of
  `fields` is text, a number no further than 2^53 from zero (written as a whole
  number or with a decimal point or an exponent alike), true, false or null.
  The replay page reads every one of these keys, so a recording the app
  keeps is one the page can play once it has its end time. The events, the
  alerts with their `raised`, and each step's `started` and `ended` fall inside
  the run's `started` and `finished`. Steps are sorted by `order`, and events
  and alerts by `time`. Steps run forward, as "Steps run forward" above says:
  none ends before it starts, starts go forward in `order` with no overlap, and
  no step's events or alerts fall inside the stretch of another. `repository`
  is `owner/name`.
- Every id that a step, an event, an alert or a link names exists, and ids are
  unique. An event is on the host of its sensor. An alert's events belong to the
  alert's step and are on the alert's host, except an after-run multi-event
  correlation may name evidence from earlier steps on that host. Its last event
  is the terminal one, belongs to the alert's step and has the alert's time;
  every other event is no later, and events with observed users name the same
  user.
- An alert `counts` exactly when its rule's level is `high` or `critical` and it
  is not `launcher_only`; a `launcher_only` alert has no events, and one that
  counts has at least one. An alert of the detector `pinned` has the origin
  `pinned`, and one of the detector `lab` the origin `lab`. `raised` is not
  earlier than `time`, and is absent when the detector ran after the run. An
  alert's moment is not earlier than the earliest event it names. A
  `compared_with` is on a `hardened` or `variant` step only, and names an
  earlier step that is neither.
- A step's `visibility.answer` is `alert` exactly when an alert of a pinned
  rule in the defense that counts is on the step. Its `outcome` is the one the rules under
  "A step" give for its `happened.answer` and `visibility.answer`, and its
  `outcome_with_lab_rules`, when present, the one they give when a counting alert
  of a lab rule counts too. `visibility.events` is there unless the answer is
  `inconclusive` or `not applicable`; `alert` and `telemetry only` need at least
  one event and `no telemetry` none. `visibility.kept` is not more than
  `visibility.events`, and it (or `events` when there is no `kept`) is the number
  of the step's events the recording holds.
- A step's `first_event` is the time of its earliest event in the recording, and
  is there exactly when it has events. `first_alert` is the moment of its
  earliest counting alert of a pinned rule in the defense, and is there exactly when it has
  one: an alert's moment is its `raised` time where its detector ran live, and
  its `time` otherwise, and the earliest is the earliest by moment. A file that
  gives a live alert's `time` instead is refused with both times named.
  `first_alert_with_lab_rules` is the same over every counting alert, on a step
  with `outcome_with_lab_rules` only.
- The counts of `score` are the ones its steps give: over the steps that took
  effect, or, when the score says `"counts": "actions"`, over the attacker's
  own actions that reached the network, with `reached` their number. A score
  says so only for an attacker that is not `scripted`. `false_alerts` is there
  only with `ordinary`, and is the number of rules of `ordinary.matches` at a
  level that counts; each rule is listed there once, with no more events than
  `ordinary.events`. A test list has no `first_alert_seconds` or
  `goal_seconds`, and its `attacker.goal` is null. An attack path begins with a
  step of role `test` that has a `started`; its `first_alert_seconds` is the
  time its steps and alerts give from that start, to the millisecond, counted
  to the alert's `raised` time where its detector ran live (zero when the
  alert's stamp is earlier than that start), and its `goal_seconds`, written
  only with a goal, the time from that start to the end of one of the steps.
  Which step reached the goal is not checked. `goal_reached` is true or false,
  only on an attack path with a goal, never false beside a `goal_seconds`, and
  the same in every defense's score. A recording whose
  `source.setup.time_comparison` is `unverified`, the only value the key takes,
  holds no `first_alert_seconds` and no `goal_seconds` in any score. The live
  view takes `goal_reached` as the answer where a recording has it, and
  `goal_seconds` only as the time: a goal reached without a time is told as
  reached, with "Time unverified" where the time would stand.
- What the recording says of its run as a whole holds together. A `case` has
  an id, a title and a sentence. There are at most 16 `stages` and 16 `guards`,
  each with an id of its own and a title or a name; a guard's `host` is a host
  of the network, and no kind of ordinary work in its `cost` was refused more
  often than it was tried. Every id in `plan` is there once, and a `stage`
  that a planned step or a step names is one of `stages`. A step's
  `stopped_by` is only on a step that happened `blocked`, names one of
  `guards`, and its `at` a host of the network.
- What the recording says of an attacker in a box is well formed. A `box` says
  whether it was closed, and each of its `tries` what was tried, where it led
  and what came of it. A `gateway` counts its requests and those it refused,
  never more refused than asked, and its money and time are numbers of zero or
  more. A step's `agent` holds texts and the gateway's number, each row of its
  `edge` an address, a protocol, how many conversations, and whether they
  passed and were answered, with a `host` of the network when it names one,
  and its `tied_by` is `address`, `session` or `moment`. That the steps are the
  model's own replies, or that an event came from the box, is not checked: the
  recording does not hold the three records it was made from.
- A defense's `judged` is `live` only when it has rule sets and every one of
  them ran live, and `after` only when every one ran after the run. Its
  `alert_cost` has at most 8 scales with an id of their own, each running one
  of the two ways, with at most 64 levels, each named once with its three
  counts; a step it gives a level for is a step of the recording, on one of its
  scales, at a level that scale lists. That its counts add up to what the
  defense wrote is not checked: the recording does not hold what was on
  ordinary activity or on neither.
- A recording with `defenses` has from 1 to 8 of them. Each has an id of its
  own, sensors and detectors that the network has, at least one sensor, at most
  4 detectors, and a verdict on every step and on no other id; the network has
  at most 8 detectors. Every event is of a sensor that some defense has, and
  every alert is in the view of some defense. Each step's verdict at the top
  level, the top-level `ordinary` and the top-level `score` are the same values
  as the first defense's. The recording's events and alerts are in time order.
  Then every other check above that reads the events, the alerts, a step's
  verdict, `ordinary` or `score` is made of each defense's view in place of the
  whole recording: a step's `visibility.kept` is the number of its events the
  view holds, steps run forward among the view's events and alerts, and each
  defense's score is the one its own verdicts give. A problem names the defense
  and the key, such as `defenses[1].steps.<step id>.outcome` or
  `defenses[1].score.seen`. What does not depend on a defense, such as an event
  outside the run, is named once.
- The file is at most 8 MiB, with at most 2,000 steps, 20,000 events and 20,000
  alerts, nested at most 8 deep. Event `fields` hold at most 64 plain values.
  Numbers are finite, keys appear once in an object, and no text or key holds a
  NUL. Only a step's `command`, `output` and `plain`, the `said`, `ran` and
  `got` of its `agent`, the attacker's `description` and `goal`, and `notes`
  may hold other control characters, such
  as line breaks, tabs or a terminal's escapes; every other text and every key
  holds none, an event's `text` included: no C0 or C1 control character, no
  direction mark, embedding, override or isolate (U+061C, U+200E, U+200F,
  U+202A to U+202E, U+2066 to U+2069), and no line or paragraph separator
  (U+2028, U+2029). Each of these can make a name read otherwise on screen than
  it is written. A writer shows a character the format refuses as
  "Characters a text cannot hold" says.

These checks show that a recording agrees with itself. They do not show that
its steps ran, where or when, which sensor recorded each event, or which step
reached the goal: the app says so next to every imported recording.

The app keeps a recording file as it was sent, so the SHA-256 of the kept file
is the one its engine wrote, and a delta (below) can name it. The Runs screen
and `bluefire recordings import <file>` send the file itself.

One run can be evaluated more than once: the lab evaluates one run's telemetry
with two sets of its rules and writes two recordings with the run's one `id`
(see One run evaluated twice, below). A finished file whose `id` is kept, when
the kept file is finished too and the two `source` objects are the same in every
key, is kept beside it as another evaluation of that run, under the SHA-256 of
its file. So is the same recording in other bytes, such as its original file
sent after the recording was sent as an object and kept as canonical JSON: a
delta names its recordings by the SHA-256 of their files, and can name either.
At most 8 files are kept for one `id`. Any other file under a kept `id` is
refused, and so is every other recording under the `id` of a recording shipped
with BlueFire: what was shipped stands alone, and the shipped recording sent in
other bytes is answered by the shipped file. Every import that is not refused
names, by its `sha256`, a kept file that is returned by it. The list shows the first file of each `id`, and
`GET /api/v1/recordings/<id>` returns it; every kept file, the first included,
is returned by its `id` and SHA-256 (see [API.md](API.md)). Whether two such
files really are one run, in their steps and events, is checked when a delta
of one run evaluated twice names them.

**A pair of runs in the app.** The app also keeps deltas: `bluefire recordings
import-delta <delta.json>` or `POST /api/v1/recordings/deltas` (see
[API.md](API.md)). It takes a delta only when it follows the format below in
every key the app reads and agrees with itself where the format ties its keys
together, when both recordings it names are kept, finished, as the very files it
was made from (by `sha256` and `id`), with the facts it copies from their
`source` (and `lab_rules_commit`, the `commit` of the recording's detector
`lab`), and when every step id it names is a step of its recording; otherwise
it says why, and keeps nothing. A kept recording that is finished is never
replaced, so a delta made from another file under a kept id cannot be imported
unless that file can be kept beside it, as another evaluation of the same run or
as the same recording in other bytes.
A delta is shown only while both its recordings are still those files.
The app never computes or corrects a delta. A delta whose recordings, or which
itself, was imported is labelled as imported, with the note that the app did
not make the comparison; a delta shipped with the app is a file under
`bluefire/data/recordings/deltas/`. Of a limited verdict the app also checks
that the limit, the marks and the counts agree: a `limit` only with `runners` 2,
both sides naming one CI run, a verdict, a declared change that leaves a mark
of its own, and names of a runner's image or kernel that are among the
`differences`, recorded in both with two different values and not part of the
declared change; every other difference part of the declared change; under a
limit, each key of `audit_keys` saying `mark`, with `no_mark` exactly when it
is false, and without a limit neither; a `mark` only under a limit, on a step
counted `better`, `worse` or `changed` whose verdict starts as the format says
and names each audit key of the mark, whose other run says `no telemetry`,
none of whose keys `audit_keys` lists for the other run or with `mark` false,
each it lists for its run listing that step, and, when `audit_keys` lists every
key of the mark for its run, those entries' `events` adding up to at least the
mark's `events` (a key that can carry the mark and whose name the other run's
events carry too is not listed, and then the sum is not checked), and which
carries `records` whose count for its run is the mark's `events`; under a
limit, no step credited without a mark and no price but `price not known`;
`counts.by_mark` and the limit's `credited` equal to the steps with a mark;
and, from the two kept recordings, that both say what their audit rules watch
(`audit_watches`) and that every key said to carry the mark is on a rule of its
run. A limited delta of recordings that name their audit keys alone is
refused: a key's name is no mark. The app checks the delta's structure and the
few phrases the format fixes (`one pair of runs`, a credited step's lead,
`price not known`), not the rest of the lab's sentences, which it draws as
written. Under a limit, a step that is `not attributable` says under it, for
each key of its events that `audit_keys` says gives no mark, the lab's reason.

Of a delta of one run evaluated twice (`one_run` true) the app checks what
`--one-run` promises, as hard as it checks a pair of runs. In the delta: the
`claim` is `one run evaluated with two rule sets` exactly when `one_run` is
true and `one pair of runs` otherwise; the declared change is `detectors:lab`;
there is no `runners`, `limit` or `audit_keys`; both sides name the same `id`
and the same `run_url`, and two different files; with a verdict, no step varied
in the control, none is `without cause` or `not attributable`, and `lab_rules`
is a list. `judged` and `control.fields` are the fields the format gives the
declared change, for every delta. Each row of `lab_rules` is in the evaluations
its `change` says (`new` after only, `gone` before only), and a `moved` rule's
file differs. From the two kept files: their `source` is the same; they hold the
same steps in the same order, each with the same `happened`, `recorded`,
`outcome`, `visibility.events`, `first_event`, `first_alert`, `started` and
`ended`; the same events, where an event one file holds alone must be one an
alert of the lab's rules there rests on; the same alerts of the scored rules
and the same `ordinary`; both detectors `lab` have `verdicts`, and every rule
whose file has the same digest in both was judged the same and matched the same
steps; `lab_rules` lists exactly the rules that are new, gone or of another
text or file, each side as that file's `verdicts` give it (`accepted`, `reason`
and `file`); each step's `before` and `after` are its values in each file; and
every step credited to the change was matched, in one evaluation only, by a rule
`lab_rules` lists. A delta that claims one run and holds two is refused with
each reason.

The app ships two real pairs, and they tell the defender's loop as it went.
The first is the watch: the two runs of the pull request that added an audit
watch on the test account's shell history files, made side by side on two
runners of the same image and kernel, and their delta, all three from the
artifact `lab-pair` of CI run
[45365902367](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45365902367),
unchanged. Its verdict is on every step: of 91 paired steps, "Clear Bash history
(echo)" is better, unseen before and seen after by one event, with its price;
the other 90 are the same. The second is the rule drafted from that event,
"Shell History File Truncated In Place": one run evaluated with the lab's rules
of the base commit and of the head's, the two recordings and their delta from
the artifact `lab-rules-twice` of CI run
[45395673682](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45395673682),
unchanged. Of 93 paired steps, "Clear Bash history (echo)" and "Clear Bash
history (cat dev/null)", and a run of each with changed input arguments, are
better, seen before and alerted after with the lab's rules; the other 89 are
the same. Its price is not counted, in the lab's words: the lab leaves a rule
that matched ordinary activity out of the recording. The run after kept the new
rule, which it does only for a rule that alerted on no ordinary activity in that
run, so the app shows this price as "None in this run". The two recordings of that
run, about 1.2 MB each, ship as one entry of the list with a second file.

The Runs screen lists the pairs that declare a change under "Before against
after" as the turns of one loop: those shipped with BlueFire first, then the
imported ones, whatever their dates, each part in the order it happened (by
when the later of its runs started). A comparison that declares no change is
listed under them on its own, with no number, and opens as a comparison
outside the loop. Each turn has a short name (`New <sensor> settings`, the rule's
change such as "A new rule" with its title under it, or the declared change),
the marks of what moved before and after in `outcome_with_lab_rules` (an alert
of the lab's rules alone drawn in violet and said to be theirs), a small
picture of the moved path drawn from the step's `recorded` and mark, a headline
of what the change did built from the steps the delta credits and its
`counts`, the tests it moved, how the runs were made (side by side, one run
evaluated with two rule sets, or the two dates), the price as the delta words
it (the service lists each moved step with its `price`), or "None in this run"
for a new rule of the lab's own that the run after kept, and one line of the
result: how many paired steps read the same, or, for a limited or refused
comparison, the delta's counts in words. It opens one at
`#/runs/compared/<id>`. A recording that is one side of a listed pair is opened
from its pair, by its file, and not listed again on its own, so that the two
runs of one pair do not read as unrelated runs. Of the runs the Runs screen
lists on their own, the Overview leads with the shipped attack path whose
attacker reached its goal and whose first defense alerted on the most steps
(the newest, where several alerted on as many), or, with no such run, with
the first of them (what was shipped with BlueFire before what was imported,
whatever the dates), and the turns of the loop under it. It holds their place
while they load, and still offers the newest of what the Runs screen lists
among its recent outcomes.

The page of a pair draws the delta and the two recordings it names, and nothing
is compared there: the two turns of a loop are never compared with each other.
At the top, where the comparison stands among those the service keeps (a
stepper of the turns, by name, an imported turn marked as imported), the headline of what the change did, the tests
it moved, and the basis of the verdict (`claim`, and whether it is one pair of
runs side by side or one run read with two rule sets). Then the move: the marks
before and after with the declared change between them, or, when several steps
moved, a row for each, which puts that step on two stages. Each stage draws
what one recording holds of the step: the host and whether the step took
effect, each sensor with the events it recorded of it, each rule engine with
what it matched, an alert or a match below alert level; what reads the same on
both stages is drawn dim and named once under them. Each stage links to the
step in the live view, paused at its start, and the after stage offers Fix this, which opens
the step's fix page in the after run, when the step still raises no alert. Under the stages: the price (false alerts of scored rules on
ordinary activity, `score.false_alerts` and `ordinary` of each recording, with
the delta's price in its words; "None in this run" when the price is not
counted for a new rule of the lab's own that the run after kept, which it does
only for a rule that alerted on no ordinary activity in that run; otherwise "Not
counted" when the price is not counted, with the rule's reason; or "Not known"
under a limit), what else moved (every
paired step before and after as a cell, the moved ones marked, with the counts
of the delta), what comes next (the next comparison of the list, or the tests
of the after recording that still raise no alert, seen or unseen, counted with
the lab's own rules too, beside what its score gives), and one line on why the
comparison is fair, which opens: the claim and how the runs were made, the
declared change highlighted with both values, each run's id, where and when,
commits, CI run (a link only for a recording shipped with the app) and the
SHA-256 of its file, what was recorded as the same and whether the lab's code
was, the control and the steps where it varied, the race only when the delta
has one with numbers, new and gone steps listed and not counted, and each step
that differs in the delta's own words: its result, verdict with price, what
changed underneath, its mark, and why a key gives no mark. A refused delta reads
"No verdict." with every reason and every difference, and its steps are listed
as not judged; under a limit, the page says at the top that the verdict is
limited, in what the two runners differed with both values and what alone is
credited, and lists the steps not attributable apart. Below come what made the
difference (for a sensor's change, the events it recorded of the step, marked
when only the after run holds them, and the audit keys only one run's events
carry; for a change of the lab's rules, the events each alert of such a rule
rests on, and each rule of `lab_rules` with its change, file, how each
evaluation judged it and its text line by line as the recording carries it),
the published tests of the step's technique that ran in the after recording,
each once, the canary's test among them, with its mark and the rules that
alerted on it, and links to play either run. The
step's whole detail from both recordings, each by its file, opens under the
stages, and the address keeps it (`?step=<id>&detail=1`).

## A delta

A delta says what differs between two recordings, a run before a change and a
run after it, and whether one declared change can explain it. "Before against
after" is a claim about a cause, so the delta is the one place where it is
computed, and where it is refused; a view only draws what a delta says. It is
not a recording. `bluefire-lab compare <before.json> <after.json> --out
<folder> [--change <what>] [--two-runners | --one-run]` writes it as `delta.json`, with `delta.md`, the same
in a few lines for a job summary (see `lab/README.md`).

The format is JSON, UTF-8, one object. Its `schema` is `bluefire.delta/1`.
`one_run` and `lab_rules` were added to it later: a delta that lacks them,
such as that of the pair of runs of run 45365902367, is read as `one_run`
false and `lab_rules` null.

| Key | Type | Meaning |
| --- | --- | --- |
| `schema` | string | `bluefire.delta/1` |
| `claim` | string | What every verdict rests on: `one pair of runs`, or `one run evaluated with two rule sets` when `one_run` is true. |
| `before`, `after` | object | Each recording: `{ "sha256", "id" }`, the SHA-256 of its file and its `id`, from its `source` the `run_url`, `environment`, `commit`, `defense_commit` and `started` it has, and `lab_rules_commit`, the `commit` of its detector `lab`, when it has one. |
| `declared_change` | string or null | The one thing declared as changed between the runs, as a name of the setup (below): `sensors:<sensor id>` for a sensor's settings or `detectors:<detector id>` for a rule set. Null when nothing was declared. |
| `runners` | number or null | `2` when the two runs were made side by side in one CI run, each on a fresh runner of its own (`--two-runners`, as the lab's pair of runs gives it), and both recordings name the same `run_url`. Null otherwise: `--two-runners` on recordings that do not name one CI run is a refusal. |
| `one_run` | boolean | True when the two recordings were said to be one run whose telemetry was evaluated twice, with two sets of the lab's rules (`--one-run`). See One run evaluated twice. |
| `lab_rules` | array or null | Only when the declared change is `detectors:lab`: each rule of the lab's own that is new, gone, another text or the same text in another file in the after recording, `{ "rule", "title", "change", "before", "after" }`, with `change` `new`, `gone`, `changed` or `moved` (the same text, another `file`), and each side's `{ "accepted", "reason", "file" }` from its `verdicts`, null on the side without the rule. Null when the change is another, or a recording has no `verdicts`. |
| `comparable` | boolean | True when there is a verdict: `refused_because` is empty. With a `limit`, the verdict is limited. |
| `limit` | object or null | Null when the verdict is like with like. Otherwise `{ "why", "differences", "credits", "credited", "not_attributable" }`: why the verdict is limited (`the two runners differed`), the names of the setup that differed for it (such as `images:target` and `kernels:target`), on which steps the change is credited, in words, how many steps were credited by the change's mark and how many are `not attributable`. See Two runners that differed. |
| `refused_because` | array of strings | Each reason there is no verdict, in plain words. |
| `differences` | array | Each `{ "what", "before", "after" }`: a name of the setup whose values differ, with both values, null where a recording does not record it, and `"declared": true` on the declared change and on a name that is part of it (see Refusals). |
| `same_in_both` | array of strings | The names of the setup whose values are recorded and equal in both. |
| `lab_code` | object | `{ "before", "after", "same" }`: each recording's `source.commit`, null where it has none, and whether both are recorded and equal. See below. |
| `judged` | array of strings | The fields of a step the declared change can move. Empty when nothing was declared. |
| `control` | object | `{ "fields", "same", "of", "varied" }`: the fields of a step the declared change cannot move, on how many paired steps they are the same of how many, and the ids of the steps where they are not. |
| `counts` | object | `paired`, the number of steps paired, then how many of them have each `result`, every result with its number, 0 included, then `by_mark`, how many of the steps counted as `better`, `worse` or `changed` were credited by the change's own mark alone under a `limit` (0 without one), then `new` and `gone`. |
| `unexplained` | array of strings | The ids of the steps that changed although the declared change could not have changed them (`result` `without cause` or `not attributable`). |
| `steps` | array | Each paired step, in the order of the after recording. See below. |
| `new`, `gone` | array | Each `{ "id", "role", "title", "technique" }`: a step only in the after recording, or only in the before recording. Listed, never counted. |
| `race` | object | The time to the first alert of each side, `{ "before", "after" }` with each recording's `first_alert_seconds` and `goal_seconds` where it has them, only when both are attack paths with a detector that ran `live`. Otherwise `{ "why" }`: there is no race to compare, and none is made up. |
| `audit_keys` | object or null | Only when the declared change is `sensors:auditd`: `{ "only_before", "only_after" }`, each the audit keys (`fields.key` of auditd's events) that one recording's events carry and the other's never do, each `{ "events", "steps" }`, its number of events and the ids of their steps, and under a `limit` also `mark`: `true` when the key's events can carry the change's own mark, or `false` with `no_mark`, why not, in words. A key only one run's events carry is not by that the change's own: a rule both runs have may have fired on one runner only. A key that can carry the mark and whose name the other run's events carry too, on other rules, is not listed here. Null otherwise. |

**The setup.** A delta compares, by name: each key of `source.setup`, and each
member of an object there as `<key>:<id>` (such as `images:target` or
`sensors:auditd`); `sensors:<id>` for every sensor of the network, also when
`setup` does not record its settings; `detectors:<id>` with the `digest` of each
detector; and `tools:<name>` with the version of each tool of `source.tools`,
except the tests', which are `atomic_commit`: a recording whose `setup` does not
hold it has it from the version of its tool of role `tests`, and a recording
that has neither does not record it. A value that is not recorded on either
side is not known to be the same, so it is a difference, and its refusal says it
is recorded in neither rather than that it differed.

**The lab's code** is not part of the setup. Its commit differs between a pull
request and `main`, and a change of the lab's own rules is a commit too, so a
different commit refuses nothing. The comparison does not check what such a
change did: when `lab_code.same` is false, a step that changed `without cause`
or `not attributable` names run variation or a change of the lab's code, a
`better`, `worse` or `changed` step says that the lab's code is not known to be
the same, and `delta.md` says which commits differed.

**Pairing.** When both recordings have `source.setup`, steps pair by `id`.
Otherwise they pair by role, test GUID and hardening change, in the order they
ran, and each such pair says `paired_by` `role, test and order`. A step left
without a partner is new or gone.

**Refusals.** There is no verdict, and the delta still lists every step and
what differed, when a recording has no `source.setup`; when the two are not of
the same `kind`; when they are not of the same steps in the same order (a new or
a gone step included); when the declared change is not a sensor's settings or a
detector's rules of these recordings, is the same in both, or is not recorded in
both; when any name of the setup other than the declared change differs (but
see Two runners that differed, below); or when `--two-runners` says the runs
were made side by side in one CI run and the two recordings do not name the
same `run_url`. The versioned rule set's pin, the version of the tool of role
`rules`, is the commit their files come from, so it is part of a declared
`detectors:pinned`; no other tool version is part of a declared change. The
rule engine's version is not part of either rule set, and a sensor's program
version is not its settings: a new version can record otherwise under the same
settings, so it refuses a declared `sensors:<id>`.

**A step** of a delta:

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | The step's id in the after recording. `before_id` is there too when the before recording gave it another one. |
| `role`, `title`, `technique` | string | From the after recording; `technique` is the ATT&CK id. |
| `paired_by` | string | `id`, or `role, test and order`. |
| `before`, `after` | object | `{ "happened", "recorded", "outcome", "outcome_with_lab_rules" }` of each side: `happened` is the step's `happened.answer`; `recorded` is `recorded` when `visibility.answer` is `alert` or `telemetry only`, `no telemetry` when it is that, and `not known` otherwise; and `outcome_with_lab_rules` is the `outcome` when the run evaluated no rules of the lab's own. |
| `changed` | array of strings | The fields whose value differs. |
| `underneath` | array of strings | For a changed step, what changed under it: `recorded now` or `no longer recorded` with the number of events, `matches now:` or `no longer matches:` and a rule as `<level>: <title>`. |
| `records` | object | Only on a changed step, when the declared change is `sensors:<id>`: `{ "sensor", "new", "gone" }`, where `new` is what that sensor recorded of the step in the after recording and not in the before one, and `gone` the other way, each `{ "count", "lines" }` with the first 20 lines as `<kind>: <text>` of the events (`<kind>` alone when the text is empty), in time order. Only the events a recording kept count. For `sensors:auditd`, only events of an audit key that one recording's events carry and the other's never do (`audit_keys`) count, and under a `limit` also those of a key that can carry the change's own mark. Being listed here does not make an event the change's own: the step's `result` and `mark` say whether it is. |
| `result` | string | `same`; `better` or `worse` (every judged field that moved went up, or down, in the order `unseen`, `seen`, `alerted`, `stopped`, and `recorded` from `no telemetry` to `recorded`), or `changed` (a value outside that order, or both ways); `without cause` (only the control moved); `not attributable` (the control moved too; for a change of rules, a rule of the lab's own that is the same file in both runs matched the step differently while its outcome with the lab's rules moved; for a sensor's settings, that sensor's `records` of the step are empty while the recordings hold events of the step; for `sensors:auditd`, an alert that one run has on the step and the other lacks does not rest on the events of `records` alone; for `sensors:sysmon`, any judged field moved; or, under a `limit`, the step does not carry the change's mark); or `no verdict` (the comparison is refused). A step of role `control` must raise no alert, so for it a move to `alerted` is `worse`, a move away from it `better`, and nothing else is ranked. |
| `mark` | object | Only under a `limit`, on a step credited by the change's own mark: `{ "run", "keys", "events" }`, the run whose events carry the mark (`after` or `before`), their audit keys and their number. Under a `limit`, a `not attributable` step without one says in its verdict why it carries no mark. |
| `verdict` | string | The result in plain words. A changed step's ends with the `claim`, except on a refused comparison with `one_run` true, which has not shown that it is one run. Under a `limit`, a credited step's starts with `<result> by the change's own mark, on two runners that differed` and says what it rests on, and a `not attributable` step's names the runners' difference. |
| `procedures`, `price` | object, string | On a `better` step, and in its `verdict` too: `price`, what the gain cost; and on a step of role `test` only, `procedures`, `{ "better", "of" }`, on how many of the steps of role `test` of the same technique the result is `better`. |

**Like with like.** A change of the lab's rules (`detectors:lab`) is judged on
`outcome_with_lab_rules`, and its control is `happened`, `recorded` and
`outcome`, which such a rule cannot move. A change of another rule set is judged
on `outcome` and `outcome_with_lab_rules`, and its control is `happened` and
`recorded`: rules cannot make a sensor record a step. A change of a sensor's
settings is judged on `recorded` and both outcomes, and its control is
`happened`. With nothing declared every field is control, and a step that
differs is run variation: what two runs of the same list differ by with nothing
changed is the noise floor. A run decides anew whether it accepts each of the
lab's rules, so for `detectors:lab` a step that a rule of the lab's own matched
in one run and not in the other, while that rule's file has the same digest in
both `verdicts`, is `not attributable`, and its verdict gives what each run
said of that rule. A recording without `verdicts` does not say which rules
changed, and such a step is `not attributable` too. A change of the published
rules cannot make a rule of the lab's own match at all, so for
`detectors:pinned` a step whose `outcome_with_lab_rules` moved while a rule of
the lab's own matched it in one run only is `not attributable`. A change of a
sensor's settings can make an unchanged rule of the lab's own match new
telemetry, and that is its effect, so for `sensors:<id>` it is credited, but
only through what that sensor recorded: a sensor's settings change a step only
through what that sensor records of it, so for `sensors:<id>` a step whose
judged fields moved while that sensor's events of it are the same in both
recordings is `not attributable`, and its verdict says the sensor recorded the
same. Two runs of the same audit rules already differ in auditd's text, by
temporary file names and a password's salt that are new in every run, so for
`sensors:auditd` a step that moved with no event of an audit key that one
run's events carry and the other's never do (or, under a `limit`, of a key that
can carry the change's own mark) is `not attributable`, and so is one with an
alert that one run has and the other lacks, by rule, that does not rest on
such events alone. Sysmon's events carry nothing like an audit key, so nothing
a recording holds tells what new Sysmon settings recorded from what two runs
of the same settings differ by, such as temporary file names: for
`sensors:sysmon` every step whose judged fields moved is `not attributable`,
and its verdict says why. That a key
is in one run's events only is a description, not the change's own mark (below):
a rule both runs have may have fired on one runner only. Under a sensor change,
`delta.md` also names the steps recorded now and by no sensor before, or says
there are none, the steps of role `test` unseen in both runs, and for auditd
the events of each audit key that only one run's events carry, with, under a
`limit`, whether the key can carry the change's own mark and why not.

**Two runners that differed.** The two runs of `--two-runners` run on two
fresh runners, and GitHub can hand out two images and kernels to two jobs
started side by side. When the runner's image and kernel (`images:<host>`,
`kernels:<host>`, both recorded) are all that differ besides the declared
change, and nothing else refuses, then:

- For `sensors:auditd`, when both recordings' auditd says what its rules
  watch under each audit key (`audit_watches`), the comparison is not
  refused. It is limited, and `limit` says so. The change is credited only
  on a step that carries its own mark: one run holds no event and no alert
  of the step (a rule that matched only the launcher's start left out) and
  says it was not recorded, every event the other run holds of it is
  auditd's, under an audit key whose every rule in that run watches a path
  that no rule of the other run, as written, could have recorded (below,
  with the limit of what the rules' text can tell), the step's
  `visibility.events` equals the events kept, and every alert on the step
  rests on those events alone. Without those events that run too would
  hold nothing of the step, so its move is the change's and not the
  runners'. A key is a label on a rule, and what makes a record is what the
  rule watches, so a key's name is never the mark: not a key that both runs'
  rules watch the same under, also when only one run's events carry it (it
  may have fired on one runner only), not a key renamed, split in two or
  merged with another, and not a key that gained a rule and kept one the
  other run has (its events could come from the old rule).

  What the comparison can establish from the forms of `audit_watches` and
  the paths an event names, and so what a key's rules and its events must be
  for those events to be a mark. Where the text
  cannot establish it, there is no mark, and the verdict says why.

  - Each rule of the key names one path (`path=`; a watch is one). A rule
    without a path, such as a system call rule for every program, records
    what its system calls and fields select, and its text does not tell that
    apart from what another rule records, so it gives no mark. A path must be
    absolute, with no empty, `.` or `..` part and no `/` at its end: paths are
    compared as written, part by part, so a file that a link gives a second
    name (a symbolic or hard link, or a name under `/proc`) is not found out.
    That is the limit of the mark, and every verdict that rests on it says
    "as written".
  - No rule of the other run, under any key or none, names that path, a
    folder above it or a path under it, whatever its permission letters. A
    watch on a folder records what happens to everything under it, and the
    text does not say whether a watched path is a folder, so a path under the
    key's own path counts too. Permission letters are not compared: a watch
    for writes alone (`-p w`) records the write a watch for `-p wa` records.
  - No rule of the other run without a path could record the same kind of
    event. There are two kinds: a program start, and a read, a write or a
    change of attributes, which are one kind. They are one because the kernel
    does not tell them apart for every system call: on `open`, `openat` and
    `openat2` it matches `perm` against the call's access mode, so an open
    for reading and writing matches `perm=r` and `perm=w` alike, and `link`
    and `linkat` are in its class of writes and in its class of changes of
    attributes. A rule records program starts alone when its
    `perm` is `x`, or when its system calls are all `execve` or `execveat`;
    reads, writes and changes of attributes alone when its `perm` has no `x`;
    and both kinds otherwise: any other system call, such as `open`,
    `openat`, `truncate` and their kin, a rule that names none (every system
    call), and a `perm` with letters other than `r`, `w`, `x` and `a`. A rule
    of the other run that never records (action `never`), or one of a list
    that holds no system call's records (`exclude`, `user`, `filesystem`),
    records nothing of it. A form the comparison cannot read back, in either
    run, gives no mark.
  - No event of the key names a path that a rule of the other run watches, a
    folder above it or a path under it. One system call can name two paths,
    as a rename or a link does, and a watch on either records it, so an event
    whose `fields.paths` (the paths of its `PATH` records) names a file the
    other run watches, under any key, gives no mark. Each path must be plain,
    as above: a path written relative to the working folder gives no mark,
    and so does an event that names no path, or whose `paths` ends in `...`,
    since a cut field leaves out the paths after its cut.

  On the first real pair (the `audit-rules.txt` of the artifacts `lab-run-base`
  and `lab-run` of
  [run 45350480637](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45350480637))
  the before run's rules name no history file, no
  folder above one and no path under one, and their one rule without a path
  is the program starts' `-S execve`, which records program starts alone: so
  by these rules the after run's watches on the history files, for writes and
  changes of attributes, can carry the mark. A CI run whose comparison gives
  that verdict is not yet shown: the recordings of that run were written
  before they said what their rules watch, and the comparison refuses them.

  Such a step has `mark`, it is counted under its `result` and in
  `counts.by_mark`, and its verdict says what it rests on. Every other step
  that differs is `not attributable`, with the runners' difference as the
  reason, also one that only the control moved for, and also one with a
  marked event and other events too: those other events were recorded on
  another runner, and could have moved it as well. When a recording does not
  have `audit_watches` (one written before it was added, which may have
  `audit_keys`, the keys alone), nothing shows what only one run's rules
  watch, so the comparison is refused, and a reason says so and how to
  write the recording again from its run's folder, or to run the pair
  again.
- For any other declared change (another sensor's settings, which leave no
  mark of their own, or a rule set) the comparison is refused, and a reason
  says that the runners differed and to run the pair again, which gives two
  new runners.

Any other difference, such as a tool's version, another sensor's settings,
another rule set or the tests' commit, refuses as before, also when the
runners differed too, and without `--two-runners` a runner's difference
refuses as any other.

**One run evaluated twice.** Rules evaluated after a run read only the
telemetry it recorded, so a change of the lab's rules can be shown on one run:
its folder evaluated once with the base's rules and once with the head's, each
into a folder of its own, gives two recordings of the same run. With
`--one-run`, the declared change must be `detectors:lab`, and the comparison
is refused unless everything else is the same, not only alike: both recordings
have the same `id` and `run_url`; the same steps in the same order, each with
the same `happened`, `recorded` and `outcome`, `visibility.events`,
`first_event`, `first_alert`, `started` and `ended`; the same events, where an
event only one recording holds must be one that an alert of the lab's rules
there rests on (a recording keeps every event a rule matched beyond the first
few hundred of a step); the same alerts of the scored rules; the same
`ordinary`; and every rule of the lab's own whose file has the same digest in
both judged the same way (`accepted` and `reason`) and matching the same
steps. The last holds by construction too, since a run's verdict on a rule
reads only that run's tests, variants and ordinary activity, so a difference
there means the evaluations were not of one run. There is no run variation and
no difference of runners, the `claim` is `one run evaluated with two rule sets`,
and `delta.md` says that the list ran once and what was checked.

**The price** of a gain is on the same line as the gain. For the lab's rules,
the lab leaves a rule that matched ordinary activity out of the recording before
it is written, so the delta says the price is not counted, and quotes both
recordings' notes on the rules they accepted; it never writes a number that
looks like zero. For another rule set, the scored rules that alerted on ordinary
activity (`score.false_alerts`) before and after; for a sensor, those and the
ordinary events (`ordinary.events`) before and after. A number the recording
does not hold is written `not recorded`. Under a `limit`, each run counted its
ordinary activity on a runner of its own, so what differs between the two
counts is not the change's price: the price is `price not known`, and gives
both counts as each run's own.

## A scoreboard

A scoreboard lays the cases of one workflow run of a range side by side. For
each run of each case it says what stopped the attacker and where, whether the
attacker reached its goal, what each defense made of each step, what each
guard cost ordinary work, and what each defense gave its reader to read. Where
a case ran more than once, it says where its runs agreed. It is not a
recording and replaces none: every run in it names its run id and the SHA-256
of its recording, and every value of a run is copied from that recording.

The app shows one scoreboard on its **Scoreboard** page: the file
`bluefire/data/scoreboard.json`, when one ships with BlueFire, which the
service serves whole at `GET /api/v1/scoreboard` ([API.md](API.md)). The page
adds nothing to the file. A run on it opens in the live view where the app
keeps that run's recording.

`bluefire-lab range scoreboard <path>... --out <file> [--cases <a,b,c>]
[--repeats <1|2|3>] [--repository <owner/name>] [--commit <sha>] [--summary
<file>] [--against <case>] [--repeat <n>]` writes it, and starts nothing. A path is a run folder, of which the
command reads `manifest.json` and `recording.json` alone, a scoreboard written
earlier, or a folder that holds either up to two folders deep. In the range's
workflow each case's job writes the scoreboard of its own run, a few
kilobytes, once every check of the job has passed, and the last job joins
those into the artifact `range-one-scoreboard`. That job runs only in a
workflow run that selected every case, which is one started by hand: a push
starts only the cases its changed files can affect. A run started by hand can
make every case two or three times (its input `repeats`).

The command checks what it writes, and every scoreboard it is given, against
the JSON schema in `lab/bluefire_lab/range/scoreboard.schema.json`, and writes
nothing that does not follow it. It refuses runs of two ranges or of two
workflow runs, a run that was given no case, and, with `--cases`, a run of a
case that is not among them. `--against` goes with the one run folder of a
run that changed a defense, where that case's job writes its part: it names
the case that is the same but for the change. `--repeat` goes with one run
folder too: the run's place among the runs of its case, the repeat index the
workflow gave the job that made it. A run folder given without it is run 1,
and two runs of one case in one place are refused.

The format is JSON, UTF-8, one object. Its `schema` is `bluefire.scoreboard/1`.

| Key | Type | Meaning |
| --- | --- | --- |
| `schema` | string | `bluefire.scoreboard/1` |
| `title` | string | The range and how many cases it has here, such as "Range one: eleven cases", the title of the scoreboard that ships with the app. |
| `range` | string | Optional. The range's name in its spec. |
| `source` | object | `{ "repository", "run_url", "commit", "started", "finished", "repeats" }`. `repeats` is how many runs of each case were to be made, or, when the command was not told, the most runs any case has. The others are optional: the repository and the commit as the command was given them, the workflow run's address as the runs' manifests hold it, and the earliest `source.started` and the latest `source.finished` of the runs' recordings. |
| `goal` | object | Optional. `{ "plain" }`: the range's goal in its own words, the recordings' `attacker.goal`. Absent when the runs do not have one same goal, or none says it. |
| `stages` | array | The stages the runs entered, each once and as in a recording, in the order the cases first enter them. |
| `plan` | array | Optional. Every planned step of every stage a run entered, each once: `{ "id", "stage", "title" }` as in a recording's `plan`. A stage's steps stand together in their planned order, the stages in the order of `stages`. A run's `not_reached` names ids of it. |
| `defenses` | array | Each defense that judged a run, once: `{ "id", "name", "judged" }` as in a recording. `judged` is `live` or `after`, and absent where the recording does not say. |
| `cases` | array | The cases, in the order `--cases` gave them, or by id. See below. |
| `left_out` | array | Each run that did not end sealed with exit code 0: `{ "case", "repeat", "run_id", "plain" }`, where `repeat` is its place as for a run below and `plain` says how it ended and why. Such a run is not a result, and nothing of it is under `cases`. |

**A case** has:

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | The case's name, a recording's `case.id`. |
| `title`, `plain` | string | The recording's `case.title` and `case.plain`, from the first run of the case. Absent for a case with no run. |
| `first_stage` | string | The id of the stage the case's runs began on. Absent for a case with no run. |
| `guards` | array | The guards that were on, each as in a recording without its `cost`. Empty when none was on, and absent for a case with no run. |
| `change` | object | Only on a case that is another case with one change to a defense: `{ "plain", "against" }`. `plain` is the change in one sentence, such as "Two stock Wazuh rules (31106 and 31171) raised to level 12.", made from what the run's manifest records of it. `against` is the id of the case that is the same but for the change; it is optional, and given by the workflow with `--against`. |
| `runs` | array | One entry for each run of the case. See below for their order. |
| `agreement` | object | Where the runs agreed. See below. |

A guard is listed with its case, not once for the whole scoreboard, because
two cases can set one guard differently: the web firewall has one id and one
name in every case, and its `plain` gives the paranoia level, which is 1 in
some cases and 2 in others, with `stock` true at level 1 and false at level 2.

A case's runs are in the order of their `repeat`, the repeat index of the job
that made each. A sentence of `agreement` that says "run 2" means the run
whose `repeat` is 2: the job that the workflow named run 2, whose artifacts
carry the suffix `-2`, whichever run started first. A scoreboard written
before runs carried `repeat` has its runs in the order they started.

A case with a `change` has the title of the case it changes, and its defenses
are its own: the defense that runs the changed rules has another id and name
than in the other cases (`wazuh-raised`, not `wazuh-stock`). So each entry of
its runs' `defenses` carries that defense's `name` and `judged` as well.

**A run** has:

| Key | Type | Meaning |
| --- | --- | --- |
| `repeat` | number | The run's place among the runs of its case, from 1: the repeat index the workflow gave the job that made it. |
| `run_id` | string | The run's id, which is its recording's `id`. |
| `recording_sha256` | string or null | The SHA-256 of the run's `recording.json`. Null when the run wrote none: the entry is then what the run's manifest alone says, with no verdict and no defense, and `plain` says why there is no recording. |
| `plain` | string | Only beside a null `recording_sha256`. |
| `time_comparison` | string | Only `unverified`, as in the recording's `source.setup`. The run then has no seconds. |
| `goal_reached` | boolean | The recording's `score.goal_reached`. |
| `goal_seconds` | number or null | The recording's `score.goal_seconds`, null where it has none. |
| `stops` | array | Each step a guard stopped, in order: `{ "step", "stage", "guard", "at", "plain" }`, from the step's `stage` and `stopped_by`: the guard, the host where the step was refused, and what happened in one sentence. All but `step` are optional, and `at` is there only when the run says where. Empty when nothing was stopped. |
| `steps` | array | Each step that ran, in order: `{ "id", "stage", "happened", "verdicts" }`. `happened` is the step's `happened.answer`, and `verdicts` holds each defense's `outcome` for the step under the defense's id. |
| `not_reached` | array of strings | The ids of the planned steps that did not run. Absent when the recording has no `plan`. |
| `guard_costs` | array | `{ "guard", "plain", "ordinary" }` for each guard whose cost the run measured, as the recording holds it: a `cost` with at least one line under `ordinary`. A `cost` with no line there says that the run did not measure it, and is left out. Empty when no cost was measured, which does not mean that the guards cost nothing, and no zero is written for it. |
| `defenses` | array | For each defense of the recording, `{ "id", "alerted", "seen", "unseen", "false_alerts", "first_alert_seconds", "first_alert_step", "alert_cost" }`, from its `score`, its verdicts and its `alert_cost`. `false_alerts` and `first_alert_seconds` are null where the recording has none. `first_alert_step` is the id of the step of the defense's first alert, the step whose `first_alert` is the earliest, and null when it alerted on no step; a recording whose time comparison is unverified gives the step and no seconds. In a case with a `change`, also `name` and `judged`. |

`alerted` counts the steps whose outcome is `alerted`, and a step that a guard
stopped has the outcome `stopped` also when a rule alerted on it. So a defense
can have a first alert, with its step and its seconds, beside `alerted` 0: the
alert was on a step that was stopped.

**`agreement`** is `{ "runs", "same_stops", "same_goal", "same_verdicts",
"differences" }`. `runs` is how many runs of the case the scoreboard holds. The
three booleans are there only when it holds two or more, since one run has
nothing to agree with:

- `same_stops`: the same steps were stopped, by the same guards, at the same
  hosts;
- `same_goal`: `goal_reached` is the same;
- `same_verdicts`: the same steps ran, the same happened at each, and every
  defense made the same of each.

`differences` has one plain sentence for each thing that differed, and names a
run by its `repeat`: "Where the attacker was stopped differed:
step 3 at the SSH door (by fail2ban on web's SSH server, at web) in run 1;
step 5 at the SSH door (by fail2ban on web's SSH server, at web) in run 2." Two
more things are said there when they differ, and are no verdict: the most
severe level at which a defense matched a step, and how many false alerts a
defense raised. It also says when the scoreboard holds fewer runs of the case
than were to be made, or none. Times, and the counts at each level, differ
between any two runs and are not compared.

A sentence is written for a reader, with names and not ids: a defense and a
guard by their `name`, a step by its number within its stage and the stage's
title as `plan` and `stages` give them ("step 3 at the SSH door" is the third
planned step of that stage), and a level as its scale says it: "level 5" for
Wazuh, "priority 1" for Suricata, the word itself for Sigma ("medium"). The
ids stay in the keys. Only where the scoreboard holds no name for an id does
the id stand in a sentence, as for a step of a scoreboard without a `plan`.
