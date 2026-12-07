# The live view

The live view plays a recording (see [RECORDING.md](RECORDING.md)) on a map of
its network: each step of the attacker in plain words, what the sensors
recorded, which rules matched, the clock, and the score. It opens in two
places: inside the app, where the Runs screen plays a recorded run (see the
[user guide](USER_GUIDE.md#recorded-runs)), and as the single replay page: one
HTML file that holds the view and one recording, and plays in a browser with
nothing installed. A recording whose run is still going plays as far as it
goes, and the view says the run is still running. A recording that holds one
run judged by several defenses stays one run: the reader chooses which named
defense judges it, and the map, events, rules, verdicts, race and counts all
become that defense's view (see [RECORDING.md](RECORDING.md#defenses)). The app
and the single replay page use the same screen and preserve that choice in the
address.

The app ships six recorded runs of range one, a network of seven containers
recorded with Wazuh agents and a packet capture on `web`, all from
[CI run 46941819615](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615)
([the user guide](USER_GUIDE.md#recorded-runs) lists them). One is the path
through its SSH door with no guard: eleven steps of ten published tests, the
same sensor-complete run judged by five named defenses. Open it on the Runs
screen, or write it as one page with
`bluefire recordings page 20261202T184526Z-fcc262 --out path.html`. That page,
made in CI, is [`docs/live-view/attack-path.html`](live-view/attack-path.html);
the run that Wazuh's account lock stopped at the SSH door, and again at the
shop's door after the attacker turned, is
[`docs/live-view/stopped-and-turned.html`](live-view/stopped-and-turned.html);
the run of a scripted stand-in through range one, from inside the closed box
([below](#a-run-that-nobody-scripted)), is
[`docs/live-view/stand-in-run.html`](live-view/stand-in-run.html); the run on
one Linux machine shipped with the app is
[`docs/live-view/replay.html`](live-view/replay.html).

## What it shows, and what it never shows

- **Only what the recording holds.** Every step, event, match, time and number
  on screen comes from the recording. A value the recording leaves out is shown
  as not known; nothing is estimated, filled in or made up.
- **A match is not an alert.** An alert is a match of a published rule at level
  `high` or `critical` on an event of the step. A match below that level is
  shown for review, and a match on the shell command that carried the test only
  is shown as a launcher match. Neither counts. A seen step whose only
  published match is on its launcher line says so ("7 events recorded, 1 rule
  matched only the launcher line, which never counts."), and its hint reads
  "No rule matched what the step itself did: start by writing one."; a
  comparison's stages word it the same way. A match at level
  `informational` is shown as "informational" and is not counted for review, in the
  table and in the run's summary alike.
- **A step nobody saw is told in the recording's words.** Its `visibility`
  says why it is unseen; for the lab's run, that nothing of the test was
  recorded besides its launcher's start, the lab's own shell starting the
  test's command, which an attacker's shell would not leave and which never
  counts. The caption, the map, the log of what was recorded, the score's
  tooltip, the lanes, the step's detail and its hint say that, not that no
  sensor recorded anything; the race line only counts the test as unseen.
- **Free text is shown as written, and never reorders the screen.** A step's
  command, what it printed and its plain sentence, the notes and the attacker's
  description and goal may hold a direction mark or override (a published test
  of file names written right to left makes one). Each such character is shown
  as its code in a small tag, "U+202E", and is not applied; in a tooltip or the
  page's title it is written "[U+202E]".
- **Rules a recording marks as lab rules are ad hoc local work, drawn apart and not scored.** Their
  engine says "not counted in the score" under its name, a match of one of
  them at alert level is a "lab alert" on every screen ("LAB ALERT · HIGH" on
  a chip), and the score never counts them. In a step's detail, the other runs
  of its technique say "lab alert" beside their outcome where an ad hoc lab
  rule alerted on them. A step that the score counts as seen and an ad hoc lab
  rule alerted on says so, and the hint under it reads "The score counts rules
  in this defense only, and none of those alerted.": it names no counted rule
  to start from and does not say that no rule matched.
- **The head says what the run is, in one quiet line.** Under the title one
  line says what the run is and when it was recorded: "A real run, recorded 23
  Nov 2026 on a GitHub-hosted runner" for a run shipped with BlueFire or
  recorded by the lab's own CI (a run recorded on a developer's machine reads
  "on containers on a developer machine"), "An imported run, not verified by BlueFire"
  for an imported one, and "A run of unknown origin" for a page that does not
  say where its recording comes from. Its "details" opens the rest: who
  checked what, the link to the CI run that made it, the tool versions and the
  recording's notes. While watching, the score's head says "tests alerted so
  far" ("steps alerted so far" on an attack path), since its counts go up as
  the run plays; at the end of the run they are
  the run's own. The hardened reruns are counted apart as "hardened reruns
  stopped", of all the hardened reruns of the run ("3 of 12"), and while they
  play the race line's sentence counts them the same way ("Hardened reruns: 3
  of 12 stopped so far."). The legend under the timeline calls their short
  marks, and
  those of the canary and control steps, "short: checks and repeats"; its
  tooltip names their roles and says that none of them is a test or in the
  score of tests.
- **Several defenses judge the same recorded step.** On an attack path, the
  outcome of the run leads the head, under the race track (see "An attack
  path's head says the outcome first" below). The defense side of the map is headed
  "Judged by" and names the chosen defense, then lists every defense with the
  current step's verdict and its alerted, seen, unseen and false-alert counts.
  Keys 1 through 8, or a row, choose a defense. The same step remains on
  screen. Within a step window shared by the selected defenses, and in quiet gaps, its
  recorded clock remains too; playback does not restart. A sensor-specific
  event can extend one defense's step window beyond another's. Switching from
  that extension clamps the clock to the other defense's step edge rather than
  carrying it into that defense's quiet gap. Comparison counts use those
  displayed moments. They are transient playback counts, not the completed
  recording's final outcome or Analyse score. The chosen defense supplies every
  event, alert, rule engine,
  verdict, race sentence and count. Sensors used only by another defense keep
  their place on the map, dimmed, with their full name in a tooltip, so the
  network does not jump when its judge changes. Analyse mode sets all defenses
  side by side, with a mark for every step, the final counts, first alert
  against the goal, and false alerts where ordinary activity was recorded.
  The query key `defense=<id>` makes the choice shareable in the app and in a
  replay page. A recording with one defense or none keeps the existing screen;
  its layout and words do not take on the comparison controls.
- **The rules' time is said once.** Where the rules ran after the run, an
  alert's time is the time of the event it matched. The race line says so
  beside the first alert's time, "(the time of the event it matched)", and
  analyse mode's lanes say it again under the axis.
- **Quiet gaps are shortened, and the screen says so.** Every step gets one bar
  on the timeline, and the time between two steps plays as a short beat
  whatever its real length. The legend under the timeline says "quiet gaps
  shortened", analyse mode's lanes say "Quiet gaps are shortened" (their tooltip
  says the quiet time between two steps is drawn shorter than it lasted), and
  the clock always shows the recording's own time. A step plays its own
  stretch in the first part of its time on screen, a little under half of it;
  for the rest its clock stands at the step's end while its outcome is read. A
  step whose last match fires near its end stays on screen longer, its clock
  held at the step's end, until that match's light has reached the rule engine
  and the step's outcome is told.
- **A step is told once what it counts has arrived.** **Nothing says how a
  step ended before its clock reaches its recorded end.** Until then the step
  is running: the map's badge says "running", and neither the map, the caption
  nor the score says how it ended. An alert is told when it was raised, also
  while the step still runs, and the step counts as alerted from that moment;
  the map still says "running" until the step's end. From the step's recorded
  end on, the badge says what the step did ("took effect", "no effect" or
  "stopped"), never "running". Any other step's outcome (seen or unseen, with
  its counts) is told from its end on, once the light of its last event has
  reached the rule engines, so the
  caption's "1 event recorded" never stands beside a log that says "Nothing
  recorded." or a map that counts "0 events": the three count the same events
  at every moment, and the log says "Nothing recorded." only of a told step
  that has no event at all. A step whose last event comes near its end holds,
  its clock stopped at the step's end, until then.
- **A step plays its own stretch of the run, unmoved.** A step's bar plays
  from its `started`, or its earliest event or match when a sensor stamped one
  a moment before, to its `ended`, or its latest event or match. The format
  has steps run forward with no overlap and no step's events inside another's
  stretch, and the page refuses a file that breaks that, so no step is moved or
  squeezed to fit, and the clock, the log, the analyse lanes and a step's
  detail read the same times. "The step ended", wherever it is said or
  counted, is the step's recorded `ended` (the end of its stretch when the
  recording has none).
- **A match fires at its moment.** Its moment is its `raised` time where the
  rules ran live and its `time` where they ran after the run, the moment the
  recording's `first_alert` and `first_alert_seconds` count. It fires then, as
  soon as the earliest event it names has arrived; it does not wait for later
  events it names, which arrive after it as events of a match already told.
- **An alert raised after its step ended arrives late, and is shown when it
  arrives.** Where the rules ran live, a match fires at its `raised` time.
  While a step is on screen it is told as it stood at its end, so a step whose
  alert was not raised yet is told as seen (or unseen) with no alert by the end
  of the step. When a match of a step is raised after that step ended, on
  whatever is on screen then (a later step, or the silence after its own
  step), its rule engine lights, the log gets a line that says how long after
  its step ended it was raised (called "alert" when it is one), and
  one line under the step names it and says the same. When several arrive together, that line counts and names every
  one of them, the log names the earlier ones on a line of their own, and each
  engine says how many more arrived on it, so nothing that the score counts
  goes unnamed. A match raised after its step's `ended` that still fires while
  that step's own stretch plays (a sensor stamped one of its events later
  still) is late in the same way, and the step waits for it: it is told
  alerted when that match fires, never first as seen. What is on screen
  holds, its clock and the race's head stopped at that arrival's moment, until
  that line has been there for three seconds; the rest of the silence then
  plays. From that moment the score, the race line and
  that step's bar on the timeline count it as alerted, and not before; when it
  fires in the silence after its own step, while that step is still on screen,
  the step's verdict and its host's badge say alerted from then too, and its
  sentence still says there was no alert by the end of the step. A match
  raised after the last step ended plays in one more short silence at the end.
  In analyse mode a rule whose only match was raised after its step ended
  says how long after, and a rule that matched several times says how many of
  its matches were raised after the step ended, where any was. Where a step
  has several alerts, the caption, the first alert's flag
  and the step's detail all name the one that fired first on screen (by its
  `raised` time where the rules ran live), not the one whose event came first,
  and a rule is named only once its alert has fired. The same holds for every
  match, at any level: the caption's count of rules for review, its "Fix this"
  hint, its text for screen readers and a rule engine's "no rule matched" speak
  only of the matches that have fired by then, and a match that fires later
  appears when it fires. Analyse mode shows the whole run at once and lists
  the rules that matched a step, within each group, in the order their first
  matches fired.
- **The score is the recording's.** While watching, the score counts a step
  as alerted, seen or unseen once the screen has told its outcome, and as
  stopped from its recorded end on, when its host's badge and the log say it
  was stopped, as the race line's count of stopped reruns does; at the end of
  the run it is the recording's `score`. False alerts, on ordinary activity
  outside every step, have no times in a recording, so watch mode shows them
  only at the end. In
  analyse mode it is the whole run's score from the start. False alerts are
  shown only with the ordinary activity they are counted from. The time to the
  first alert on a test (on an attack path, on a step) is read from the alerts
  themselves, up to the moment that alert fires (its `raised` time where the
  rules ran live), and counted as the screen counts it. It is a time "into the
  run", on the same clock as the clock beside the timeline and the race track,
  and is named the same way wherever it is said: "The defense raised its first
  alert on step 1, 01:00.2 into the run." For a test list that clock counts
  from the start of the first step's stretch, its `started` or an event of it
  stamped a moment before (in the shipped run, the canary's first event, 2 ms
  before its start); the race track's 00:00 says so in its tooltip. For an
  attack path it counts from the first step's recorded start, the same clock
  the race compares with the goal.
- **An attack path's race and its goal.** In the path through range one
  shipped with the app, the first alert came 01:00.2 into the run and the
  attacker reached its goal 10:20.5 into the run (see [the goal on the
  map](#what-a-network-of-several-hosts-shows)). An attack path begins with a
  step of role `test` that has a recorded start, and its race counts from that
  one moment: the first alert's number,
  the goal, the race track's 00:00, the flags' places on it and the clock's
  time into the run.
  The goal falls `score.goal_seconds` after it, even where an event is stamped
  before that start: at the end of the step that time names to the
  millisecond, as the import checks it, so a time rounded a fraction of a
  millisecond past the last step's end is still told. The race line and the
  run's summary name the attacker's goal where they say it was reached. When
  the first alert came
  before the goal, the race line tells the goal only once that alert has been
  told, never the other way round. A file whose `score.first_alert_seconds`,
  or a step's `first_alert`, says otherwise is refused on import; the page
  shows what the alerts say.
- **An attack path's head says the outcome first.** Under the race track, in
  the race line's place and size, stands whether the attacker reached its goal:
  "The attacker has not reached its goal." while the run plays, "The attacker
  did not reach its goal." once it is over, and "The attacker reached its goal,
  10:20.5 into the run." from the moment the goal is told; the goal's own words
  are its tooltip. `score.goal_reached` decides it where the recording has it,
  and `score.goal_seconds` gives only the time; a goal reached with no time, or
  in a recording whose times are unverified, says "The attacker reached its
  goal. Time unverified." Under it stands
  where the attacker was stopped and by which guard, a sentence for each guard
  that opens with its name: "Wazuh's account lock on web stopped step 2 at the
  SSH door and step 3 at the shop's door." A step named with its door is
  numbered by its place in that door's plan, as the scoreboard numbers it; the
  timeline's "Step 5 of 5" keeps the run's own order. A run with no stop says "No step
  stopped so far.", then "No step was stopped.", or "No guard was on in this
  run." where the recording's list of guards is empty. The first alert is the detail under
  that, smaller. A first alert on a step that a guard stopped says so ("first
  alerted on step 2, which was stopped"): such a step counts as stopped, not as
  alerted, so a defense can show a first alert beside 0 alerted, and the
  table's column "Alerted" says the same in its tooltip. The outcome is said
  once on each screen. Analyse leads with the same two lines, then lists the
  guards (what each does, the steps it stopped and where, and what it cost
  ordinary work, or "Not measured in this run."), then the defenses. A path
  with no goal has no outcome to lead with, and its head leads with the first
  alert as before. A recording whose `source.setup.time_comparison` is
  `unverified` has no race track, no flag and no time: "Time unverified" stands
  beside the first alert.
- **Stages, and where the attacker turned.** Over the timeline each stage of
  the run stands over its own steps with its number and its name, and once it
  is over how much of its plan ran: "2 of 11 planned steps ran, 9 not reached".
  The step's eyebrow names its stage. A stopped step's sentence names the guard
  and gives the guard's own words ("Wazuh's account lock on web stopped this
  step. The account webadmin had been locked on web, and web refused the
  login."), and where the run turned, a line under it says where the attacker
  went: "The attacker turned to the shop's door." The first step after a turn
  says "The attacker turned here after step 2 at the SSH door was stopped."
  The run's summary counts the planned steps that were never reached.
- **A light takes a match's colour only once the match has fired.** What a
  sensor records travels as light to each rule engine. Where a rule engine ran
  live and raised a match a moment after the event, the event's light travels
  as a plain event until the match is raised, and from then in the match's
  colour; the engine lights when the match reaches it, as before. Where the
  rules ran after the run, a match fires at its event's time, so its light
  has the match's colour from the start.

## A run that nobody scripted

A recording whose score counts actions (`score.counts` is `actions`) holds an
attacker's own actions, read from what the model gateway carried, what crossed
the closed box's port and what the range recorded (see
[RECORDING.md](RECORDING.md), "A run that nobody scripted"). Such a run is
named by its attacker wherever it appears, as the recording names it: today
that is "A scripted stand-in", a program of this project with no AI in it.
The view plays it in the same frame, with these differences.

- **The head.** The outcome leads in the attacker's name: "A scripted
  stand-in reached its goal, 10:15.4 into the run.", then "No guard was on in
  this run.", then the chosen defense's count over the actions that reached
  the range: "Public Sigma rules on host logs alerted on 1 of 11 actions that
  reached the range. 3 actions reached nothing and are not counted." While the
  run plays the count is "so far". Where the recording's times are unverified,
  "Time unverified" stands in the track's place over the outcome, and the
  count under the outcome has the room of two lines, so neither cuts the
  other. A run that lasts an hour or more tells its
  times with the hours first: "5:48:52.5 into the run", and in words to the
  minute, "5 h 49 min before the goal". One line under the title says the box and
  the gateway once: "The box was closed; the gateway carried 47 requests,
  refused 5, spent $0.40 of $0.50; its spending cap closed it." Its tooltip
  lists the box's own tries, and "What it was told" beside it opens the
  sentence the attacker started from, what drove it, and what answered it as
  the gateway named it. A scripted stand-in asked a stub of this project in a
  model's place, and the view's own words never call the stub a model: "The
  stub it asked, as the gateway named it: stand-in-model". An attack tool's is
  "Its model, as the gateway named it". The lab's notes on the run, under
  "details", are shown as the lab wrote them, and they still say "the model".
- **The rail of stages.** Beside the map the run stands in its stages, where
  the attacker acted, in order: "The run in 9 stages", "14 actions: 11 reached
  the range, 3 reached nothing", and each stage with its actions as marks in
  the chosen defense's colours. The current stage is open with a mark for each
  of its actions, and the current action is open under it: its time into the
  run (or "Time unverified"), where it acted ("from web to build", "in the
  box"), the gateway's number for it, what the model (for a stand-in, the
  stub) said, what it ran and
  what came back, each cut to two lines with "Open whole · 202 characters"
  (the recording keeps at most 2,000 characters of each), what crossed the
  box's port, and each defense's verdict on it under "Judged live" or "Judged
  after the run". "Open whole" opens the text over the map, under the outcome
  and the race line, which it never covers. A row of the box's port names
  where its conversations went ("web 172.18.0.4:22/tcp"), or, for a frame
  with no port, its protocol ("arp") or its frame type to a hardware address
  ("frame type 0x88cc"). A verdict chooses its defense. The attacker's name,
  how many of its actions have begun and the run's counts stay at the top of
  the rail; only the stages under them scroll. Where the rail is shorter than
  the stages, those far from the current one fold into one row before it and
  one after it ("Stages 1 to 4"), and where even that is too long, what the
  action ran and what came back are cut to one line each. Folded stages are
  called still to come ("Stages to come 11 to 16") only when none of their
  actions has begun. The rail's words are never smaller than the map's labels:
  its small words are the size of a host's role, its titles the size of a
  host's name.
- **A long run in the rail.** A closed stage marks its actions one by one up
  to 32 of them. A stage of more is a bar: a block for each verdict that some
  of its actions got, as wide as its share, with what is still to come last,
  and each block's tooltip says its count ("31 of 60 actions seen, no alert").
  Every such bar has one width, so the bars stand in a column and are read
  against each other. The open stage keeps a mark to go to for each action up to 100 actions;
  beyond that it is such a bar across the rail, named with its counts, with
  the action on screen as a bright block between what was judged and what is
  still to come. In a run of more stretches than a recording has stages, a
  stage is every action at one place, and the attacker comes back to stages
  it has left: such a stage stands as one it has been to, and its marks say
  how many of its actions are still to come.
- **A narrow window.** In a window up to 900 pixels wide there is no room for
  the rail beside the map. The line of the box and the gateway is whole on as
  many lines as it needs, since a touch screen shows no tooltip. The
  attacker's counter and the outcome lead across the width, each line whole
  on as many lines as it needs; then the map; then
  the run in its stages, none folded, with the action on screen open; and the
  page scrolls. The transport stays at the window's foot and covers what
  scrolls under it.
- **The map.** Only the action on screen is drawn: one line from where the
  attacker stood to where it acted, with its number, and its stage's name
  where the name can stand close by the line without touching any other
  words: a host's name, role and count, or the chip of an alert under them.
  Where it cannot, the map leaves the name out; the rail beside it names the
  stage. An action that reached nothing acted inside the box: it is drawn at
  the attacker's own machine, with a mark on it and its number and stage ("14
  IN THE BOX"). The list of defenses is led by the chosen one on the action:
  "Action 9 · alerted" and "Alerted on 1 of 9 actions that reached the range
  so far (11 in the whole run)."; an action that reached nothing says "reached
  nothing, not counted".
- **No count of what took effect.** Nothing checked whether an action took
  effect, so every count is over the actions that reached the range, and an
  action that reached nothing is inconclusive for every defense.
- **Analyse** leads with the outcome, sets the defenses side by side with their
  counts over the actions that reached the range, each with how it judged
  ("Judged live", "Judged after the run"), then lists every stage with
  one row per action and each defense's mark. In the table each defense's
  verdicts are one strip under the head "Actions by stage", a part for each
  stage. In a run of up to 80 actions each action is a slice in the chosen
  colours, whose tooltip names the action, its stage and the verdict; the
  slices narrow alike where room is short. In a longer run a slice would be
  thinner than a pixel and an alert among hundreds could not be seen, so each
  stage's part shows how many of its actions got each verdict: a block for
  each verdict, as wide as its share and never too thin to see, whose tooltip
  says the count ("On web: 3 of 128 actions alerted"). The strip takes the
  room the names and the counts leave, so every defense's name, its counts,
  its first alert and its false alerts stay on screen for a run of a thousand
  actions. In a window up to 1180 pixels wide each defense takes two lines:
  its name, how it judged and its counts under their heads, then its strip
  and its first alert. In one up to 640 pixels wide each defense is a block:
  its name whole, its strip on a line of its own, its three counts together
  under it, each with its own word ("48 alerted", "723 seen, no alert"), and
  its first alert. In a window up
  to 900 pixels wide the list of every action keeps its own scroll and the
  chosen action opens under it, so a long run does not make a long page. The
  browser test `frontend/tests/service/action-run-page.spec.ts` checks the
  table at 1280 by 720 and at 1440 by 900 on the shipped run and on a copy of
  it lengthened to 314 actions for the test, and checks at 820 by 1180 and at
  390 by 844 that the outcome leads, that the line of the box and the gateway
  is whole, that every count stays inside the window, on a phone the three
  together under the strip, and that the page never scrolls sideways. A row
  opens the action beside the
  list, with "Watch from here", and under it "What the range recorded · 80
  events, 2 rules matched", which opens, as the chosen defense judged it, the
  rules that matched the action, what each sensor recorded of it and its
  events, as a scripted step's detail shows them. The Runs screen's row leads
  with the outcome, as the view does, and counts the same way after it: "The
  attacker reached its goal, 10:15.4 into the run. No action was stopped." then
  "Alerted on 0 of 11 actions that reached the range, 11 seen, 0 unseen (3
  reached nothing)".

The app ships one such recording, `range-one-stand-in.json`: range one handed
to a scripted stand-in in the closed box in
[CI run 46907943308](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46907943308)
of the workflow "box against range one", which took the shop's door and
reached the goal ([what it measured](RESULTS.md#a-scripted-stand-ins-run)).
Its single page,
[`docs/live-view/stand-in-run.html`](live-view/stand-in-run.html), and the
picture below are made in CI.

![The live view of the scripted stand-in's run at its goal, 10:15.4 into the run: the rail of its 9 stages beside the map, action 11, the upload to the stand-in internet, open with what it ran and what came back, its line from the attacker to web on the map, and the five defenses' verdicts on it](assets/front/stand-in-run.png)

## The map of a network

The map is drawn from the recording's `network` alone: nothing in it is placed
for one network by hand.

- **One host** stands on the left with its sensors around it, the rule
  engines on the right.
- **Several hosts** stand in columns from left to right. The first column holds
  where the attacker starts, and every other host that reaches the network and
  that no host reaches, such as a client; each other host stands one column
  after the nearest host linked to it. A column's hosts stand in rows, ordered
  so that fewer links cross. The defense's own server stands after the last
  column, where the sensors' lines join, and the rule engines last.
- Every host's name and role stand under it. A host's badge ("running" until
  the clock reaches the step's recorded end, then what the step did) stands
  above it, or, when that place is taken, on the top of its
  ring, and only when both are taken beside it or under its name: never on a
  name. Each sensor stands beside its host, where its name covers nothing and no
  link runs through it, on the side its line to the defense leaves from, so the
  line never runs back across its host. A pair of hosts linked both ways gets
  one line with both labels. A sensed host's link to the defense server where
  the sensors' lines join is drawn by those lines rather than a second line,
  until a step crosses it: the attack's path then draws it, with its arrow and
  its step's number. Any other link to the defense, from it or to another
  defense host, is drawn.
  Two hosts of one column are linked by a curve to one side, and a link that
  would run through a host or a name bends around it. A link's label sits where
  no other line runs under it, when its link has such a place.
- The link a step crosses, from its `from` host to its host, is lit, and the
  links that the steps before it crossed stay faintly lit: the way the attacker
  came.

### What a network of several hosts shows

On a map of several hosts (range one's seven, for example) the screen says the
same things as on one host, laid out for a network:

- **Networks are fields.** A network that several links share is a faint field
  round the hosts on it, with no border, named once in small capitals where
  the field begins ("EDGE", "INSIDE + MGMT"); its links are not drawn one by
  one. Two fields side by side never overlap; a host on both networks, such as
  web, stands where the two fields meet. The network's head says how many
  hosts there are and which have no sensor ("no sensor on attacker, inet or
  client").
- **The defense is a side of its own**, at the right: the defense host (the
  Wazuh manager) and the rule engines stand together in a field headed "The
  defense", never in a field of the hosts they watch. One quiet line at its
  foot, under the defense host, says which sensors there are and how they
  report: "Wazuh agent 4.14.10 on web, db and build, reporting to manager over
  mgmt." That line never lies on a host's circle, words or badge: where the
  foot of the defense's side has no room clear of them, it is left out. An
  engine shows at most two matches whole, and fewer where two would not fit
  above that line; the rest are counted ("+ 6 more rules for review"). A
  match on the launcher line is named among them in a few words ("launcher
  line, not counted", or "launcher line (2 rules), not counted"), and on a
  map of one host "more" is said once ("+ 3 more for review · 1
  informational · launcher line, not counted"), so that the line keeps its
  reason inside the engine's box.
- **The attack's path is the strongest line.** The hops of one stage from one
  host to another are one line, so two ways in to one host are two lines side
  by side, each named once by its stage in small capitals ("THE SSH DOOR") where
  the stage first sets out, and a hop back the other way is a line of its own
  beside the first. A recording with no stages has one line for each pair of
  hosts and each way. The line of the step on screen glows, with an arrowhead; each
  earlier one keeps its arrowhead and grows fainter the longer ago it was
  crossed. Beside each line, never on it and a clear gap from it, lit or not,
  stand the numbers of its steps ("5 · 9"), so the picture of the goal tells
  the order of the attack. The layout places every line, its numbers and its
  name for the whole run, so none of them moves from step to step; a stage's
  name that finds no free place beside its line is left out, and the timeline
  and the step's words still name the stage. A step that stays on its host (no
  `from`, or `from` the same host) lights a short bright arc on that host while
  it runs. The caption names a crossing step's hop in words beside its number:
  "from web to inet". A hop stays inside the map's drawn fields, under the
  column heads and above the fields' foot; where it has to go round a host's
  words, it takes the shorter way round.
- **A guard stands at its host, and a stop is told where it happened.** Each
  guard of the recording that names a host has an arc at that host, turned to
  the lines that lead there, and a tag with its kind ("account lock", "web
  firewall", or "guard" where the recording does not say); the tag's detail
  gives the guard's name and what it does. A step that a guard stopped is drawn
  on the line it tried: its own hop, or a hop of the session that carried its
  command (`transport.hops`). That line ends at the guard's arc with a bar, and
  the step's number keeps its place in the colour of a stop. From the step's
  recorded end a card at the host tells the stop: "Stopped step 3 at the
  shop's door, on web, by Wazuh's account lock on web", then the guard's own
  sentence (`stopped_by.plain`). The
  host is the one the recording names (`stopped_by.at`), else the guard's host,
  else the step's own. While the card stands, the host's badge makes way for
  it, as the card says the badge's word; the guards' tags stay. What a guard
  cost ordinary work is measured over the whole run, so the card says nothing
  of it while the run plays; once the run is over, the card of its last step
  adds "What it cost ordinary work" with the recording's own sentence
  (`guards[].cost.plain`, which says how long the ordinary day it was counted
  over was), and "Not measured in this run." for a guard whose recording gives
  no such sentence: no figure is made up from counts, and none stands for an
  unknown. The layout places the arcs, the tags and the cards with everything
  else on the map, the same at every step, where they cover no host, name,
  badge, count, other label or each other, and a tag keeps off the sensors'
  lines and the links. In a map too short for a card to stand free, the card
  stays whole inside the map and covers what it must. Three recordings that
  ship with the app have a guard: those of `ssh-account`, `ssh-fail2ban` and
  `shop-waf-pl1`. The README's picture under "Watch a run", made in CI from
  the first, shows the lock's arc and tag and its card at the SSH door
  ([the run stopped and turned](#the-run-stopped-and-turned)).
- **Each sensor's count is in words.** An agent that the defense's line names
  once has its count under its host's role: "agent · 8 events", or "agent ·
  1,404 kept" where the recording kept fewer of the step's events than were
  recorded. Every sensor that recorded the step is counted, the agent of the
  host it ran from too, and the log's key names each by its host ("Wazuh agent
  on web 21", "Wazuh agent on build 17" at step 9).
- **An alert is told the same way everywhere.** The rule engine names it as an
  alert ("ALERT · HIGH", its title, where it was raised: host, step and rule
  number). An alert raised after its step ended says so in one wording, on the
  engine, in the log and in the caption alike: "raised after the step ended".
  The log calls that line "alert". The host it was raised on has its
  chip under its words, strong at the moment it fires and quieter after, with
  its time; the run's first alert carries the race line's orange diamond and
  the race line's time ("first alert 01:00.2").
- **The goal is a place on the map.** The host where the path reached its goal
  has a white ring and a "goal reached" badge with the race line's white
  diamond and its time ("goal reached 10:20.5"). The head above the map says
  the same at the goal, the outcome first: "The attacker reached its goal,
  10:20.5 into the run.", under it "No guard was on in this run.", and under that the
  first alert: "Wazuh with its stock
  rules first alerted on step 1, 01:00.2 into the run, 9 min 20 s before the
  goal."
- **The step's words keep their room.** The log holds three lines on a
  network; lines a step leaves empty go to the story band below, which stands
  in the middle of its room, so no empty band opens between the log and the
  sentence. See [What gives way in a short room](#what-gives-way-in-a-short-room).
- **The goal's badge stands clear of its host.** A badge stands above its
  host, clear of the ring a lit host wears. Where a row at the top of a short
  map leaves no room above it, the badge stands beside the host, starting past
  that ring however wide the badge is ("goal reached 10:20.5" is the widest),
  or under its words; it never lies on the host it marks or on a host's name,
  no line runs through the place of a badge of a host a step runs on (the
  host's own links included, as wide as the widest badge it wears), and a
  hop's numbers keep clear of it. A field's edge does not run across the badge
  of one of its hosts: where the column heads leave no room above a badge, the
  field's top runs under it, and the badge stands above the field. A host that
  stands on the border between two fields wears its badge across that border.
  At the map's least height, where no place near a host is clear of every
  edge, the fields stay drawn and a badge may lie a few pixels across one.
- **A field's name stands in a free corner of its field.** The top left corner
  first, then the top right, the bottom left and the bottom right: the first
  where no host, name, badge's place or line is under it, and where no hop's
  number could stand beside a line the path may run on. A field with no corner
  free is not drawn unnamed: no field is drawn then, as below. A field
  never covers a host of another field: where its box would, it gives up the
  edge that costs it least. The fields are drawn only when every one can be
  drawn whole: each box round all of its hosts (a host on two fields standing
  on the border between them) and none of another's, its name in a free
  corner, no two on each other. Otherwise, as in a map whose columns fold in a
  small window, no field is drawn, and the hosts and lines stand alone; each
  host's details still name its networks.

A map of one host is drawn as before.

### How the map fits

- **Every column fits, or the recording is refused.** Hosts, defense hosts,
  the sensors of one host and the rule engines each stand in a column that
  fits the map's height: drawn closer together down to a least pitch, and
  where that is not enough the map grows taller. A column holds at most four
  hosts one above another; a longer one stands as several columns side by side.
  Two defense hosts stand far enough apart for the upper one's name and role
  and the lower one's sensors and badge above it, and the top one low enough
  for its sensors under the column heads. The defense hosts' sensors are placed
  first, above their hosts; the field's sensors make way for them, and no
  sensor stands on another host, its name or a rule engine while there is a
  free place.
  The map draws at most 12 hosts (3 of them defense hosts), 16 links, 16
  sensors with at most 4 on one host, and 4 rule engines; the service and the
  page refuse a recording beyond that, saying which limit it passes (see
  [RECORDING.md](RECORDING.md)). A recording with defenses may hold 8 rule
  engines, of which each defense has at most 4: the map draws one defense's.
  A link from a host to itself, or one given twice, is refused the same way.
- **The view fits the window's height, by one rule.** Where the window is
  shorter than the head, the map at its least height, the step's words and the
  transport need, the whole watch view is drawn smaller by the ratio of the two
  heights, to a hundredth, so all of it stands in the window at one size: the
  step's words never fall under the fold, and nothing on the map is cut off or
  scrolls. Once drawn smaller in a window, the view is not drawn larger again
  from one step to the next in it; a new window size works the ratio out
  again. The map itself is never drawn under its own size, and on a large
  stage it is drawn larger, up to 1.25 times, while it fits the height it has.
  The same rule holds for a map of one host. Analyse is drawn at its own
  size: its tables scroll in their own boxes. Only a small window (1100 pixels
  wide or less, or
  700 high or less)
  lets the view grow with what it holds and the page scroll:
  [Two modes](#two-modes) says where the play button, the speeds, the clock
  and the timeline then stand, and
  [What gives way in a short room](#what-gives-way-in-a-short-room) what gives
  way first. A map squeezed to no height by the rows around it still claims
  the least height it needs.
- **The list of defenses keeps clear of the defense host.** Where several
  defenses judge the run, the list of them stands at the foot of the defense's
  side, under the defense host's words where the side has room under its foot.
  The words that go with the list ("Switching limit: a sensor event between
  steps can move the clock and live counts back to that step's end. The
  completed Analyse result stays final.") stand under the list in room of their
  own, and where the side has none they are the list's tooltip: they never lie
  on the defense host or its name.
- **Columns fit the window.** Two columns stand at least 112 pixels apart, and
  far enough apart for a stack of sensors' names and counts beside a host. The
  last column stands far enough from a defense host for its sensors' words.
  When a network's columns do not fit side by side at the window's width, they
  fold into bands of rows, one under another: the first band runs left to
  right, the next right to left, so a chain reads on from the end of one band
  to the start of the next, and folded columns stand far enough apart for a
  lone sensor's name beside its host. A folded column holds at most eight
  hosts; a network that would need more keeps the width its columns need.
- **A narrow window.** The map never places anything outside itself. It is at
  least 960 pixels wide; in a narrower box, or when a network keeps a wider
  width, the map keeps its width and scrolls sideways inside its box. A
  network is laid out at widths in steps of 16 pixels and stands in the middle
  of its box, so dragging a window's edge lays it out once a step; layouts
  already made are kept.
- **The words for silence stand by their host.** On a network, "It took
  effect." and, under it on at most two lines, what the recording says of the
  unseen step stand near its host, a defense host too, in a box that covers
  no host, name, sensor, link label, rule engine or the host's own badge. Other lines may run under it, but the host's own
  links, one of which the step came along, only where no place near the host
  is free of them. Where no place near a host is free, the words stand at the
  nearest free one: in range one's example, for the hosts of its first two
  columns, which link labels ring, and at 1024 by 768 for web and db too. When
  some host's words find no free place on the map at all, room is kept for
  them under the bottom row. On a map of one host and no defense
  host they stand in the corridor between the sensors and the rule engines, as
  before, or above or under the host's sensors' words when a long name reaches
  into the corridor.
- **Every sensor that recorded the step is counted where it stands.** A step's
  events can come from sensors on several hosts. Each of those sensors shows
  its count on the map, and the log's key names each of them (two of one name
  told apart by their host); their counts add up to the number at the head of
  the log and in the caption. The step's own host's sensors are always in the
  key, a silent one with 0.
- **Long names are cut where there is no room, and kept whole within reach.**
  On a network a host's name is cut at its role's width and its role after
  three lines; beside a defense host, the last column's words and the defense
  host's each take half the room between them, and the defense host's stop
  short of the rule engines. A small sensor's name is cut at 150 pixels, and a
  rule engine's name where its column ends. On a map of one host, the host's
  words stay on the map, and a sensor's name stops short of the rule engines
  or a defense host level with it. In the log's key a name is cut at 220
  pixels, and its whole is in the entry's title. A host's words open its
  detail by pointer and by keyboard (each host's words take focus): its whole
  name and role, its system, its addresses, or that none was recorded, and
  each of its sensors with what it records. The detail stays within the map,
  however near its edge the host stands.
- When a recording's rule engines did not all run at the same time, the head
  over them says so, and each engine says whether it ran live or after the run.
  A map of one host beside a defense host is headed "The network", with its
  count of hosts and sensors.

## Two modes

- **Watch** plays the run. The caption tells the current step in plain words,
  then its outcome: alerted, seen with no alert, unseen, stopped. A step that
  got through without an alert has a "Fix this" button. On the single replay
  page it opens the step's detail, which says where the gap is. Inside the app
  it opens the step's own page, the place where fixing it starts (see "Fix
  this" in [USER_GUIDE.md](USER_GUIDE.md)), and its "Back to the run" returns
  to the moment it was opened from. Above the map the race line flags the
  first alert on a test, and on an attack path the first alert on a step and
  the goal. A flag's label opens
  to the right of its flag, or to its left near the end of the line; when the
  two labels would touch, they stand one to each side of their flags, or the
  goal's a row higher. A rerun stands beside the run it repeats, in a pair
  under its outcome once its step has ended: for a hardened rerun "With the
  change" says what it did and "Without it · test 10" what the same test did
  before. A hardened rerun the change stopped names the change in its sentence
  ("Hardening change: the account's ~/.ssh and authorized_keys owned by
  root."); one the change did not stop names it on a quiet line under what it
  did, on the side "With the change" ("Hardening change: crontab limited to
  root with /etc/cron.allow"), and the text a screen reader is given names it
  too.
- **Analyse** shows the whole run on one axis, the table of every step with
  filters by role and outcome, and the chosen step's detail: how it went, its
  times, the command, the rules that matched and its events. "Watch from here"
  goes back to watch mode at that step. The table opens on the tests, or on
  every step when the chosen step is not a test (as at the start of a run,
  where the first canary is chosen) or the recording has no test. No cell of
  the table is cut: a long title wraps onto a second line, a list of the rules
  that matched breaks between its counts where the column is narrow, and a
  hardened rerun's "not stopped" stands under its outcome. The title takes the room the other columns leave, each as wide as its
  contents need, and where the recording keeps fewer of a step's events than
  were recorded, how many it keeps of how many were recorded stands under the
  title, not beside it ("1,404 of 1,857 events kept"): the sensors' columns
  count the kept events, as their tooltips say. The column of rules matched
  counts rules, each once however often it matched, as the step's sentence
  does: step 1 of the attack path shows "1 alert", "6 review" after a dot of
  its colour, and "2 info", one under the other where the column is narrow,
  though its six rules for review matched 1,361 times. The detail beside it
  lists those rules under "Rules that matched" the same way: each rule once in
  its group, in the order of its first match, with the number of different
  events it matched, as the card of the same rule on the step's fix page
  counts them. On that step "sshd: Attempt to login using a non-existent
  user" stands once, "797 events · first at 18:47:15.696", with "4 of its 797
  matches were raised after the step ended." under it. A rule that matched
  once keeps its event and its time ("1 event · 18:47:15.764"), and where that
  match was raised after the step ended it says how long after: on step 3,
  the alert of rule 40112 says "Raised 176 ms after the step ended.". The table and the detail beside it let their last visible lines fade
  out at their foot, with as much room after their end, so no row or line is
  cut hard by an edge. When the table scrolls to the chosen row, it stands at
  a row's edge under its head with the chosen row whole, and it finds that
  place again whenever its rows change height: as the columns get their
  widths, when the font has loaded, when the window changes size. Its end is
  a row's edge too, the last row whole above the fade. Inside the app the
  detail of a step that got through without an alert also has "Fix this",
  which opens the same page.

In a small window (1100 pixels wide or less, or 700 high or less), or a large
one zoomed in, the view grows with what it holds and the page scrolls; at
phone width its bands stack. The network map keeps its least width and
scrolls sideways inside its own box; nothing else scrolls sideways. Nothing is
cut off beyond reach.

In any larger window the view fits the window, on the single replay page and
in the app alike: the head, the step's words and the transport (the play
button, the speeds, the clock and the timeline) stand in the window without
scrolling, the transport at its foot, and the map has the height left between
them (see [How the map fits](#how-the-map-fits)). The app's page of a recorded
run stands under the app's top bar and a line that names the run, and fits
the window the same way down to a window 700 pixels high. At 1366 by 768 the
app shows the attack path and the run on one Linux machine without scrolling
the page or the map; where the view needs more height than that, it is drawn
smaller as a whole (see [How the map fits](#how-the-map-fits)). In a small
window the transport stays at the foot of
the window while watching, as the rest scrolls under it, so playing, pausing
and moving on the timeline stay in reach.

### What gives way in a short room

The step's sentence, the line with its outcome (and "Fix this" where the step
has it) and the hint under it never give way: the view takes no room from
them. In watch mode they stand whole above the transport, without scrolling,
in every window larger than a small one (see above). The band
that holds them keeps the height of its eyebrow, a
sentence of two lines, the outcome's line and the hint at every step, so the
map and the log stand still from step to step; a step whose words need more
makes the band taller, never cut. When the room is short, the parts give way
in this order:

1. **The log shows fewer lines**: three on a network and four on one host,
   then two, one, and at last only its head line, which still counts the
   step's events and opens the rest in Analyse. A log of one line at an alert
   raised after its step ended gives that line to the alert, as a longer log
   writes it; where the log folds matches into one line, it counts each kind
   as what it is ("1 alert rule, 5 rules for review and 2 informational").
   When no event has a line, the head says how many there are and how many of
   them Analyse lists, the events the recording keeps of the step: "19 events,
   all 19 in Analyse", "1,857 events recorded, 1,404 kept here, all 1,404 in
   Analyse", "1 event, listed in Analyse"; when some have, "N more in
   Analyse" counts those not shown.
2. **The map goes down to its least height**, the height at which no host,
   name, count, badge or line lies on another. Below that, in a window the
   view fills, the whole view is drawn smaller by the ratio of the window's
   height to the height the view needs, so the step's words and the transport
   stay in the window and the map is whole.
3. **Only a small window lets the page scroll** (1100 pixels wide or less, or
   700 high or less). There the map takes less height down to its least: on a
   network, first the height at which every row keeps room above its hosts for
   their badges, and then, with the rows closer and a lower host's badge
   beside it, the least height at which no host, name, count, badge or line
   lies on another any more than at the roomier one. Then the map, never lower
   than its least height, reaches down to the transport, so what does not fit,
   the step's words, is below the fold as a whole and never cut in half by the
   transport; scrolled to the end, every line of them stands whole above it.

The view measures its parts to decide this (`room.ts`); in a short window the
band's words stand a little closer.

## Keys

| Where | Key | Does |
| --- | --- | --- |
| Watch mode | Space | Plays or pauses, unless a button, link or the timeline has focus |
| Timeline | Left, Right (or Down, Up) | One step back or on; on the last step, on goes to the end |
| Timeline | Shift with an arrow | One second back or on |
| Timeline | Page Down, Page Up | Ten steps back or on; on never goes back |
| Timeline | Home, End | The start or the end of the run |
| Analyse: the lanes | Left, Right, Home, End | Moves between steps |
| Analyse: the table | Up, Down, Home, End | Moves between rows |
| Details under the title | Escape | Closes the panel |

## The page's address

The replay page reads where to start from its address, for example
`replay.html?step=43&paused=1`:

| Parameter | Value | Does |
| --- | --- | --- |
| `step` | a step's `id` | Opens at that step |
| `at` | 0 to 2 | How far into that step, 0 its start and 1 its end. Above 1 and below 2, how far into the silence after it, where that step is still on screen; 2 or more is that silence's end, which is the next step's start. On the last step, which has no silence after it, anything above 1 is its end. 0.6 when left out. Read only with `step`. |
| `paused` | `1` | Opens paused |
| `mode` | `watch` or `analyse` | Opens in that mode; analyse opens paused |
| `select` | a step's `id` | The step whose detail analyse mode opens on |

A step's `id` is the recording's own, and a step's detail in analyse mode shows
it, so that a link can be written by hand. On screen a step is named the same
way everywhere, and one function (`unitWord` in `format.ts`) decides the word
for each kind of recording:

- **A list of tests on one host** names a test "test N", its count among the
  tests in run order, as the score counts them, and counts tests: "3 / 60
  tests alerted", "first alert · test 39", "Test 39 of 60".
- **An attack path** names each step "step N" and counts steps, everywhere a
  step is named or counted: "5 / 11 steps alerted", "first alert · step 1",
  "The defense raised its first alert on step 1, 01:00.2 into the run.", "Step
  9 of 11" over the step's detail and beside the timeline, with no second line
  that says its place again, "step 10" under the lanes' time axis, and one tab
  of steps in the analyse table where a tab of tests would hold the same rows.
  The published test a step ran keeps its own title and technique: the
  technique's chip and the test's title beside it.

Any other step is named by its role and, for a rerun, by the step it reruns
("canary 1", "the control", "hardened rerun of test 12", "variant 2 of test
39"). Where room is short, the analyse table's first
column writes a test as its number alone, and the lanes' time axis a test of
a list as "#28";
an axis label of a rerun or a variant holds its time alone, with the name in
its tooltip.
Its place in the list of steps is shown only as progress ("42 of 91 steps"). In the shipped run, `?step=43` opens test 40.

An address that names a step the recording does not hold gets one line under
the title that says so, in both modes; the view then opens at the start of the
run, or analyse mode on the whole run.

Inside the app, at `#/runs/recorded/<id>`, the same parameters follow the
viewer. A place in a silence counts the silence as it plays, its hold at a
late arrival included, and is written in thousandths rounded up, so the
address opens the same moment with the same late arrivals on screen. An
address that names a step the recording does not hold keeps naming it, beside
the line that says so, until the viewer moves from where the view opened.

## Making the page

```bash
bluefire recordings page RECORDING_ID --out replay.html
```

The command writes a new file: the packaged page `bluefire/ui/replay.html`
with the recording put inside it (see [CLI.md](CLI.md)). `bluefire recordings
list` gives the ids. A page is made of a finished run: the command refuses a
recording that is still running (it has no end time yet) and writes nothing;
a running recording is watched in the app. Every finished recording the app
keeps plays on the page: the import refuses, with a plain reason, anything the
page could not show. The browser test
`frontend/tests/service/recording-parity.spec.ts` gives a small set of
recordings at the edges of the format to both, and checks that the page plays
each one the app keeps and refuses each one it refuses. The page is one file of
under 1 MB plus the recording.
It carries its own script, styles and font, and its content security policy
lets it load nothing and connect nowhere: the page makes no request by itself.
The one way out is the link to the CI run that made the recording, in the
details under the title, shown only for a GitHub Actions run at
`https://github.com` (of the recording's own repository, when the recording
names one), and followed only when someone clicks it. The text of a recording is always shown
as text, never read as markup.

Beside the recording the command writes where it comes from, as the app lists
it, and the page shows that note in the details the line under the title
opens; the line itself says in a few words what the run is. A recording
shipped with BlueFire says so and names the CI run that made it. An imported
recording says what BlueFire checked, that the file follows the format and its
parts agree, and what it cannot confirm: that the steps ran, where and when,
and the engine and CI run the file names. A page that holds no such note, a
template filled by other means, says that it does not say where its recording
comes from.

Every run of the lab leaves a page of its own: the lab workflow fills the same
template with the run's `recording.json` (`bluefire-lab replay`, see
[lab/README.md](../lab/README.md)), and that page says it was made by the lab
workflow in the CI run it names. The command reads that from GitHub's own
variables of the run it runs in. Run anywhere else, it writes a page that
reads the file as imported: it says the CI run the file names was not checked,
and does not link it.

## Pictures made in CI

The pictures of the live view are made in CI, on a clean runner: only pictures
and pages made on a hosted runner are committed. After its browser tests, the
job `screens in a browser` of the app workflow (`.github/workflows/app.yml`)
runs `frontend/tests/pictures/live-view.ts` against the real service and four
recordings shipped with the app. It makes the single replay page of each with
`bluefire recordings page`: `replay.html` of the run on one Linux machine,
`attack-path.html` of the attack path through range one's SSH door with no
guard, `stopped-and-turned.html` of the run that Wazuh's account lock
stopped at the SSH door and again at the shop's door, and `stand-in-run.html`
of the scripted stand-in's run in the closed box.

Of the run on one Linux machine it takes pictures of its page, paused at
moments it finds by the steps' outcomes: the first alert on a test, the unseen
test, a test seen with no alert, a hardened rerun that was stopped, analyse
mode with the whole run and with the unseen test's detail, and the first alert
again at 1920 by 1080.

Of the attack path it takes one picture of its page, at the end of the last
step, the goal reached, at 1920 by 1080 (`path-goal-wide.png`).

Of the scripted stand-in's run it takes one picture of its page at 1440 by
900, at the end of the action during which the goal was reached: the head
says in the stand-in's own name that it reached its goal, and the rail beside
the map names "A scripted stand-in" (`stand-in-run.png`).

Inside the app it takes the Overview, which leads with the attack path through
range one's SSH door with no guard (a shipped run whose attacker reached its
goal) and the turns of the loop (`app-overview.png`), the Runs screen
with the recorded runs (`app-runs.png`),
the Runs screen's part "Before against after" with the two comparisons
shipped with the app (`app-runs-pair.png`) and the page of the run evaluated
with two rule sets (`app-rule-pair.png`), with both stages drawn, the run on one Linux
machine opened from the Runs screen, with Analyse pressed once the first test
is playing (pressed in the first seconds, while the first canary plays,
Analyse opens on every step), so that the table stands on its tab of the
tests ("60 of 91"), and with its first row clicked, the unseen test, whose
detail stands beside the table with "Fix this" (`app-analyse.png`, 1440 by
900), then the Hardened tab and "Watch from
here" on a rerun that was stopped, paused late in it, the rerun told stopped
with its hardening change named and what the same test did without it
(`app-watch-stopped.png`, 1440 by 900), and that run's page on the first
alert, at 1920 by 1080 so that every rule title fits. Before that it
opens the recorded run's page at 1440 by 900 too, on the first alert, and on
the test with the longest command, whose command takes two lines under the
host.

For the [README](../README.md) it takes the app's whole window, 1440 wide,
into the folder `front/`: the run that Wazuh's account lock stopped and
turned, late in the step the lock stopped at the SSH door, told stopped with
the guard named and the turn under it (`guard-stop.png`); the Scoreboard page
from its top to the foot of its second guard's band (`scoreboard.png`); the
page of the pair of runs (`before-after.png`); the scripted stand-in's run
late in its last action, which the box's port dropped (`stand-in.png`); and a
loop of a run playing (`loop.webp`). A match raised after its step ended plays
later, so a moment inside a step is checked only for the matches raised by the
step's end. A page longer than the window is scrolled to where neither the
window's foot nor the foot of the app's top bar, which the page scrolls under,
cuts through one of its parts, with the most room between each edge and the
parts inside it. A guard's band of the Scoreboard is one part, and its window
is as tall as the page down to the foot of the second band, so the picture
ends between two guards: after Wazuh's account lock, before fail2ban. The
other windows are 1064 tall, enough for the pair's page to show its answer at
the top and end after "What made the difference". One function,
`frontend/tests/pictures/window.ts`, draws the same outline into each picture
and each frame of the loop: rounded corners, clear outside them, a hairline
along the edge, and an even shadow with no offset in a clear margin of 24
pixels on every side. On GitHub's white page the shadow gives the window
depth; on its dark page it all but vanishes and the margin reads as even
padding.

The loop (`frontend/tests/pictures/loop.ts`) is one take of the run through
the SSH door with no guard playing in the app, as stock Wazuh judged it live,
from its first step to the goal at four times its pace, a speed of the view's
own, 12.5 frames a second. Nothing is put together from stills: the script holds
the page's clock and the browser's animations, moves both on by 80
milliseconds a frame and takes a picture of every frame, so which moment each
frame shows does not depend on how fast the machine is. The loop opens on the
outcome, held 2 seconds, which is also what a still or a link preview shows.
The outcome then fades out to the app with the run's page not drawn, the
page's own background, and the first step fades in from it, as the app fades
a run's page in when it opens; the take plays from there to the frame before
the outcome, so the loop closes with no cut. It is an animated WebP that plays
for ever, which GitHub shows in a README without a click: a GIF has 256
colours, in which the view's dark gradients band, and one bit of transparency,
too little for the outline's soft corners and shadow. The WebP encoder takes a
pixel that changed by a few levels since the frame it was given before for
unchanged, and shows it as it was; in a fade every step is that small, so the
page's dim parts would never fade out but stay as a ghost. The script keeps
such a pixel's value from the frame before, so each frame the encoder compares
with is the frame it shows. [sharp](https://github.com/lovell/sharp) writes
the loop, and the script prints its frames, its length and its size.

Each picture is taken when the page is at rest: no animation runs, nothing on
the page moves from one frame to the next, and two pictures taken one after the
other are the same. Inside the app three more things are settled first. The top
bar must say "Connected" before the pictures and after them: it says
"Connection unchecked" for a moment when its last check of the service is more
than 30 seconds old. A screen is pictured from its top, or as far down as the
README's pictures are scrolled, since one opened from a scrolled screen can
keep a few pixels of the old scroll. And the app's
entrance animation, once ended, is let go, so the page is drawn as its own
style draws it rather than as the animation's last frame, which can come out a
shade apart. CI runs
[45697835609](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45697835609)
and
[45699524060](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45699524060),
on two commits that differ only in the pictures copied in, gave the same bytes
in every file but the artifact's own note of its commit; the loop was then put
together from stills. Two takes of the loop as it is made now, in CI runs
[47706831244](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47706831244)
and
[47710934735](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47710934735),
on the same app, did not give the same bytes (4,670,512 and 4,669,832),
while the four pictures of `front/` did. Why the two takes differ is not yet
known.

The script fails if a page prints an error, if a replay page asks for anything
beyond its own file or the app for anything beyond the service, if a picture
or the page at 1440 by 900 would show a rule title cut short or a wrapped one
reaching the next rule engine, if a rule's title or its line of counts in a
step's detail in analyse mode is cut short at 1440 by 900, in the page or in
the app (each rule title of the run on one Linux machine, on the first step
that lists it), if the host's label reaches below the map, if
the race line of a watched moment is cut short, if the lanes' time axis has
no label past its middle, or if a cell of the analyse table it pictures is cut
short or a title there takes more than two lines (three where the live view
is narrower than 1440 pixels, as beside the app's rail), or if a page that a
picture of the README scrolls has no place where the window's edges cut
through none of its parts. It also fails, with the sentence to change, if the
shipped recordings and comparisons no longer bear out what is said of them.
Of the run through the SSH door with no guard, that is the loop at the top of
the [README](../README.md) and
[the run through the SSH door with no guard](#the-run-through-the-ssh-door-with-no-guard)
(no guard was on; Wazuh's stock rules alerted on the first step, the password
guessing against the web server, about a minute in; a later step logged in to
the build server; and the signing secret reached the stand-in internet), and
what [RESULTS.md](RESULTS.md)'s "What each defense saw" says of that door (the
five named defenses, stock Wazuh judged live and the other four after the run,
with 7 rule sets between them, their completed outcomes: stock Wazuh alerted on 5 of the 11 steps and saw
step 9, the login to the build server that copies files back, with no alert;
the ordered credential rule alerted on step 9, the other three on none, and
none raised a false alert). Of the run stopped and turned, it is the README's
picture under "Watch a run" (stock Wazuh alerted on the password guessing,
Wazuh's account lock stopped the next step at the SSH door, and the attacker
turned to the shop's door). Of the run on one Linux machine and its two comparisons, it is the
three sections of [that run](#the-run-on-one-linux-machine): "Change a
defense, see before and after" (the new auditd settings took "Clear Bash
history (echo)" from unseen to seen; the one new rule then took 4 steps from
seen to alerted with the ad hoc lab rules, and the score, which excludes those
rules, still marks them seen), "Find what nobody saw" (the run has one unseen
test, "Clear Bash history (echo)", and pressing Analyse in the app lists it
first, with "Fix this" in its detail), and "See what hardening stopped" (the
Hardened tab lists the hardened reruns, and "Watch from here" on one that was
stopped shows it told stopped, its hardening change named and what the same
test did without it). Of the scripted stand-in's run, it is what the README's
"Run an attack tool inside a closed box" says: its attacker is a scripted
stand-in and named so, its score counts actions, no guard was on and it
reached the goal. What RESULTS.md says of the guards, of the shop's door
and of the cost of a lower bar comes from the shipped scoreboard, which the
script does not check against those sentences; RESULTS.md names the run behind
each of them.

The run keeps them for 90 days as the artifact `live-view-pictures`: the
pictures, the README's pictures and loop in `front/`, the four pages they show,
and `SOURCE.txt`, which names the four recordings, the CI runs that recorded
them, each shipped pair and the CI run that made it, the scoreboard and the run
that wrote it, and the commit the pictures were made from, and gives the
SHA-256 of each file of `front/`.

The pictures in `docs/assets/front/`, which the [README](../README.md) and
this document show (the README's five are the artifact's `front/`), the
pictures of [the run through the SSH door with no guard](#the-run-through-the-ssh-door-with-no-guard) and of
[the run on one Linux machine](#the-run-on-one-linux-machine) and the
Overview that [the tour](WORKSPACE.md) shows in
`docs/assets/screenshots/`, and the pages
[`docs/live-view/attack-path.html`](live-view/attack-path.html),
[`docs/live-view/stopped-and-turned.html`](live-view/stopped-and-turned.html),
[`docs/live-view/stand-in-run.html`](live-view/stand-in-run.html) and
[`docs/live-view/replay.html`](live-view/replay.html) are files of that
artifact, copied in unchanged; `docs/assets/front/SOURCE.txt` names the run
and the artifact each picture in its folder comes from, with the picture's
SHA-256, `docs/assets/screenshots/live-view-source.txt` names the run that
made the others, the artifact file each one is and its SHA-256, and the artifact's own
`SOURCE.txt` names the recordings they show. To renew them, take the artifact
`live-view-pictures` of a run of the app workflow, copy the files over the
committed ones byte for byte, check those of `front/` against the SHA-256 in
the artifact's `SOURCE.txt`, and update those notes. A page holds its recording, so when a recording
changes, its page's entries in `.secrets.baseline` change with those of the
recording.

The browser test `frontend/tests/service/replay-page.spec.ts`, run by the app
workflow, makes this page for the shipped recording and checks what a person
does and sees on it: where the recording comes from, for a shipped, an imported
and an unsaid origin, watching, playing and pausing, moving on the timeline by
pointer and keyboard, the address, the unseen test and its fix hint, analyse
mode, the score at the end, and that the page makes no request.

<a id="the-run-on-the-front-page"></a>
## The run through the SSH door with no guard

The loop at the top of the [README](../README.md) is the app playing the run
through range one's SSH door with no guard, shipped with BlueFire. These are
its numbers and the CI run that made it; [RESULTS.md](RESULTS.md) has every
result with its run.

![The live view at the end of the attack path's last step: every hop drawn on the map of seven hosts, the goal marked reached, and five defenses beside it with their alerted, seen and unseen counts and, for the four judged after the run, their false alerts; stock Wazuh's false alerts still read "–" at that moment](assets/screenshots/live-view-path-goal.png)

[The lab](../lab/README.md#range-one-its-hosts) built range one, seven
containers on networks with no route out, from one spec file on a
GitHub-hosted runner, and ran a path of eleven steps through its SSH door with
no guard switched on, each step a published Atomic Red Team test. Three Wazuh
agents and a packet capture on the web server recorded the run; five defenses
judged it: stock Wazuh live, the other four after the run with 7 rule sets. The
first step guessed passwords against the web server's SSH until one got in,
and Wazuh raised its first alert on it 01:00.2 into the run: rule 40112,
"Multiple authentication failures followed by a success." The same rule
alerted again on each of the next four steps, which logged in from the
attacker's machine the same way: stock Wazuh alerted on 5 of the 11 steps. The
path went on from the web server, found a private SSH key, logged in to the
build server with it, copied files back with the build's signing secret among
them, and uploaded them to the stand-in internet: the goal, "build's signing
secret reaches inet", was reached 10:20.5 into the run, 9 min 20 s after
Wazuh's first alert. The tuned ordered rule, judged after the run, also
alerted, at 10:08.9, after joining evidence from s06, s07 and s08. Public
Sigma, ET Open's complete rule set and the combined AI-tool packs, judged after
the run, raised no counting alert. None of the five defenses stopped the path,
and none raised a false alert on the ordinary work beside it. This is run 1
of the case's three in
[CI run 46941819615](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615);
the other two gave the same verdicts and also reached the goal.

Watch this run in the app: start it with [`docker compose up app`](INSTALLATION.md#look-at-the-current-source-with-docker), open the address it prints, then **Runs**, and the run whose live view is headed "The SSH door first, with no guard". Or open `docs/live-view/attack-path.html` from a clone in any browser, with nothing installed: double-click it, or drag it onto a browser window.

## The run stopped and turned

Range one's case with Wazuh's account lock on web ran the same path, the SSH
door first. The account lock is a guard: when Wazuh's stock rule 40112 fires on
web, Wazuh's own disable-account program locks that account's password and the
lab's end-account-sessions program ends its processes. It locked `webadmin`
when the first step, the password guessing, logged in with it, so the second
step's login was refused: the attacker was stopped at step 2 at the SSH door.
The attacker turned to the shop's door: sqlmap read the shop's staff table,
the next step logged in as `release-manager` and took effect, and the lock
stopped the step after it, step 3 at the shop's door, the same way. The goal
was not reached. None of the 12 ordinary SSH logins from the staff machine was
refused in that run, run 1 of the case's three, and the case agreed with
itself on its stops and its goal in all three
([CI run 46941819615](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615)).
The lock acts in the range as the run goes on; stock Wazuh, which judged the
run live, alerted on the password guessing and on the first login as
`release-manager`. The README's picture under "Watch a run" is this run in the
app, late in step 2 at the SSH door, which the lock stopped.
Open `docs/live-view/stopped-and-turned.html` from a clone in any browser, or
in the app, **Scoreboard**, then the band of Wazuh's account lock.

## The run on one Linux machine

The app ships a second recording, of published tests run one after another on
one Linux machine, and two comparisons of a change to its defense. The
README's picture under "Change a defense and run it again" is the app's page
of the first of the two; the three sections below are what an earlier front
page said of them. These are the run's numbers and the CI runs that made them.

![The live view at the first alert on a test: the host, its two sensors, the rule engines, the events and the score](assets/screenshots/live-view-first-alert.png)

Test 39 of 60 empties the shell history, and a published Sigma rule raises the first alert on a test of a real run. [The lab](../lab/README.md) ran 60 published Atomic Red Team tests on a GitHub-hosted runner, watched by Sysmon and auditd, with 188 published Sigma rules reading what they recorded. By the end all 60 had taken effect, 3 had raised an alert, and of 1 nothing was recorded besides its launcher's start, the lab's own launch of its command, which does not count ([CI run 45227119895](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45227119895)). [The defender loop](../lab/README.md#the-defender-loop-so-far) follows that unseen test, before against after: a change to the defense got it seen, then a rule written in this repository alerted on it.

Watch this run in the app: start it with [`docker compose up app`](INSTALLATION.md#look-at-the-current-source-with-docker), open the address it prints, then **Runs**. Or open `docs/live-view/replay.html` from a clone in any browser, with nothing installed: double-click it, or drag it onto a browser window.

### Change a defense, see before and after

On the Runs screen, **Before against after** holds two changes to a Linux machine's defense: new auditd settings took "Clear Bash history (echo)" from unseen to seen ([CI run 45365902367](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45365902367)), then a rule written by hand from its event alerted on 4 steps that were seen ([CI run 45395673682](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45395673682)). The score counts published rules only, so it still marks those 4 steps seen.

![The two changes on the Runs screen, in the order they were made: new auditd settings, after which Clear Bash history (echo) went from unseen to seen, then a new rule, after which 4 steps went from seen to alerted with the lab's rules](assets/front/app-runs-pair.png)

### Find what nobody saw

On the Runs screen, open the run on one Linux machine and press **Analyse**: the table lists first the one unseen test, "Clear Bash history (echo)". Click it: the panel beside the table says what happened and where to start.

![The app's Analyse screen of the run on one Linux machine: the table of the 60 tests with the unseen test, Clear Bash history (echo), first and chosen, and beside the table its detail, which says it took effect and nothing of the test was recorded besides its launcher's start, with Fix this and the advice to start with a sensor](assets/front/app-analyse.png)

### See what hardening stopped

Some of those tests ran a second time on a hardened machine. In **Analyse**, the **Hardened** tab lists these reruns, each marked stopped or not; **Watch from here** on one shows it with the hardening change named, next to what the same test did without it.

![The app's live view of the run on one Linux machine, opened from the Hardened tab with Watch from here and paused late in a rerun: the host's badge and the step both say stopped, the hardening change is named under the step, and under that the same test without the change took effect and was seen with no alert](assets/front/app-watch-stopped.png)
