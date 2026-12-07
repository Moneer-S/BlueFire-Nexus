# User guide

How to use each screen of the app: starting it, building and running experiments, [watching recorded runs](#recorded-runs), comparing runs and working on detections.

This guide covers normal local operation. Begin with Simulate. Use Execute only after reading [Runner deployment](RUNNER_DEPLOYMENT.md), [Runner profiles](RUNNER_PROFILES.md), and [Responsible use](RESPONSIBLE_USE.md). For exact command syntax and JSON request-file contracts, see the [command-line reference](CLI.md).

## Start the application

From an installed development checkout:

```bash
bluefire --runs-dir .bluefire-runs ui --host 127.0.0.1 --port 8765
```

Open the exact one-use URL printed after the listener is ready. Its fragment capability is stripped before request dispatch and exchanged for a bounded HttpOnly local API session. Do not log or share that URL. A bare URL is accepted only when the browser already holds the session; otherwise relaunch with `bluefire ui`. The UI, CLI, and HTTP API use the same `BlueFireService`, scenario validation, planner, policy, runner adapter, and run store.

## Product areas

| Area | Use it for |
|---|---|
| Overview | The first recorded run on Runs to watch and the turns of the defender loop, then readiness, recent runs, evidence mix, and next actions |
| Getting Started | Choose an objective, review its environment, or follow a scenario through durable review |
| Scenarios | Browse the 14 seeded versioned graphs and open the authoritative active definition for editing/running |
| Builder | Edit typed nodes, parameters, bindings, outcomes, alternates, and route-depth layout; use focus mode and commands |
| Runs | Watch recorded runs in the live view, import a recording, and configure, preflight, start, and open durable run history or deep links |
| Scoreboard | See the cases of one network side by side: which guard stopped the attacker, where, what that cost ordinary work, and what each defense alerted on at each setting of its bar |
| Compare | Select a baseline and one or more candidate runs |
| Behaviors | Inspect contracts, readiness, observables, provenance, and limitations |
| Runner Profiles / Runners | Inspect scope and capability policy or runner readiness |
| Actions | Inspect logical actions and the Rust inventory boundary |
| Detection Lab | Create, clone, tune, exercise, reject, and compare immutable candidate revisions |
| Research Sources | Inspect pins, licenses, source-intake classifications, attribution, and cache policy |
| AI Planner | Select autonomy/provider and review planner decisions |
| Settings | Manage theme plus browser-side effect/autonomy preferences; inspect backend settings authority |
| Help | Concepts and common readiness failures |

Management resources and saved scenario versions are durable local backend records. The unsaved working graph remains a browser draft until it is validated and saved. A control is authoritative only when it appears in backend preflight and the finalized run bundle. The browser never writes an arbitrary local path or plaintext secret value.

## Getting started

Open **Getting Started** from the navigation or the Overview empty state. Choose a question about controlled data handoff, file access, domain access, or S3 access, then select **Review environment**. The selected question stays visible in that workspace and survives saved-work navigation and reload. **Change objective** returns to the chooser without deleting saved work.

Selecting file access reads its existing workspace status and saved controls. A recognized workspace or saved setup receipt does not establish effective access; that remains **Not tested** until an actual test provides evidence. Selecting another objective does not probe its environment or start preparation. Review the prerequisites and supported operations in the destination workspace before authorizing effects.

The scenario walkthrough remains available below the objective chooser. It reads service, scenario, run-history, and Detection Lab readiness rather than presenting a static success checklist. Follow its four links in order:

1. choose a scenario and read its purpose, limitations, and provenance;
2. open Builder and validate typed nodes, routes, artifact bindings, and cleanup;
3. configure a deterministic Simulate preflight with AI Off and resolve every finding;
4. open the durable result and review evidence, limitations, and cleanup.

The walkthrough does not claim that Execute is ready merely because Simulate works. Execute remains unavailable until a current runner identity, inventory, platform, sandbox probe, profile, scope, policy, and exact approval all bind successfully.

## Work in Builder

Builder edits the browser's unsaved working graph. Drag or select registered behaviors, connect typed artifact ports and outcome routes, inspect node parameters, and validate before saving a durable scenario version. Metadata-only behaviors remain labeled and cannot imply Execute support.

For a large graph:

- use **Auto layout** to arrange nodes by outcome-route depth;
- use **Fit graph** or **Fit selection** to restore context;
- collapse the behavior palette or inspector independently;
- enter graph focus mode and press `Esc` to leave it;
- open **Commands** or press `Ctrl+K` / `Cmd+K` for layout, panel, focus, validation, undo, and redo actions;
- review the confirmation before deleting selected nodes or edges; a confirmed change can be undone.

Graph export downloads a local JSON copy. It does not save, validate, authorize, or execute the graph.

The Runs page repeats a compact **Builder handoff** summary before preflight. Treat it as a bridge, not authority: it identifies whether the graph is still an unsaved browser draft, shows node/route counts, reports Execute action overrides and local review state, and names the next required move. Backend preflight remains the only authorization boundary for a specific run.

## Choose and validate a scenario

The packaged graphs are the files under [`scenarios/`](../scenarios/), and the Scenarios screen, **Experiments** in the menu, lists all 14. For a first run, choose `scenario.sandbox.research.chain.v1`.

Before running:

1. Confirm the purpose and limitations.
2. Inspect every behavior and alternate.
3. Check that typed input ports come from an earlier producer.
4. Verify explicit routes for `partial`, `blocked`, or `failed` outcomes where continuation is intended.
5. Verify every mutating path reaches cleanup.
6. Run validation, then preflight.

CLI equivalents:

```bash
bluefire scenario validate scenarios/sandbox_research_chain.yaml
bluefire scenario preview scenarios/sandbox_research_chain.yaml
```

Validation rejects unknown fields/IDs, invalid parameters, incompatible bindings or alternates, duplicate outcome routes, cycles, unreachable nodes, and an artifact producer that does not dominate its consumer.

## Configure a run

### Effect mode

- **Simulate**: no runner and no external effects. Evidence is synthetic or counterfactual.
- **Execute**: explicit profile, scope, runner, approval, and cleanup. Effects are real but limited to registered actions.

### AI autonomy

- **Off**: deterministic planner; no model call.
- **Assist**: the provider may propose the exact observed next edge, a compatible behavior, bounded primitive parameters, an exact-profile action, or one retry; every actionable proposal pauses at durable exact-digest review.
- **Auto**: a schema-valid, policy-valid choice may be applied automatically in Simulate. Every Execute mutation still pauses for proposal review and a fresh exact Execute approval.

Autonomy does not alter effect mode.

### Runner profile and scope

Execute requires one Execute profile and explicit scope references. Select only the references required by the graph. The shipped profile uses:

- `sandbox.workspace`
- `network.loopback`
- `export.local`

The profile is a maximum. The operator's run scope can be narrower, never broader.

The restricted canary scenario requires `sandbox-restricted-owned.v1`. That profile has no network scope and can dispatch only `sandbox.restricted.persistence-marker.v1` plus cleanup. The action writes `restricted/persistence-marker.json` inside the bound runner workspace; it does not create operating-system persistence.

### Approval

Review the exact plan, target scope, actions, tiers, capabilities, budgets, expected effects, and cleanup before approval. Changing an action, parameter, profile, or scope changes the bound request.

The local approval identity is an audit label for the current OS user, not organizational authorization or authentication.

### Real loopback primary path

The canonical sandbox research chain's network step has a real, bounded primary path. Before an authorized Execute run that uses `sandbox.network.loopback.v1`, start the built-in receiver in a separate unprivileged terminal:

```bash
bluefire receiver --host 127.0.0.1 --port 4317 \
  --max-requests 1 --max-connections 16 \
  --max-body-bytes 5242880 --idle-timeout 300
```

It loads only the active managed enrollment, issues an authenticated one-time challenge, and accepts only the exact loopback artifact route. The challenge, request, and acknowledgement bind the task, ephemeral session, nonce, listener, length, and SHA-256; the runner verifies each HMAC in constant time and treats the body as opaque bytes. `--max-requests` counts verified artifacts while `--max-connections` separately bounds accepted and refused connections and must be at least twice the accepted-artifact limit. Default operation transiently buffers at most the configured body limit and does not persist the body. `--storage-dir` is an explicit opt-in to an empty, dedicated, receiver-owned directory with content-addressed filenames. The default idle window is a bounded 300 seconds and remains explicitly configurable. This authenticates the same-user managed receiver session, but it is not remote transport or a general HTTP server. Without a ready receiver, the primary network action can fail and the scenario may follow only its declared alternate; do not report that alternate as a successful primary-path exercise. See [Runner deployment](RUNNER_DEPLOYMENT.md#provision-the-loopback-receiver) and the [CLI reference](CLI.md#loopback-artifact-receiver).

For `scenario.endpoint.deep-behavior-lab.v1`, use the separate-terminal command `bluefire receiver --host 127.0.0.1 --port 4317 --max-requests 1 --disposable-peer`. This one-shot mode is always memory-only, tolerates only a bounded eight total connections, limits each connection to five seconds, and has 240-second idle and absolute lifetime caps. It exits after the single accepted artifact. The v2/v3 peer protocol binds the receiver PID and declared lifecycle into authentication, while acceptance must independently confirm the distinct PID and its exit; a receipt field alone is not process observation.

## Preflight

Do not interpret the presence of a Run button as readiness. Preflight reports:

- selected mode/profile and runner readiness;
- graph and action compatibility;
- required capabilities and maximum tier;
- requested target scope;
- approval state;
- cleanup policy/action;
- AI autonomy/provider metadata;
- refusal findings.

Resolve a refusal by fixing the graph, environment, or least-privilege profile—not by broadly enabling actions or scope.

## Recorded runs

A recording is one file that holds a run an engine outside the app really
carried out: the steps, what the sensors recorded, which rules matched, and the
score ([Recordings](RECORDING.md)). **Runs** lists the recorded runs first:
those shipped with BlueFire, then the imported ones, whatever their dates, each
newest first. Each says what it is (a test list or an attack path), where and
when it was recorded, "Shipped with BlueFire" or "Imported, not verified by
BlueFire", its score in words, and "Still running" while its engine is still
sending it. An attack path whose recording says whether the attacker reached
its goal, or that a guard stopped a step, also says that outcome in the live
view's words: "The attacker did not reach its goal. Wazuh's account lock on
web stopped step 2 at the SSH door and step 3 at the shop's door." A step named
with its door is numbered by its place in that door's plan, as on the
Scoreboard page. The runs of experiments from Build follow under **Experiment
runs**.

BlueFire ships six recorded runs of range one, a small network of disposable
containers with two ways in. Through its SSH door the path guesses a password
on the web server's SSH; through its shop's door the published tool sqlmap
tests the shop's search page and reads a planted staff table, and the path logs
in with what it found. Either way it then looks around, finds a private
key, logs in to the build server with it, copies the build server's `/etc` back
with its signing secret (`buildbot/signing.env`) and uploads it to `inet`, a
stand-in internet. Its goal, in the recordings' words, is "build's signing
secret reaches inet". Wazuh watches three of the hosts and a packet capture on
the web server records the range traffic. The six are run 1 of the three runs
of their case in
[CI run 46941819615](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615):
each door with no guard; the SSH door with Wazuh's account lock, and with
fail2ban, each of which stopped the attacker there and again at the shop's
door after it turned; the shop's door with the web firewall, which stopped its
first step; and the shop's door with two stock Wazuh rules raised to level 12.
**Runs** lists each by its case's title, such as "The SSH door first, with no
guard", and the live view's head names the case too. The
[Scoreboard](#scoreboard) sets all eleven cases of that CI run side by side.

BlueFire also ships the run of a scripted stand-in through range one: a
program of this project with no AI in it, which worked from inside a closed
box through the shop's door and reached the goal, in
[CI run 46907943308](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46907943308)
of the workflow "box against range one". **Runs** lists it as "14 actions of a
scripted stand-in against a network of 7 hosts", with its score over the
actions that reached the range. It is of no case and is not on the
Scoreboard. The live view plays it with a rail of its stages beside the map
([A run that nobody scripted](LIVE_VIEW.md#a-run-that-nobody-scripted)), and
the single page [`docs/live-view/stand-in-run.html`](live-view/stand-in-run.html)
holds it.

Select a run to watch each step cross the map of the network, with what the
selected defense recorded and the race between its first alert and the attacker's goal
(see [The map of a network](LIVE_VIEW.md#the-map-of-a-network)). The run
through the SSH door with no guard plays without the app in the single page
[`docs/live-view/attack-path.html`](live-view/attack-path.html), and the loop
at the top of the [front page](../README.md) is one take of it playing in the
app; the run that Wazuh's account lock stopped and turned plays in
[`docs/live-view/stopped-and-turned.html`](live-view/stopped-and-turned.html).
An attack path counts steps where a test list counts tests: the SSH door's card
on **Runs** reads "Wazuh with its stock rules, judged live: 5 of 11 steps
alerted, 6 seen, 0 unseen" and gives the race in words: the first alert from
Wazuh with its stock rules came after 1 min, 9 min 20 s before the attacker
reached the goal. **Judged by** selects one of five views: stock
Wazuh, judged live, and public Sigma, ET Open's complete rule set, the
combined AI-tool packs or the tuned ordered rule, each judged after the run. Each
view changes the sensors, rules, events and verdicts shown. **Analyse** compares
their completed outcomes and scores side by side. During Watch, switching
after a sensor-specific event between steps can clamp the transient clock and
counts to the new defense's step edge; the visible note beside the selector
says so, and the completed Analyse result stays final. On a step seen
with no alert, **Fix this** points to the selected defense's declared sensors
and pinned rule sets. For stock Wazuh, that includes the rules on the range's
own manager.

Under **Before against after** come the changes to the defense that the lab
compared, as the turns of one loop, in the order they were made and joined by
arrows: those shipped with BlueFire first, then any you imported, marked as
imported wherever a turn is named. A comparison that declares no change is
listed under them with no number and is not a turn. Each turn is named by what it did: the step by its title when one step
moved ("Clear Bash history (echo) went from unseen to seen."), a count in
figures when several moved the same way ("4 steps went from seen to
alerted."), with their names under it. Then come its marks before and after, a
small picture of the path that changed, how the comparison was made in small
type, its price in plain words, and one line of the result. A comparison is of one of
two kinds. Two runs, side by side in one CI run, before and after a change of a
sensor's settings; or one run evaluated with two rule sets, after a change of
the lab's own rules, which read only the telemetry a run recorded. BlueFire
ships one of each, made in CI, and together they tell the loop: an audit watch
on the test account's shell history files makes the one unseen test seen;
then a rule written by hand from that event, "Shell History File
Truncated In Place", makes that test and one more alert with the lab's rules,
with a run of each with changed input arguments. Each turn opens its runs too,
and they are not listed again among the recorded runs.

Select a turn to read it at `#/runs/compared/<id>`. Its first screen answers
what the change did: where it stands in the loop, the sentence of what moved
with the tests named, and the basis of the verdict (one pair of runs, or one
run read with two rule sets). Beside the move, two stages draw the moved step
before and after in the live view's look: the host, its sensors, the rule
engines and what each recorded or matched, with what read the same on both
drawn dim; the after stage offers **Fix this** when the step still raised no
alert. When several steps moved, each has a row, and a row puts its step on
the stages (the address keeps it, `?step=<id>`). Under them come what it cost
(false alerts on ordinary activity before and after; "None in this run" for a
new rule of the lab's own that the run after kept, which it does only for a
rule that alerted on no ordinary activity in that run; or "Not counted" and
why),
what else moved (every step of the run before and after, the moved ones
marked), what comes next (the next turn, or the tests that still raised no
alert), and one line on why
the comparison is fair. That line opens **How we know**: the runs before and
after with the one change highlighted, their commits, CI runs and files'
SHA-256, what was the same, the control, and each step that differs in the
comparison's own words with its price. Below come what made the difference (the
event the sensor now records, or the rule with its text and the events its
alerts rest on), the published tests of the technique that ran, each once with
its mark, the canary's among them, and
links to play either run. A refused comparison says "No verdict." with every
reason and every difference, and judges no step; a limited one says at the top
why and what alone it credits, and lists the steps it does not credit apart
([Recordings](RECORDING.md#in-the-app)).

The **Overview** leads with a run to watch in which the attacker worked its way
through the network to its goal: of the attack paths shipped with BlueFire that
the Runs screen lists on their own and whose attacker reached its goal, the one
whose first defense alerted on the most steps (the newest, where several
alerted on as many). With no such run, it leads with the first run the Runs
screen lists on its own (what was shipped with BlueFire comes before what was
imported, whatever the dates). It shows
"A run recorded in CI" (or "An imported run" for an imported file), its title,
whether the attacker reached its goal and where a guard stopped it, its score
in a line (with how many tests alerted with the lab's own rules too, which the
score does not count), and **Play the run**, with the turns of the loop under
it. The Runs screen keeps its own order, newest first. While the recordings
load, their place is held. The workspace's own blocks follow. With nothing
recorded or compared, the workspace comes first.

Select a recorded run to play it in the live view at `#/runs/recorded/<id>`.
The address keeps the moment you are at (the step, the position in it, whether
playback is paused, watch or analyse mode, and the chosen step), so a reload of
the same tab opens the same place. A session belongs to its tab: the address
opened in another tab or browser asks for a connection code first. To show
someone else a moment, write the run as one page with
`bluefire recordings page <id> --out <file>` ([CLI](CLI.md)), share that page,
and add the same query to the page's address. An address that names a step the recording does
not hold gets one line that says so, and keeps naming that step until you move
from where the view opened. In a small window the view behaves as the single
replay page does: it grows with what it holds, the page scrolls, and at phone
width its bands stack. While a recording is still running, the page asks
the service for it again every few seconds and shows what has arrived.

**Fix this**, on a step that got through without an alert (in the caption while
watching, or in the step's detail while analysing), opens the step's own page
at `#/runs/recorded/<id>/fix/<step id>`, with **Back to the run** to the moment
you came from. It reads the step's recording and the comparisons the service
keeps, and nothing else. After the step and its outcome it says where to start,
in a sentence or two: a sensor's settings for a step of which nothing that
counts was recorded, a rule for one that was recorded with no alert, starting
from the published rule the step's caption names where one matched it below
alert level, with the level it matched at and how much ordinary activity it
matched too. Then what
was already tried: each comparison that moved the step, with its before and
after, its price in the words the comparison's own page gives it, and links to it and, from a before run, to the same step in
the after run. Then the evidence: every event the recording holds of the step,
by sensor; under **How we know**, the recording's own reason and the SHA-256 of
each sensor's settings; for a step with no event, the other runs of the same
technique; and the rules that matched it, every one of them, also on the page
of a step a rule alerted on (all nine on step 1 of the attack path), with how
the run judged the lab's own rules: from each rule's verdict where the
recording carries one, or else, in an older recording such as the run on one
Linux machine, from its own note on them, shown whole. Last come, for a rule, an empty draft
kept in this browser only; the model's place, which says that nothing was sent;
and what a rerun is (a pull request whose CI runs the list before and after,
or for a range builds the range and runs the path through it again).
The change itself is a file in the repository: the app runs nothing, holds no
token and asks no model.

A comparison of other runs is listed only when both of its runs ran the same
list as the step's run, by the list's title and kind, and it paired the step by
stable ids. In a recording with stable step ids, it names the step by its id.
In an older recording, such as the example shipped with the app, a step of role
`test` that is the only one of its published test in the run is tied to the
step a later run names `test:<first 8 characters of the GUID>`: the same test
as the list gives it, with no input arguments. A rerun with changed arguments, a
hardened rerun, or a test that ran with arguments is never tied that way. The
line says it is another run of the same list, not this one.

To import a recording, select **Import a recording** on **Runs** and choose its
JSON file, or run `bluefire recordings import <file>`. Either way the service
reads the file's own bytes, so it refuses the same file for the same reason. A
recording the service refuses is not stored, and each problem it found is listed. An imported
recording opens at once, with the service's note above the view: what BlueFire
checked, and what it cannot confirm. A CI run that an imported file names is
shown there as text, never as a link to the run that made the recording.

## Scoreboard

**Scoreboard**, in the menu and linked at the top of **Runs**, sets the cases
of one network side by side, from the one scoreboard file that ships with
BlueFire ([RECORDING.md](RECORDING.md), "A scoreboard"). The one that ships is
range one's eleven cases, each run three times in
[CI run 46941819615](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615);
the recordings of six of its 33 runs ship too, and open from the page. Were
none to ship, the page would say "No scoreboard has been recorded yet."
[What the runs measured](RESULTS.md) gives the numbers of that scoreboard,
each with the run it comes from and whether the defense judged live or after
the run.

The page first says how many runs it holds and in how many the attacker reached
its goal. Then come the guards, one band for each: the cases with no guard
first, then each guard alone, then guards together. A band has one small map
for each way in that was tried first. The attacker is on the left and its goal
on the right, each way in is a lane, and each planned step is a node: filled
where the step took effect, hatched with a bar before it where a guard stopped
it, small and dashed where the path never got that far. Beside the map stand
whether the attacker reached its goal, which guard stopped which step, and what
the guard cost ordinary work, in the same size as the outcome. A cost the run
did not measure reads "Not measured in this run", never as zero.

A case that ran more than once is drawn by its run 1, the run of the jobs named
"run 1 of" the repeats. Under the outcome the
page says whether the runs agreed, and each thing that differed in the file's
own sentence. Runs that were not stopped at the same step are each told by
themselves. A difference only in the level at which a rule matched is said
smaller. Nothing is averaged.

Under the guards, each run with no guard is priced by each defense, which says
whether it judged live or after the run. Its first line is the defense as
shipped, counted from the level at which the lab counts an alert, such as
Wazuh's level 12: a level the lab sets, not a setting of the defense. The line
says how many steps alerted, and what the ordinary day raised in the same run,
in what the defense counts, alerts or rule matches. Each row under it counts the
same run again from the next lower level at which the defense raised an alert
or a rule match, so a level with none has no row: the steps that begin to alert
there are bright, and the count of the ordinary day is what was raised from
that level up. No second run was made for such a row. Where the same case was
also run with one change to a defense, those runs stand in a block of their own
under that defense, beside the runs as shipped, each run by itself. Under them
the page says which of those runs the lab compared and what that comparison
found.

Under the defenses, the page sets each run with no guard against plain files of
each defense's alerts. A plain file is how the lab reads a defender's export of
alerts: one line for each alert, with five fields, its time, host, rule,
severity and product. For each defense, three rows: the run judged in full, from
everything it recorded, as the rest of the page counts it; from a file of every
alert the defense raised; and from a file of only the alerts the lab counts. A
file places a line on a step by its host and time alone, so each file's row
says how many of its lines it placed on a step, and how many of those the full
judging had tied to that same step. A step whose only lines lay in the windows
of two steps is undecided, drawn dotted. The judging is the file
`bluefire/data/alert-file-judging.json`, which the lab's workflow `alert files`
wrote; [the results](RESULTS.md#what-a-plain-file-of-alerts-said) say what it
found and link its CI run.

A stopped step on a map, a step that begins to alert in a price list and a
defense's first alert open the live view of that run at that moment, and every
run has a link that opens it at its stop, at its goal or at its end, where the
app keeps the run's recording. Each link opens the file the scoreboard names by
its SHA-256, so a run the app keeps more than one evaluation of opens at the one
the scoreboard describes. The top of the page says how many of the runs'
recordings the app keeps. Where it keeps some but not all, each run without one
says so in plain text.

Like the live view, the page keeps its dark look in the light theme.

## Run and review

During a run, keep these states separate:

1. planner decision;
2. model proposal and application state;
3. policy decision;
4. runner dispatch/result;
5. independent evidence arrival;
6. detection lifecycle transition;
7. cleanup result.

A blocked step may follow an explicit alternate real path or an explicitly counterfactual continuation. A failed implementation, policy refusal, and defensive prevention are different outcomes.

After completion, review:

- objective reached or prevented;
- path and first block/refusal;
- actions, targets, profile, and policy reasons;
- evidence graph and provenance counts;
- predicted versus observed fields;
- detection states and matches;
- cleanup and outstanding receipt count;
- provider/model/fallback metadata;
- limitations and bundle digest.

The Runs page stores history in the backend, not only in browser memory. Open `/runs/RUN_ID` for a durable review link; it can be bookmarked or reloaded as long as the same product database and run store are available. The page keeps modeled evidence separate from real runner output, shows human-readable summary rows, and leaves raw JSON collapsed for detailed inspection. A missing run returns a real not-found state rather than reconstructing a browser demo.

Validate the bundle before sharing or comparison:

```bash
bluefire --runs-dir .bluefire-runs bundle validate RUN_ID
```

## Replay and compare

Exact replay:

```bash
bluefire --runs-dir .bluefire-runs replay RUN_ID --exact
```

Variant replay:

```bash
bluefire --runs-dir .bluefire-runs replay RUN_ID \
  --from-step-id discover_records \
  --autonomy off \
  --defense-change "Enabled reviewed detection revision 2"
```

Comparison:

```bash
bluefire --runs-dir .bluefire-runs compare BASELINE_RUN_ID CANDIDATE_RUN_ID
```

The first run is the baseline. Treat `improved`, `regressed`, and `mixed` as summary signals, not scientific causality. See [Replay and compare](REPLAY_COMPARE.md).

## Detection workflow

1. Start with a behavior-linked hypothesis.
2. Parse and convert Sigma through the pinned SQLite backend, parse a bounded native SQLite query, or compile YARA with YARA-Python.
3. Exercise deterministic malicious fixtures.
4. Link only independently `observed` evidence for observed exercise.
5. Evaluate benign fixtures and record false-positive notes.
6. Clone an immutable candidate when a new editable revision should retain the same semantics, or tune it when selection/log-source semantics change.
7. Compare revisions from the same lineage and review source, rule, fields, lifecycle, malicious-fixture, observed-evidence, and benign-fixture deltas.
8. Compare with attributed public baselines.
9. Retain field drift, known misses, and tuning decisions.

The Detection Lab UI creates strict hypotheses, exposes clone/tune as new content-addressed revisions, and compares siblings without overwriting their parents. Its public-baseline selector uses only registered pinned Research Source records and preserves the digest of the validated registered metadata document, pin, version, license review, relationship, source-intake classification, and comparison use. That digest is not a hash of fetched external bytes; BlueFire does not fetch the reference. The CLI exposes the same lifecycle through `bluefire detections ...`; see the [detection command reference](CLI.md#detection-lab) and [Source intake](SOURCE_INTAKE.md).

Backend parser/compiler functionality is provided by `ExternalDetectionValidator`; rendered source or an enabled browser button is not evidence that validation ran. Trust the persisted candidate state, backend name/version, ordered lifecycle history, and immutable definition/lineage digests. See [Detection Lab](DETECTION_LAB.md).

The optional detection dependency set pins `pysigma-backend-sqlite==1.2.2`. The pin and its Research Source record do not mean a candidate was converted or executed. A parsed Sigma response retains the conversion backend, versions, source/query identity, mapping, and unsupported fields while explicitly recording `source_rule_executed: false`; malicious-fixture or immutable observed-evidence evaluation must execute the freshly reconverted query before that claim becomes true. Native SQLite candidates use the same bounded executor.

## Settings authority

The Settings page controls three browser concerns: theme, the preferred effect mode, and preferred AI autonomy. Theme is applied and restored in the browser; all three preferences can hydrate from and save to the secret-safe `ui.preferences` backend setting. Effect/autonomy values are only starting choices for a run.

Settings do not control safety tier, target scope, runner profile policy, capabilities, action allowlists, approvals, cleanup, budgets, runner endpoint, identity, inventory, or readiness. Those values come from validated backend resources and the selected profile, and the exact effective values must appear in preflight and the run bundle. Browser preferences are not substitutes for canonical configuration.

Use `bluefire settings list` to inspect durable records and `bluefire settings set ui.preferences document.json` for the exact versioned preference object. Other setting keys and authority fields are rejected. Never store credentials or local secret values there.

## Common problems

### Runner unavailable

Read status first; it is inert and never repairs readiness implicitly. If the runner is unbootstrapped, explicitly bootstrap the compatible packaged artifact and local enrollment. If it is stopped, explicitly start the authenticated host. A stale process record must be reconciled with `runner stop`, not with upgrade. Then confirm host platform, artifact/inventory compatibility, active enrollment, authenticated transport, selected profile, and action parity:

```bash
bluefire --config config/bluefire.example.yaml runner status --profile sandbox-execute.v1
bluefire --config config/bluefire.example.yaml runner bootstrap --profile sandbox-execute.v1
bluefire --config config/bluefire.example.yaml runner start --profile sandbox-execute.v1
bluefire --config config/bluefire.example.yaml runner status --profile sandbox-execute.v1
```

### Scope refused

The graph's adapted action needs a scope reference missing from the operator request, or the request exceeds the profile. Add only a profile-authorized reference that is part of the approved objective.

### Approval required

Check run, review the exact request, and approve that request. Do not reuse an old approval after changing parameters, action, profile, or scope.

### Provider unavailable

Use AI Off for deterministic operation. Check the configured provider ID, endpoint policy, environment-variable reference, timeout, and provider health. Never paste a token into scenario YAML or a browser field.

### Observed evidence missing

Runner output is `executed`, not `observed`. Check collector readiness and limits. BlueFire records unavailable collection as `unknown`; it should not be relabeled.

### Cleanup incomplete

Stop further runs in that sandbox. Preserve the runner's receipt state, inspect retained paths and mismatch reasons, and clean only after confirming ownership. A modified receipt-owned object is intentionally retained.

### Interrupted job

Do not treat an interrupted Execute job as resumable authority. Startup first reconciles the exact privately bound workspace and publishes a recovery audit record. Once recovery is settled, use Retry to create a new job; Execute retry always repeats preflight and requires a fresh one-time approval.

## Current boundaries

BlueFire is local-first. Keep these limits visible when interpreting a successful workflow:

- the browser API and artifact receiver bind loopback; the artifact receiver uses active managed enrollment and per-task HMAC, while neither surface is remote transport;
- the runner action pack is bounded and has no general shell or arbitrary program execution;
- only the narrow sandbox persistence-detection canary and authorized same-host disposable peer exercise are available under dedicated profiles; real host persistence plus broad credential, remote lateral-movement, and defense-evasion `research.*` Execute families remain unavailable;
- built-in independent observation is limited to declared sandbox files and disposable JSONL fixtures; optional audit/SIEM collectors remain unavailable until separately implemented and configured;
- plugins are declarative metadata only and do not load Python entry points or add connector capabilities;
- Detection Lab provides bounded local Sigma/SQLite execution but no SIEM deployment connector, production SPL validation, or automatic public-corpus synchronization;
- hashes establish bundle consistency, not a digital signature or producer identity.

See the [current scope](SCOPE.md#current-scope), [Threat model](THREAT_MODEL.md), and [Responsible use](RESPONSIBLE_USE.md) before broadening any lab.
