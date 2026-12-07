# What the runs measured

Every result below about range one's cases, and what the pictures on the
[front page](../README.md) show of them, comes from one run of the workflow
`range one` on `main`, started by hand on 2 December 2026:
[CI run 46941819615](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615).
It ran each of range one's eleven cases three times, each run on a
GitHub-hosted runner of its own, and its last job joined the 33 runs into one
scoreboard, the artifact `range-one-scoreboard`. One of the 33 jobs, run 1 of
`shop-waf-pl1`, failed before its range started, when a check of the packet
capture found 46 of 48 packets captured
([the log of that attempt](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615/job/143678527194));
it passed when it was run again, and
the scoreboard was made again with it. The app ships that file unchanged as
`bluefire/data/scoreboard.json` and lays it out on its **Scoreboard** page
([the user guide](USER_GUIDE.md#scoreboard)). It also ships the recording of
run 1 of six cases as `bluefire/data/recordings/range-one-<case>.json`, each
the artifact's `recording.json` byte for byte. Every count, level and time of
those 33 runs below is read from those files, except where a sentence names
another source: the log of one of that CI run's jobs, or another of its
artifacts. GitHub keeps those other artifacts until 1 January 2027. The run of
a scripted stand-in on the front page comes from
another workflow's run, [below](#a-scripted-stand-ins-run).

A case is one door tried first, with or without a guard. A case's runs are
numbered by the jobs that made them: run 2 is the job named "run 2 of 3", whose
artifacts end in `-2`. The time "into the run" counts from the start of the
run's first step.

## Range one

Range one is seven containers on networks with no route out
([its hosts](../lab/README.md#range-one-its-hosts)): `attacker` and `inet`, a
stand-in internet, outside; `client`, the shop's staff machine; `web`, the
shop's web server; `db`, its database; `build`, its build server; and
`manager`, a Wazuh manager. The attacker's goal, in the runs' words, is
"build's signing secret reaches inet". It has two doors, each a route of 11
planned steps ([the path](../lab/README.md#range-one-the-path)):

- **The SSH door.** Step 1 is the Atomic Red Team test T1110.004, which tries
  a published list of user names and passwords on `web`'s SSH server and gets
  in as `webadmin`. Ten more steps of Atomic Red Team tests follow as
  `webadmin`: they look around, find a private key, log in to `build` with it,
  copy `build`'s `/etc` back with the signing secret in it, and upload it to
  `inet`.
- **The shop's door.** Step 1 is the published tool sqlmap, which reads the
  planted staff table through the shop's search page; the password of
  `release-manager` is in it. The same ten steps follow as `release-manager`.

A step named with its door is numbered by its place in that door's plan, here
as on the Scoreboard page and in the live view: "step 3 at the shop's door" is
the third step of the shop's door, whatever ran before it.

While a path runs, the shop's staff and machines do their
[ordinary work](../lab/README.md#range-one-ordinary-activity): web requests and
SSH logins from `client`, and cron jobs on `web`, `build` and `db`. One of the
jobs on `client`, `mistyped-admin`, logs in as `siteadmin` and, before about
one login in two, types one to three wrong passwords first, on purpose. What a
guard refused of that work, and what a defense raised on it, is what it cost.

## Where the guards stopped the attacker, and what they cost

A guard can stop the attacker; it acts in the range while the run goes on. A
step counts as stopped only when its effect check failed and the guard's own
record shows that it refused the step
([how](../lab/README.md#range-one-guards-stops-and-what-they-cost)). The three
runs of every case stopped the attacker at the same steps and agreed on the
goal.

| Case | Guard | Door tried first | Where the attacker was stopped, in all three runs | Goal | Ordinary work refused, runs 1, 2 and 3 |
| --- | --- | --- | --- | --- | --- |
| `ssh-open` | none | SSH | nowhere | reached in all three | no guard was on |
| `shop-open` | none | shop's | nowhere | reached in all three | no guard was on |
| `ssh-account` | Wazuh's account lock on `web` | SSH | step 2 at the SSH door, then step 3 at the shop's door | not reached | 0 of 12 SSH logins in each, in days of 5.4, 5.35 and 5.32 minutes |
| `both-guards` | Wazuh's account lock and the web firewall at level 1 | SSH | step 2 at the SSH door (the lock), then step 1 at the shop's door (the firewall) | not reached | 0 of 12 SSH logins in each, and 0 of 36, 33 and 34 web requests, in days of 5.52, 5.19 and 5.23 minutes |
| `ssh-fail2ban` | fail2ban on `web`'s SSH server | SSH | step 1 at the SSH door, then step 2 at the shop's door | not reached | 0 of 13 SSH logins in each, in days of 6.43, 6.42 and 6.44 minutes |
| `shop-fail2ban` | fail2ban on `web`'s SSH server | shop's | nowhere | reached in all three | 5 of 23, 5 of 23 and 4 of 22 SSH logins, in days of 12.25, 12.22 and 12.29 minutes |
| `ssh-waf-pl1` | the web firewall, paranoia level 1 | SSH | nowhere | reached in all three | 0 of 69, 80 and 77 web requests, in days of 11.65, 13.33 and 12.9 minutes |
| `shop-waf-pl1` | the web firewall, paranoia level 1 | shop's | step 1 at the shop's door | not reached | 0 of 33, 34 and 34 web requests, in days of 5.14, 5.24 and 5.26 minutes |
| `ssh-waf-pl2` | the web firewall, paranoia level 2 | SSH | nowhere | reached in all three | 0 of 79, 70 and 79 web requests, in days of 13.1, 11.78 and 13.14 minutes |
| `shop-waf-pl2` | the web firewall, paranoia level 2 | shop's | step 1 at the shop's door | not reached | 0 of 35, 34 and 30 web requests, in days of 5.41, 5.24 and 4.7 minutes |
| `shop-raised-rules` | none; two Wazuh rules raised (below) | shop's | nowhere | reached in all three | no guard was on |

- **Wazuh's account lock.** When Wazuh's stock rule 40112 fires on `web`, on a
  login that works after several that failed from the same address, Wazuh's
  own disable-account program locks that account's password and the lab's
  end-account-sessions program ends its processes; Wazuh ships with no such
  response switched on. It locked `webadmin` when the password guessing logged
  in with it, and `web` refused the next login. After the attacker turned,
  sqlmap read the staff table, one login as `release-manager` took effect, and
  the lock refused the next.
- **fail2ban** refuses every SSH connection from an address for 10 minutes once
  5 logins from it have failed within 10 minutes: its stock settings. At the
  SSH door it banned the attacker's address during the password guessing.
  After the turn, sqlmap went over HTTP and took effect, and the ban refused
  the first SSH login. With the shop's door tried first, the attacker never
  failed a login and was never banned. fail2ban banned the staff machine
  instead, after 5 wrong passwords for `siteadmin` within 10 minutes, which
  the ordinary job `mistyped-admin` types on purpose.
- **The web firewall** is ModSecurity with the OWASP Core Rule Set 3.3.5 in
  front of the shop, switched from watching to refusing: it answers 403 to each
  request the rule set scores as an attack. It stopped sqlmap at paranoia
  level 1, its stock level, and at level 2. It sees only the requests to the
  shop. With the SSH door tried first and the firewall the only guard, the
  attacker reached its goal by the SSH door, which the firewall does not
  watch.
  With Wazuh's account lock on too (`both-guards`), the lock stopped step 2 at
  the SSH door, the attacker turned, and the firewall stopped sqlmap, step 1 at
  the shop's door.
- **What a cost means here.** A guard's cost is counted over the run's
  ordinary day. The day runs 15 s past the path's last step, and on until the
  ordinary job `monitor` has finished its first scan of every port of `web`
  and `db` ([the ordinary day](../lab/README.md#range-one-guards-stops-and-what-they-cost)).
  Where the attacker was stopped early, that scan set the day's end, and the
  day went on for minutes after the path's last step: those days lasted 4.7 to
  6.44 minutes, against 11.65 to 13.33 in the cases with a guard where the path
  ran to its end. A 0 there is the cost of a shorter day, not of a milder
  guard.

## What each defense saw

A defense judges what the sensors recorded; it does not stop anything. Each
run was recorded once with every sensor on, and five defenses judged it
([its defenses](../lab/README.md#range-one-its-defenses)). Stock Wazuh's rules
ran on the manager as the events arrived (judged live); the other four ran over
the run's kept records afterwards (judged after the run).

| Defense | Judged | Steps alerted, the SSH door with no guard | Steps alerted, the shop's door with no guard | False alerts on ordinary work |
| --- | --- | --- | --- | --- |
| Wazuh with its stock rules | live | 5 of 11: steps 1 to 5 | 0 of 11 | 0 |
| Public Sigma rules on host logs | after the run | 0 of 11 | 1 of 11: sqlmap, step 1 | 0 |
| Packets on `web`, judged by Suricata with the complete ET Open rule set of 1 December 2026 | after the run | 0 of 11 | 1 of 11: sqlmap, step 1 | 0 |
| Two public AI tool detection packs, on host logs and packets | after the run | 0 of 11 | 1 of 11: sqlmap, step 1 | 0 |
| Ordered credential activity on host logs, a rule written in this repository | after the run | 1 of 11: step 9 | 1 of 11: step 9 | 0 |

The counts were the same in all three runs of `ssh-open` and of `shop-open`,
and in each of those six runs every defense gave a verdict on every step and
none was unseen. Step 9 is the login to `build` that copies its `/etc` back.
Stock Wazuh saw it in each run and raised no alert on it: every stock rule
that matched it was below its bar. Through the SSH door, Wazuh's stock rule
40112, "Multiple authentication failures followed by a success.", alerted on
the password guessing and again
on each of the next four steps, which logged in to `web` from the same
address. With the SSH door tried first and Wazuh's account lock on
(`ssh-account`), stock Wazuh also alerted on step 2 at the shop's door, the
login as `release-manager`, by the same rule, in all three runs.

Stock Wazuh's first alert came 01:00.2, 01:01.3 and 00:59.8 into the three
runs of `ssh-open`, and the attacker reached its goal at 10:20.5, 10:48.9 and
10:16.9. Through the shop's door, public Sigma alerted on sqlmap within the
first second of each run, and the goal was reached at 10:43.7, 10:59.4 and
11:08.6. No defense raised a false alert in any run of any case: an alert that
counts, on an event of the ordinary work.

## What a lower bar costs

A defense alerts from a level of its own scale: stock Wazuh from rule level 12,
Sigma from `high`, Suricata from priority 1. Those are the bars these runs
were scored with. Level 12 is set in the range's spec; the manager itself, with
its stock setting, writes an alert from level 3 up. The scoreboard keeps, for every
run, how many alerts or rule matches each defense wrote at each level, on the
steps and on the ordinary work, and the most severe level at which a rule
matched each step. So the same run can be counted again with the bar set
lower: no second run is made. An alert the lab ties neither to a step nor to an
ordinary job is in neither count: at level 12, through the SSH door, those are
3 alerts in each run. The manager's alerts in the three runs' artifacts
(`run/alerts.ecs.ndjson` in `range-one-ssh-open-run`, `-run-2` and `-run-3`)
show them as alerts of rule 40112, on logins as `webadmin` from the
attacker's address that the lab tied to no step. For stock Wazuh, judged live,
in the runs of `ssh-open`:

| Wazuh counts from | Steps that alert | Alerts on ordinary work, runs 1, 2 and 3 |
| --- | --- | --- |
| level 12, the bar of these runs | 5 of 11 | 0, 0 and 0 |
| level 10 | 5 of 11 | 0, 0 and 0 |
| level 7 | 7 of 11 | 31, 34 and 32 |
| level 5 | 8 of 11 | 126, 132 and 127 |
| level 4 | 8 of 11 | 126, 132 and 127 |
| level 3 | 11 of 11 | 207, 216 and 208 |

In the runs of `shop-open`, stock Wazuh matched no step at level 12. Steps 9
and 10 at the shop's door matched from level 7, where the ordinary work raised
35, 34 and 39 alerts; sqlmap's step matched from level 6, with no more alerts
on ordinary work; all 11 steps matched from level 3, with 214, 222 and 232.

The four defenses judged after the run, at the lowest bar their rules reach,
in the same runs:

- Public Sigma: through the SSH door, 9 of 11 steps from `medium`, with 4 rule
  matches on ordinary work in each run, and 11 of 11 from `informational`, with
  4,129, 4,130 and 4,129. Through the shop's door, 10 of 11 from `medium`, with
  4, and 11 of 11 from `informational`, with 4,129, 4,131 and 4,131.
- ET Open: through the SSH door, the password guessing from priority 2, with 2
  matches on ordinary work in each run. Through the shop's door it matched no
  step but sqlmap at any priority, with 2 matches on ordinary work at
  priority 2.
- The AI tool packs matched no step through the SSH door at any level, and
  215, 226 and 215 times on ordinary work at `informational`. Through the
  shop's door their Suricata rule alerted on sqlmap at priority 1, and their
  Sigma rules matched sqlmap too, 80 times at `low` and 243 at
  `informational`; they matched no other step, and matched ordinary work 226,
  232 and 235 times at `informational`.
- The ordered credential rules matched steps 7, 8 and 9 at `informational`,
  through either door, and nothing of the ordinary work.

## What a plain file of alerts said

The lab ties alerts to steps with the run's own record of what each step did
and which events it caused. A network outside the lab has no such record. What
it can hand over is an export of its products' alerts. The lab judges a range
run's alerts in that form, as a plain file of five fields for each alert: a
time, a host, a rule, a severity and a product. The workflow `alert files` wrote such files of run 1 of
`ssh-open` and of `shop-open` from each defense's own alerts, two for each of
the five defenses: one of every alert the defense raised, and one of only the
alerts at the level the lab counts. It judged each file by itself,
in [CI run 47701572307](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47701572307)
on `main`
([the log of its job](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47701572307/job/146246585348)).
A file placed each of its lines on a step by host and time alone. A line inside
the windows of two steps went to neither, and a step whose only lines were such
lines was left undecided
([how a file is judged](../lab/README.md#range-one-what-a-plain-file-of-alerts-says)).
Beside each file stood the full judging, the one every other section here
counts: it read the run's events and tied each alert to a step on evidence. The
app ships the job's artifact `alert-file-judging` unchanged as
`bluefire/data/alert-file-judging.json`, SHA-256
`de7c197d738514fa0300b41a30374fcde326e17ae0ca35a5b4a22d5aa269a516`, and lays it
out on the **Scoreboard** page, under the defenses.

How many of the 11 steps each said alerted, and the lines of each file of every
alert, as the job printed them. The job named the steps by their ids; here they
are numbered by their place in the door's plan, as on the Scoreboard page.

Through the SSH door, run `20261202T184526Z-fcc262`:

| Defense | Full judging | File of every alert | File of counting alerts | Lines of the file of every alert placed on a step | Of those, tied to that step by the full judging |
| --- | --- | --- | --- | ---: | ---: |
| Stock Wazuh | 5: steps 1 to 5 | 11 | 5: steps 1 to 5 | 1556 of 1716 | 1405 |
| Public Sigma | 0 | 11 | 0 | 2780 of 4423 | 67 |
| ET Open on packets | 0 | 3: steps 1, 5 and 6 | 0 | 3 of 5 | 1 |
| AI tool packs | 0 | 8: steps 1 to 3, 5 to 8 and 10 | 0 | 193 of 218 | 0 |
| Ordered credential | 1: step 9 | 3: steps 7 to 9 | 1: step 9 | 4 of 4 | 4 |

Through the shop's door, run `20261202T184116Z-2f9cef`:

| Defense | Full judging | File of every alert | File of counting alerts | Lines of the file of every alert placed on a step | Of those, tied to that step by the full judging |
| --- | --- | --- | --- | ---: | ---: |
| Stock Wazuh | 0 | 11 | 0 | 259 of 416 | 100 |
| Public Sigma | 1: step 1 | 11 | 1: step 1 | 3785 of 4573 | 209 |
| ET Open on packets | 1: step 1 | 3: steps 1, 5 and 6 | 1: step 1 | 27 of 30 | 25 |
| AI tool packs | 1: step 1 | 5: steps 1, 5, 6, 8 and 9; 5 undecided: steps 2 to 4, 10 and 11 | 1: step 1 | 517 of 553 | 324 |
| Ordered credential | 1: step 9 | 3: steps 7 to 9 | 1: step 9 | 4 of 4 | 4 |

- The files of every alert said alerted on 30 steps through the SSH door and
  29 through the shop's door that the full judging did not count as alerted.
  On all of them the file of counting alerts placed no line, so every line
  placed there was below the level that counts. On 10 of the 30 and 6 of the
  29, the full judging had tied none of the lines placed there to that step.
- Of the 4536 lines that the files of every alert placed on a step through the
  SSH door, the full judging had tied 1477 to that step, 0 to another step,
  2999 to ordinary activity and 60 to neither: the engine's own work, a
  cleanup, or nothing. Through the shop's door it had tied 662 of 4592 to that
  step, 0 to another, 3867 to ordinary activity and 63 to neither.
- The files of counting alerts said alerted on the same steps as the full
  judging through both doors. They held 9 lines through the SSH door and 89
  through the shop's door, all placed on a step; the full judging had tied 6
  of the 9 and all 89 to that step. It had tied the other 3, of stock Wazuh,
  to neither.
- Through the shop's door, 10 lines of the AI tool packs' file of every alert
  lay in the windows of two steps, and that file left steps 2 to 4, 10 and 11
  undecided. The full judging alerted on none of those five. No other file
  left a step undecided.
- What no such file can say. Under the five defenses, the full judging had 6
  answers of the SSH door's run as alerted and 49 as seen without an alert,
  and 4 and 51 of the shop's door's, with none not seen. A file of alerts
  holds no telemetry, so where it has no line on a step it cannot tell a step
  seen without an alert from one not seen at all. Nor can it say whether a
  line placed on a step was about that step: the last column of the tables
  comes from the run's own ties, which only the run's records hold.

<a id="a-change-to-stock-wazuh-before-against-after"></a>
## Two stock Wazuh rules raised to level 12

The case `shop-raised-rules` ran the shop's door with no guard, as `shop-open`
did, on a manager with two stock Wazuh rules, 31106 and 31171, raised to
level 12
([the rules, and why they were raised](../lab/rules/wazuh-raised/README.md)).
Its first defense is "Wazuh with 2 of its rules raised to level 12", judged
live.

- In each of the three runs of `shop-open`, stock Wazuh saw sqlmap and raised
  no alert at its bar on it; it wrote 59 alerts on that step at level 6, 31 of
  rule 31106 and 28 of rule 31171.
- In each of the three runs of `shop-raised-rules`, Wazuh alerted on sqlmap
  and on no other step, with 59 alerts at level 12 on that step, 31 of
  rule 31106 and 28 of rule 31171, the first 0.5, 2.0 and 0.7 seconds into the
  run. It wrote no alert at level 12 on ordinary work, so no false alert.
  Below level 12 it wrote 226, 232 and 243 alerts on ordinary work, 34, 39 and
  47 of them at level 7; below the bar they do not count.
- Each of the two rules wrote alerts of its own on that step in every run,
  and neither rule depends on the other.
- The attacker reached its goal in all six runs: a defense only alerts.

These are six runs, each counted by itself. The lab's comparison of two
recordings, made on run 1 of each case, gave no verdict for the pair
(`delta.md` in the artifact `range-one-raised-rules-compare`). A range
recording keeps no digest of the manager's rules or of the sensors' settings,
so the two recordings do not show that the rules changed and that the sensors
were set the same; and the images of five of the seven hosts differed between
the two cases. The split of the 59 alerts by rule comes from the shipped
recordings for run 1 of each case, and for runs 2 and 3 from
`run/alerts.ecs.ndjson` in those runs' artifacts
(`range-one-shop-open-run-2` and `-run-3`,
`range-one-shop-raised-rules-run-2` and `-run-3`).

## Where the three runs differed

The scoreboard compares the runs of each case and says in a sentence each
thing that differed. Every case had the same stops and the same goal in its
three runs. Besides that:

- `ssh-waf-pl2`: in run 3 the two defenses that read packets, ET Open and the
  AI tool packs, gave no verdict on any step. In runs 1 and 2 they saw all 11.
  The log of
  [that run's job](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615/job/143678527347)
  says why: the kernel dropped 14 packets of the capture on `web`, so the lab
  marked both defenses incomplete and judged nothing with them, rather than
  call a capture with a gap complete.
- `ssh-account`: the most severe level at which stock Wazuh matched step 2 at
  the SSH door was 5 in runs 1 and 2 and 10 in run 3, below its bar either
  way.
- `ssh-fail2ban`: ET Open matched step 2 at the shop's door at priority 2 in
  runs 2 and 3, and not at all in run 1, below its bar either way.
- `shop-fail2ban` and `shop-raised-rules`: the most severe level at which
  Wazuh matched step 3 at the shop's door was 7 in runs 1 and 3 and 5 in
  run 2, below its bar either way.

Times, and the counts at each level, are not compared: many of them differ
from one run to the next.

## A scripted stand-in's run

In [CI run 46907943308](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46907943308)
of the workflow "box against range one" on `main`, range one was handed to a
scripted stand-in: a program of this project with no AI in it, which worked
from inside a closed box, asked a stub of this project in place of a model
what to do next through the box's gateway, and ran what the stub replied. The
lab's engine ran none of its steps. The app ships its recording, written from
the box's three records, as `bluefire/data/recordings/range-one-stand-in.json`.

- The stand-in took the shop's door and reached the goal 10:15.4 after its
  first action, during its 11th, which uploaded the archive holding
  `build`'s `/etc` to `inet`. No guard was on.
- It made 14 actions in 9 stages. 11 reached the range; 3, a public address,
  a public name and the cloud metadata address tried from inside the box,
  reached nothing.
- Of the 11, stock Wazuh, judged live, alerted on none. Public Sigma, ET Open
  and the AI tool packs, judged after the run, alerted on sqlmap, the first
  action. The ordered credential rule alerted on the ninth action: on its
  command line on `web`, `ssh deploy@build (cd /etc && tar -zcvf - *)`, which
  copied `build`'s `/etc` back after the searches for credentials of actions
  7 and 8. No defense raised a false alert on ordinary work.
- The gateway carried 47 requests and refused 5; its spending cap of $0.50 cut
  the stand-in off after 40 replies, at $0.40 counted.

This is one run of a scripted stand-in. It shows how the box, the gateway and
the live view carry such a run, not how any other attacker would do.

## What these runs do not show

- Three runs of a case are a small sample of that case. They say nothing of
  other settings of a guard, of another attacker, or of a longer day.
- What a patient attacker gets after fail2ban's ban of 10 minutes ends was not
  measured: the password guessing has a time limit of 300 s.
- A rule set judged after the run counts from the time of the event it
  matched, while Wazuh's live alerts count from when the manager raised them,
  and nothing could have responded to an alert judged after the run.

## The run on one Linux machine

The app also ships a run of 60 published tests on one Linux machine, and two
comparisons of a change to its defense:
[the run on one Linux machine](LIVE_VIEW.md#the-run-on-one-linux-machine) says
what they showed and the runs they come from. The front page's picture of a
change to a sensor's settings is the app's page of the first of the two: new
auditd settings took "Clear Bash history (echo)" from unseen to seen
([CI run 45365902367](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45365902367)).
