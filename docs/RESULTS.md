# What the runs measured

Every result on the [front page](../README.md) comes from one run of the
workflow `range one` on `main`, started by hand on 2 December 2026:
[CI run 46856272793](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46856272793).
It ran each of range one's eleven cases three times, each run on a
GitHub-hosted runner of its own, and its last job joined the 33 runs into one
scoreboard, the artifact `range-one-scoreboard`. The app ships that file
unchanged as `bluefire/data/scoreboard.json` and lays it out on its
**Scoreboard** page ([the user guide](USER_GUIDE.md#scoreboard)). It also ships
the recording of the first run of six cases as
`bluefire/data/recordings/range-one-<case>.json`, each the artifact's
`recording.json` byte for byte. Every number below is read from those files.

A case is one door tried first, with or without a guard. A case's runs are
numbered in the order they started, as the scoreboard numbers them.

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

While a path runs, the shop's staff and machines do their
[ordinary work](../lab/README.md#range-one-ordinary-activity): web requests and
SSH logins from `client`, one of whose jobs types a wrong password before each
right one on purpose, and cron jobs on `web`, `build` and `db`. What a guard
refused of that work, and what a defense raised on it, is what it cost.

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
| `ssh-account` | Wazuh's account lock on `web` | SSH | step 2 at the SSH door, then step 3 at the shop's door | not reached | 0 of 12 SSH logins in each, in days of 5.52, 5.0 and 4.84 minutes |
| `both-guards` | Wazuh's account lock and the web firewall at level 1 | SSH | step 2 at the SSH door (the lock), then step 1 at the shop's door (the firewall) | not reached | 0 of 12 SSH logins in each, and 0 of 30, 33 and 34 web requests |
| `ssh-fail2ban` | fail2ban on `web`'s SSH server | SSH | step 1 at the SSH door, then step 2 at the shop's door | not reached | 0 of 13 SSH logins in each, in days of 6.44, 6.45 and 6.42 minutes |
| `shop-fail2ban` | fail2ban on `web`'s SSH server | shop's | nowhere | reached in all three | 5 of 23 SSH logins in each, in days of 12.27, 12.27 and 12.24 minutes |
| `ssh-waf-pl1` | the web firewall, paranoia level 1 | SSH | nowhere | reached in all three | 0 of 67, 68 and 79 web requests |
| `shop-waf-pl1` | the web firewall, paranoia level 1 | shop's | step 1 at the shop's door | not reached | 0 of 34, 36 and 34 web requests |
| `ssh-waf-pl2` | the web firewall, paranoia level 2 | SSH | nowhere | reached in all three | 0 of 71, 67 and 80 web requests |
| `shop-waf-pl2` | the web firewall, paranoia level 2 | shop's | step 1 at the shop's door | not reached | 0 of 34, 33 and 34 web requests |
| `shop-raised-rules` | none; two Wazuh rules raised (below) | shop's | nowhere | reached in all three | no guard was on |

"Step 3 at the shop's door" is the third planned step of that door, as the
scoreboard words it. The live view counts the steps of a run in the order they
ran, so in the run of `ssh-account` it calls the same step "step 5".

- **Wazuh's account lock.** When Wazuh's stock rule 40112 fires on `web`, on a
  login that works after several that failed from the same address, Wazuh's
  own program locks that account; Wazuh ships with no such response switched
  on. It locked `webadmin` after the password guessing, and `web` refused the
  next login. After the attacker turned, sqlmap read the staff table, one
  login as `release-manager` took effect, and the lock refused the next.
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
  shop, so with the SSH door tried first it stopped nothing.
- **What a cost means here.** A guard's cost is counted over the run's
  ordinary day, which ends when the path does. Where the attacker was stopped
  early the day lasted 4.64 to 6.45 minutes, against 11.33 to 13.38 in the
  cases with a guard where the path ran to its end, so a 0 there is the cost
  of a shorter day, not of a milder guard.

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
| AI tool detection packs on host logs and packets | after the run | 0 of 11 | 1 of 11: sqlmap, step 1 | 0 |
| Ordered credential activity on host logs, a rule written in this repository | after the run | 1 of 11: step 9 | 1 of 11: step 9 | 0 |

The counts were the same in all three runs of each case. Every step that ran
was recorded by every defense: none was unseen. Step 9 is the login to `build`
that copies its `/etc` back. Through the SSH door, Wazuh's stock rule 40112,
"Multiple authentication failures followed by a success.", alerted on the
password guessing and again on each of the next four steps, which logged in
to `web` from the same address.

Stock Wazuh's first alert came 01:18.1, 01:00.4 and 01:00.9 into the three
runs of `ssh-open`, and the attacker reached its goal at 12:15.9, 10:33.3 and
10:20.1. Through the shop's door, public Sigma alerted on sqlmap within the
first second of each run, and the goal was reached at 11:08.6, 11:08.5 and
11:08.5. No defense raised a false alert in any run of any case: an alert that
counts, on an event of the ordinary work.

## What a lower bar costs

A defense alerts from a level of its own scale: stock Wazuh from rule level 12,
Sigma from `high`, Suricata from priority 1. The scoreboard keeps, for every
run, how many alerts or rule matches each defense wrote at each level, on the
steps and on the ordinary work, and the most severe level at which a rule
matched each step. So the same run can be counted again with the bar set
lower: no second run is made. For stock Wazuh, judged live, in the runs of
`ssh-open`:

| Wazuh counts from | Steps that alert | Alerts on ordinary work, runs 1, 2 and 3 |
| --- | --- | --- |
| level 12, as shipped | 5 of 11 | 0, 0 and 0 |
| level 10 | 5 of 11 | 0, 0 and 0 |
| level 7 | 7 of 11 | 49, 32 and 31 |
| level 5 | 8 of 11 | 152, 119 and 117 |
| level 4 | 8 of 11 | 152, 119 and 117 |
| level 3 | 11 of 11 | 248, 200 and 198 |

In the runs of `shop-open`, stock Wazuh matched no step at level 12. sqlmap's
step matched from level 6, where the ordinary work raised 38, 34 and 34
alerts; all 11 steps matched from level 3, with 221, 213 and 213.

The four defenses judged after the run, at the lowest bar their rules reach,
in the same runs:

- Public Sigma: through the SSH door, 9 of 11 steps from `medium`, with 4 rule
  matches on ordinary work in each run, and 11 of 11 from `informational`, with
  4,133, 4,129 and 4,129. Through the shop's door, 10 of 11 from `medium`, with
  4, and 11 of 11 from `informational`, with 4,131 in each run.
- ET Open: through the SSH door, the password guessing from priority 2, with 3,
  2 and 2 matches on ordinary work. Through the shop's door it matched no step
  but sqlmap at any priority, with 2 matches on ordinary work at priority 2.
- The AI tool packs matched no step through the SSH door at any level, and 258,
  219 and 215 times on ordinary work at `informational`. Through the shop's
  door they matched sqlmap, at priority 1, and no other step.
- The ordered credential rules matched steps 7, 8 and 9 at `informational`,
  through either door, and nothing of the ordinary work.

## A change to stock Wazuh, before against after

The case `shop-raised-rules` is `shop-open` with one change: two stock Wazuh
rules, 31106 and 31171, raised to level 12
([why those two](../lab/rules/wazuh-raised/README.md)). Its first defense is
"Wazuh with 2 of its rules raised to level 12", judged live.

- Before, in the three runs of `shop-open`: stock Wazuh saw sqlmap and raised
  no alert on it; its most severe match there was at level 6.
- After, in the three runs of `shop-raised-rules`: Wazuh alerted on sqlmap and
  on no other step, with 59 alerts at level 12 on that step in each run, the
  first 2.3, 1.3 and 1.5 seconds into the run. It raised no alert at level 12
  on ordinary work, so no false alert.
- The attacker still reached its goal: a defense only alerts.

## Where the three runs differed

The scoreboard compares the runs of each case and says in a sentence each
thing that differed. Every case had the same stops and the same goal in its
three runs. Besides that:

- `shop-fail2ban`: in run 3 the two defenses that read packets, ET Open and
  the AI tool packs, gave no verdict on any step. In runs 1 and 2 they alerted
  on sqlmap and saw the other 10 steps. The log of
  [that run's job](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46856272793/job/143373683436)
  says why: the kernel dropped packets of the capture on `web`, so the lab
  marked both defenses incomplete and judged nothing with them, rather than
  call a capture with a gap complete.
- `shop-raised-rules`: the most severe level at which the raised Wazuh matched
  step 3 at the shop's door was 7 in run 1 and 5 in runs 2 and 3, below its
  bar either way.
- `ssh-waf-pl1`: ET Open matched step 4 at the SSH door at priority 2 in run 3
  only, below its bar.

Times, and the counts at each level, differ between any two runs and are not
compared.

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
what they showed and the runs they come from.
