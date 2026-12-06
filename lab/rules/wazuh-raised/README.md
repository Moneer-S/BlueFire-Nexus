# Two stock Wazuh rules, raised to level 12

`raised_rules.xml` is this project's change to a defense. It is not part of
Wazuh, and no range loads it unless a run asks for it.

## Why these two rules

Range one counts a Wazuh alert from level 12
([the score](../../README.md#range-one-the-score-and-the-recording)). On the
route through the shop, the first step is the published tool sqlmap. In the
case `shop-open` of
[run 46715439541](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46715439541),
stock Wazuh 4.14.10 wrote 59 alerts on that step, all below the bar:

| Rule | Description | Stock level | Alerts on the step | Alerts on anything else |
| --- | --- | ---: | ---: | ---: |
| 31106 | A web attack returned code 200 (success). | 6 | 31 | 0 |
| 31171 | SQL injection attempt. | 6 | 28 | 0 |

No other rule alerted on the step. The file raises exactly these two rules to
level 12 and leaves every other rule and setting as Wazuh ships it. Each of the
two wrote alerts of its own on the step, and neither depends on the other
(31106 follows rules 31103 to 31105, 31171 follows rule 31100). Lowering the
bar to level 6 for every rule would also count the 2 rules that alerted on
ordinary work at level 6 or higher in that run (550 and 553, 37 alerts).

## What the file holds

The two rules as Wazuh 4.14.10 writes them in
`ruleset/rules/0245-web_rules.xml`, each with `level="12"` in place of
`level="6"` and with `overwrite="yes"`. That is how
[Wazuh's documentation](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
changes a stock rule: copy the rule into the manager's local rules, change its
level and add `overwrite="yes"`, and the copy replaces the stock rule. Wazuh
keeps the stock `if_sid` of an overwritten rule whatever the copy says, so
each rule still fires on what it fired on before. The rest of each rule is the
stock text, byte for byte. Those two rule bodies are Wazuh's (Copyright (C)
2015, Wazuh Inc., Copyright (C) 2009 Trend Micro Inc., GPLv2), not this
project's.

The documentation puts the copy into `etc/rules/local_rules.xml`. The lab adds
a file of its own to the same folder instead, which the manager loads in the
same way, so that Wazuh's own `local_rules.xml` stays as it ships.

## How a run uses it

    bluefire-lab range run lab/range/range-one.yaml --route shop \
      --wazuh-raised-rules lab/rules/wazuh-raised/raised_rules.xml --out <folder>

The lab first checks that the file only overwrites rules, all to one level,
and adds none. It then copies the file into the manager's image as
`/var/ossec/etc/rules/bluefire_raised_rules.xml`, beside Wazuh's own
`local_rules.xml`. After the run it copies the manager's local rules out
again and records whether this file was there, byte for byte
(`defense.raised_rules.in_place` in `manifest.json`).

A run that loaded the file never calls its first defense stock. Its id is
`wazuh-raised` and its name is "Wazuh with 2 of its rules raised to level 12",
and wherever the records name the manager's rules they say "stock rules but
for 2 raised to level 12 (31106, 31171)".

The case `shop-raised-rules` of the `range one` workflow runs this, and the
job after it compares it with the case `shop-open` of the same workflow run.

## What one pair of runs gave

In [run 46782373664](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46782373664)
the two cases ran side by side, each on a runner of its own. Its artifact
`range-one-raised-rules-compare` holds the counts.

| | `shop-open`, stock rules | `shop-raised-rules`, this file |
| --- | --- | --- |
| The sqlmap step, t01 | seen, no alert at level 12 or higher | alerted |
| First alert at level 12 or higher | none | rule 31106, 1.441 s after the step started |
| Alerts of rules 31106 and 31171 on the step | 31 and 28, at level 6 | 31 and 28, at level 12 |
| Alerts of the two rules on anything else | 0 | 0 |
| Alerts at level 12 or higher on ordinary work | 0 | 0 |
| The path reached its goal | 668.534 s after t01 started | 669.377 s after t01 started |

The manager's rules alerted on none of the other 10 steps in either run, and
no rule counted on ordinary work in either: 0 alerts at level 12 or higher
there in both runs (8,894 ordinary events in the run with stock rules, 8,906
in the run with this file). The alert stops nothing, so the path reached its
goal in both runs. `delta.md` in the same artifact, the lab's comparison of
the two recordings, gives no verdict on the pair.

## Three runs of each

[Run 46941819615](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615)
made each of the two cases three times
([the results](../../../docs/RESULTS.md#a-change-to-stock-wazuh-before-against-after)).
In all three runs of `shop-raised-rules` the manager alerted on the sqlmap
step and on no other: 31 alerts of rule 31106 and 28 of rule 31171, all at
level 12, the first 0.512 s, 1.955 s and 0.738 s after the step started. In
every run each of the two rules wrote alerts of its own on the step. It wrote
no alert at level 12 on ordinary work. Below level 12 it wrote 226, 232 and
243 alerts on ordinary work, 34, 39 and 47 of them at level 7, which do not
count. In the three runs of `shop-open` the stock manager wrote 59 alerts on
that step at level 6 in each run, and alerted on no step. The path reached its
goal in all six runs. The lab's comparison, made on run 1 of each case, gives
no verdict either. Three runs of each case are still a small sample.
