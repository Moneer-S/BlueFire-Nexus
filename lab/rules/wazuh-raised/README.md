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
level 12 and leaves every other rule and setting as Wazuh ships it. That is
the smallest change to the rules that can make the step count. Lowering the
bar to level 6 for every rule would also count the 2 rules that alerted on
ordinary work at level 6 or higher in that run (550 and 553, 37 alerts).

## What the file holds

The two rules as Wazuh 4.14.10 writes them in
`ruleset/rules/0245-web_rules.xml`, each with `level="12"` in place of
`level="6"` and with `overwrite="yes"`. That is how Wazuh's documentation
changes a stock rule: a rule in a local rules file with the same id and
`overwrite="yes"` replaces the stock one. The rest of each rule is the stock
text, byte for byte. Those two rule bodies are Wazuh's (Copyright (C) 2015,
Wazuh Inc., Copyright (C) 2009 Trend Micro Inc., GPLv2), not this project's.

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
