<p align="center">
  <img src="docs/assets/brand/bluefire-mark.svg" alt="" width="46" height="54">
</p>

<h1 align="center">BlueFire Nexus</h1>

BlueFire Nexus runs published attack tests and tools against a small network of containers with no route out, and records what the network's defenses saw and what they stopped. Its app plays each recorded run step by step on a map of the network.

![The live view playing the run through range one's SSH door with no guard, on a map of seven hosts. It opens at the end of the run with the goal reached and five defenses beside the map, then plays the password guessing until stock Wazuh alerts, the login to the build server until it is told seen with no alert, and the upload to the stand-in internet](docs/assets/front/live-view-loop.gif)

## What happened in range one

Range one is a shop's web server, database and build server, with an attacker outside. The attacker's goal was to send the build server's signing secret to a stand-in internet, through one of two doors: a password guessed on the web server's SSH, or the shop's search page. Each case, a door tried first with or without a guard, ran three times on GitHub-hosted runners while the shop's staff did their ordinary work. The three runs of each case agreed on where the attacker was stopped and whether it reached its goal.

- **No guard:** the attacker reached its goal through either door.
- **Wazuh's account lock** locked the account webadmin after the password guessing, so the web server refused the attacker's next login. The attacker turned to the shop's door, and the lock stopped it there too. None of the 12 ordinary SSH logins in each run was refused.
- **The web firewall** stopped sqlmap, the attacker's first step at the shop's door, at paranoia levels 1 and 2, and refused none of the 33 to 36 ordinary web requests in each run. With the SSH door tried first, it stopped nothing.
- **fail2ban** stopped the password guessing at the SSH door, and then the attacker's first SSH login after it turned to the shop's door; it refused none of the 13 ordinary SSH logins in those runs of 6.4 minutes. With the shop's door tried first, it stopped nothing and banned the staff machine instead: it refused 5 of 23 ordinary SSH logins in each run of 12.3 minutes.

Stock Wazuh, judged as the events arrived, alerted on 5 of the 11 steps through the SSH door and on none through the shop's door. Public Sigma rules, ET Open and two AI-tool rule packs, judged after the run, alerted only on sqlmap. An ordered credential rule written in this repository, judged after the run, alerted on the copy from the build server through either door. No defense raised a false alert on ordinary work. Two stock Wazuh rules raised to level 12 made Wazuh alert on sqlmap too, still with no alert on ordinary work.

[Each result, and the run it comes from](docs/RESULTS.md)

## Open the runs

Download [`attack-path.html`](docs/live-view/attack-path.html) and open it in a browser: it holds the run in the loop above and plays offline. [`stopped-and-turned.html`](docs/live-view/stopped-and-turned.html) holds the run that Wazuh's account lock stopped.

For the scoreboard and every shipped run, clone the repository, run `docker compose up app` and open the address it prints ([what Docker needs](docs/INSTALLATION.md#look-at-the-current-source-with-docker)). The app replays the recorded runs and attacks nothing on your machine.

## What you can do with it

### Watch a guard stop the attacker

Open the run that Wazuh's account lock stopped. The map marks each step the lock stopped as the run reaches it, with what the lock cost ordinary work, and the timeline shows where the attacker turned to the shop's door.

![The live view at the end of the run with Wazuh's account lock on web: the attacker did not reach its goal, the web server is marked stopped by the account lock, which locked release-manager, and beside it none of the 12 ordinary SSH logins was refused; the timeline shows two steps at the SSH door, the second stopped, and three at the shop's door, the third stopped](docs/assets/front/stopped-end.png)

### Set the guards side by side

The Scoreboard page lays out range one's eleven cases, each run three times: which guard stopped the attacker at which step, whether the attacker reached its goal, and what the guard cost ordinary work, in the same size as the outcome. Where the three runs of a case differed, it says how.

![The Scoreboard page: the attacker reached its goal in 18 of 33 runs, and the guards in bands, each with a small map of each way in, the step a guard stopped, the outcome and what the guard cost ordinary work](docs/assets/front/scoreboard-top.png)

### See what a lower bar costs

Under the guards, each defense says how many steps alerted as shipped, how many more alert at each lower level, and how many alerts the ordinary day raised there. Stock Wazuh alerted on all 11 steps through the SSH door only from level 3, where the ordinary day of that run raised 248 alerts.

![The five defenses of the run through the SSH door with no guard, each with its price list: for stock Wazuh, 5 of 11 steps alerted as shipped from level 12 and 0 alerts on ordinary work, down to 11 of 11 from level 3 with 248 alerts on ordinary work](docs/assets/front/scoreboard-defenses.png)

### Judge one run by five defenses

**Judged by**, beside the map, switches the same run between stock Wazuh, judged live, and four rule sets judged after the run. **Analyse** sets their verdicts on every step side by side.

![The run through the SSH door at its goal: every hop on the map of seven hosts, the signing secret marked as reached 12:15.9 into the run, and five named defenses beside it with their alerted, seen, unseen and false-alert counts](docs/assets/screenshots/live-view-path-goal.png)

---

<p align="center"><a href="docs/README.md">Documentation</a> · <a href="docs/RESULTS.md">Results and their runs</a> · <a href="docs/WORKSPACE.md">The full tour</a> · <a href="docs/INSTALLATION.md">Install</a> · <a href="lab/README.md">How the runs are made</a> · <a href="docs/SCOPE.md">Scope</a> · <a href="LICENSE">License</a></p>
