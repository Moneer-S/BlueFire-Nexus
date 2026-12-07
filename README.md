<p align="center">
  <img src="docs/assets/brand/bluefire-mark.svg" alt="" width="46" height="54">
</p>

<h1 align="center">BlueFire Nexus</h1>

Watch an attack move through a real network, step by step, next to what its defenses saw.

BlueFire runs published attack tests and tools against a real network, shows what each defense caught and what it stopped, and lets you change a defense and run it again.

![The app playing a recorded run through the SSH door with no guard, judged live by Wazuh with its stock rules: on a map of the network, the attacker guesses a password on the web server and Wazuh alerts, then the attacker logs in to the build server and sends the build server's signing secret to a stand-in internet, its goal](docs/assets/front/loop.webp)

## Watch a run

A recorded run plays back on a map of where it ran, a network or one host: each step in plain words, what the sensors recorded, which rule fired, and where a guard stopped the attacker. Move along the timeline, or switch to **Analyse** to see every step at once.

![The app's live view as Wazuh's account lock stops a step at the SSH door: the step in plain words, the alert Wazuh raised on the password guessing before it, and the attacker turning to the shop's door](docs/assets/front/guard-stop.png)

## Set defenses side by side

The Scoreboard lays the same attack against each guard: where the attacker was stopped, whether it reached its goal, and what the guard cost ordinary work. One run can also be judged by several rule sets, to see what each would have alerted on.

![The app's Scoreboard page from its top: with no guard, with Wazuh's account lock and with fail2ban, a small map of each run with the step where the attacker was stopped, whether it reached its goal, and what the guard cost ordinary work](docs/assets/front/scoreboard.png)

## Change a defense and run it again

Start from a step that nobody saw. Change a sensor's settings and run the same test again, or add a rule and judge the same run with it. The app sets before against after: what moved, and what the change cost on ordinary activity.

![The app's page of one change to a sensor's settings: a test that nobody saw before the change was seen after it, the two runs side by side, what else moved, what the change cost on ordinary activity and what made the difference](docs/assets/front/before-after.png)

## Run an attack tool inside a closed box

[The box](box/README.md) is a small virtual machine for an attack tool brought in from outside. From inside it, a program reaches the targets on the box's list and the gateway, and nothing else. The gateway is the box's one way to a model: it holds the key and the spending limit, outside the box. A run in the box plays in the same view, from what the gateway carried, what crossed the box's edge and what the network recorded. The run shown here is a scripted stand-in's, a program of this project with no AI in it.

![The app's live view of a scripted stand-in's run from inside the closed box, late in its last action: the goal reached, and that action, a try for an address outside the network, dropped at the box's port](docs/assets/front/stand-in.png)

## Try it

Download [`attack-path.html`](docs/live-view/attack-path.html) and open it in a browser: one recorded run that plays offline, with nothing to install.

For the app and every shipped run, clone the repository, run `docker compose up app` and open the address it prints ([what Docker needs](docs/INSTALLATION.md#look-at-the-current-source-with-docker)). The app replays recorded runs and attacks nothing on your machine.

Every result, with the run it comes from, is in [Results](docs/RESULTS.md).

---

<p align="center"><a href="docs/README.md">Documentation</a> · <a href="docs/RESULTS.md">Results and their runs</a> · <a href="docs/WORKSPACE.md">The full tour</a> · <a href="docs/INSTALLATION.md">Install</a> · <a href="lab/README.md">How the runs are made</a> · <a href="docs/SCOPE.md">Scope</a> · <a href="LICENSE">License</a></p>
