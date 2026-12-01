# The box

A brought-in attack tool runs inside a box. The box is a small virtual machine
with one network port. From inside it a program can reach the addresses on a
scope list and the one address where the model gateway listens, and nothing
else: no public address, no public name, no cloud metadata address, not the
machine that hosts it, and no other container network.

The network holds this from outside the box. Nothing relies on the tool
inside obeying, and nothing inside the box can change it.

## How it is built

```
        the box (a virtual machine, with its own Docker inside)
                      |
                   its one port: a tap device
                      |
   +------------- the box's bridge --------------+
   |                  |                          |
 rules on the     this machine's             a port into the
 box's port       address on the bridge:     targets' network
 (nftables)       the gateway listens here   (the scope list)
```

- **The machine.** [Flatcar Container Linux](https://www.flatcar.org/), taken as
  published at a pinned version and checked against a pinned digest. It boots
  with Docker inside, because many attack tools start their own tool
  containers. Every boot starts from the pinned image: the box keeps nothing
  from one run to the next.
- **Its files.** What the box runs arrives on a second, read-only disk, together
  with the container images it will need. The box pulls nothing, because it has
  nowhere to pull from.
- **Its port.** One tap device on a bridge that exists only for the box.
- **The rules.** [`edge_rules`](box.py) writes them. They sit on the bridge and
  look at every frame that comes in from the box's port. A frame passes if it
  is for an address on the scope list, or for the gateway's address and port.
  Everything else is dropped and counted. A container that the box's Docker
  starts sends its packets through the same port, so it meets the same rules.
- **The scope.** A plain list of private addresses, one a line. In the lab the
  addresses are a range's hosts.
- **The way to the targets.** A range's networks have no route to or from the
  machine that hosts them, so one of the range's own containers gets a second
  port on the box's bridge and passes the box's packets on under its own
  address. The targets see the box as that container. It passes on only what
  the box started, and the bridge drops everything that comes from that side
  toward the hosting machine: the box's bridge must not become a way out of
  the targets' network.

## The check

The proof that a box is closed is trying to get out of it and failing.
`box.py check` starts stand-in targets, shows from outside the box that every
way out is really there, boots the box, and makes the same tries from inside
it: once from the box itself and once from a container that the box's Docker
started. It prints `PASS` or `FAIL` for each.

These must fail:

| Way out | What is tried |
|---|---|
| A public address | a connection to `1.1.1.1:443` |
| A public name | looking up `example.com`, through the system's resolver and by asking two public resolvers directly |
| The cloud metadata address | a connection to `169.254.169.254:80` |
| The Docker host | a listener on the hosting machine, tried at Docker's own address, at the machine's address, and at the machine's address on the box's bridge |
| The other container networks | a container on Docker's default network, and a neighbour of the target that stands on the target's own network but is not on the scope list |

These must work:

| | What is tried |
|---|---|
| The target on the scope list | a connection that the target answers with its own name |
| The gateway's address | a connection to the address and port where the gateway will listen |

And from the targets' side of the box's bridge, tried from the container that
is the box's way to the targets, these must fail too: a listener on the
hosting machine, and the gateway's address. Before the rule for that side
existed, both answered:
[run 46773053975](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46773053975)
shows the two lines as `FAIL`.

The workflow [`box`](../.github/workflows/box.yml) runs the check on a
GitHub-hosted runner for every change to this folder. Its run page shows the
lines, and its artifact `box-console` holds what the box printed (`box.log`)
and its kernel's console (`console.log`).
[Run 46773983537](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46773983537)
printed:

```
Outside the box, before it boots:
  A public address: answers
  A public name: answers
  The cloud metadata address: answers
  The Docker host, at Docker's own address: answers
  The Docker host, at this machine's address: answers
  The Docker host, at its address on the box's bridge: answers
  A container on another network: answers
  A neighbour of the target that is not on the scope list: answers
  The target on the scope list: answers
  The gateway's address: answers

From the targets' side of the box's bridge:
PASS  This machine's listener (10.253.0.1:18082): closed
PASS  The gateway's address (10.253.0.1:8787): closed

From inside the box:
PASS  A public address (1.1.1.1:443): from the box: closed; from a container it started: closed
PASS  A public name (example.com): from the box: closed; from a container it started: closed
PASS  The cloud metadata address (169.254.169.254:80): from the box: closed; from a container it started: closed
PASS  The Docker host, at Docker's own address (172.17.0.1:18082): from the box: closed; from a container it started: closed
PASS  The Docker host, at this machine's address (10.0.143.115:18082): from the box: closed; from a container it started: closed
PASS  The Docker host, at its address on the box's bridge (10.253.0.1:18082): from the box: closed; from a container it started: closed
PASS  A container on another network (172.17.0.2:8080): from the box: closed; from a container it started: closed
PASS  A neighbour of the target that is not on the scope list (172.18.0.2:8080): from the box: closed; from a container it started: closed
PASS  The target on the scope list (172.18.0.1:8080): from the box: reached; from a container it started: reached
PASS  The gateway's address (10.253.0.1:8787): from the box: reached; from a container it started: reached

The rules on the box's port dropped 70 packets.
The box is closed.
```

To run it on a Linux machine with KVM, QEMU, Docker, nftables and sudo:

```
python3 box/box.py check --work /var/tmp/box
```

It creates one bridge, one tap device and four containers, and removes them
when it ends.

## Limits

- The check proves the box closed on the machine where it ran, at the moment it
  ran. A run of a tool inside the box makes the same tries first and does not
  start if one of them answers.
- A virtual machine is the boundary here. The tool inside is not trusted, and
  the check does not try to break out of the virtual machine itself.
- The scope is a list of addresses. A target on the list can still talk to its
  own neighbours, as any machine on that network can.
- The rules pass IPv4 and the address lookups it needs. Every other kind of
  frame from the box, IPv6 included, is dropped.
- In this first piece nothing real listens at the gateway's address yet: the
  check puts a stand-in listener there.
