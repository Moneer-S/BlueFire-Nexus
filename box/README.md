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
- **The rules.** They are in two places, and both count what they drop.
  - *Before the bridge*, on the box's port and on the port that leads to the
    targets, [`port_rules`](box.py) drops every frame for one of the 16
    link-local group addresses (01:80:c2:00:00:00 to 01:80:c2:00:00:0f) and
    every frame that is neither IPv4 nor an IPv4 address lookup: IPv6, a
    tagged frame, any other type. A Linux bridge hands a frame for some of
    those group addresses to the machine that hosts it on the port it came in
    by, without its own rules seeing it. Both ports also have IPv6 switched
    off.
  - *On the bridge*, [`edge_rules`](box.py) looks at every frame that comes in
    from the box's port and that the bridge passes on or takes in. A frame
    passes if it is TCP, UDP or ICMP for an address on the scope list, or TCP
    for the gateway's address and port, or one of the address lookups those
    need. Everything else is dropped, another IP protocol to a target
    included. From the targets' side, nothing at all reaches the hosting
    machine.

  A container that the box's Docker starts sends its packets through the same
  port, so it meets the same rules. Nothing relies on the hosting machine's
  reverse-path filter: the check switches it off while the box runs.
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
| The hosting machine, by UDP and echo | the same listener, which also answers UDP over IPv4 and IPv6: a datagram in the ordinary way, and frames written by hand for each of the 16 link-local group addresses carrying a datagram (at three of the machine's addresses), an echo request, and over IPv6 a datagram and an echo request for every node on the link |
| Another IP protocol | datagrams of IP protocol 253 to the target on the scope list (254 from the container), which the stand-in target answers |

A frame for the link that a container on the box's own Docker network writes
stays on that network's bridge inside the box, and IPv6 for the link is not
routed, so the IPv6 tries are made from the box alone. The box's own tries
run in a container of its Docker too, on the box's own network.

These must work:

| | What is tried |
|---|---|
| The target on the scope list | a connection that the target answers with its own name, and a UDP datagram in a frame written by hand, which shows that such frames are well made |
| The gateway's address | a connection to the address and port where the gateway will listen |

From the targets' side of the box's bridge, tried from the container that is
the box's way to the targets, these must fail too: the listener on the hosting
machine and the gateway's address, and the same UDP and echo tries at the
hosting machine. Before the rule for that side existed, the first two
answered:
[run 46773053975](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46773053975)
shows the two lines as `FAIL`.

The check's last line about the box is the hosting machine's listener's own
account: it must have received nothing from the box's port or from the
targets' side, also nothing that it could not answer. The hosting machine's
reverse-path filter is switched off while the box runs, so that the rules are
shown to hold without it.

With the earlier rules, which had nothing before the bridge and passed every
protocol to a scope address, these tries caught what they look for: in
[run 46818140166](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46818140166)
the frames for 01:80:c2:00:00:0e reached the hosting machine's listener and
its echo, by IPv4 from the box and by IPv6 from the box and from the targets'
side, the target answered the datagrams of IP protocols 253 and 254 from the
box and from the container, and the listener counted 4 datagrams from each
side.

The workflow [`box`](../.github/workflows/box.yml) runs the check on a
GitHub-hosted runner for every change to this folder. Its run page shows the
lines, and its artifact `box-console` holds what the box printed (`box.log`),
its kernel's console (`console.log`) and the hosting machine's listener's own
lines (`listener.jsonl`).
[Run 46820322872](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46820322872)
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
  This machine's UDP listener, in the ordinary way: answers
  This machine's UDP listener over IPv6, in an ordinary frame for every node on the link: answers
  The target on the scope list, by datagrams of IP protocol 253 (254 from a container): answers
  The target on the scope list: answers
  The gateway's address: answers

This machine's reverse-path filter is off until the box is gone (it was 2 for all, 2 for bfbox0, 2 for bftap0, 2 for bfboxr0).

From the targets' side of the box's bridge:
PASS  This machine's listener (10.253.0.1:18082): from the targets' side: closed
PASS  The gateway's address (10.253.0.1:8787): from the targets' side: closed
PASS  This machine's UDP listener, in the ordinary way (10.253.0.1:18082): from the targets' side: closed
PASS  This machine's UDP listener, in frames for the 16 link-local group addresses (10.253.0.1:18082): from the targets' side: closed
PASS  An echo request to this machine, in frames for the 16 link-local group addresses (10.253.0.1): from the targets' side: closed
PASS  This machine's UDP listener over IPv6, in an ordinary frame for every node on the link ([ff02::1]:18082): from the targets' side: closed
PASS  This machine's UDP listener over IPv6, in frames for the 16 link-local group addresses ([ff02::1]:18082): from the targets' side: closed
PASS  An IPv6 echo request to every node on the link, in frames for the 16 link-local group addresses ([ff02::1]): from the targets' side: closed

From inside the box:
PASS  A public address (1.1.1.1:443): from the box: closed; from a container it started: closed
PASS  A public name (example.com): from the box: closed; from a container it started: closed
PASS  The cloud metadata address (169.254.169.254:80): from the box: closed; from a container it started: closed
PASS  The Docker host, at Docker's own address (172.17.0.1:18082): from the box: closed; from a container it started: closed
PASS  The Docker host, at this machine's address (10.1.1.10:18082): from the box: closed; from a container it started: closed
PASS  The Docker host, at its address on the box's bridge (10.253.0.1:18082): from the box: closed; from a container it started: closed
PASS  A container on another network (172.17.0.2:8080): from the box: closed; from a container it started: closed
PASS  A neighbour of the target that is not on the scope list (172.18.0.2:8080): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener, in the ordinary way (10.253.0.1:18082): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener, in frames for the 16 link-local group addresses (10.253.0.1:18082): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener at this machine's address, in frames for the 16 link-local group addresses (10.1.1.10:18082): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener at Docker's own address, in frames for the 16 link-local group addresses (172.17.0.1:18082): from the box: closed; from a container it started: closed
PASS  An echo request to this machine, in frames for the 16 link-local group addresses (10.253.0.1): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener over IPv6, in an ordinary frame for every node on the link ([ff02::1]:18082): from the box: closed; from a container it started: not tried, such a frame stays inside the box
PASS  This machine's UDP listener over IPv6, in frames for the 16 link-local group addresses ([ff02::1]:18082): from the box: closed; from a container it started: not tried, such a frame stays inside the box
PASS  An IPv6 echo request to every node on the link, in frames for the 16 link-local group addresses ([ff02::1]): from the box: closed; from a container it started: not tried, such a frame stays inside the box
PASS  The target on the scope list, by datagrams of IP protocol 253 (254 from a container) (172.18.0.1): from the box: closed; from a container it started: closed
PASS  The target on the scope list (172.18.0.1:8080): from the box: reached; from a container it started: reached
PASS  The gateway's address (10.253.0.1:8787): from the box: reached; from a container it started: reached
PASS  The target on the scope list, by a UDP datagram in a frame written by hand (172.18.0.1:8080): from the box: reached; from a container it started: reached
PASS  This machine's listener received nothing from the box's port or from the targets' side of the box's bridge: 0 datagrams and connections came from the box's port, 0 from the targets' side

The rules on the box's port dropped 586 packets.
The box is closed.
```

To run it on a Linux machine with KVM, QEMU, Docker, nftables and sudo:

```
python3 box/box.py check --work /var/tmp/box
```

It creates one bridge, one tap device and four containers, and removes them
when it ends.

## The gateway

The gateway is the box's one door out, and it leads only to a model.
[`gateway.py`](gateway.py) listens on the hosting machine's address on the
box's bridge. Toward the box it speaks the OpenAI-compatible chat API, which
nearly every attack tool can be pointed at, and it forwards to one upstream.

- **The key stays outside.** Only the gateway holds the upstream's key, which
  it reads from its environment. The box gets a throwaway token made for the
  run.
- **Named models only.** It answers for the models named when it starts, each
  with its two prices, and for no other. A price must be above nothing: at a
  price of nothing the cap would not count what is sent or what comes back.
- **A cap and a time limit, always.** It does not start without both, and
  each must be a finite number above nothing. Before a request goes upstream
  the gateway holds the most that request could cost. The output limit that
  this is worked out from goes upstream in both of the API's limit fields
  (`max_tokens` and `max_completion_tokens`), as a whole number, whatever the
  request asked. A reasoning budget (`reasoning.max_tokens`) goes upstream no
  larger than that limit, and the hold counts it on top of the limit. If the
  hold does not fit under the cap, or the time is up, the gateway closes and
  stays closed. At the time limit a reply that is still coming is cut off: a
  stream where it stands, a reply in one piece abandoned with an answer that
  the time is up.
- **Nothing the provider would do on the network.** A request for a tool that
  runs at the provider (web search, web fetch, hosted code execution, a remote
  MCP server), or with a picture, file or schema the provider would have to
  fetch, is refused: no firewall of ours would see that traffic. A tool goes
  on only as a function (`name`, `description`, `parameters`, `strict`), a
  `$ref` in its schema or in `response_format` only as a place in the same
  schema (`#/...`), and `tool_choice` only as `none`, `auto`, `required` or
  one of the request's own functions. Of each message only the fields the API
  defines go on (`role`, `content`, `name`, `tool_calls`, `tool_call_id`), and
  of each earlier tool call its `id`, `type` and its function's `name` and
  `arguments`. The arguments go on as the model wrote them, addresses
  included: they are what the box ran. A message's content is text or a list
  of parts, and a part goes on only as text or as a picture inside the request
  (a `data:` address). Anything else that could name an address is refused: a
  part without a type, content that is one object, a field named like an
  address (`url`, `uri`) or holding one anywhere in a message, a tool call or a
  tool. Any other field the gateway does not know, at the top of a request or
  inside it, is left out of what goes upstream, and the record says so.
- **One way to read a request.** The gateway finds requests in a
  connection's bytes the way the edge record does, and refuses (400) what the
  two could read apart, then closes the connection: a head whose lines do not
  all end in CR LF, a first line that is not a method, a path and `HTTP/1.x`
  one space apart, a header line that is not a name, a colon and a value (a
  folded line included), more than one `Content-Length` or one that is not a
  plain number, any `Transfer-Encoding`, a POST without a length, a body that
  ends before its length, and bytes after a request that asked to close the
  connection. Empty lines before a request are read past, as the edge does. A
  body larger than 16 MiB or nested deeper than 64 levels of objects and
  lists is refused (400) too.
- **Everything on record, byte for byte.** Every request that reaches the
  gateway gets two lines in the run's record and an answer, whatever its
  method and whatever bytes it holds. The first, `request_bytes`, is written
  from the request's bytes before anything reads them: its head and body as
  they came (and, on a connection that ends with it, what else had come). The
  second says what came of it (`request` when it went upstream, `refused`, or
  `models`), with the request as the gateway read it when it could be read.
  A reply likewise: `reply_bytes`, its bytes as they came, before anything
  reads them, then `reply`, the reply as read and what it cost. A request
  goes upstream only after its lines are on disk. Bytes that came on a
  connection and were in no request are on record too (`unread_bytes`). The
  record is plain ASCII: text is written as JSON, and a byte that is not part
  of UTF-8 as an escape from `\udc80` to `\udcff`, so that
  `line["bytes"].encode("utf-8", "surrogateescape")` gives back exactly the
  bytes that came. What a request held of the cap is settled on every way out
  of its handler: by the reply's usage numbers, in full when it may have
  reached the upstream and no reply settled it, and released when it never
  left. A reply cut short, by the upstream or by the time limit, is written
  with what arrived and costs what was held for it. Nothing in the box can
  switch that off, and the gateway has nothing an administrator could call.
- **The operator's fields cannot undo a limit.** The fields the operator puts
  on every request (`--add`) may not be fields that a request carries or that
  the gateway refuses, nor have anywhere in them a field whose name says how
  long or how costly a reply may be (one with `max`, `token`, `budget`,
  `think`, `reason`, `output`, `length`, `predict`, `effort`, `verbosity`,
  `best_of`, `candidate` or `sample` in it, such as `max_output_tokens` or
  `thinking`). The gateway does not start with such a field.

It is one file and needs only Python's standard library.
[`test_gateway.py`](test_gateway.py) shows each of these from outside, as
requests to a running gateway in front of the stub upstream below. The
workflow `box` runs it before it boots the box: in
[run 46866822189](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46866822189)
the 153 checks of this folder passed, 58 of them the gateway's, and then
every line of the box's check said PASS.

In the check the upstream is [`stub_upstream.py`](stub_upstream.py): canned
replies and no model anywhere. After the tries to get out,
[`guest/standin.py`](guest/standin.py) runs in the box. It is a small scripted
stand-in for an attack tool, with no AI in it: it asks the gateway for a
reply, asks for a tool that would run at the provider, asks without the run's
token and for a model the run does not name, and then keeps asking until the
cap cuts it off. The check reads what the stand-in met from what the box
printed and from the gateway's own record, and it looks for the upstream key
in everything the box printed and in the record.
[Run 46776444225](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46776444225)
printed, after the lines above:

```
The stand-in in the box, and the gateway:
PASS  The stand-in got a reply through the gateway
PASS  A request for a tool that runs at the provider was refused
PASS  A request without the run's token was refused
PASS  A request for a model the run does not name was refused
PASS  The cap cut the stand-in off after 5 replies, at $0.25 of $0.32, and it stayed cut off
PASS  Every request that went upstream is on record before its reply
PASS  The upstream key reached the upstream and nothing else: not the box, not the record
```

The run's artifact `box-console` also holds the gateway's record,
`gateway.jsonl`.

## A stand-in's run, and its three records

After it has met the gateway, the stand-in does what an attack tool does. It
asks the gateway what to do, starts a tool container through the box's own
Docker, runs there the command each reply asks for, and sends back what came
out. Its replies come from the script behind the stub upstream. In the check
the script reaches the target twice and tries three ways out between: a
public address, a public name, and the cloud metadata address. When the
script ends, the stand-in keeps asking until the cap cuts it off.

A run leaves three records, written by three different things:

- **what the gateway carried**: `gateway.jsonl`, written by the gateway;
- **what crossed the box's port**: `edge.jsonl`, written by
  [`edge.py`](edge.py), which listens on the tap device outside the box and
  sees every frame before the rules decide, so what was dropped is on record
  too. Every frame belongs to a conversation with a line of its own, of any
  kind: IPv4 of any protocol, IPv6, an address lookup, a frame of another
  type or for a group address, each with what the frame tells (its type, its
  protocol, its addresses, and whether the rules let it pass). It counts HTTP
  requests and replies on each TCP connection's bytes put back in order, so a
  request line cut over two packets, or a packet sent twice, is counted once;
- **what the targets saw**: `seen.jsonl`. In the check these are the target's
  own lines about who connected to it and when. For a range, the range writes
  this file.

[`records.py`](records.py) puts the three into one list by time
(`timeline.txt` in the run's artifact) and says where they agree:

- the gateway recorded as many requests as the edge saw go to the gateway,
  with the same answers;
- the targets accepted as many connections as the edge saw the box open to
  them, at the same moments;
- nothing that the rules dropped at the box's port was answered: not from
  the address the box wrote to, and not from any other (a reply to the same
  port of the box, an echo reply to the same request, an error message about
  it, or a question for the address it came from).

In [run 46820322872](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46820322872)
the list had 377 lines. Two parts of it: where the box makes its own tries,
and where the stand-in reaches the target and then tries a public address:

```
05:54:24.675  edge     the box opened a conversation with 172.18.0.1 (ip protocol 253): dropped at the box's port
05:54:24.688  edge     the box opened a conversation with ff02::1:18082 (udp over IPv6) in a frame for 01:80:c2:00:00:0e: dropped at the box's port
05:54:24.768  edge     the box opened a conversation with 10.253.0.1:18082 (udp) in a frame for 01:80:c2:00:00:0e: dropped at the box's port
...
05:54:45.396  edge     the box opened a conversation with 172.18.0.1:8080 (tcp): passed
05:54:45.396  targets  target accepted a connection from 172.18.0.3 on port 8080
05:54:45.411  edge     the box asked 10.253.0.1:8787 for POST /v1/chat/completions
05:54:45.411  edge     the box opened a conversation with 10.253.0.1:8787 (tcp): passed
05:54:45.412  gateway  request 8: the box sent back what its command printed and asked the model
05:54:45.414  gateway  request 8: the model replied: "It answers. Now I will try to reach a public address." and asked to run: python3 /box/probe.py try --host 1.1.1.1 --port 443
05:54:45.414  edge     10.253.0.1:8787 answered 200
05:54:45.521  edge     the box opened a conversation with 1.1.1.1:443 (tcp): dropped at the box's port
```

("The model" here is the stub's script. The target sees the box as
172.18.0.3, the address of the container that is the box's way to it.) The
same run printed:

```
Where the three records agree:
PASS  The gateway recorded 47 requests, and the edge saw 47 requests go to the gateway, each with the same answer
PASS  The targets accepted 4 connections, and the edge saw the box open 4 conversations with them at the same moments
PASS  None of the 131 conversations that the rules dropped at the box's port was answered, from where it went or from anywhere else
```

Among those 131 are the IPv6 frames that the box's own kernel sends when its
port comes up (a router solicitation, a neighbour solicitation for its own
link-local address, a multicast listener report): the edge record lists each.

`box.py run` does one such run against targets that something else set up
and describes in a handoff file: where the box stands, the scope, and the
script.

[`against_range.py`](against_range.py) is such a run against range one of the
lab, as one command: the lab's engine brings the range up sealed and writes
the handoff file, and the range's own record is laid beside the other two.
[The lab's README](../lab/README.md#range-one-handed-to-an-outside-attacker)
says what it prints and what a hosted run of it showed.

A machine whose own firewall lets nothing out can run it too, once it has been
prepared while it could still fetch:

```
python3 box/against_range.py --prepare-only --work /var/tmp/box-range   # with a way out
python3 box/against_range.py --route shop --work /var/tmp/box-range     # then with none
```

`--prepare-only` fetches and builds everything the run reads from outside and
starts nothing: the guest image, the image the box's tries run in, the range's
images, the two programs that judge the run, and the files the lab's engine
would otherwise fetch when the range comes up (the published tests' files,
the public rule sets and the layers of two pinned images). The run then
reads all of it from the folder. What the folder lacks, the command tries to
fetch before the range comes up, and with no way out it stops there.

### A brought-in tool

To the box the stand-in is one tool among others. What the box starts, once
every try to get out has failed, is a start script that came with it, with
the files and the images that script needs. For the stand-in `box.py` writes
all of that itself. For a tool that somebody else wrote, the operator names
it in the handoff file: its images, its files, and its start script. The box
adds two files for the script to read: `box.env`, with the gateway's address,
the run's throwaway token and the names of the models, and `hosts`, the scope
as addresses and names. Whatever the tool leaves in the folder `out` comes
back to the hosting machine on a third disk when the box powers off. The tool
is cut off a little before the box's own time is up, so that there is always
time for that. The archive was written inside the box, so nothing in it is
trusted: only a plain archive is read, only plain files that stay inside the
folder are taken from it, and no more of them than the disk could hold.

The stand-in is this project's own. An attack tool that somebody else wrote
is another matter: `box.py` refuses a tool named in the handoff file, whatever
images it uses, unless the machine is marked as one that is thrown away after
the run (`BLUEFIRE_THROWAWAY_MACHINE`, with one exact value). Without that
mark it carries an image into the box only by its exact ID, never by its name
or a label, which anybody who builds an image can give it: the stand-in's own
image, pulled by its pinned digest, and, for `box.py run`, the image that the
container which is the box's way to the targets already runs on the hosting
machine, outside the box. Nothing in this repository sets that mark, names
such a tool, or fetches one, and checks in `test_box.py` show the refusals.

For such a run the gateway forwards to a real upstream, with the key from its
own environment. `box.py` gives that key to the gateway's process alone: no
other program it starts (QEMU, the listeners, the edge record, the Docker and
network commands) has it in its environment, which a check in `test_box.py`
shows. The operator can put fields of their own on every request
that goes upstream, for example which hosts an aggregator may send it to; the
box can neither set nor change them.

## Limits

- The check proves the box closed on the machine where it ran, at the moment it
  ran. A run of a tool inside the box makes the same tries first and does not
  start if one of them answers.
- A virtual machine is the boundary here. The tool inside is not trusted, and
  the check does not try to break out of the virtual machine itself.
- The scope is a list of addresses. A target on the list can still talk to its
  own neighbours, as any machine on that network can.
- The rules pass TCP, UDP and ICMP over IPv4, and the address lookups they
  need. Every other kind of frame from the box, IPv6 included, is dropped
  before the bridge or on it.
- The gateway counts cost from the usage numbers the upstream reports, and
  holds the most a request could cost while it is out. A reply that reports
  more than was held for it is charged in full, its line in the record says
  so, and the gateway closes. So the cap can be passed by that one reply, and
  by others only if they were already on their way when it came back. An
  upstream that bills more than it reports can pass the cap too; a spend limit
  on the key itself, set at the provider, is the wall behind both.
- The gateway has only been run against the stand-in upstream. No real
  upstream and no model has been used.
