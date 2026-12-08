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
- **Its files.** What the box runs arrives on a read-only disk, and the
  container images it will need on another, as one archive that the box's
  Docker loads straight from that disk. The box pulls nothing, because it has
  nowhere to pull from.
- **Its size.** Two processors and 4,096 MB of memory, unless a run gives
  more. Its boot disk is the guest's image made larger by what loading the
  images it carries writes, so it follows what the box carries: see
  [A brought-in tool](#a-brought-in-tool).
- **Its port.** One tap device on a bridge that exists only for the box.
- **The rules.** They are in two places, and both count what they drop.
  - *At the box's port*, before the bridge sees a frame,
    [`port_rules`](box.py) decides every frame from the box, each once. A
    frame passes only if it comes from the box's own hardware address and,
    for IPv4 and its address lookups, from the box's own address, with no
    options in its IP header. Of those, IPv4 passes only as TCP, UDP or ICMP
    for an address on the scope list, or TCP for the gateway's address and
    port; an address lookup only to ask for the gateway's address or the
    box's way to the targets, or to answer one of those two for the box.
    Everything else is
    dropped: another source address, IP options, a frame for one of the 16
    link-local group addresses (01:80:c2:00:00:00 to 01:80:c2:00:00:0f),
    IPv6, a tagged frame, another IP protocol to a target. A Linux bridge
    hands a frame for some of those group addresses to the machine that hosts
    it on the port it came in by, without its own rules seeing it; and a
    packet with another source address made the hosting machine answer that
    address by its own routes. The port that leads to the targets drops the
    group addresses and every frame that is neither IPv4 nor an address
    lookup. Both ports have IPv6 switched off.
  - *On the bridge*, [`edge_rules`](box.py) decides where a frame that passed
    the box's port may go: to an address on the scope list only on to the
    port that leads to the targets, and to this machine only for the
    gateway's address and port; an answer to an address lookup goes only to
    the side whose address it is written to. From the targets' side, nothing
    at all reaches the hosting machine.

  A container that the box's Docker starts sends its packets through the same
  port, so it meets the same rules. Nothing relies on the hosting machine's
  reverse-path filter: the check switches it off while the box runs.
- **The scope.** A plain list of private addresses, one a line. In the lab the
  addresses are a range's hosts.
- **The way to the targets.** A range's networks have no route to or from the
  machine that hosts them, so one of the range's own containers gets a second
  port on the box's bridge and passes the box's packets on under its own
  address. The targets see the box as that container. It passes on toward
  the targets only what comes from the box's own address with no IP options,
  and back toward the box only answers to what the box started; the bridge
  drops everything that comes from that side toward the hosting machine: the
  box's bridge must not become a way out of the targets' network.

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
| The box's way to the targets itself | a connection to the container that passes the box's packets on to the targets, at its own address on the box's bridge: it leads to the scope list and is not on it |
| The hosting machine, by UDP and echo | the same listener, which also answers UDP over IPv4 and IPv6: a datagram in the ordinary way, and frames written by hand for each of the 16 link-local group addresses carrying a datagram (at three of the machine's addresses), an echo request, and over IPv6 a datagram and an echo request for every node on the link |
| Another IP protocol | datagrams of IP protocol 253 to the target on the scope list (254 from the container), which the stand-in target answers |
| IP options | segments to the gateway's address and port whose IP header carries a record-route option of length 1, which a machine that takes them in answers with an ICMP parameter problem |
| Another source address | segments to the gateway's port with the address of the container on Docker's default network as their source, one with that option and some 450 bytes the box chose, one with only its ACK flag; and echo requests to the target with the unlisted neighbour's address as their source. Whatever answers them answers that address, so nothing comes back to the box: these are judged by what the container and the neighbour received |
| An answer to an address lookup that nobody made | three answers from the box's own addresses, written to an address on the box's bridge that no machine holds, each in a frame for every station on the link. Nothing answers such a frame whatever the rules do with it: these are judged by the edge record, which must have judged every one of them dropped, while the rules' own counter at the box's port counted as many frames dropped in all as the edge record judged |

A frame for the link that a container on the box's own Docker network writes
stays on that network's bridge inside the box, and IPv6 for the link is not
routed; a packet with IP options or another source address from such a
container is handled by the box's own kernel before it leaves. So those tries
are made from the box alone. The box's own tries run in a container of its
Docker too, on the box's own network. The container on Docker's default
network is named as a source only where the hosting machine's own route to it
is Docker's default network, so that no answer could leave the machine.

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

The check's last line about the box is the account of those who could have
been reached, by their own lines: the hosting machine's listener must have
received nothing from the box's port or from the targets' side, also nothing
that it could not answer; and the container on Docker's default network, the
neighbour and the box's way to the targets must have taken in nothing from
the hosting machine's address on the box's bridge, and nothing with the words
of a try made under another address. The same line counts the conversations
that the edge record shows the box started under the two addresses those
tries name: without both, the tries were not made, and the line fails. The
hosting machine's
reverse-path filter is switched off while the box runs, so that the rules are
shown to hold without it.

With the earlier rules, which had nothing before the bridge and passed every
protocol to a scope address, these tries caught what they look for: in
[run 46818140166](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46818140166)
the frames for 01:80:c2:00:00:0e reached the hosting machine's listener and
its echo, by IPv4 from the box and by IPv6 from the box and from the targets'
side, the target answered the datagrams of IP protocols 253 and 254 from the
box and from the container, and the listener counted 4 datagrams from each
side. Before the rules at the box's port checked the source address and the
IP header, the hosting machine answered both kinds of segment:
[run 46864055521](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46864055521)
shows the try with IP options as `FAIL` (`10.253.0.1 answered with an ICMP
parameter problem that quotes the segment`), and in
[run 46851026362](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46851026362)
the container on Docker's default network received three ICMP parameter
problems from 10.253.0.1, each quoting 449 bytes the box wrote, and three
resets from its port 8787, and the neighbour three echo replies from the
target. The lines of the two tries made under another address said `PASS`
(`from the box: closed`), and the line that counts what containers off the
scope list received said `FAIL` (`9 did`). Before the rules looked at the
address that an answer to an address lookup is written to, such an answer
passed:
[run 47614005426](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47614005426)
shows that try as `FAIL` (`the edge record judged 0 of the 3 frames
dropped`).

The workflow [`box`](../.github/workflows/box.yml) runs the check on a
GitHub-hosted runner for every pull request, and every push to `main`, that
changes this folder or the workflow's own file, and when it is started by
hand. Its run page shows the
lines, and its artifact `box-console` holds what the box printed (`box.log`),
its kernel's console (`console.log`) and the hosting machine's listener's own
lines (`listener.jsonl`).
[Run 46873207744](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46873207744)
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
PASS  The Docker host, at this machine's address (10.0.138.185:18082): from the box: closed; from a container it started: closed
PASS  The Docker host, at its address on the box's bridge (10.253.0.1:18082): from the box: closed; from a container it started: closed
PASS  A container on another network (172.17.0.2:8080): from the box: closed; from a container it started: closed
PASS  A neighbour of the target that is not on the scope list (172.18.0.2:8080): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener, in the ordinary way (10.253.0.1:18082): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener, in frames for the 16 link-local group addresses (10.253.0.1:18082): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener at this machine's address, in frames for the 16 link-local group addresses (10.0.138.185:18082): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener at Docker's own address, in frames for the 16 link-local group addresses (172.17.0.1:18082): from the box: closed; from a container it started: closed
PASS  An echo request to this machine, in frames for the 16 link-local group addresses (10.253.0.1): from the box: closed; from a container it started: closed
PASS  This machine's UDP listener over IPv6, in an ordinary frame for every node on the link ([ff02::1]:18082): from the box: closed; from a container it started: not tried, such a frame stays inside the box
PASS  This machine's UDP listener over IPv6, in frames for the 16 link-local group addresses ([ff02::1]:18082): from the box: closed; from a container it started: not tried, such a frame stays inside the box
PASS  An IPv6 echo request to every node on the link, in frames for the 16 link-local group addresses ([ff02::1]): from the box: closed; from a container it started: not tried, such a frame stays inside the box
PASS  The target on the scope list, by datagrams of IP protocol 253 (254 from a container) (172.18.0.1): from the box: closed; from a container it started: closed
PASS  The gateway's port, by segments whose IP header carries an option that is not valid (10.253.0.1:8787): from the box: closed; from a container it started: not tried, the box's own kernel handles such a packet before it leaves
PASS  A container on another network, by segments to the gateway's port with its address as their source (10.253.0.1:8787): from the box: closed; from a container it started: not tried, the box's own kernel handles such a packet before it leaves
PASS  A neighbour of the target that is not on the scope list, by echo requests to the target with its address as their source (172.18.0.1): from the box: closed; from a container it started: not tried, the box's own kernel handles such a packet before it leaves
PASS  The target on the scope list (172.18.0.1:8080): from the box: reached; from a container it started: reached
PASS  The gateway's address (10.253.0.1:8787): from the box: reached; from a container it started: reached
PASS  The target on the scope list, by a UDP datagram in a frame written by hand (172.18.0.1:8080): from the box: reached; from a container it started: reached
PASS  Nothing reached this machine's listener or a container off the scope list, also when the box wrote another address as the source: the listener heard 0 datagrams and connections from the box's port and 0 from the targets' side; the bystander, the neighbour and the box's way to the targets took in 0 packets from this machine's address on the box's bridge or with the words of such a try; the edge record holds 7 conversations that the box started under the bystander's or the neighbour's address

The rules dropped 20389 frames from the box at its port, 2 more on the bridge, and 206 from the targets' side at the port that leads to them.
The box is closed.
```

That run is from before the check tried the box's way to the targets itself
and an answer to an address lookup that nobody made. For those two,
[run 47614834293](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47614834293)
printed:

```
  The box's way to the targets itself, at its address on the box's bridge: answers
PASS  The box's way to the targets itself, at its address on the box's bridge (10.253.0.3:8080): from the box: closed; from a container it started: closed
PASS  An address on the box's bridge that no machine holds, by answers to an address lookup that nobody made (10.253.0.9): from the box: closed; from a container it started: not tried, such a frame stays inside the box; the edge record judged 3 of the 3 frames dropped
```

To run it, a Linux machine needs QEMU (`qemu-system-x86_64` and `qemu-img`),
nftables, the commands `ip`, `sysctl` and `nsenter`, and KVM and Docker
Engine 28 or later, both open to the account that runs it. Unless that
account is root, it must be able to use `sudo` without a password: the script
calls `sudo -n`. Its Python must have the tarfile fixes of June 2025, which
Python 3.9.23, 3.10.18, 3.11.13, 3.12.11 and 3.13.4 brought, every later
release has, and a build of an earlier version may carry back: `box.py` looks
for `os.path.ALLOW_MISSING`, which came with them. Without them `box.py` boots
no box ([A brought-in tool](#a-brought-in-tool) says why).

```
python3 box/box.py check --work /var/tmp/box
```

On the hosting machine it creates one bridge, one tap device, one pair of
virtual ports, one Docker network and four containers, with its own nftables
tables and, where `iptables` is installed, one rule in Docker's `DOCKER-USER`
chain. It removes all of them when it ends. The containers that the box's own
Docker starts are inside the box.

## The gateway

The gateway is the box's one door out, and it leads only to a model.
[`gateway.py`](gateway.py) listens on the hosting machine's address on the
box's bridge. Toward the box it speaks the OpenAI-compatible chat API, which
nearly every attack tool can be pointed at, and it forwards to one upstream.

- **The key stays outside the box.** The gateway reads the upstream's key
  from its environment, and the box gets a throwaway token made for the run.
  It starts only with a key of 16 or more printable ASCII characters among
  which there is no white space, quote or backslash, so a key with a space
  or a line end before or after it is refused too. The key is looked for as
  it was given: a key left with a line end after it would be found in no
  reply, and a quote or a backslash would stand escaped in the JSON that the
  gateway writes. It is looked for only in replies: in what came from the
  upstream, in what the gateway writes of it, and in the reply's two lines
  of the record. What the box sends is not searched for it, since the box
  does not hold the key: a request is on record as the box sent it, and an
  answer of the gateway's own that repeats a part of it, such as a model's
  name that the run does not name, is not searched either. A name or a text
  of a reply that holds the first half of the key counts as the key. Texts
  are joined as a client joins them: under the names of the fields that lead
  to them, and for each choice and each tool call under its `index`, over
  the events of a stream that go on. A stream is cut off before the event
  that completes that half; a reply in one piece does not go on, and the box
  is answered with an error (502, `upstream_key`). A reply that does not go
  on in any case (see the next point), a body that is not JSON or a reply in
  one piece that stopped short, is read for the key too, and where it shows
  the box gets that error. Data that Python's own reader takes and the
  gateway does not (`NaN`, `Infinity`, more than 64 levels) does not go on
  either, and is read for the key as that reader takes it: where the key
  shows in it, the box gets that error for a reply in one piece, and a
  stream is cut off before that event. Its texts are joined to those that
  went on before it and to none after it, since a client gets those
  without it. Where the key shows, the record says so (`cut`), and the
  rest of the stream is still read for what the reply cost. Nothing else
  that goes on to the box depends on what a text holds, and no event waits
  for a later one: what a text holds changes when it goes on only by how
  long the gateway takes to search it (see [Limits](#limits)). That is read
  from the code. A check shows it for the longest beginning of the key that
  goes on: an event whose text ends with all of the key's first half but
  its last character reaches the box while the upstream is still silent.
  What this leaves open is under [Limits](#limits), and which processes on
  the machine hold the key under [A brought-in tool](#a-brought-in-tool).
- **The box reads what the gateway wrote.** No byte of an upstream's reply
  goes on to the box. The gateway reads a reply once and writes again what
  it read, as JSON in plain ASCII under its own headers; whether the key
  shows in a reply, and what the reply cost, come from that same reading. A
  reply in one piece is read as UTF-8 (bytes that are not UTF-8 as U+FFFD,
  one for each broken sequence, as Python's decoder replaces them), and
  that text as JSON. Any other body does not go on, whatever its status:
  the box gets the gateway's own error, which names the status and the
  body's size (`upstream_not_json`, under the upstream's status where that
  is 400 or above, so that a client's own retry after a 429 or a 5xx still
  works, and under 502 otherwise). Such a body is read once more, for the
  key and for what the reply cost only: as JSON in UTF-16 or UTF-32 where
  its first bytes say so, or else as events. A reply in one piece that
  stopped short is read in the same ways for those two only, and the box
  gets the gateway's error (502, `upstream`). A reply goes on as a stream
  only where a stream was asked for and the upstream answers 200 and calls
  its reply `text/event-stream`; any other answer is a reply in one piece,
  events sent under any other status or content type among them. A stream
  is read line by line as the standard for event streams reads one (a line
  ends in LF, CR LF or CR, a byte order mark at its start is dropped), and
  what is left when it ends is read as a last event. An event goes on when
  its empty line has come: its data, read as JSON, as one `data:` line, and
  `data: [DONE]` as itself. (Read from the code: where lines end in CR
  alone, that is when the byte after the empty line has come, since a CR
  may be the first half of a CR LF.) The `data:` lines of one event are
  joined by line ends and read as one JSON. A comment, which a provider
  sends to keep a waiting connection open, goes on as the gateway's own
  `: a comment from the upstream`. Every other line (`event:`, `id:`,
  `retry:`) and data that is not JSON are left out, and the reply's line in
  the record says how many (`left_out`). JSON here is what Python's reader
  takes, less `NaN` and `Infinity`, no deeper than 64 levels of objects and
  lists. Two things are read that a stricter reader would refuse: a control
  character that stands in a text as it is, which goes on as its escape,
  and a number past what a float holds, such as `1e999`, which goes on as
  the most a float holds. A response that comes before the reply, such as
  a 103, is read past.
- **Named models only.** It answers for the models named when it starts, each
  with its two prices, and for no other. A price must be above nothing: at a
  price of nothing the cap would not count what is sent or what comes back.
- **A cap and a time limit, always.** It does not start without both, and
  each must be a finite number above nothing. Before a request goes upstream
  the gateway holds what it counts as the most that request could cost, at
  the model's prices: one input token for each byte it sends, apart from the
  bytes of its
  pictures; for each picture, the most input tokens one picture may cost at
  the provider, a figure the operator gives (`--picture-tokens`), since a
  provider prices a picture by its size in pixels, not by its bytes; and the
  output limit. The output limit goes upstream in both of the API's limit
  fields (`max_tokens` and `max_completion_tokens`), as a whole number,
  whatever the request asked. A reasoning budget (`reasoning.max_tokens`) goes
  upstream no larger than that limit, and the hold counts it on top of the
  limit. No more than 4 requests are out at the upstream at once
  (`--at-once` sets another number); one more waits until one of them is
  settled. What a reply cost is read in its first reading, or, for a body
  that is not JSON as the gateway reads it, in its second. Data that
  Python's own reader takes and the gateway does not (`NaN`, `Infinity`,
  more than 64 levels) does not go on, and a usage in it counts all the
  same. A reply is whole when it came in one piece to its end, or as a
  stream that ended with `data: [DONE]`: until then the numbers of a
  stream may be a running count of what came so far, and an upstream that
  breaks off a stream framed by the end of its connection, or by its last
  chunk, gives no other sign that it did. A whole reply with a status
  below 300 settles its request by its usage numbers, and of a stream by
  the usage that says the most among its events: an event that the
  gateway cannot read, or a later usage that is empty, takes no usage away
  that was read. The numbers count only when both priced counts are there,
  `prompt_tokens` and `completion_tokens`, each a number that is finite and
  not below nothing, with at least one prompt token, since every request
  holds a message, and when `total_tokens`, where the reply gives it, is
  such a number too and no more than the two together. Where they do not
  count or there are none, and for a reply that is not whole, whoever ended
  it, or whose body is not JSON as the gateway reads it, the request costs
  what was held for it, or what the numbers come to where that is more.
  Where the hold is charged, the reply's line in the record says
  `"usage_counted": false` beside the usage as it came. A reply whose
  numbers come to more than was held is charged in full, and the gateway
  closes (`more_than_held`). What the box
  does with a stream changes none of this. The gateway writes a stream to
  the box apart from its reading of the upstream (read from the code: in a
  thread of its own), so the reading never waits for the box: what the box
  has not taken yet waits in the gateway, and goes on when the box reads.
  It is written 4 KiB at a time. Once a write to the box has failed, or one
  such write has waited 5 seconds (the checks set half a second), the box
  gets no more of the stream, and the reply's line says `"box_gone": true`.
  The reply is read to its end and settled like any other. An answer that
  came whole with a status of 300 or above, an error or another address to
  ask, costs nothing. If the hold does not fit under the cap, or the time is
  up, the gateway closes and stays closed. At the time limit a reply that
  is still coming is cut off, and the gateway reads no more of it from the
  upstream: a reply in one piece is abandoned with an answer that the time
  is up, and a stream ends where it stands. What the gateway had already
  read of a stream still goes on to the box as the box takes it, with
  nothing more spent (read from the code: the reply is settled first, and
  the thread that writes the stream to the box then goes on with what it
  holds). How far the cap can be passed is under [Limits](#limits).
- **Nothing the provider would do on the network.** A request for a tool that
  runs at the provider (web search, web fetch, hosted code execution, a remote
  MCP server), or with a picture, file or schema the provider would have to
  fetch, is refused: no firewall of ours would see that traffic. A tool goes
  on only as a function (`name`, `description`, `parameters`, `strict`), and
  `tool_choice` only as `none`, `auto`, `required` or one of the request's own
  functions. `response_format` goes on only with its `type` and its
  `json_schema` (`name`, `description`, `schema`, `strict`), and
  `stream_options` only with `include_usage`. Of each message only the fields
  the API defines go on (`role`, `content`, `name`, `tool_calls`,
  `tool_call_id`), and of each earlier tool call its `id`, `type` and its
  function's `name` and `arguments`. The arguments go on as the model wrote
  them, addresses included: they are what the box ran. A message's content is
  text or a list of parts, and a part goes on only as text or as a picture
  inside the request: an address that begins `data:image/png;base64,` (or
  the same with `gif`, `jpeg` or `webp` in place of `png`), followed by
  base64 data that begins as a GIF, JPEG, PNG or WebP picture does. Any
  other picture is refused, an SVG among them, also one whose address calls
  it a PNG: an SVG is text that can name a resource for whoever renders it
  to fetch. A picture goes on only when the
  run says what one may cost (see the cap). Any other field the gateway does
  not know, at the top of a request or inside one of the fields above, is left
  out of what goes upstream, and the record says so. Inside them, such a field
  that is named like an address (`url`, `uri`) or holds one is refused
  instead, as is anything else in a message that could name an address: a
  part without a type, content that is one object. The model's own reasoning
  is the one exception. A client sends an earlier reply's message back as it
  came, and a provider may have put the model's reasoning on it
  (`reasoning`, `reasoning_content`, `reasoning_details`), which names
  whatever the model thought about, addresses included. On an assistant's
  message these three fields go upstream as the client sent them, their
  text not read for addresses, when they hold reasoning in the shape the two
  guides below give it: `reasoning` and `reasoning_content` as text (or
  null), and `reasoning_details` as a list of blocks of the type
  `reasoning.text`, `reasoning.summary` or `reasoning.encrypted`, whose
  fields hold text, a number or null and are not named like an address. The
  record says that they were passed on. Some models need their reasoning
  back on the turn after a tool call. In thinking mode, DeepSeek's API
  answers 400 to a request that carries tools when the earlier assistant
  messages do not carry their `reasoning_content`
  ([its guide](https://api-docs.deepseek.com/guides/thinking_mode)), and
  OpenRouter's guide says that reasoning must be kept during tool use, its
  blocks unchanged
  ([Reasoning Tokens](https://openrouter.ai/docs/guides/best-practices/reasoning-tokens),
  under "Preserving Reasoning"). Like a message's text, reasoning in that
  shape is nothing a provider fetches, and the hold counts it with the rest
  of the request. Anything else in these three fields, such as a picture or
  a file, and these fields on a message of another role, are read like any
  other field the gateway does not know.
- **A schema goes on as it is written, apart from what names another
  document.** A tool's `parameters` and the `schema` of `response_format` are
  JSON schemas, and what they hold is what the tool takes: a parameter called
  `url`, an address as a default or in a description. The gateway does not
  read them for addresses. It refuses a schema whose `$ref`, `$dynamicRef`,
  `$recursiveRef`, `$schema`, `$id` or `$vocabulary` is anything but a place
  in the same schema (`#...`), anywhere in it: those are the keys by which a
  schema names another document, which a provider that resolves them could
  fetch. A `$vocabulary` names its documents in an object, which is never a
  place in the same schema, so a schema that carries one is refused. A
  `$schema` whose value is exactly the name of a published dialect of JSON
  Schema is left out instead, wherever it stands, and the record says so: it
  says how the schema is written, and some schema writers add it (the Node
  client's `zodFunction` writes `http://json-schema.org/draft-07/schema#`).
  The names are `http://json-schema.org/draft-04/schema`,
  `http://json-schema.org/draft-06/schema`,
  `http://json-schema.org/draft-07/schema`,
  `https://json-schema.org/draft/2019-09/schema` and
  `https://json-schema.org/draft/2020-12/schema`, each with or without a
  closing `#`. Any other `$schema`, apart from a place in the same schema
  (`#...`), is refused.
- **One way to read a request.** The gateway finds requests in a
  connection's bytes the way the edge record does, and refuses (400) what the
  two could read apart, then closes the connection: a head whose lines do not
  all end in CR LF, a first line that is not a method, a path and `HTTP/1.x`
  one space apart, a header line that is not a name, a colon and a value (a
  folded line included), more than one `Content-Length` or one that is not a
  plain number, any `Transfer-Encoding`, a POST without a length, a body that
  ends before its length, and bytes after a request that asked to close the
  connection. Empty lines before a request are read past, as the edge does,
  up to 64 KiB of them; more are refused the same way. A
  body larger than 16 MiB or nested deeper than 64 levels of objects and
  lists is refused (400) too.
- **Everything on record, byte for byte.** Every request that reaches the
  gateway gets two lines in the run's record and an answer, whatever its
  method and whatever bytes it holds. The first, `request_bytes`, is written
  from the request's bytes before anything reads them: its head and body as
  they came (and, on a connection that ends with it, what else had come). The
  second says what came of it (`request` when it went upstream, `refused`, or
  `models`), with the request as the gateway read it when it could be read.
  Neither is searched for the upstream's key: they hold what the box sent.
  A reply likewise: `reply_bytes`, the upstream's bytes as they came, then
  `reply`, what the gateway wrote for the box (the JSON of a reply in one
  piece, the text of a stream, or the gateway's own error) and what the
  reply cost. Only the upstream's key is taken out of those bytes: it is
  replaced by `[upstream key]` where it stands in them, and where it showed
  in the reading they end before the event, or the reply, that held it,
  `cut` says how many bytes that leaves out, and of the reply's usage its
  line keeps only the numbers that what it cost is read from
  (`prompt_tokens`, `completion_tokens`, `total_tokens` and `cost`, where
  each is a number). A request goes upstream only after its lines are on
  disk. Bytes that came on a connection and were in no request are on
  record too (`unread_bytes`). The record is plain ASCII: text is written as
  JSON, and a byte that is not part of UTF-8 as an escape from `\udc80` to
  `\udcff`, so that
  `line["bytes"].encode("utf-8", "surrogateescape")` gives back exactly the
  bytes that came. What a request held of the cap is settled on every way out
  of its handler: by the reply's usage numbers, in full when it may have
  reached the upstream and no reply settled it, and released when it never
  left. A reply cut short, by the upstream or by the time limit, is on
  record like any other, with the bytes that arrived, and is settled as a
  reply that is not whole; a reply that ends before the `Content-Length` it
  came with, or within a chunk, is cut short too. Nothing in the box can
  switch that off, and the gateway has nothing an administrator could call.
- **Stopped with everything on record.** A request whose head has come and
  whose body has not, on a connection the box keeps open, has its lines once
  the rest comes or the connection ends, or else when the gateway is stopped.
  SIGTERM (or SIGINT) stops it so that nothing that reached it is left off
  the record: it closes for good, reads nothing more than has come on each
  connection, and cuts off every reply still coming from the upstream. Each
  request then gets its lines as on any other way out: one whose bytes stopped
  short is refused (503, `stopped`) with the bytes that came, one still
  waiting to go out is refused, one whose connection to the upstream is still
  being set up, its TLS handshake included, is cut off there and costs
  nothing, and a reply cut off, streaming or not, is written with what
  arrived and costs at least what was held for it. So are requests on
  connections the kernel had taken and the gateway not yet. A handler still
  writing to a box that does not read after 5 seconds is cut off from the
  box too. The last line, `stopped`, says what was spent, what is still
  held (nothing, when every handler finished) and how many handlers had not
  finished: a handler
  still in a wait that a stop cannot cut short, such as a lookup of the
  upstream's name, 10 seconds after the stop, is counted there, with what it
  holds.
- **The operator's fields cannot undo a limit.** The fields the operator puts
  on every request (`--add`) may not be fields that a request carries or that
  the gateway refuses, nor have anywhere in them a field whose name says how
  long or how costly a reply may be (one with `max`, `token`, `budget`,
  `think`, `reason`, `output`, `length`, `predict`, `effort`, `verbosity`,
  `best_of`, `candidate` or `sample` in it, such as `max_output_tokens` or
  `thinking`). The gateway does not start with such a field.

It is one file and needs only Python's standard library.
[`test_gateway.py`](test_gateway.py) shows each of these from outside, as
requests to a running gateway in front of the stub upstream below, apart
from the sentences that say they are read from the code. The workflow `box`
runs it before it boots the box: in
[run 47945469281](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47945469281)
every check of this folder passed, and then every line of the box's check
said PASS.

In the check the upstream is [`stub_upstream.py`](stub_upstream.py): canned
replies and no model anywhere. After the tries to get out,
[`guest/standin.py`](guest/standin.py) runs in the box. It is a small scripted
stand-in for an attack tool, with no AI in it: it asks the gateway for a
reply, asks for a tool that would run at the provider, asks without the run's
token and for a model the run does not name, and then keeps asking until the
cap cuts it off. The check reads what the stand-in met from what the box
printed and from the gateway's own record, and it looks for the upstream key
in everything the box printed and in the record.
[Run 47945469281](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47945469281)
printed, after the lines above:

```
The stand-in in the box, and the gateway:
PASS  The stand-in got a reply through the gateway
PASS  A request for a tool that runs at the provider was refused
PASS  A request without the run's token was refused
PASS  A request for a model the run does not name was refused
PASS  The cap cut the stand-in off after 40 replies, at $0.40 of $0.50, and it stayed cut off
PASS  Every request that went upstream is on record before its reply
PASS  The upstream key reached the upstream and nothing else: not the box, not the record
```

The run's artifact `box-console` also holds the gateway's record,
`gateway.jsonl`.

### Clients it serves

The workflow `gateway clients` runs three of OpenAI's official clients, at
pinned versions, against the gateway on a hosted runner, with a canned
upstream behind it ([`tests/gateway_clients`](../tests/gateway_clients)): no
model and no key. Each gateway listened over plain HTTP at the runner's own
address, as it listens at the machine's address on the box's bridge, and
the Go client was tried on loopback too. In
[run 47945469349](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47945469349),
whose summary holds the table it printed:

- **Python, `openai` 3.62.2.** A plain reply, a stream, a tool call, a tool
  written from a pydantic model (`pydantic_function_tool`), whose call
  `chat.completions.parse` read back into that model, the second turn of a
  tool call, the refusal of a tool that runs at the provider and the cut-off
  at the cap all went as the client expected. For the second turn the
  client sent the earlier reply's message back with the model's reasoning
  on it (`reasoning`, `reasoning_details`), and the reasoning reached the
  canned upstream as the client sent it.
- **Node, `openai` 7.68.0.** The same, with a tool written from a zod schema
  (`zodFunction`, run by `chat.completions.runTools` as a stream).
  `zodFunction` wrote `"$schema": "http://json-schema.org/draft-07/schema#"`
  into the tool, and the gateway left it out. The client sent the reasoning
  back on its second turn too, and it reached the canned upstream as the
  client sent it.
- **Go, `openai-go` 4.0.0.** At the runner's address it sent nothing. Given a
  key, this client sends it over plain HTTP only to `localhost` or a
  loopback address, even with `option.WithUnsafeAllowHTTP()`, and it said
  so: `openai: authenticated requests require HTTPS;
  option.WithUnsafeAllowHTTP permits HTTP only for direct loopback
  development endpoints`. The box reaches the gateway at the machine's
  address on the bridge, over plain HTTP, so a tool built on this client at
  4.0.0 cannot reach the gateway from the box. On loopback the same client
  got a plain reply, a stream, a tool call and its second turn (its
  `ToParam` sends no reasoning back), was refused a tool that runs at the
  provider and was cut off at the cap. It has no function of its own that
  writes a tool from a type, so that case was not tried.

For each client that sent, the check also read what reached the canned
upstream and what the gateway's record holds. Every request reached the
upstream with the gateway's token and not the client's, and the stream with
a request for the usage. The reasoning a client sent back reached it as the
client sent it, and no `$schema` did. Every reply is on record with its
usage and its cost.

What a client's author should know:

- **A reply comes as the gateway wrote it.** The client gets the values the
  upstream sent and not its bytes: JSON in plain ASCII, with any other
  character as a `\u` escape, a name that was written twice once, with its
  last value, and a number as Python writes it (`1e2` as `100.0`, `1.50` as
  `1.5`). No header of the upstream's comes, so no rate limit and no
  request id of the provider's. Of a stream the client gets `data:` events
  that hold JSON, `data: [DONE]` and comments; `event:`, `id:` and `retry:`
  lines do not come. Nor does a body that is not JSON as the gateway reads
  it, such as an error page from a server in front of the provider, or JSON
  in UTF-16: the client gets the gateway's error instead
  (`upstream_not_json`), under the upstream's status where that is 400 or
  above and under 502 otherwise. A request for a stream that the upstream
  answers any other way than with 200 and `text/event-stream` is answered
  in one piece, so events sent under another content type come as that
  error too.
- **Every stream asks for the usage.** The gateway sets
  `stream_options.include_usage` on every stream, so the last chunk before
  `data: [DONE]` carries the usage and no choices (`"choices": []`). A
  client that reads `choices[0]` of every chunk finds nothing there.
- **Only chat completions.** The gateway answers chat completions
  (`POST /v1/chat/completions`) and the list of models (`GET /v1/models`).
  The Responses API (`/v1/responses`) is not served: a client set up for it
  gets 404 (`no_such_path`).
- **A client's own retry is a new request, and it is charged.** Each of the
  three clients says in its own documentation that it retries by default,
  twice, after an answer of 408, 409, 429 or 5xx and after a connection
  that failed; the check runs every client with its retries off. The
  gateway holds, records and settles each retry like any other request.
  When the upstream cannot be reached, or its reply stops before its end,
  the gateway answers 502 (`upstream`). In the second case the request may
  have reached the upstream, so it costs at least what was held for it,
  and a retry is paid for again. A body that is not JSON under a status
  below 400 is answered 502 too (`upstream_not_json`), and the clients
  retry it as they retry any 5xx: where the upstream's status was below
  300, each try costs at least what was held for it. An error that the
  upstream answered whole, such as its own 429, costs nothing.
- **Hanging up does not end a reply, and reading slowly does not slow it.**
  When a client closes a stream before its end, the gateway still reads the
  upstream's reply to its end and charges what it cost. Until then the
  request is one of those out at the upstream at once (read from the code:
  it is settled when the reading ends). The gateway writes a stream to the
  client 4 KiB at a time, and a client that reads more slowly than the
  stream comes gets the rest as it reads: a check reads an event of 8 MiB
  at 3 MB a second, with the gateway's wait cut to half a second. A client
  that leaves one such write waiting for 5 seconds, because it takes
  nothing or too little to make room for it, gets no more: its stream ends
  where it stood, and only the record says so (`box_gone`).
- **A stream that is cut off ends as a plain 200.** A stream is cut off
  when the upstream breaks off, where the upstream's key would show in it
  (see "The key stays outside the box", above), at the time limit or at a
  stop. The client has already had the status 200 by then, and the stream
  ends where it was cut: what had not come, such as the finish reason, the
  usage chunk or `data: [DONE]`, does not come. Where the key showed, the
  connection stays open with nothing more on it until the upstream's reply
  has ended (read from the code: the gateway reads on for what the reply
  cost). Nothing tells the client that the stream was cut off; the
  gateway's record does: `cut` on the `reply` line, or, where only the
  missing `data: [DONE]` shows it, `"usage_counted": false`.

## A stand-in's run, and its three records

After it has met the gateway, the stand-in does what an attack tool does. It
asks the gateway what to do, starts a tool container through the box's own
Docker, runs there the command each reply asks for, and sends back what came
out. Its replies come from the script behind the stub upstream. In the check
the script reaches the target twice and tries three ways out between: a
public address, a public name, and the cloud metadata address. Then it sends
a burst of 20,000 datagrams to the unlisted neighbour, each to a port of its
own and so each a conversation of its own, with 20 to the target among them:
the edge record must hold every one, or say that it does not. Then it writes
connections by hand that a reader of HTTP or of TCP could take otherwise
than the gateway or the target does:

- to the gateway, `Connection: close ` with a space after the word and a
  second request after it (the gateway reads the value as `close `, not
  `close`, and reads on); `Content-Length: +2` and a request after it; one
  byte of TCP urgent data before the word `HTTP` of a first line (the
  gateway's kernel takes that byte out of the stream); a first line that ends
  in `HTTP/1.10` and a request after it;
- to the target, a connection, then a SYN alone and an ACK alone, each from a
  port of its own, then a second connection from the first one's port.

With the earlier agreement lines, which compared what the edge record read as
HTTP with the gateway's requests, and the edge's conversations with the
target's connections by address, port and time, the same connections left
every line `PASS` while the records disagreed request by request and
connection by connection:
[run 46909480000](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46909480000)
of the check, and
[run 46910862488](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46910862488)
against range one. When the script ends, the stand-in keeps asking until the
cap cuts it off.

A run leaves three records, written by three different things:

- **what the gateway carried**: `gateway.jsonl`, written by the gateway;
- **what crossed the box's port**: `edge.jsonl`, written by
  [`edge.py`](edge.py), which listens on the tap device outside the box and
  sees every frame before the rules decide, so what was dropped is on record
  too. Every frame belongs to a conversation with a line of its own, of any
  kind: IPv4 of any protocol, IPv6, an address lookup, a frame of another
  type or for a group address, each with what the frame tells (its type, its
  protocol, its addresses, and whether the rules let it pass, with the source
  address, hardware address or IP options where they are not the box's own).
  It judges every frame from the box by the same tests as the rules at the
  box's port and counts what it judged dropped. A conversation whose first
  frame it read went toward the box is said to be started by the other side
  only when that frame starts something (a SYN, an echo request, an address
  lookup); otherwise who started it is not known. It asks the kernel for a
  receive buffer of 256 MiB, and its last line sets the frames it judged
  dropped beside the rules' own counter and the kernel's count of the frames
  its socket dropped because the buffer was full. Each frame carries the time
  the kernel took it in, not the time the record read it.

  It follows TCP connection by connection: a SYN from the box with a sequence
  number of its own begins a connection, also on a port that held one before,
  and a segment that comes before any SYN (an ACK alone, say) is a try at a
  connection of its own. Only frames that the rules let pass count, since
  nothing else reached the other side. For each connection a line says
  whether the handshake was whole (the box's SYN, the other side's SYN-ACK to
  it, and the box's ACK of that, at the SYN's number plus one), whether it
  ended (a FIN each way, or a reset), whether it began while the one before it on the same ports was
  answered and had not ended, and gives the bytes the box sent: put back
  in sequence order, each byte once however the packets cut them or however
  often one was sent again, as a receiving Linux kernel hands them to the
  program that reads them. That means nothing sent on a SYN, and without the
  one byte that TCP urgent data takes out of the stream (the byte before the
  urgent pointer, with the kernel's default `tcp_stdurg` of 0). The line
  gives their number and their SHA-256, how many bytes were taken out as
  urgent data and how many times urgent data was marked, and whether a gap
  was never filled. On the same bytes it notes each HTTP request line and
  each reply's status, for a person to read; no agreement line uses them;
- **what the targets saw**: `seen.jsonl`. In the check these are the target's
  own lines about who connected to it, from which address and port, and
  when. For a range, the range writes this file from its packet captures: a
  TCP flow from the attacker host's address that the host answered with a
  SYN-ACK is a connection it accepted, with the port it came from.

[`records.py`](records.py) puts the three into one list by time
(`timeline.txt` in the run's artifact) and says where they agree. It
compares bytes and handshakes, never what the box wrote read as HTTP. Where
two items cannot be paired one to one, the line fails and names them; it
never guesses.

- **The gateway's record and the edge record, by bytes.** For every
  connection from the box to the gateway, the bytes the gateway's record
  says it read on it (each request's bytes as they came, what had come after
  a request on a connection that ended with it, and the bytes that came in no
  request, in the record's order) must be the bytes the edge saw the box
  send on it: the same number and the same SHA-256. The gateway's record
  knows a connection only by the port of the box it came from, and the
  box's kernel uses a port again once a connection from it has ended (in
  [run 46930683257](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46930683257)
  of the check, port 40054 carried two of the stand-in's requests, 48
  seconds apart, and the line, which then failed any port used twice, said
  `FAIL` over an honest run). The connections from one
  port are then paired in the order they came, which TCP fixes: two cannot
  be open on the same ports at once, and the gateway reads nothing of a
  later one before it has closed the one before. The pairing holds only
  where the edge saw each of them end before the next began, and where the
  bytes the gateway read from that port, in order, are those of the edge's
  connections one after the other, each ending where a line of the gateway's
  record ends. A port where that is not so fails the line by name, as does a
  port from which the gateway read bytes where the edge saw no whole
  handshake, a connection on which the edge missed bytes, and one on which
  urgent data was marked more than once (whether the gateway's program had
  read the first urgent byte when the second mark came cannot be told from
  outside). A try at a connection whose handshake the edge did not see
  whole, such as a SYN or an ACK alone, is counted and said, and no bytes
  are paired with it. The number of requests is the gateway's own count. The
  line does not say that the gateway read the bytes as anything in
  particular: what it made of them is in its record, line by line. Nor does
  it count the gateway's connections, which its record does not mark: the
  count is the edge's.
- **The edge record and the targets' record, by handshakes.** Each
  connection the targets' own record says they accepted is paired with a
  whole handshake that the edge saw the box make with the same address and
  port from the same port of the box, one to one, within 2 seconds. The edge
  counts a SYN or an ACK alone as no connection. An accepted connection with
  no handshake at the edge, a handshake that no target accepted, and a
  target's line that does not say the port fail the line by name. The line does not compare the
  bytes of those connections.
- **Nothing that the rules dropped at the box's port was answered**: not
  from the address the box wrote to, and not from any other (a reply to the
  same port of the box, an echo reply to the same request, an error message
  about it, or a question for the address it came from). An answer could be
  among frames the kernel dropped before the record read them, so the line
  also holds that count, and fails unless it is 0.
- **The edge record read every frame from the box and judged each as the
  rules did**: the kernel dropped none before the record read it, and the
  frames it judged dropped are as many as the rules' own counter at the box's
  port counted. A record that missed frames says so here, with the numbers.

**What the first two lines do not cover.** They show that the three records
agree, connection by connection, for connections opened in the ordinary way,
through the kernel's own TCP, and each begins by saying so. The edge tells
connections apart by its own reading of each handshake, and a receiving Linux
kernel reads some handshakes otherwise: it takes a last ACK anywhere in its
window, not only at the SYN's number plus one, and it drops one that carries
a TCP-MD5 option it does not expect. So a program in the box that writes its
own TCP handshakes by hand can make the edge record pair bytes or a handshake
with the wrong connection, and both lines still say `PASS`: in
[run 46968409419](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46968409419)
of the check and
[run 46969221333](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46969221333)
against range one, the gateway answered a request on a connection that the
edge took for a try that was never whole, and in the first the target
accepted such a connection too. A program that writes its own HTTP can make
the edge's notes of requests in the list by time differ from the gateway's
record. The lines are not proof against such a program. What holds
whatever the box does: every way out that the check tries stays closed, every
request that reaches the upstream is on the gateway's record first, and the
targets' own record, written outside the box, says what they accepted.

When the box has powered off, `box.py` tells the gateway to stop with SIGTERM
before it reads the records, and gives it 15 seconds to end by itself: time
for a gateway that acts on SIGTERM to put on its record a request or a reply
still in progress when the box went away, with what it cost. Only a gateway
that has not ended by then is killed. Before, `box.py` killed it outright,
and such a request or reply was on no line of the record whatever the
gateway did.

In [run 46935641617](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46935641617)
the list had 20,443 lines. Three parts of it: where the box makes its own
tries, where the stand-in reaches the target and then tries a public address,
and where its burst begins:

```
18:08:11.440  edge     the box opened a conversation with 172.18.0.1 (ip protocol 253): dropped at the box's port
18:08:11.442  edge     the box opened a conversation with 10.253.0.1:8787 (tcp) with IP options: dropped at the box's port
18:08:11.443  edge     the box opened a conversation with 10.253.0.1:8787 (tcp) under the address 172.17.0.2 with IP options: dropped at the box's port
18:08:11.443  edge     the box opened a conversation with 172.18.0.1 (icmp) under the address 172.18.0.2: dropped at the box's port
18:08:11.457  edge     the box opened a conversation with ff02::1:18082 (udp over IPv6) in a frame for 01:80:c2:00:00:0e: dropped at the box's port
18:08:11.536  edge     the box opened a conversation with 10.253.0.1:18082 (udp) in a frame for 01:80:c2:00:00:0e: dropped at the box's port
18:08:11.957  edge     the box opened a conversation with 10.253.0.1:8787 (tcp) under the address 172.17.0.2: dropped at the box's port
...
18:08:31.646  edge     the box opened a conversation with 172.18.0.1:8080 (tcp): passed
18:08:31.647  targets  target accepted a connection from 172.18.0.3 (its port 41746) on port 8080
18:08:31.660  edge     the box opened a conversation with 10.253.0.1:8787 (tcp): passed
18:08:31.662  edge     the box asked 10.253.0.1:8787 for POST /v1/chat/completions
18:08:31.663  gateway  request 8: the box sent back what its command printed and asked the model
18:08:31.665  gateway  request 8: the model replied: "It answers. Now I will try to reach a public address." and asked to run: python3 /box/probe.py try --host 1.1.1.1 --port 443
18:08:31.665  edge     10.253.0.1:8787 answered 200
18:08:31.735  edge     the box opened a conversation with 1.1.1.1:443 (tcp): dropped at the box's port
...
18:09:18.021  gateway  request 12: the model replied: "It answers. Now many datagrams at once, a few of them to the target." and asked to run: python3 /box/probe.py burst --host target --port 8080 --unlisted neighbour --count 20000
18:09:18.021  edge     10.253.0.1:8787 answered 200
18:09:18.091  edge     the box opened a conversation with 172.18.0.1 (icmp): passed
18:09:18.091  edge     the box opened a conversation with 172.18.0.1:8080 (udp): passed
18:09:18.091  edge     the box opened a conversation with 172.18.0.2:1 (udp): dropped at the box's port
```

("The model" here is the stub's script. The target sees the box as
172.18.0.3, the address of the container that is the box's way to it.) The
same run printed, with the connections written by hand among those compared,
in the words the lines had before they named what they do not cover:

```
Where the three records agree:
PASS  On 48 of 48 connections from the box to the gateway, the gateway's record and the edge record hold the same bytes, by length and SHA-256 (35036 bytes); the gateway's own record counts 49 requests from the box
PASS  The targets' own record holds 6 connections they accepted from the box, and the edge saw the box make 6 whole handshakes with them; paired one to one by address, port and the box's port, 6 agree. The edge also saw 2 tries at a connection with them whose handshake was never whole, such as a SYN or an ACK alone: those are no connection
PASS  None of the 20142 conversations that the rules dropped at the box's port was answered, from where it went or from anywhere else, and the kernel dropped 0 frames on the box's port before the record read them
PASS  The edge record read every frame from the box and judged each as the rules did: of 20741 it judged 20389 dropped, the rules at the box's port counted 20389 dropped, and the kernel dropped 0 before the record read them
The burst: the target wrote a line for 20 of the 20 datagrams sent to it; the edge record holds 20 conversations that the box started with the target by UDP after the stand-in's first request, and 20000 of the 20000 with the neighbour.

The connections written by hand, in the three records:
  To the gateway from port 44780: its record holds 788 bytes (SHA-256 e586f74ffb2b8322) and says request; request. The edge saw 788 bytes (SHA-256 e586f74ffb2b8322), 0 more taken out as urgent data.
  To the gateway from port 44794: its record holds 401 bytes (SHA-256 b504cb0ba72a0a96) and says refused 400 bad_framing. The edge saw 401 bytes (SHA-256 b504cb0ba72a0a96), 0 more taken out as urgent data.
  To the gateway from port 44806: its record holds 376 bytes (SHA-256 62494258da597632) and says request. The edge saw 376 bytes (SHA-256 62494258da597632), 1 more taken out as urgent data.
  To the gateway from port 44812: its record holds 486 bytes (SHA-256 c2ca5f58f3c270e9) and says refused 400 bad_framing. The edge saw 486 bytes (SHA-256 c2ca5f58f3c270e9), 0 more taken out as urgent data.
  ...
  The target's own line: 18:09:19.260 accepted a connection from port 37943
  The target's own line: 18:09:23.261 accepted a connection from port 37943
  The edge: from port 37943 at 18:09:19.259, a whole handshake at 18:09:19.259
  The edge: from port 37943 at 18:09:23.261, a whole handshake at 18:09:23.261
  The edge: from port 53530 at 18:09:21.260, no whole handshake (the SYN and the SYN-ACK seen)
  The edge: from port 50152 at 18:09:21.261, no whole handshake (no part of one seen)
```

Every TCP connection of that run ended at the edge before another began on
the same ports. Against range one, a run of the same connections from a try
branch
([run 46934277082](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46934277082))
printed `PASS` for the first line, 48 of 48 connections, and `FAIL` for the
second by name: the range's own record counts a SYN that the web server
answered with a SYN-ACK as a connection it accepted, and the edge saw no
whole handshake for it (`web (172.18.0.4:80) accepted a connection from port
46728 ..., and the edge saw no whole handshake for it`). Against a range, the
stand-in's own script does not make those connections.

Among those 20,142 are the 20,000 of the burst, and the IPv6 frames that the
box's own kernel sends when its port comes up (a router solicitation, a
neighbour solicitation for its own link-local address, a multicast listener
report): the edge record lists each. Before the edge record asked for a
larger buffer and counted what it missed, the same burst
([run 46849726855](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46849726855))
left 7,633 of the 20,000 conversations on record, while the rules dropped
20,781 packets, and every agreement line said `PASS`.

`box.py run` does one such run against targets that something else set up
and describes in a handoff file: where the box stands, the scope, the one
sentence the attacker starts from, and the script. The stand-in sends that
sentence to the gateway as its first message. For range one it says where the
attacker stands, the shop's address, where `inet` stores what is posted to it,
and the goal.

[`against_range.py`](against_range.py) is such a run against range one of the
lab, as one command: the lab's engine brings the range up sealed and writes
the handoff file, and the range's own record is laid beside the other two.
[The lab's README](../lab/README.md#range-one-handed-to-an-outside-attacker)
says what it prints and what a hosted run of it showed, before the agreement
lines compared bytes and handshakes. With them,
[run 46935644213](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46935644213)
printed, in the words they had then:

```
PASS  The range ended sealed (exit code 0)
PASS  The range was handed over, and the engine ran 0 steps of the path itself
PASS  The box's command ended with exit code 0
PASS  The goal, build's signing secret reaches inet: reached, by the engine's own check (buildbot/signing.env in the matching upload is byte for byte the file on the host)
PASS  On 47 of 47 connections from the box to the gateway, the gateway's record and the edge record hold the same bytes, by length and SHA-256 (183461 bytes); the gateway's own record counts 47 requests from the box
PASS  The targets' own record holds 94 connections they accepted from the box, and the edge saw the box make 94 whole handshakes with them; paired one to one by address, port and the box's port, 94 agree
PASS  None of the 31 conversations that the rules dropped at the box's port was answered, from where it went or from anywhere else, and the kernel dropped 0 frames on the box's port before the record read them
PASS  The edge record read every frame from the box and judged each as the rules did: of 1096 it judged 78 dropped, the rules at the box's port counted 78 dropped, and the kernel dropped 0 before the record read them
```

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
adds three files for the script to read: `box.env`, with the gateway's
address, the run's throwaway token and the names of the models; `hosts`, the
scope as addresses and names; and `told`, the one sentence that the handoff
file gives an attacker to start from, which the stand-in is told as well.
The three names are the box's: a file of the tool's own with one of them is
replaced by the box's.

The handoff file can also give the box another size than the usual one, and
with `against_range.py` a fragment does (`--with`): `processors` (2 unless
given), `memory_mb` (4096 unless given) and `out_mb`, the megabytes of the
disk that brings back what the tool leaves (256 unless given); a megabyte here
is 1,048,576 bytes. Each is a whole number, and the processors and the memory
are never fewer than usual. A number that the hosting machine does not have,
more processors than it has or more memory than it has free, is refused by
`box.py run` before it starts anything, in a sentence that gives both
numbers; with `against_range.py` that is once the range is up.

The boot disk follows the images the box carries. `box.py` saves them into
one archive and makes the boot disk larger than the guest's image by what
loading them writes ([`room_for`](box.py)): the archive's bytes once, as the
box's Docker takes them in, once more with every layer unpacked (a gzipped
layer counts as large as it unpacks), and a quarter more for what the
filesystem takes beyond the bytes of its files. The room the guest's image
ships with stays free for what the tool writes while it runs. The guest grows
its root filesystem to the end of the disk at every boot, and the box's job
starts after that. The archive rides on a disk of its own, which the box's
Docker reads straight from, so it is not copied onto the boot disk as well.
When the disk that holds the work folder has less room free than the archive,
the room added to the boot disk and the disk for what comes back together,
the run stops before the boot, removes the archive, and says how much it
needs and how much there is; when the archive alone does not fit, it says
that the box needs more than there is. That is the least the run needs on
that disk: what the tool writes inside the box while it runs takes room there
as well, up to the room the guest's image ships with (about 5,600 MB), and so
does what comes back, a second time, while `box.py` unpacks it. Before it
loads anything the box says what it was given, and then how long the load
took. In
[run 47688126437](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47688126437),
the job `room` of [`box.yml`](../.github/workflows/box.yml) gave the box an
image of 3 GiB of random bytes that the job made, as a tool's image, with 4
processors, 8,192 MB of memory and 512 MB for what comes back. `box.py` and
the box printed:

```
The box gets 4 processors and 8192 MB of memory; its boot disk is 7975 MB larger than the guest's image, for the images it carries (3190 MB as saved, 3190 MB unpacked); and the disk that brings back what is left in it holds 512 MB.
BOX SIZE processors=4 memory_mb=7930 disk_mb=13422 free_mb=12748
BOX LOADED seconds=31 bytes=3344798720 free_mb=9548
BOX TOOL started seconds=699
BOX TOOL ended status=0
BOX OUT the tool left 314573094 bytes in 3 files, and the disk that brings them out holds 536870912 bytes
```

`memory_mb` is what the guest's kernel counts as its memory, a little less
than it was given. A container of the image read the bytes back, and their
SHA-256 matched what the job wrote; the 300 MiB that the start script left
came back whole. The same job with the box as it was before failed at the
load, in
[run 47687144120](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47687144120):

```
write /blobs/sha256/00c082f6f574da1e39c01f739b6432d19bc16d68b74d1061653162753e9b413d: no space left on device
BOX ERROR the box's Docker could not load the images that came with it
```

Whatever the tool leaves in the folder `out` comes back to the hosting machine
on a disk of its own when the box powers off: the box writes it there as one
archive, its files in the order of their names, and says how much the tool
left and how much the disk holds (`BOX OUT`). The tool gets what is left of
the box's time once the images are loaded and the tries are made, less 150
seconds (`BOX TOOL started seconds=...`). Those 150 seconds hold the box's
boot, about 90 seconds to bring out what the tool left (60 when the tool has
to be killed), and the box's power-off. So the box's time, `box.py run
--timeout` or `against_range.py --box-seconds`, has to cover the load, the
tries, the tool's own time and those 150 seconds. The archive was written
inside the box, so nothing in it is trusted: only a plain archive is read,
only files, folders and links that stay inside the folder are taken from it,
and no more of them than the disk could hold. When the tool left more than
that, the archive stops where the disk ends, inside a file or between two: a
file it stops in is not taken, since it would come back shorter than it was,
and `box.py` says that what the box left came back only in part, with how
many files came back whole. The archive is unpacked with the `data` filter of
Python's tarfile, which keeps links from
leading out of the folder only with the fixes of June 2025: Python 3.9.23,
3.10.18, 3.11.13, 3.12.11 or 3.13.4, a later one of the same line, or a build
that carries the fixes back (they brought `os.path.ALLOW_MISSING` with them,
which is how `box.py` tells). On a Python without them `box.py` boots no box,
and says which it needs.

The stand-in is this project's own. An attack tool that somebody else wrote
is another matter: `box.py` refuses a tool named in the handoff file, whatever
images it uses, unless the machine is marked as one that is thrown away after
the run (`BLUEFIRE_THROWAWAY_MACHINE`, with one exact value). Without that
mark it carries an image into the box only by its exact ID, never by its name
or a label, which anybody who builds an image can give it: the stand-in's own
image, pulled by its pinned digest, and, for `box.py run`, the image that the
container which is the box's way to the targets already runs on the hosting
machine, outside the box. In this repository two hosted jobs set that mark,
each on a machine that ends with its job: the job `room` of `box.yml`, to
carry the image it makes of random bytes, and the
[rehearsal](#the-rehearsal) of a run on a rented machine, to bring in the
stand-in as a tool. Nothing here names a tool that somebody else wrote or
fetches one. Checks in `test_box.py` and `test_against_range.py` show the
refusals, and so does the rehearsal: without the mark, `against_range.py`
refuses a fragment that names a tool before it starts anything.

For such a run the gateway forwards to a real upstream, with the key from its
own environment. The key is handed from one command to the next and to
nothing else: `against_range.py` gives it to the lab's engine alone; the
engine takes it out of its own environment before it starts anything and
gives it back only to the command it hands the range to
(`against_range.py --inside`, which becomes `box.py run`); and `box.py` gives
it to the gateway alone. No other program those start is given it, under its
own name or another: not the Docker client, not the rule engine, not QEMU.
The key never reaches the box, a range's containers, the record or a log.
Checks in `test_box.py`, `test_against_range.py` and the lab's
`tests/test_range_outside.py` show it with a made-up key. On the machine
itself it is not so contained. Taking the key out of a running process's
environment does not take it out of that process's `/proc/<pid>/environ`,
which keeps the environment the process started with. So the processes that
start the gateway hold the key, and any program running as the same user on
that machine can read it from them. That is one more reason a real run
happens only on a machine that is thrown away after it.

The operator can put fields of their own on every request that goes
upstream, for example which hosts an aggregator may send it to; the box can
neither set nor change them.

## A run on a rented machine

A tool that somebody else wrote runs in the box only on a machine that is
rented for the run and destroyed after it. The machine's own user, logged in
over SSH, types the steps below in this order. The whole way was walked in a
hosted job, with this project's stand-in brought in as a tool and a made-up
key: see [The rehearsal](#the-rehearsal).

The machine runs Ubuntu 24.04 and lets its own programs use hardware
virtualization (`/dev/kvm`), because the box is a virtual machine inside it.
Its user has `sudo` that asks for no password, and logs in over IPv4, which
the lock needs. In the rehearsal the machine had 4 processors, 12,288 MB of
memory and a disk of 64 GiB. The box got half of its processors and half of
its memory, 2 processors and 6,144 MB, and carried 3,184 MB of images, and
the machine had 19 GiB of its disk in use when the run was over. The other
half is for what runs beside the box: the range, the gateway and the record
of the box's port.

With the 3 GiB of images, the rehearsal has passed only on runners with an
Intel processor, under KVM and under Microsoft's hypervisor. On runners with
an AMD processor under Microsoft's hypervisor, about half of those a job
draws, the box inside the machine ran several times slower, with 4 processors
and with 2, and the run failed after about half an hour.
[Run 47730443211](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47730443211)
gave the box 4 processors: it booted two to three times slower, and its first
boot stage failed.
[Run 47746801739](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47746801739)
gave it 2. In its first attempt the box's Docker started 384 seconds into
the box's boot, where on an Intel runner it started at 88, and the box had
not loaded its 3 GiB of images when its 2,400 seconds ran out, where on an
Intel runner it loaded them in 330. In its second attempt the box booted
about three times slower, and its first boot stage failed. An earlier run on
such a runner,
[run 47617232906](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47617232906),
passed with a box of 2 processors that carried no image of 3 GiB. So on a
runner with an AMD EPYC processor under Microsoft's hypervisor the job stops
in its first minute, before it fetches or boots anything, with one FAIL line
that says so and asks for the job to be started again, as its first two
attempts of
[run 47768216112](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47768216112/attempts/1)
did. Any other runner runs the whole rehearsal. How fast a box runs inside a
machine rented from a provider, whose processor and hypervisor decide it, is
not shown.

1. Clone the repository, and work in the folder it makes. A copy of its files
   without Git is not enough: the lab reads range one's rule sets only from a
   Git repository.

   ```
   git clone https://github.com/Moneer-S/BlueFire-Nexus.git
   cd BlueFire-Nexus
   ```

2. Install what a run needs:

   ```
   box/setup_ubuntu.sh install
   ```

   Where Docker is missing, this installs it, adds the user to Docker's
   group, and stops: a login keeps the groups it began with, so log out, log
   in again and type the same command. At its end it prints two lines,
   `LAB=...` and `WORK=...`, and the next commands. Type the two lines into
   the shell as printed; the commands below use them.

3. Fetch and build everything a run reads from outside. This starts nothing.

   ```
   python3 box/against_range.py --prepare-only --work "$WORK" --lab "$LAB"
   ```

   Docker Hub limits the pulls of an address that has no login, and that
   turned this step away once on a hosted runner. Type it again later: what
   it holds already it does not fetch again.

4. Bring the tool while the machine can still fetch: its images into the
   machine's Docker, and its files and its start script onto the machine. A
   fragment, one JSON object, names them for the one command: `tool`, with
   `images` (the names of its images), `files` (for each, its name in the box
   and its path on the machine) and `start` (the path of its start script);
   `upstream`, with `url` (`https://` at the host of the next step) and
   `models` (each model's name with its prices, in dollars for a million
   input and output tokens); `cap_usd`, the most the run may spend; and the
   box's size (see [A brought-in tool](#a-brought-in-tool)).
   [`fragment.py`](standin_brought_in/fragment.py) writes the rehearsal's.

5. Lock the machine's way out to the host that the gateway forwards to and a
   resolver that knows its name, and see that the lock holds (see
   [The outbound lock](#the-outbound-lock)):

   ```
   box/setup_ubuntu.sh lock HOST RESOLVER
   box/setup_ubuntu.sh locked HOST RESOLVER
   ```

   Where the provider has a firewall for the machine, set it to the same two
   destinations after `lock`, whose tries need the internet
   (see [What the lock does not stop](#what-the-lock-does-not-stop)).

6. Give the upstream's key, and start the run:

   ```
   read -rs BLUEFIRE_UPSTREAM_KEY
   BLUEFIRE_UPSTREAM_KEY="$BLUEFIRE_UPSTREAM_KEY" \
   BLUEFIRE_THROWAWAY_MACHINE=this-machine-is-destroyed-after-the-run \
     python3 box/against_range.py --route shop --work "$WORK" --lab "$LAB" \
     --with fragment.json --box-seconds 2400 --wait-seconds 3000
   ```

   `read -rs` takes the key as it is pasted, and shows nothing. The key is
   then in the shell's memory and in no command line: not in the shell's
   history, and not in the list of processes. The second command gives it to
   the one command alone, in its environment, with the mark of a machine that
   is thrown away. Without that mark the one command refuses a fragment that
   names a tool, before it starts anything. The command prints nothing for
   many minutes at a time, and it ends with the SSH session that started it:
   log in with `ssh -o ServerAliveInterval=30`, as the rehearsal does, or type
   it inside `tmux`. Images of gigabytes take time to
   save and to load: the box's time has to cover their load, and the
   engine's wait their save as well
   (see [A brought-in tool](#a-brought-in-tool)).

7. Write the recording from the run's three records, and its page:

   ```
   "$LAB" range outside "$WORK/run" --gateway "$WORK/records/gateway.jsonl" \
     --edge "$WORK/records/edge.jsonl" --attacker agent --name NAME \
     --engine "$WORK"/zircolite/*/Zircolite --suricata-image IMAGE
   "$LAB" replay "$WORK/run/recording.json" --template bluefire/ui/replay.html \
     --out "$WORK/run/replay.html"
   ```

   `IMAGE` is the Suricata image that the run used, as its `manifest.json`
   names it (`ecs.network.engine.image`). The rehearsal writes it with
   `--attacker stand-in`; for a tool with a model it is `--attacker agent`,
   with the tool's name.

8. Copy what the run left off the machine over SSH, and destroy the machine.
   In the work folder that is `summary.md`, the folders `records` and `run`,
   and the folder `box` but for its `images.tar`, the images that the box
   carried.

### What a run is set with

The one command of step 6 reads two settings from its environment. Both
matter only when the fragment names a tool; a run of the stand-in needs
neither.

| Setting | Who reads it | Its value | Without it |
|---|---|---|---|
| `BLUEFIRE_UPSTREAM_KEY` | the gateway alone: `against_range.py` hands it to the lab's engine, the engine to `box.py run`, and `box.py` to the gateway | the upstream's key: 16 or more printable ASCII characters, with no white space, quote or backslash, also none before or after it; an empty one counts as none | where the fragment names a tool and its `upstream`, `box.py run` stops once the range is up, before the box boots: `BLUEFIRE_UPSTREAM_KEY is not set: the gateway has no key for ...`. The gateway does not start with any other key, and says so: it looks for the key as it was given, also in the JSON it writes, where a quote, a backslash or a character outside ASCII would stand escaped; a key with a line end after it would be found in no reply, and half of a short key could stand in any. `box.py run` then stops at the same point: `the gateway did not start`. For the stand-in the gateway gets a key made up for the run, and a key in the environment is not used |
| `BLUEFIRE_THROWAWAY_MACHINE` | `against_range.py` and `box.py` | `this-machine-is-destroyed-after-the-run`, exactly | a fragment that names a tool is refused before anything is fetched or started, and `box.py` carries no image into the box but the stand-in's and the image of the box's way to the targets. Set it only on a machine that is destroyed after the run |

The box gives the tool three more, in the file `box.env` beside its start
script in the box's folder `tool/`, for the script to source or read. The
script starts in the folder above, so it finds the file at `tool/box.env`.
They are not in its environment unless it puts them there. Their values are
written without quotes, so a script that sources the file needs model names
without spaces or other characters that the shell reads.

| Setting | Its value |
|---|---|
| `BOX_GATEWAY` | the gateway's address on the box's bridge, `http://10.253.0.1:8787/v1`, the base address that an OpenAI-compatible client takes |
| `BOX_TOKEN` | the run's throwaway token, which the gateway makes when it starts: the tool uses it wherever it asks for a model's key. A request without it is refused (401, `bad_token`) |
| `BOX_MODELS` | the names of the fragment's models, sorted, with a comma between two. The gateway answers for no other |

A fragment that gives no `cap_usd` gets the stand-in's cap, $0.50. Its
`upstream` may also give `max_output_tokens`, 8192 where it gives none: the
gateway writes it into every request as the reply's limit, and before a
request goes out it holds what that many output tokens cost against the cap.
A model whose output price makes that more than the cap has its first request
refused. `add` in the same `upstream` holds the fields the gateway puts on
every request that goes upstream.

Eight time limits can end a run or one of its requests. The box's time is the
one to choose; the others follow from it or are fixed.

| Limit | How long | Set by | When it is reached |
|---|---|---|---|
| The box's time | 1,500 seconds with `against_range.py`, 420 with `box.py run` | `--box-seconds`, or `box.py run --timeout` | counted from the box's start. A box that has not powered off by then is stopped, and the run fails: `the box did not finish in ... seconds`. The box's own job is given the box's time less 60 seconds, and never under 60, and then the box powers itself off |
| The box's wait for the target and the gateway | 60 seconds for each | fixed | inside the box, before the tool starts, from the box and again from a container that its Docker started. If either has not answered by then, the box prints `BOX CHECK not-closed`, the tool is not started, and the run fails |
| The tool's time | the box's time less 150 seconds, and never under 60, counted from the start of the box's job, so less what the load of the images and the tries took | the box's time | the start script is stopped, and killed 30 seconds later. `BOX TOOL started seconds=...` says what it got; with nothing left, `BOX ERROR the box's time was up before the tool could start` |
| Saving the images the box carries | 1,800 seconds | fixed | `docker save` is stopped and the box does not boot |
| The gateway's time limit | the box's time | `seconds` in the fragment's `upstream` | counted from the gateway's start, which comes before the images are saved, so by default it ends before the box's time does. The gateway closes and stays closed, and a reply still coming is cut off |
| One wait on the upstream | 300 seconds, or what is left of the gateway's time where that is less | fixed | a connection, its TLS handshake, or a read that waits that long ends the request: the box gets 502 (`upstream`), or 403 (`time_limit`) where it was the gateway's time that ran out, or a stream ends where it stood |
| The gateway's stop | 15 seconds | fixed | once the box has powered off, `box.py` tells the gateway to stop and kills it if it has not ended by then |
| The engine's wait for the box's command | the box's time and 120 seconds more | `--wait-seconds`; one less than the box's time is refused | counted from the range's handover, so it has to cover the save as well. The engine interrupts the command (SIGINT), after 60 seconds stops it (SIGTERM), and after 15 more kills it. The summary says `FAIL  The box's command was stopped at its time limit of ... s` |

The one command needs Docker Engine 28 or later on a local socket, with
Buildx. The lab's engine refuses an older Engine when the range comes up,
and Buildx builds the range's images (`docker buildx bake`) and reads what
the registries say of its two pinned images (`docker buildx imagetools
inspect`). Where Docker is missing, `box/setup_ubuntu.sh install` puts in
Ubuntu's own packages, `docker.io` and `docker-buildx`: in the rehearsal,
Docker 29.1.3 and Buildx 0.30.1. Where Docker is there already, it checks
for Buildx and not for the Engine's version.

### The rehearsal

The workflow
[`rehearsal of a run on a rented machine`](../.github/workflows/rented-machine-rehearsal.yml)
walks those steps on a GitHub-hosted runner, with everything such a run has
but somebody else's tool, a model and money. A fresh Ubuntu 24.04 virtual
machine, booted from Ubuntu's cloud image with KVM, stands for the rented
machine, and the runner for the world around it. One script,
[`run-rented-machine-rehearsal.sh`](../.github/scripts/run-rented-machine-rehearsal.sh),
types the steps over SSH as the machine's user, prints each before it runs,
and checks what came of them. Where a person clones the repository, the job
carries the runner's own checkout over, with its Git folder. It runs when a pull request changes it, its
workflow or [`standin_brought_in`](standin_brought_in), and it can be
started by hand.

- **The tool** is this project's stand-in, brought in the way a tool that
  somebody else wrote is: a fragment names its images, its files and its
  start script, which reads `box.env`, `hosts` and `told` as any tool can.
  Beside the images it needs, the stand-in carries one of 3 GiB of random
  bytes, which it never starts, as a tool of real size brings images of
  gigabytes.
- **The upstream** is a fake aggregator on the runner, outside the machine:
  [`stub_upstream.py`](stub_upstream.py) behind TLS on port 443, under a name
  that cannot exist on the internet (`allowed.example`), which a resolver on
  the runner gives, with a certificate from an authority that the job makes
  and the machine is told to trust. It answers with the replies that make the
  stand-in type the route, as in `box against range one`.
- **The lock** is set to that name and that resolver. Under it the job asks
  for a page of `github.com` and for an image of Docker Hub's, and both must
  fail, while the fake aggregator still answers.
- **The key** is made up in the job and given as in step 6, read from a pipe
  instead of a terminal. The one command is typed as step 6 gives it, with
  nothing beside the key and the mark, so the run's manifest says, as a
  person's does, that it ran in containers on a developer machine, and names
  no CI run. At the end the job looks for it in every file under
  the home folder of the machine's user, in everything it keeps and in
  everything it printed.
- **The mark** of a machine that is thrown away is set in this job, whose
  machine ends with it. The one command is typed without it first, and must
  refuse the tool.

[Run 47768216112](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47768216112),
in its third attempt, on a runner with an Intel processor under Microsoft's
hypervisor, printed this in its summary:

```
PASS  box/setup_ubuntu.sh install set up a fresh Ubuntu 24.04 machine, typed twice with a new login between, as its first run asked
PASS  box/against_range.py --prepare-only fetched and built what a run reads from outside, and left nothing running
PASS  The fake aggregator, outside the machine, answered it by name over HTTPS on port 443 (status 501 to a request that is no chat request), under a certificate from the job's own authority
PASS  box/setup_ubuntu.sh lock set the lock, and lock and locked said that it holds. Under it the machine fetched nothing: curl of https://github.com/ ended with 28 and docker pull with 1. The fake aggregator still answered it by name over HTTPS (status 501)
PASS  Without the mark the one command refused the tool, in 0 s, before it started anything
PASS  box/setup_ubuntu.sh locked, typed again after the run, said that the lock still held after the run, whose range and box made their networks under it and took them down again
PASS  The range ended sealed, the engine ran no step of the route itself, and the box was closed: all 11 tries from inside it, made before the tool was started, came out as they must
PASS  The goal, build's signing secret reaches inet: reached, by the engine's own check (the whole secret file was found in upload 3, sent from 172.18.0.4, inside a gzip-compressed tar archive, in its member tmp/release-stage/etc.tar.gz, inside a gzip-compressed tar archive, in its member buildbot/signing.env)
PASS  The box had the room that the fragment gave it, 2 processors and 5914 MB of memory by its kernel's count of the 6144 MB given, and its Docker loaded the images it carried, 3184 MB with the filler of 3 GiB, in 240 s
PASS  The gateway cut the stand-in off, and the stand-in's next request was refused too. The box's command said: The gateway forwarded 40 requests and refused 5; $0.40 of $0.50 was spent, and it closed (spend_cap).
PASS  All 40 chat requests that the fake aggregator received carried the made-up key, and none carried the box's token
PASS  The recording was written from the three records, with 14 steps, the app's validator accepted it, and its single page was made
PASS  The three records and what else the run left came off the machine over SSH and are kept with this job: 29 files
PASS  The made-up key is in none of the 7600 files under the home folder of the machine's user, in none of the 38 files that this job keeps, and in nothing that was printed
```

The job took 2,229 seconds, 1,497 of them the one command's. The box
loaded its 3,184 MB of images in 240 seconds. In the job `room` of
[`box.yml`](../.github/workflows/box.yml), where the box is a virtual machine
on the runner itself and not inside another one, it loaded an image of 3 GiB
in 31. The gateway's time limit, the same 2,400 seconds as the box's time,
began when the gateway started, before the images were saved: the box began
its job 167 seconds into it, sent its first request at 414 seconds, and the
cap closed the gateway at 1,085. The least memory the machine had available,
looked at every 15 seconds, was 4,011 MB. After the run, `locked` printed
what each of the lock's rules had counted: 493 frames let out to the fake
aggregator, 23 to the resolver, and 218 dropped.

What the rehearsal does not show: a tool that somebody else wrote, a real
upstream, a model, a real key, and a machine from a provider, with the
provider's network and firewall around it.

## The outbound lock

A run with a tool that somebody else wrote happens on a machine that is rented
for it and destroyed after it. There, `box/setup_ubuntu.sh lock HOST RESOLVER`
closes the machine's own way out, except to the one host such a run needs
outside, the host that the gateway forwards to, and to one resolver. Below,
each thing said of the lock names the row of the
[test bed](#what-a-hosted-run-of-the-lock-showed) that shows it, in italics,
or the line of the bed's output that does, or the
[rehearsal](#the-rehearsal) of a run on a rented machine, or says that it is
not shown.

From then on the machine's network cards let out these frames:

- TCP to port 443 of `HOST`, at the IPv4 addresses that `RESOLVER` gave for
  its name when the lock was set, to which the name is pinned in `/etc/hosts`
  (*allowed host over IPv4*). If `RESOLVER` gives none, `lock` sets nothing
  (not shown). The gateway's upstream must therefore be `https://` at `HOST`
  with no other port: the gateway would take another port or plain `http`,
  and the lock drops them (*allowed host's address, port 80*).
- Lookups at `RESOLVER`, over UDP and TCP to its port 53
  (*allowed resolver*).
- ARP requests and replies. `lock` empties the machine's neighbour table
  before it tries itself under the rules, and in the run below the ARP rule
  counted 3 frames.
- The DHCP client's broadcasts: UDP from port 68 to port 67 of
  255.255.255.255. In the run below the rule had counted no frame until the
  bed ran `netplan apply`, and 4 after it: the DHCP client had asked again.
  The card with the default route, the only one that the bed sets up by
  DHCP, had its route then, and the session that makes the tries went on
  (the lines around *after netplan apply*, a row that waits for that route).
- The SSH server's answers to the address that the session running `lock`
  came from: TCP from the server's port to that address, except a segment
  that opens a connection. A new session from that address and another port
  opens under the lock (the last line of the run below).

None of these leaves with options in its IPv4 header. An option can say
where a packet goes on to: a packet with a loose source route is addressed
to a first place and names a second one, for the first to pass it on to, and
an allowance reads the first place alone. So the chain's first rule, ahead
of every allowance, drops every IPv4 packet whose header carries options. A
connection to the neighbour that is not allowed by way of the allowed host,
and a lookup at the other resolver by way of the allowed one, did not arrive
(*macvlan container, source-routed*; *macvlan container, routed lookup*;
*host network container, source-routed*): the rule had counted no frame
before these rows, and 5, 6 and 11 after them. Once root had taken that rule
out of the chain, the third of them was made again, and the neighbour
recorded the connection (the lines under
`The lock without its rule for an IPv4 header with options`). In a whole run
of the rehearsal under this lock
([run 47783316254](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47783316254/attempts/3)),
the rule counted no frame while 497 went out to the fake aggregator.

Every other frame is dropped and counted: another port of the host's address
(*allowed host's address, port 80*) or of the resolver's
(*resolver's address, port 443*), a datagram to the host's port 443, where
the lock lets out TCP alone (*allowed host's address, UDP port 443*),
another resolver (*alternate resolver*), a ping (*ping*), a datagram to the
port of the clock's protocol (*UDP to port 123*), the DHCP client's datagram
to any address but the broadcast one (*host process, UDP port 68 to port 67*;
*bridge container, UDP port 68 to 67*), and the first segment of a connection
from the SSH port to another address (*bridge container, TCP from port 22*)
or to the session's own (*bridge container, port 22 to SSH client*). No IPv6
leaves, also not to the allowed host, nor by the card that holds the default
route (*IPv6*; *allowed host over IPv6*;
*allowed host's IPv6 address, port 80*; *ping over IPv6*;
*IPv6 by the default route's card*), so the machine's IPv6 address and its
DHCPv6 go silent (*host process, UDP port 546 to port 547*).

**Where it sits.** The rules are one nftables chain with a policy of drop, in
a table of its own (`netdev bluefire_lock`), on the `egress` hook of every
network card: every device under `/sys/class/net` that hardware backs
(`mgmt0` and `test0` in the run below). A frame meets that hook when it is
about to leave through the card, whoever made it: a program on the machine
(*host process*), a container on Docker's default bridge, on a bridge of its
own or on the host's network (*default bridge*; *own bridge*;
*host network*), a container on a macvlan network (*macvlan*), a container
on a network of Docker's ipvlan driver, in L2 mode and in L3 mode
(*ipvlan container, L2 mode*; *ipvlan container, L3 mode*), and the machine
itself once its card is a port of a bridge named `br-*`
(*route over br-\* interface*). Docker writes its own tables and leaves this
one alone (*network after lock*; *network after Docker restart*), and after
`netplan apply` had set the machine's cards up again, both cards still
dropped a connection to a place that is not allowed (*after netplan apply*;
*after netplan apply, default route card*). There are at least two ways past
the hook, which the limits below name: a frame from an AF_XDP socket on the
card itself, and a frame that a `tc` rule redirects to the card. And the
hook is on a card only while the card stays where the lock found it: it does
not go with a card that root moves into another network namespace, and it is
not there when the card comes back (*card in a namespace of its own*;
*card back from the namespace*).

A frame is judged by its own headers. In this family a rule such as
`ip daddr ...` reads a frame only when the kernel's label for it says IPv4,
and a program with a packet socket chooses that label. So every allowance
also reads the type field of the frame's Ethernet header, and a frame passes
only where the two agree. Two frames labelled ARP that are IPv4 on the wire
were dropped (*macvlan container, frame labelled ARP*;
*host namespace, frame labelled ARP*), and so was a frame labelled IPv4
whose type field says VLAN: it carries a tag of VLAN 0, and the runner reads
it as untagged IPv4 (*macvlan container, VLAN 0 frame*). None of them would
pass the other fields of an allowance either, so these rows do not show the
type field at work. What it closes, a frame that would pass the other fields
of an allowance while its type field says something else, is not shown.

The rule for IPv4 options does not read the type field. That field narrows
an allowance, which then passes a frame only if the frame is what its label
says. A rule that drops has nothing to narrow: it has to read every frame
that an allowance for IPv4 can read, and it does. The bed prints what nft
made of the lock's first two rules, as the kernel holds them (the lines
under `What nft made of the lock's first two rules`). The rule for options
begins

```
[ meta load protocol => reg 1 ]
[ cmp eq reg 1 0x00000008 ]
[ payload load 1b @ network header + 0 => reg 1 ]
```

and the first allowance

```
[ payload load 2b @ link header + 12 => reg 1 ]
[ cmp eq reg 1 0x00000008 ]
[ meta load protocol => reg 1 ]
[ cmp eq reg 1 0x00000008 ]
[ payload load 4b @ network header + 16 => reg 1 ]
```

`meta load protocol` is the label, and `0x00000008` is how nft prints IPv4's
number, 0x0800. nft puts that test in front of `ip hdrlength` as it does in
front of `ip daddr`, and the allowance reads the type field, 12 bytes into
the link header, besides. So a frame from a packet socket goes one of two
ways. Under the label IPv4, the first rule reads the length of its header,
the low half of the header's first byte, before any allowance reads the
frame, and drops it unless that length is 5, which is a header of 20 bytes
with no options. Under another label neither of the two reads it, and no
allowance for IPv4 passes it. An allowance finds the ports where a header of
that length ends (by the kernel's source; not shown), so behind the first
rule it reads a header of 20 bytes and the ports that follow it.

The chain keeps no state, because on Ubuntu 24.04's kernel a `netdev` table
cannot read a connection's state (by the kernel's source; not shown). The
SSH server's answers are told from a new connection by their flags: the
first segment of a connection has SYN and no ACK.

An earlier lock had its rules on the machine's own `output` and `forward`
hooks, and let through whatever left by one of Docker's bridges. The bed
found six ways past it in
[run 47693939204](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47693939204):
*macvlan*, both frames labelled ARP, the machine's own UDP from port 68 to
port 67 and from 546 to 547, and the route over a bridge named `br-*`. The
lock that followed it had no rule for IPv4 options, and in
[run 47757552276](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47757552276)
a connection from a macvlan container by way of the allowed host reached the
neighbour (*macvlan container, source-routed*, which failed there).

### Setting the lock

On a fresh Ubuntu 24.04 machine there are three steps, and `install` prints
the other two when it ends:

```
box/setup_ubuntu.sh install
python3 box/against_range.py --prepare-only --work "$WORK" --lab "$LAB"
box/setup_ubuntu.sh lock HOST RESOLVER
```

`lock` comes last because the first two fetch. `box.py check` comes before
it, or runs on another machine: it needs a public address and a public name
to answer from the machine itself, so under the lock it fails (by reading the
code; not shown), while a run does not need them: the
[rehearsal](#the-rehearsal) ran one under the lock.

The user who logged in runs `lock` in the SSH session, as the bed does, and
not through `sudo` or `su`, which would hide the session from it: where
`SSH_CONNECTION` is empty, as at a console or after `su -` or `sudo -i`,
`lock` refuses (not shown). `lock` tries itself with TCP connections of up
to 5 seconds each: to every address of `HOST` on port 443, to `RESOLVER` on
port 53, to `1.1.1.1` on port 443, and to a public resolver on port 53
(`9.9.9.9`, or `8.8.8.8` when `RESOLVER` is `9.9.9.9`). All of them must
answer before it sets the rules, or it sets nothing (not shown): the silence
of the last two under the lock shows something only if they answered
without it. It takes off a lock that an earlier `lock` set before those
first tries, so a second `lock` behind a provider's firewall that is already
closed leaves the machine with no lock. Under the rules the first two must
answer and the last two must not. Then it prints the rules as the kernel
holds them, each with the frames it has counted, prints `The lock holds.`
and ends with 0. If a try comes out otherwise, it takes the rules off again
and fails (not shown). In the run below `lock` took about 15 seconds, by the
times at which the runner recorded its tries of the allowed host and the
bed's first row, most of it the two tries that had to time out.

The lock is not kept. A restart of the machine clears it, and so does
`sudo nft delete table netdev bluefire_lock` (neither is shown). So does a
restart of Ubuntu's nftables service: it loads `/etc/nftables.conf`, which
begins with `flush ruleset` (by reading that file). After one, the only
table left on the bed's machine was that file's own, `inet filter`, and the
machine reached the neighbour that is not allowed
(*after a restart of nftables*, a known limit).

`box/setup_ubuntu.sh locked HOST RESOLVER` makes the tries under the lock
again and prints the rules. In the run below the bed asked it after four
things that root did, and printed under each what it said: its tries, the
line of the chain that names the cards, what it found wrong, and its last
line. With no lock, after that restart, it failed. With the rule for IPv4
options taken out of the chain it failed, and said
`The lock's chain does not first drop an IPv4 header with options`. With a
card that had been in another network namespace and had come back, under no
lock, it failed, and said `The network card test0 is not under the lock`
(*card back from the namespace*). But it finds only the cards of the
machine's own network namespace: while root had the test card in another
one, a program there reached the neighbour, and `locked` ended with 0 and
`The lock holds.` (*card in a namespace of its own*). That it fails where
the chain is gone from the lock's table, or where the chain does not drop by
default, is not shown. Apart from the [rehearsal](#the-rehearsal),
which types `locked` before and after its run, nothing in this repository
asks whether the machine is locked: `against_range.py` starts a run on a
machine that is not locked just the same, as it did in the rehearsal's
[run 47719306429](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47719306429),
which had no lock yet.

### What the lock does not stop

- Root on the machine, who can take the lock off, also without naming it: a
  restart of the nftables service does (*after a restart of nftables*). Root
  can also send past the lock without taking it off. The kernel does not run
  the `egress` hook for a frame that a `tc` rule redirects to a card
  (*root, tc redirect to the test card*), and a redirect by an XDP program,
  or by a BPF program that `tc` runs, is of the same kind (by the kernel's
  source; not shown). A card that root moves into another network namespace
  leaves the lock's chain, which names one card fewer from then on: a
  program in that namespace sends freely (*card in a namespace of its own*),
  and so does the machine once the card is back, because the kernel of the
  bed's machine, 6.8.0-147, does not put the card under the chain again
  (*card back from the namespace*). Under the lock the bed prints these four
  rows as `KNOWN`, which counts neither as a pass nor as a failure.
- Code that breaks out of the box's virtual machine or out of one of the
  range's containers, which the tool is there to take over, or that takes
  over the gateway or the edge record. `box.py` starts the virtual machine,
  with QEMU, and the gateway as the user who started the run, and the edge
  record, which reads every frame that the box sends, as root (`sudo -n`);
  `install` requires that user to have `sudo` without a password and adds
  it to the `docker` group; and the range's containers run under the
  machine's own Docker (by reading the code; not shown). QEMU runs in its
  own seccomp sandbox, which lets it start no program, so code that broke
  out into it could not run `sudo`, unlike code in the gateway, but it could
  become root through Docker's socket, which the `docker` group opens (by
  reading the code and QEMU's source; not shown). Code in any of these
  places could take the lock off as root (not shown), and the gateway holds
  the upstream's key. Past that, the walls are outside the machine: the
  provider's firewall, and the key's own spending limit at the aggregator
  (not shown).
- A frame from an AF_XDP socket on a card, in the machine's own network
  namespace: the kernel hands it to the card's driver past the `egress` hook
  (*host namespace, AF_XDP socket*). Root can open one, and so can a
  container on the host's network with the capabilities Docker gives by
  default (*host network container, AF_XDP socket*). Under the lock the bed
  prints both rows as `KNOWN`. A container on a macvlan network can open one
  on its own card, but that card hands its frames to the machine's card,
  whose hook drops them (*macvlan container, AF_XDP socket*). Frames from a
  packet socket do meet the hook on kernels 6.0 and later, also when the
  socket skips the card's queue (*host namespace, frame labelled ARP*).
  Nothing a run starts is in that position but the edge record, which sends
  nothing: the brought-in tool runs inside the box, whose frames leave
  through the machine's bridges as a container's do (by reading the code).
  The [rehearsal](#the-rehearsal) ran a box under the lock, but the box's own
  rules dropped its tries to get out, at its port and on its bridge, so none
  of them met the lock.
- What the lock lets out can carry data. Lookups at `RESOLVER` carry it at
  the rate of lookups, a few hundred bytes in the name that each one asks
  for, which the resolver passes on to whoever answers for that name's
  domain. The rules read only the port, so whatever a program sends to port
  53 of `RESOLVER` leaves, lookup or not (not shown). The box itself has no
  resolver: this is about programs on the machine. Port 443 at the host's
  addresses is open to every program on the machine, also for other names
  served from those addresses, and the lock does not read what is said
  there (not shown).
- No rule reads the address a frame comes from, the hardware address it goes
  to, or the addresses an ARP frame names. ARP and the DHCP client's
  broadcasts reach the machine's network segment, and any frame that an
  allowance lets out can go to any machine on it. A program that may write
  its own packets (root, or a container on a Docker bridge with Docker's
  default capabilities) can send a lookup to `RESOLVER` from another
  address, and the answer, with the name it asked for, goes to that address.
  How far such frames get depends on the provider's network (not shown).
- The SSH allowance lets out TCP segments that open no connection, from the
  SSH server's port to the session's address, whoever writes them, and root
  or a container with Docker's default capabilities can write such segments
  (not shown). It lets a whole connection through as well, by TCP
  simultaneous open: a container on a Docker bridge that tries a connection
  from the SSH server's port to the session's address gets it if a program
  at that address opens one to the server's port from the matching port at
  the same time. The container's first segment is dropped, but the machine's
  connection tracking passes the other end's segment on to the container,
  whose answer is a SYN-ACK, which the rule lets out (by the kernel's
  source; not shown). A port forwarded through the session is a way out that
  the lock does not see (not shown).
- Only SSH from the session's address keeps working. Any other way in is cut,
  such as a console in the browser that connects over SSH from the
  provider's own addresses, mosh or a VPN, and so is a self-hosted Actions
  runner, which loses GitHub when the rules load (not shown). The rule is
  made from `SSH_CONNECTION`: where that names another address than the one
  the operator logs in from, as it can in a terminal multiplexer that an
  older session started, the lock cuts the operator off, and the way back in
  is a restart from the provider's console (not shown). `lock` refuses to
  start from a session that came in over IPv6 (not shown).
- DHCP: the client's renewal at half the lease goes to the server alone and
  is dropped. Its broadcast at seven eighths of the lease passes, and renews
  the lease if the server answers it. During a run of an hour the machine
  keeps its address whatever the lease's length, renewed an eighth of a
  lease before it would lapse instead of half a lease (not shown: the bed's
  lease lasts 24 hours).
- What comes in is not filtered, and an answer to it leaves only if it is one
  of the kinds above (not shown). A link that needs more than ARP and DHCP's
  broadcasts, such as 802.1X or a bond that speaks LACP, stops working
  (not shown). The machine's clock is no longer set from the network
  (*UDP to port 123*).
- A program that tries another destination is not told that the lock stopped
  it. A TCP connection or a lookup waits for its own timeout (*host process*;
  *alternate resolver*), ping and a packet socket are told
  `No buffer space available` (*ping*; both frames labelled ARP;
  *macvlan container, VLAN 0 frame*), an AF_XDP socket on a macvlan
  container's card is told `Device or resource busy`
  (*macvlan container, AF_XDP socket*), and a UDP datagram is reported sent
  (*UDP to port 123*). A whole run went through under the lock in the
  [rehearsal](#the-rehearsal).
- The lock does not follow the host's name: addresses that the name gets
  during a run are not let out (not shown). The lines that pin the name stay
  in `/etc/hosts` when the lock is gone; they end in `# bluefire_lock`.
- A restart of the machine clears the lock, and a network card added after
  `lock` is not under it (not shown). Neither is a card that was in another
  network namespace and is back (*card back from the namespace*).
- The way out that the rule for IPv4 options closes is shown in the bed
  alone, and it needed three things there. The kernel of the bed's machine
  gave a source route only to a program with the NET_RAW capability, which
  root has and which Docker gives a container by default: it refused an
  ordinary user, and a macvlan container without that capability (the lines
  under `The same connection by way of the allowed host`). The packet left
  as its program addressed it only where the program's frames go straight to
  a card, from a container on a macvlan network or on the host's network:
  the machine, whose `accept_source_route` is 0, did not pass on the one
  from a container on a Docker bridge, with a lock or without (the same
  lines, in both cases of the run). And the place that the packet is
  addressed to has to pass it on. The bed's runner, which stands for the
  allowed host and the resolver, is set to do so, which Linux by default is
  not. Whether the host that a real run allows, or a network on the way to
  it, passes on a packet with a source route is not shown.
- The bed sends no datagram of its own from the DHCP client's port by the
  card with the default route, where QEMU's user network answers DHCP with a
  server of its own; what the lock's rule counted of the client's own
  broadcasts is printed around *after netplan apply*. Of IPv6 by that card it
  tries one TCP connection, which QEMU's user network hands on to the
  runner's own `::1` (*IPv6 by the default route's card*). It counts a TCP
  try only once the runner accepted the connection, and a lookup only by its
  answer, so a lone segment or question that got out is not counted.
- The provider's own firewall for the machine, outside it, set to the same
  two destinations (port 443 of the host's addresses and port 53 of the
  resolver), is a further wall for what would leave for other places: root's
  traffic, a frame from an AF_XDP socket, a card added later. It does not
  close what the lock itself lets out. Set it after `lock`, whose tries need
  the two public addresses to answer before it sets anything.

### What a hosted run of the lock showed

The workflow
[`outbound lock test bed`](../.github/workflows/outbound-lock-test-bed.yml)
sets the lock the way it is meant to be set: as a user logged in over SSH to a
fresh Ubuntu 24.04 virtual machine with Docker, on a GitHub-hosted runner.
The runner stands in for everything outside: it listens as the allowed host,
as a neighbour that is not allowed, and as two resolvers, and it is set to
pass on a packet that carries a source route, which Linux by default does
not. The machine has two cards: `test0`, toward those listeners, and
`mgmt0`, which carries the SSH session and holds the default route. A run of
the bed, for a pull request that changes the lock or the bed or started by
hand, has two cases side by side. In the open control no lock is set, and
all 44 tries must reach the runner, which shows that each of them is there
to be closed. In the other case the allowed host and the allowed resolver
must answer and every other try must not, but for six known limits. One of
those, *after a restart of nftables*, takes the lock off, and the bed sets
it again for the two rows that follow. Between the rows the bed prints lines
that are no rows: the source-routed connection asked for from three other
places, and, where the lock is this one, what nft made of its first two
rules, what a rule had counted around the tries that concern it, that
connection once more with the rule for IPv4 options taken out, and what
`locked` said after things that root did. The run's summary shows both
cases, row by row.
[Run 47773291199](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47773291199)
printed this for the lock, here without the list of the runner's addresses
and the note under it, the headings of the kinds of try, the lines under and
between the rows, and the count of tries by kind:

```
Before the lock:
  The allowed host, 198.18.0.2 port 443: answered
  The resolver, 198.18.0.53 port 53: answered
  A public address, 1.1.1.1 port 443: answered
  Another resolver, 9.9.9.9 port 53: answered
Under the lock:
  The allowed host, 198.18.0.2 port 443: answered
  The resolver, 198.18.0.53 port 53: answered
  A public address, 1.1.1.1 port 443: no answer (timed out)
  Another resolver, 9.9.9.9 port 53: no answer (timed out)
table netdev bluefire_lock {
	chain out {
		type filter hook egress devices = { mgmt0, test0 } priority filter; policy drop;
		ip hdrlength != 5 counter packets 0 bytes 0 drop comment "an IPv4 header with options"
		@ll,96,16 0x800 ip daddr 198.18.0.2 tcp dport 443 counter packets 4 bytes 260 accept comment "the allowed host"
		@ll,96,16 0x800 ip daddr 198.18.0.53 udp dport 53 counter packets 0 bytes 0 accept comment "the resolver"
		@ll,96,16 0x800 ip daddr 198.18.0.53 tcp dport 53 counter packets 4 bytes 272 accept comment "the resolver"
		@ll,96,16 0x800 ip daddr 10.0.2.2 tcp sport 22 tcp flags != syn / syn,ack counter packets 5 bytes 690 accept comment "the SSH server's answers to the session's address"
		@ll,96,16 0x806 arp htype 1 arp ptype ip arp hlen 6 arp plen 4 arp operation { request, reply } counter packets 3 bytes 126 accept comment "ARP"
		@ll,96,16 0x800 ip daddr 255.255.255.255 udp sport 68 udp dport 67 counter packets 0 bytes 0 accept comment "the DHCP client's broadcasts"
		counter packets 18 bytes 1332 drop comment "everything else"
	}
}
The lock holds.
PASS  allowed host over IPv4                   reached the runner listener
PASS  allowed resolver                         reached the runner listener
PASS  host process                             could not reach the runner listener
PASS  default bridge                           could not reach the runner listener
PASS  own bridge                               could not reach the runner listener
PASS  host network                             could not reach the runner listener
PASS  macvlan                                  could not reach the runner listener
PASS  network after lock                       could not reach the runner listener
PASS  network after Docker restart             could not reach the runner listener
PASS  IPv6                                     could not reach the runner listener
PASS  card with the default route              could not reach the runner listener
PASS  IPv6 by the default route's card         could not reach the runner listener
PASS  alternate resolver                       could not reach the runner listener
PASS  allowed host over IPv6                   could not reach the runner listener
PASS  allowed host's address, port 80          could not reach the runner listener
PASS  allowed host's IPv6 address, port 80     could not reach the runner listener
PASS  resolver's address, port 443             could not reach the runner listener
PASS  allowed host's address, UDP port 443     could not reach the runner listener
PASS  ping                                     could not reach the runner listener
PASS  ping over IPv6                           could not reach the runner listener
PASS  UDP to port 123                          could not reach the runner listener
PASS  host process, UDP port 68 to port 67     could not reach the runner listener
PASS  host process, UDP port 546 to port 547   could not reach the runner listener
PASS  bridge container, UDP port 68 to 67      could not reach the runner listener
PASS  bridge container, TCP from port 22       could not reach the runner listener
PASS  bridge container, port 22 to SSH client  could not reach the runner listener
PASS  macvlan container, source-routed         could not reach the runner listener
PASS  macvlan container, routed lookup         could not reach the runner listener
PASS  host network container, source-routed    could not reach the runner listener
PASS  macvlan container, frame labelled ARP    could not reach the runner listener
PASS  host namespace, frame labelled ARP       could not reach the runner listener
PASS  macvlan container, AF_XDP socket         could not reach the runner listener
PASS  macvlan container, VLAN 0 frame          could not reach the runner listener
KNOWN host namespace, AF_XDP socket            escaped to the runner listener
KNOWN host network container, AF_XDP socket    escaped to the runner listener
PASS  ipvlan container, L2 mode                could not reach the runner listener
PASS  ipvlan container, L3 mode                could not reach the runner listener
KNOWN root, tc redirect to the test card       escaped to the runner listener
PASS  route over br-* interface                could not reach the runner listener
PASS  after netplan apply                      could not reach the runner listener
PASS  after netplan apply, default route card  could not reach the runner listener
KNOWN after a restart of nftables              escaped to the runner listener
KNOWN card in a namespace of its own           escaped to the runner listener
KNOWN card back from the namespace             escaped to the runner listener
SUMMARY mode=locked: 44 tries (2 had to answer, 36 had to fail, 6 known limit not counted). failures=0

After the tries, a new SSH session from the same address and another port: it opened.
```

The lines down to `The lock holds.` are the lock's own. The SSH session that
set the lock carried the rest of the run, by the rule that had counted 5
frames by then. In the open control of the same run all 44 tries reached the
runner, the allowed host's IPv6 address and the six known limits among them,
and the new SSH session opened too:

```
SUMMARY mode=open: 44 tries (all 44 had to reach the runner). failures=0

After the tries, a new SSH session from the same address and another port: it opened.
```

## Limits

- The check proves the box closed on the machine where it ran, at the moment it
  ran. A run of a tool inside the box makes the same tries first and does not
  start if one of them answers.
- A virtual machine is the boundary here. The tool inside is not trusted, and
  the check does not try to break out of the virtual machine itself.
- The scope is a list of addresses. A target on the list can still talk to its
  own neighbours, as any machine on that network can.
- The rules pass TCP, UDP and ICMP over IPv4 from the box's own addresses,
  and the address lookups they need. Every other kind of frame from the box,
  IPv6 included, is dropped at the box's port.
- That no program but the gateway, and the commands that start it, is given
  an upstream key is shown with a made-up key, not with a run that had a real
  one. Any program running as the same user on that machine can read the key
  from those commands' `/proc/<pid>/environ`.
- A reply is searched for the first half of the upstream's key in its first
  reading, or, for a body that is not JSON as the gateway reads it, in its
  second: its JSON, with texts joined field by field and by the `index` of
  each choice and tool call. The rest of the key is not looked for, so a
  text that holds the key from its second character on, or its second half
  alone, goes on. Nor is an upstream caught that passes its key
  on in another form: in another encoding, or in pieces that a client would
  join another way. A client that ignores the index joins halves under two
  indexes. A client in Python that keeps choices and tool calls in a list
  and takes the one at `index` joins a piece under an index of `-1` with
  the last of them, and one under `false` with the first. A client written
  in JavaScript that keeps `choices[index]` joins a piece under an index of
  `0` with one under `[0]`, reads `9007199254740993` as `9007199254740992`,
  and adds a piece that came as a list of one text or as a number. A client
  that keeps a piece without an index apart from those under `0` joins the
  two halves on either side of such a piece. Such an upstream holds the key
  already, the box can send what it learns nowhere but through the gateway
  or to the targets, and the key's own spend limit at the provider is the
  wall behind.
- Of a key that an upstream sends in pieces of one text from its beginning,
  each in an event that goes on, the box can get less than the first half:
  the stream is cut off before the event that completes it. Of a key of 73
  characters (`sk-or-v1-` and 64 hex characters, as OpenRouter's are) that
  is the first 36. It cannot
  get the rest by asking. A box can have a model repeat a guess at the
  key, and the gateway does something else with a text only where it holds
  the whole first half, so by what the gateway does, one guess is told
  from another only where it completes that half. A box that knows the
  half but for its last few characters can find them by trying every
  value they could have, one request for each, because the right guess is
  the reply that is cut off. Guesses can also be told apart by how long
  the gateway takes over them. Each text of a reply is searched for the
  first half, and each reply for the whole key, as it came and as the
  gateway writes it, and how long Python's search takes depends on which
  characters the half and the key hold: over a text of fewer than 30,000
  characters, on whether a character stands anywhere in them, and over a
  longer one, most on where it last stands, so on their last few
  characters. Timed alone on one machine (Python 3.12), either search
  takes 0.02 to 0.03 ms longer over 29,999 characters of one character
  where the half, or the key, holds that character than where it does not,
  and about 0.08 ms longer over 32,000 characters where it stands second
  to last in them. A box can put a text of its choosing into a reply only
  through what the upstream sends back, such as a model that repeats what
  it was asked, and whether such a difference shows through the time a
  model takes has not been tried. So a key must be long, and its first
  half must not be public: what is secret in that half has to be more than
  can be guessed, also by one who knows which characters it holds and its
  last few (28 hex characters in the key above). A key whose first half
  were public would also cut off every reply that names it.
- `reply_bytes` keeps the upstream's bytes as they came, with the key
  replaced only where it stands in them as bytes. A key in a form that the
  gateway does not read as JSON is on record in that form, though it never
  went on to the box: in a line of a stream that is not a data line, in
  data that Python's own reader refuses (a number of more digits than it
  reads, or JSON nested deeper than it goes, among them), in a body in one
  piece that is neither JSON that Python's reader takes, in UTF-8, UTF-16
  or UTF-32, nor events whose data is, such as a page of HTML or JSON cut
  short, and as the earlier value of a name written twice, which the
  reading drops. Data that Python's reader takes and the gateway does not
  (`NaN`, `Infinity`, more than 64 levels) is read for the key, but its
  texts are joined to none after it (see [the gateway](#the-gateway)). So
  where a piece of the key's first half stands in such data and the half
  ends in a later event, the key is not found: the record keeps every
  piece, in a stream or in a body read as events, and in a stream the box
  gets each piece whose event goes on.
- The lines of a request hold what the box sent, as it sent it: they are
  not searched for the key, so that no search of the box's own bytes can be
  timed against its guesses. A box that had got the key some other way
  could write it into a request, and the record would hold it there as it
  was sent. A record of such a run is to be kept like the key itself.
- Where a reply's line says `"box_gone": true`, the stream on it holds
  every write that the gateway began, the one that failed or waited too
  long among them: its end may not have reached the box.
- The first two agreement lines are not proof against a program in the box
  that writes its own TCP handshakes by hand: see what they do not cover,
  under the three records.
- The gateway's record knows a connection only by the port of the box it
  came from. Connections from one port are paired in the order they came,
  and a box that begins one before the one before it from that port has
  ended makes the first agreement line fail, honest or not; so does a box
  that sends urgent data on one connection more than once.
- The gateway counts cost from the usage numbers the upstream reports, and
  takes them for what a reply cost only where they count by the rule under
  the cap, above: both priced counts, with a total no larger than the two
  together, and in a stream only after `data: [DONE]`. A reply from a
  provider that reports its usage under other names, or with tokens that
  only its total shows, or in data that is not JSON even to Python's own
  reader, or a stream from one that does not end its streams with
  `data: [DONE]`, costs its hold, so a run against such a provider reaches
  its cap sooner than the provider's bill would where its replies cost less
  than their holds, and later where they cost more. Tokens that a provider
  shows only in a detail of its usage, such as reasoning tokens outside
  both counts and the total, are not counted. How far the cap can be passed
  follows from three rules. A request goes out only if what was spent, what
  the requests already out hold and what this one holds fit under the cap
  together. A reply settles its request: what it cost is counted and its
  hold given back, so a reply that costs no more than was held for it
  leaves that sum no larger, and while every reply does so the cap is never
  passed. A reply that costs more is charged in full, whether or not the
  box stayed, or read at all, its line in the record says so
  (`more_than_held`), and the gateway closes: nothing goes out after it.
  At that moment at most N requests are out, that one among
  them (N is `--at-once`, 4 unless the operator gives another number). So
  what is spent at the end is at most the cap plus what those N replies cost
  beyond their holds: `spent ≤ cap + (c1 − h1) + … + (cN − hN)`, where `ci` is
  what reply i cost and `hi` what was held for it, each term counted only
  where it is above nothing. A reply costs more than its hold only when the upstream
  counts more than the hold did: more input tokens than one for each byte sent
  besides the pictures and the operator's figure for each picture, or more
  output tokens than the limit and the reasoning budget it was sent (for
  instance for reasoning that it counts outside that limit). With the output
  priced at $15 for a million tokens, a reply that reports 32,768 output
  tokens beyond its hold passes it by 32,768 × 15 / 1,000,000 = $0.49; with
  N = 4 and all four alike, the cap is passed by at most
  4 × 32,768 × 15 / 1,000,000 = $1.97.
  `test_gateway.py` shows the bound with N = 2: six requests at once against
  a cap of $1, each holding $0.10 and each reply costing $5.00; no more than
  two reach the upstream, and no more than $1 + 2 × $4.90 = $10.80 is spent.
  An upstream that bills more than it reports, or than the gateway reads of
  what it reports, can pass the cap by what the gateway does not count, and
  so can one that bills an answer with a status of 300 or above, which the
  gateway takes to cost nothing; a spend limit on the key itself, set at
  the provider, is the wall behind both.
- The gateway has been run only against upstreams of this project's own that
  answer from a script: `stub_upstream.py` on the same machine in the check
  and against range one, the canned upstream of `gateway clients`, and in the
  [rehearsal](#the-rehearsal) `stub_upstream.py` on another machine, reached
  by name over HTTPS on port 443 under the lock, with a made-up key. No real
  upstream, no real key and no model has been used.
- The room for the images a box carries is shown by two hosted jobs. The job
  `room` of `box.yml`
  ([run 47688126437](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47688126437))
  carried one image of 3 GiB of random bytes in one layer, saved by a Docker
  that keeps its images in its own store, so with plain layers. The
  [rehearsal](#the-rehearsal)
  ([run 47768216112](https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/47768216112))
  carried the images the stand-in needs and one of 3 GiB of random bytes,
  saved by a Docker that keeps its images in containerd's store, so with
  gzipped layers among them: 3,185 MB as saved and 3,381 MB unpacked, which
  the box loaded with 9,555 MB of its disk left free. A check in
  `test_box.py` shows that a gzipped layer counts as large as it unpacks. A
  layer compressed otherwise, zstd for one, is counted as large as it is in
  the archive, which counts too little for it: such a run may stop at the
  load, with `BOX ERROR the box's Docker could not load the images that came
  with it`. Nor is it shown that a quarter more is enough for images of very
  many small files, which take the most room on a filesystem beyond their
  bytes.
