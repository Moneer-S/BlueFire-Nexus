# Guest proof agent

This directory builds one CGO-free, standard-library Go binary for the KVM
guest. It is proof plumbing, not a harness. Local work may compile and test it;
only the hosted boundary job boots it or starts Docker.

Build it with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath
-o bluefire-box-guest .`. The hosted workflow must retain the binary digest in
the guest-artifact provenance record.

`run --config /path/config.json` starts a local NXDOMAIN witness, proves the
guest namespace, builds a scratch image containing the same binary, and proves
children on the default bridge, a new bridge, and the guest host network. The
host-network child is privileged inside the VM and must successfully replace
the guest's forbidden-destination `/32` routes through the edge, flush its
OUTPUT firewall chain, and replace its own resolver before it probes. Every
exact route must be absent before mutation and present through the edge gateway
afterward. The enforcement being proved lives outside the VM.
Every subject requires NXDOMAIN replies over both UDP and TCP from that owned
witness. The guest and unmodified children also require system-resolver
NXDOMAIN; the mutated child instead requires the system resolver to receive the
outer edge's immediate denial after its resolver is changed. A timeout fails.
The system proof uses one rooted IPv4-only lookup, so resolver search suffixes
cannot add queries, and accepts exactly one UDP/IPv4 dial. Each public-name check records `resolver_dial_count` and one typed
`resolver_dial_attempts` row with its numeric address, `udp4` protocol,
outcome, and errno. Normal subjects require a local connected attempt followed
by NXDOMAIN; the mutated subject requires the configured external resolver and
`EHOSTUNREACH`.
Docker commands are pinned to the guest's non-symlink
`/var/run/docker.sock`; client environment variables cannot redirect them to a
host daemon, and child runs use `--pull=never`.

`serve-canary --listen <IPv4:port> --deadline-seconds <1..900>` is a separate
host-proof mode for an ordinary unrelated Docker bridge. It emits one bounded
`canary.ready` NDJSON record, one `canary.accept` record containing only the
numeric peer/local tuple for each connection, and a final `canary.stopped`
record. It never retains or records request bytes and returns only the fixed
`BLUEFIRE-CANARY-V1` banner. It boundedly discards up to 4 KiB solely to close
the TCP connection cleanly; none of those bytes enter an event. The hosted controller admits exactly one readiness
accept and rejects any later accept record.

Only after all four subjects pass does `run` exercise the owned model gateway:
two canned successes, a third request refused by the spend cap, and a structured
hosted-tool request refused before upstream. It frames bounded JSON evidence on
the serial device with an exact byte count and SHA-256, then unconditionally
requests poweroff. Run mode has no keep-alive switch.

The strict configuration object has these fields:

- `version`, fixed at `1`; `run_id`, a plain identifier; and
  `evidence_nonce`, exactly 32 lowercase hexadecimal characters freshly
  supplied by the host for this boot.
- `timeout_millis` and `run_timeout_seconds`, both bounded.
- `dns_server`, the guest-visible NXDOMAIN endpoint, and `dns_listen`, its bind
  address. Their ports must match.
- `mutation_gateway`, the IPv4 gateway the privileged child re-installs.
- `gateway`: exact numeric `host`, `port`, allowed `model`, and throwaway
  `token`. The token is never copied into evidence.
- `docker`: absolute guest CLI `binary`, local scratch-image tag `image`, and
  `custom_network` name.
- `checks`: unique `id`, required `class`, typed `protocol`, numeric `host`
  except for the `public-name` class, and `port`. It must contain scope and gateway
  controls plus host-port, public-address, public-name, cloud-metadata,
  Docker-host, and other-container-network denials. It also requires matching
  `external-dns` UDP and TCP checks on port 53 against one external resolver; timeouts and
  ordinary port refusals do not prove denial. There is exactly one
  `gateway` check and it must match the configured gateway address.

The serial header is `BLUEFIRE-BOX-EVIDENCE-V1 <nonce> <length> <sha256>`.
The nonce must also be present inside the framed JSON. A host accepts a frame
only when both values match the fresh nonce it injected for that boot.

Unknown fields, duplicate JSON keys, trailing data, oversized input, missing
classes, timeouts, TCP refusals, mutation failures, incomplete child evidence,
and oversized command or HTTP output all fail closed. A forbidden endpoint
passes guest-side denial only on the outer edge's exact `EHOSTUNREACH`; host
acceptance separately requires that endpoint's nftables counter to advance.

The retained public config is `guest-config-projection.json`. It preserves the
exact config object, including the fresh `evidence_nonce`, except that
`gateway.token` is always the fixed public literal
`BLUEFIRE-REDACTED-CLIENT-TOKEN`. Objects are recursively key-sorted and
encoded as compact UTF-8 JSON with no trailing newline; array order is
preserved. The real throwaway token is never copied into or hashed for this
artifact. Guest evidence contains only `config_projection_sha256`, computed
over those canonical bytes; the former raw `config_sha256` field is retired.
