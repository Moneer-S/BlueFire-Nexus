# Emerging Threats Open, the complete set of 1 December 2026

`emerging.rules.tar.gz` is the Emerging Threats Open rule archive for Suricata
7.0.3 and later as its publisher served it on 1 December 2026. It is kept byte
for byte. No file was left out, and no rule was added, removed, switched on or
switched off.

| | |
| --- | --- |
| Address | `https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz` |
| Fetched | 1 December 2026, over HTTPS |
| Version | 11346, from `version.txt` in the same folder at the same time |
| Size | 5,677,974 bytes |
| SHA-256 | `9edbdc58b840fdf122ba9df25332e52b0e988f7919894d6a00b648319f2060a6` |
| MD5 | `8b833d5396f5bf9c377ac6f36c2237ce`, the value of the publisher's `emerging.rules.tar.gz.md5` at that time |

The address carries no version: the publisher replaces the archive on most
working days. A run must judge with the same rules every time, so this one copy
is kept here.

## What the archive holds

One folder, `rules/`, with 61 files, 58,212,174 bytes unpacked:

- 54 rule files. They hold 53,116 enabled rules and 19,519 rules that ship
  commented out. Two of the files have no enabled rule:
  `emerging-deleted.rules` (3,468 rules, all commented out) and
  `botcc.portgrouped.rules` (no rule at all).
- `classification.config`, which gives each rule class its priority.
- `sid-msg.map`, `compromised-ips.txt` and the empty
  `suricata-7.0.3-enhanced-open.txt`.
- `LICENSE`, `BSD-License.txt` and `gpl-2.0.txt`.

`SHA256SUMS` lists the archive and each of the 61 files. The spec
`lab/range/range-one.yaml` pins `SHA256SUMS` by its own SHA-256.

## How a run uses it

A run reads the 61 files out of the archive in memory, checks the archive and
every file against `SHA256SUMS`, and writes the files to `rules/et-open/` of
its own folder. It stops if the archive holds a file that `SHA256SUMS` does not
list, or lacks one that it lists. Suricata is then given all 54 rule files and
`classification.config`, and nothing else decides which rules are on: a rule
that ships commented out stays off, and no rule manager such as
`suricata-update` rewrites the set.

## Licence

Every rule in this archive has a SID from 2000000 to 2799999. The archive's
`LICENSE` puts those rules under the BSD terms it prints, Copyright (c)
2003-2026 Emerging Threats, which allow redistribution with or without
modification when the notice is kept. `LICENSE` beside this file is the
archive's `rules/LICENSE`, byte for byte, so that the notice can be read
without unpacking. The archive also carries `BSD-License.txt` and
`gpl-2.0.txt`; no rule in it has a SID in the ranges that `LICENSE` puts under
the GPL or under the Emerging Threats Pro licence.

## Checking the copy, and replacing it

From this folder, in a scratch copy:

    tar -xzf emerging.rules.tar.gz
    sha256sum --check SHA256SUMS
    cat rules/*.rules | grep -c '^alert '

The last command prints 53116. Treat the archive as data: list or unpack it,
and run nothing from it.

To judge with a newer day's rules, fetch the archive and `version.txt` from
the address above, compare the archive with the publisher's `.md5` file, write
`SHA256SUMS` again from it, and update the SHA-256 of `SHA256SUMS`, the version
and the day in `lab/range/range-one.yaml`, this file, `LICENSE` if it changed,
the one accepted archive in `.github/scripts/privacy_scan.py` and
`THIRD_PARTY_NOTICES.md`. Three more places state the set's facts and change
with it: the counts and digests in `lab/tests/test_range_rulesets.py`,
`SPEC_SHA256` in `lab/tests/range_waf_levels.py`, and the gate of
`.github/workflows/range-one.yml` that names the packet rules with their
version.
