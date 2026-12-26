# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- ARP scans over an AF_PACKET raw socket, with the frames built and parsed
  by arp-scan-rs itself
- Targets from arguments, CIDR blocks (network and broadcast included),
  start-end ranges, network:mask, names, a file or stdin (`-f`), or the
  interface's subnet (`-l`)
- arp-scan's options: `-I`, `-l`, `-f`, `-r`, `-t`, `-b`, `-i`, `-B`, `-R`,
  `--randomseed`, `-N`, `-d`, `-q`, `-x`, `-g`, `-D`, `-F`, `-O`, `-m`,
  `-s`, `-S`, `-T`, `-u`, `-w`, `-H`, `-p`, `-a`, `-P`, `-o`, `-y`, `-A`,
  `-Q`, `-M`, `-n`, `-Y`, `-E`, `-v`, `-V` and `-h`, with arp-scan's long
  spellings
- arp-scan's output: the header, one tab separated line per reply with the
  vendor, `(DUP: n)` for duplicate replies, notes for VLAN tags, LLC/SNAP
  framing, padding and a different Ethernet source, `RTT=` with `-D`, and the
  "Ending ... hosts scanned" summary
- `--format` templates with arp-scan's fields and widths
- Replies tagged with 802.1Q are decoded, and `-Q` tags the requests
- JSON output with `--json`
- Vendor names from the IEEE MA-L, MA-M and MA-S registries (built in, and
  installed as /usr/share/arp-scan-rs/ieee-oui.txt), with local additions in
  /etc/arp-scan-rs/mac-vendor.txt, longest prefix first
- `scripts/update-oui.sh` to download the registries again
- Rate limiting by interval (`-i`) or bandwidth (`-B`), retries with a
  backoff, like arp-scan
- Capabilities are dropped as soon as the socket is open
- Man page and bash, zsh and fish completions
- Debian and RPM packages for x86_64 and aarch64 that set CAP_NET_RAW on
  install, with a static musl binary so they install on any glibc version
- Tests that scan a fake LAN of network namespaces (`unshare -rnm`), and a
  script that compares the output with arp-scan on the same fake LAN

[Unreleased]: https://github.com/rangertaha/arp-scan-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/arp-scan-rs/releases/tag/v0.1.0
