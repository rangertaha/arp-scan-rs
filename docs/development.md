# Development

```bash
make build        # release build
make test         # unit, CLI and fake LAN tests
make check        # fmt, clippy and the tests, like CI
make netns        # the fake LAN tests only
make compare      # comparison with arp-scan on the fake LAN, if it's installed
make cov          # line coverage with cargo-llvm-cov
make assets       # man page and completions in target/dist
make deb rpm      # packages
make oui          # download the IEEE registries into data/ieee-oui.txt
make docs         # this site, in target/book
```

## The fake LAN

Nothing in the tests sends a frame on a real interface. The unit tests check the frame encoder and parser against fixed bytes, the target parser, the vendor lookup and the output formats, and run the scan loop against a fake link in memory. `tests/cli.rs` only runs the binary with arguments that stop before it opens a socket.

The scans in `tests/netns.rs` run inside a new user, network and mount namespace (`unshare -rnm`), where `tests/fakelan.sh` builds this:

| Host | Address | MAC | Notes |
|---|---|---|---|
| scan0 | 192.0.2.1 | 02:00:00:00:00:01 | the interface arp-scan-rs scans from |
| h10 | 192.0.2.10 | 00:00:5e:00:53:0a | named host10.test in the namespace's /etc/hosts |
| h11 | 192.0.2.11 | 00:00:5e:00:53:0b | |
| h20 | 192.0.2.20 | 52:54:00:12:34:56 | QEMU prefix, named by mac-vendor.txt |
| h30 | 192.0.2.30 | 00:00:5e:00:53:1e | same address as h31, so one reply is a DUP |
| h31 | 192.0.2.30 | 02:00:00:00:00:1e | locally administered |
| h40 | 192.0.2.40 | 00:00:5e:00:53:28 | up, but ignores ARP (arp_ignore=8) |
| h50 | 192.0.2.50 | 00:00:5e:00:53:32 | also 198.51.100.10 on VLAN 10 |

Each fake host is a network namespace of its own (`unshare -n`), joined to a bridge by a veth pair, and its kernel answers ARP. The addresses are from the documentation ranges (RFC 5737 and RFC 7042) or locally administered. The script refuses to run in a namespace that already has an interface up. The host's interfaces aren't visible inside, and no root is needed. The tests skip themselves when unprivileged user namespaces aren't allowed.

To try it by hand:

```bash
make build
unshare -rnm sh tests/fakelan.sh target/release/arp-scan-rs -I scan0 192.0.2.0/24
```

## Releases

Releases are built by GitHub Actions, started by hand on a `vX.Y.Z` tag with `gh workflow run release.yml --ref vX.Y.Z`. The tag has to match the version in Cargo.toml, and the release notes come from that version's section in CHANGELOG.md. The same run measures line coverage and publishes `coverage.json` with this site for the coverage badge.

See [CONTRIBUTING.md](https://github.com/rangertaha/arp-scan-rs/blob/main/CONTRIBUTING.md) for the rest.
