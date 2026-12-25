# Contributing

Bug reports and pull requests are welcome. Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Build and test

```bash
make build     # release build
make test      # unit, CLI and fake LAN tests
make netns     # fake LAN tests only
make compare   # side by side with arp-scan on the fake LAN, if it's installed
make lint      # clippy
make check     # fmt-check, clippy and tests, like CI
make cov       # line coverage, needs cargo-llvm-cov
make oui       # download the IEEE registries into data/ieee-oui.txt
```

The scan tests in `tests/netns.rs` and `scripts/compare.sh` run inside a
throwaway user, network and mount namespace (`unshare -rnm`).
`tests/fakelan.sh` builds a bridge there, the `scan0` interface to scan from,
and a few fake hosts, each in its own network namespace joined by a veth pair.
It refuses to run in a namespace that already has interfaces up. The tests
need `unshare`, `nsenter` and `ip`, and skip themselves if your system doesn't
allow unprivileged user namespaces. On Ubuntu 24.04 and newer that takes:

```bash
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

## Rules

* Run `cargo fmt` and `cargo clippy --all-targets -- -D warnings` before you push.
* Keep pull requests small and about one thing.
* Add tests for new behavior.
* Tests only send frames on the fake LAN inside a network namespace, never on
  a real interface. Use addresses from the documentation ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24) and MACs from 00:00:5e:00:53:00/24 or
  locally administered ones.
* Clean room: don't copy or translate code from arp-scan, and don't read its
  source. Work from its man page, RFC 826 and the Linux docs, and compare
  behavior by running both tools.

## Releases

1. Bump `version` in Cargo.toml and run `cargo build` to update Cargo.lock.
2. Move the `Unreleased` entries in CHANGELOG.md to a new version section.
3. Optionally run `make oui` to refresh the vendor registry.
4. Commit, then tag, push the tag and start the release:

```bash
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin v0.2.0
gh workflow run release.yml --ref v0.2.0
```

The release workflow checks that the tag matches Cargo.toml, runs the tests
and the comparison with arp-scan, builds the .deb, .rpm and musl tarball for
x86_64 and aarch64, and publishes the GitHub Release with the CHANGELOG
section as notes and the docs site with the coverage badge.
