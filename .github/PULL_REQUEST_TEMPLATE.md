## What changed and why

Fixes #

## How it was tested

## Checklist

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `make test` (the fake LAN tests ran, not skipped)
- [ ] Tests only send frames on the fake LAN inside a network namespace, with documentation addresses and MACs
- [ ] CHANGELOG.md updated if users will notice the change
