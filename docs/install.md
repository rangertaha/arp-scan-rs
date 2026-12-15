# Install

## Requirements

* Linux
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer to build it

arp-scan-rs sends and reads raw Ethernet frames through an AF_PACKET socket, which needs CAP_NET_RAW. Run it as root, or give the binary the capability once (the .deb and .rpm packages do this on install):

```bash
sudo setcap cap_net_raw+ep /usr/bin/arp-scan-rs
```

It drops every capability as soon as the socket is open.

## Packages and builds

From the [Releases](https://github.com/rangertaha/arp-scan-rs/releases) page, install the .deb or .rpm for x86_64 or aarch64. Both hold a static binary, so they install on any distribution release, and both run `setcap cap_net_raw+ep /usr/bin/arp-scan-rs` after install if `setcap` is available.

```bash
sudo apt install ./arp-scan-rs_0.1.0-1_amd64.deb      # or _arm64.deb
sudo dnf install ./arp-scan-rs-0.1.0-1.x86_64.rpm     # or .aarch64.rpm
```

The packages install the man page, bash, zsh and fish completions, the IEEE registry in `/usr/share/arp-scan-rs/ieee-oui.txt` and a file for your own vendor names in `/etc/arp-scan-rs/mac-vendor.txt`. There's also a static musl tarball for each architecture with the same files.

With cargo:

```bash
cargo install arp-scan-rs --locked
sudo setcap cap_net_raw+ep ~/.cargo/bin/arp-scan-rs
```

From source:

```bash
git clone https://github.com/rangertaha/arp-scan-rs
cd arp-scan-rs
make build          # target/release/arp-scan-rs
make deb rpm        # packages, needs cargo-deb and cargo-generate-rpm
```
