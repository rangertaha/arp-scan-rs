# arp-scan-rs

[![Build](https://github.com/rangertaha/arp-scan-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/arp-scan-rs/actions/workflows/release.yml) [![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/arp-scan-rs/coverage.json)](https://rangertaha.github.io/arp-scan-rs/) [![Release](https://img.shields.io/github/v/release/rangertaha/arp-scan-rs)](https://github.com/rangertaha/arp-scan-rs/releases/latest) [![crates.io](https://img.shields.io/crates/v/arp-scan-rs.svg)](https://crates.io/crates/arp-scan-rs) [![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/arp-scan-rs/) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/rangertaha/arp-scan-rs/blob/main/LICENSE) [![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org) [![Dependencies](https://deps.rs/repo/github/rangertaha/arp-scan-rs/status.svg)](https://deps.rs/repo/github/rangertaha/arp-scan-rs) [![Downloads](https://img.shields.io/github/downloads/rangertaha/arp-scan-rs/total)](https://github.com/rangertaha/arp-scan-rs/releases) [![Stars](https://img.shields.io/github/stars/rangertaha/arp-scan-rs)](https://github.com/rangertaha/arp-scan-rs/stargazers)

A Rust rewrite of arp-scan for Linux. Finds hosts on the local network with ARP requests and shows their MAC address and vendor.

* Scans an interface's subnet, or addresses, names, CIDR blocks, ranges and network:mask
* Builds and parses the ARP frames itself over an AF_PACKET socket, no libpcap
* Vendor names from the IEEE MA-L, MA-M and MA-S registries, plus a file of your own
* Rate limiting by interval or bandwidth, retries with backoff
* 802.1Q VLAN tags, custom ARP and Ethernet header fields
* arp-scan's options and output format, `--format` templates, and JSON output

Only scan networks you own or are allowed to scan. ARP requests go to every host on the link, and scanning a network that isn't yours can break its rules or the law.

![arp-scan-rs -I scan0 192.0.2.0/24](images/usage.png)

Source, issues and releases: <https://github.com/rangertaha/arp-scan-rs>
