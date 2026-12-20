# arp-scan-rs

[![Build](https://github.com/rangertaha/arp-scan-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/arp-scan-rs/actions/workflows/release.yml) [![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/arp-scan-rs/coverage.json)](https://rangertaha.github.io/arp-scan-rs/) [![Release](https://img.shields.io/github/v/release/rangertaha/arp-scan-rs)](https://github.com/rangertaha/arp-scan-rs/releases/latest) [![crates.io](https://img.shields.io/crates/v/arp-scan-rs.svg)](https://crates.io/crates/arp-scan-rs) [![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/arp-scan-rs/) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org) [![Dependencies](https://deps.rs/repo/github/rangertaha/arp-scan-rs/status.svg)](https://deps.rs/repo/github/rangertaha/arp-scan-rs) [![Downloads](https://img.shields.io/github/downloads/rangertaha/arp-scan-rs/total)](https://github.com/rangertaha/arp-scan-rs/releases) [![Stars](https://img.shields.io/github/stars/rangertaha/arp-scan-rs)](https://github.com/rangertaha/arp-scan-rs/stargazers)

A Rust rewrite of arp-scan for Linux. Finds hosts on the local network with ARP requests and shows their MAC address and vendor.

* Scans an interface's subnet, or addresses, names, CIDR blocks, ranges and network:mask
* Builds and parses the ARP frames itself over an AF_PACKET socket, no libpcap
* Vendor names from the IEEE MA-L, MA-M and MA-S registries, plus a file of your own
* Rate limiting by interval or bandwidth, retries with backoff
* 802.1Q VLAN tags, custom ARP and Ethernet header fields
* arp-scan's options and output format, `--format` templates, and JSON output

Only scan networks you own or are allowed to scan. ARP requests go to every host on the link, and scanning a network that isn't yours can break its rules or the law.

![arp-scan-rs -I scan0 192.0.2.0/24](docs/images/usage.png)

## Requirements

* Linux
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer to build it

arp-scan-rs sends and reads raw Ethernet frames through an AF_PACKET socket, which needs CAP_NET_RAW. Run it as root, or give the binary the capability once (the .deb and .rpm packages do this on install):

```bash
sudo setcap cap_net_raw+ep /usr/bin/arp-scan-rs
```

It drops every capability as soon as the socket is open.

## Installation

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

## Usage

Scan the subnet of an interface with `-l`, or give targets: addresses, names, CIDR blocks (`192.0.2.0/24`, network and broadcast included), ranges (`192.0.2.10-192.0.2.20`) and network:mask (`192.0.2.0:255.255.255.0`). `-f FILE` reads more targets from a file, or stdin with `-f -`. Without `-I`, the lowest numbered interface that is up and isn't loopback is used, like arp-scan.

Every example here was run on the fake LAN the tests build in a network namespace (`tests/fakelan.sh`): a bridge, `scan0` with 192.0.2.1, and a few hosts with addresses from the documentation ranges. Two of them share 192.0.2.30, and 192.0.2.40 is up but doesn't answer ARP.

```
$ arp-scan-rs -I scan0 192.0.2.0/24
Interface: scan0, type: EN10MB, MAC: 02:00:00:00:00:01, IPv4: 192.0.2.1
Starting arp-scan-rs 0.1.0 with 256 hosts (https://github.com/rangertaha/arp-scan-rs)
192.0.2.10	00:00:5e:00:53:0a	ICANN, IANA Department
192.0.2.11	00:00:5e:00:53:0b	ICANN, IANA Department
192.0.2.20	52:54:00:12:34:56	QEMU
192.0.2.30	02:00:00:00:00:1e	(Unknown: locally administered)
192.0.2.30	00:00:5e:00:53:1e	ICANN, IANA Department (DUP: 2)
192.0.2.50	00:00:5e:00:53:32	ICANN, IANA Department

6 packets received by filter, 0 packets dropped by kernel
Ending arp-scan-rs 0.1.0: 256 hosts scanned in 2.129 seconds (120.23 hosts/sec). 5 responded
```

The columns are separated by tabs. A second reply from the same address is marked `(DUP: n)`; `-g` leaves duplicates out. `-x` drops the header and footer, `-q` shows only the address and MAC, and `-D` adds the round trip time:

```
$ arp-scan-rs -I scan0 -x -g -D 192.0.2.8/29 192.0.2.30
192.0.2.10	00:00:5e:00:53:0a	ICANN, IANA Department	RTT=0.003 ms
192.0.2.11	00:00:5e:00:53:0b	ICANN, IANA Department	RTT=0.003 ms
192.0.2.30	02:00:00:00:00:1e	(Unknown: locally administered)	RTT=0.009 ms

$ arp-scan-rs -I scan0 -x -q -l -t 100 -r 1
192.0.2.10	00:00:5e:00:53:0a
192.0.2.11	00:00:5e:00:53:0b
192.0.2.20	52:54:00:12:34:56
192.0.2.30	02:00:00:00:00:1e
192.0.2.30	00:00:5e:00:53:1e
192.0.2.50	00:00:5e:00:53:32
```

Each host gets `-r` tries (default 2). The first waits `-t` ms for a reply (default 500), and each retry waits `-b` times longer (default 1.5). Requests go out at most one per `-i` ms (`-i 500u` for microseconds), or at the rate `-B` allows (default 256000 bits per second, `-B 1M` for a megabit). `-R` scans in random order, and `--randomseed N` makes that order repeatable.

`-F` takes a template with `${field}` or `${field;width}` (widths up to 65535, negative widths align left) and `\t`, `\n` escapes. The fields are `ip`, `name`, `mac`, `hdrmac`, `vendor`, `padding`, `framing`, `vlan`, `proto`, `dup` and `rtt`. `-d` looks up the name of each host that answers, and shows it in place of the address:

```
$ arp-scan-rs -I scan0 -x -F '${ip;-15} ${mac} ${vendor}' 192.0.2.10 192.0.2.20
192.0.2.10      00:00:5e:00:53:0a ICANN, IANA Department
192.0.2.20      52:54:00:12:34:56 QEMU

$ arp-scan-rs -I scan0 -x -d 192.0.2.10
host10.test	00:00:5e:00:53:0a	ICANN, IANA Department
```

`-Q ID` tags the requests with an 802.1Q VLAN id. Tagged replies are decoded with or without `-Q`:

```
$ arp-scan-rs -I scan0 -x -Q 10 198.51.100.10
198.51.100.10	00:00:5e:00:53:32	ICANN, IANA Department (802.1Q VLAN=10)
```

Any field of the request can be changed: `-s` the ARP sender address (or `dest` for each target's own), `-u` and `-w` the ARP sender and target MACs, `-H`, `-p`, `-a`, `-P` and `-o` the ARP header fields, `-S` and `-T` the Ethernet source and destination, `-y` the Ethernet type, and `-A HEX` adds padding. With `-u` set to a MAC that isn't the interface's, the interface is put in promiscuous mode while the scan runs, since the replies go to that MAC.

`--json` prints one JSON document when the scan is done. The `format` field changes only if the layout changes in a way that breaks readers.

```
$ arp-scan-rs -I scan0 --json -D 192.0.2.10 192.0.2.30
{
  "format": 1,
  "version": "0.1.0",
  "interface": {
    "name": "scan0",
    "mac": "02:00:00:00:00:01",
    "ipv4": "192.0.2.1"
  },
  "hosts": [
    {
      "ip": "192.0.2.10",
      "mac": "00:00:5e:00:53:0a",
      "vendor": "ICANN, IANA Department",
      "rtt_ms": 0.008
    },
    {
      "ip": "192.0.2.30",
      "mac": "02:00:00:00:00:1e",
      "vendor": "(Unknown: locally administered)",
      "rtt_ms": 0.003
    },
    {
      "ip": "192.0.2.30",
      "mac": "00:00:5e:00:53:1e",
      "vendor": "ICANN, IANA Department",
      "dup": 2,
      "rtt_ms": 0.004
    }
  ],
  "summary": {
    "scanned": 2,
    "responded": 2,
    "requests_sent": 2,
    "elapsed_s": 0.003,
    "packets_received": 3,
    "packets_dropped": 0
  }
}
```

`-M N` stops once N hosts have answered, and exits with 1 if fewer did:

```
$ arp-scan-rs -I scan0 -x -M 2 -t 100 192.0.2.10 192.0.2.40
192.0.2.10	00:00:5e:00:53:0a	ICANN, IANA Department
$ echo $?
1
```

Without CAP_NET_RAW it stops with an error:

```
$ arp-scan-rs -I scan0 192.0.2.1
arp-scan-rs: can't open a packet socket on scan0: Operation not permitted (os error 1). It needs CAP_NET_RAW: run as root, or sudo setcap cap_net_raw+ep /usr/bin/arp-scan-rs
```

Results go to stdout, warnings and errors to stderr. The exit code is 0 when the scan ran and 1 on errors (and with `-M`, when too few hosts answered).

### Vendors

The vendor is looked up by the longest matching prefix of the MAC, so an MA-S or MA-M block wins over the OUI it was carved from. Two files are read, both in arp-scan's format (a hex prefix, a tab and a name):

1. The IEEE registry: `-O FILE`, else `/usr/share/arp-scan-rs/ieee-oui.txt`, else the copy built into the binary.
2. Your own names: `-m FILE`, else `/etc/arp-scan-rs/mac-vendor.txt`, else the built-in default. These win over registry entries of the same length, and prefixes can be any length, like `00:00:0c:07:ac` for HSRP.

Addresses with no entry show `(Unknown)`, or `(Unknown: locally administered)` when the locally administered bit is set. `-q` skips loading the files.

`scripts/update-oui.sh` downloads the MA-L, MA-M and MA-S registries from IEEE and writes them in this format. `make oui` updates `data/ieee-oui.txt` for the next build, and the packages install the script as `/usr/share/arp-scan-rs/update-oui.sh`:

```bash
sudo /usr/share/arp-scan-rs/update-oui.sh /usr/share/arp-scan-rs/ieee-oui.txt
```

`data/ieee-oui.txt` is generated from the IEEE Registration Authority's public listings at <https://standards-oui.ieee.org/>. That data is IEEE's; the MIT license covers the code and `data/mac-vendor.txt`.

## Compared with arp-scan

arp-scan-rs takes arp-scan 1.10's options with the same letters and meaning (`-s` is `--arpspa` and `-S` is `--srcaddr`, as in arp-scan) and prints the same lines, so scripts that read arp-scan's output work with it.

`scripts/compare.sh` (or `make compare`) runs arp-scan 1.10.0 and arp-scan-rs with the same arguments on the fake LAN, inside a throwaway network namespace, and compares stdout, stderr and exit codes. Timings, the packet count, the program name and version, and the order of replies are masked, since which of two replies comes first is a race. Message prefixes (`WARNING:`, `ERROR:`, `arp-scan-rs:`) are dropped so the text itself is compared. Last run: 36 cases the same and 6 known differences, listed below. The full list of cases is in the [docs](https://rangertaha.github.io/arp-scan-rs/comparison.html).

The same scan with each tool:

![arp-scan -I scan0 -D 192.0.2.0/28](docs/images/compare-arp-scan.png)
![arp-scan-rs -I scan0 -D 192.0.2.0/28](docs/images/compare-arp-scan-rs.png)

Differences:

* Errors and warnings start with `arp-scan-rs:` and are worded differently, for example "interface nosuch0 not found" and "no hosts to process".
* `-d`: a host with no name is shown by its address. arp-scan shows `(null)` and prints a warning.
* `-f` skips blank lines and lines starting with `#`. arp-scan warns about them as bad targets.
* `-V` prints only `arp-scan-rs 0.1.0`.
* `-F` stops with an error for an unknown field name. Fields with no value for a reply are left empty without a warning; arp-scan warns on each line.
* The ieee-oui.txt and mac-vendor.txt files aren't read from the current directory, so a file there can't change the output. A copy of the registry is built in.
* A target list holds at most 1048576 addresses (a /12), and an address given twice is scanned once.
* "packets received by filter" counts the ARP frames the socket filter kept. It can differ by a frame or two from arp-scan's libpcap count.
* `-v` prints the end of each pass, and `-vv` each request. arp-scan's other verbose messages aren't printed.
* `-n` (`--snap`) is accepted and ignored, since whole frames are always read. `-L` (`--llc`) and `-W` (`--pcapsavefile`) aren't supported.
* `--json` is new.

## Documentation

* `arp-scan-rs --help` and `man arp-scan-rs` list every option.
* The [docs site](https://rangertaha.github.io/arp-scan-rs/) has the install notes, usage, vendor files, the comparison with arp-scan and how the tests work.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The tests scan a fake LAN made of network namespaces (`unshare -rnm`), so `make test` needs no root and never sends a packet on a real interface. They skip themselves where unprivileged user namespaces aren't allowed.

## TODO

* Test on real hardware and busy networks (so far only veth pairs and bridges in network namespaces)
* `--llc` (802.2 LLC/SNAP requests) and `--pcapsavefile`
* Print the summary lines when the scan is stopped with Ctrl-C

## License

MIT, see [LICENSE](LICENSE). The vendor registry in `data/ieee-oui.txt` comes from IEEE, see [Vendors](#vendors).
