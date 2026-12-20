# Usage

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
