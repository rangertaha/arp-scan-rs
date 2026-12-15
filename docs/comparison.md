# Compared with arp-scan

arp-scan-rs takes arp-scan 1.10's options with the same letters and meaning (`-s` is `--arpspa` and `-S` is `--srcaddr`, as in arp-scan) and prints the same lines, so scripts that read arp-scan's output work with it.

`scripts/compare.sh` (or `make compare`) runs arp-scan 1.10.0 and arp-scan-rs with the same arguments on the fake LAN, inside a throwaway network namespace, and compares stdout, stderr and exit codes. Timings, the packet count, the program name and version, and the order of replies are masked, since which of two replies comes first is a race. Message prefixes (`WARNING:`, `ERROR:`, `arp-scan-rs:`) are dropped so the text itself is compared. Last run: 36 cases the same and 6 known differences, listed below. The full list of cases is in the [docs](#all-cases).

The same scan with each tool:

![arp-scan -I scan0 -D 192.0.2.0/28](images/compare-arp-scan.png)
![arp-scan-rs -I scan0 -D 192.0.2.0/28](images/compare-arp-scan-rs.png)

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

## All cases

The last run of `scripts/compare.sh` against arp-scan 1.10.0 (36 same, 6 known differences, 0 unexpected differences). `hosts` and `mac-vendor.txt` are files the script writes first: a target list with a comment and a blank line, and one local vendor name.

| Result | Arguments (both tools) |
|---|---|
| same | `-I scan0 192.0.2.0/24` |
| same | `-I scan0 -x 192.0.2.10 192.0.2.30` |
| same | `-I scan0 -q 192.0.2.8/29` |
| same | `-I scan0 -x -q 192.0.2.30` |
| same | `-I scan0 -x -g 192.0.2.30` |
| same | `-I scan0 -x -D 192.0.2.10 192.0.2.30` |
| same | `-I scan0 -x -q -D 192.0.2.10` |
| same | `-I scan0 -l -t 100 -r 1` |
| same | `-I scan0 -x 192.0.2.8:255.255.255.248` |
| same | `-I scan0 -x 192.0.2.10-192.0.2.20` |
| same | `-I scan0 -x 192.0.2.77/30` |
| same | `-I scan0 -x -N 192.0.2.10` |
| same | `-I scan0 -x -R 192.0.2.8/29` |
| same | `-I scan0 -x -r 1 -t 100 192.0.2.40` |
| same | `-I scan0 -x -b 2 -t 50 192.0.2.10 192.0.2.40` |
| same | `-I scan0 -x -i 5 192.0.2.10 192.0.2.11` |
| same | `-I scan0 -x -B 1M 192.0.2.10 192.0.2.11` |
| differs (known) | `-I scan0 -x -f hosts` |
| same | `-I scan0 -x -m mac-vendor.txt 192.0.2.10 192.0.2.11` |
| same | `-I scan0 -x -Q 10 198.51.100.10` |
| same | `-I scan0 -x -Q 10 192.0.2.10` |
| same | `-I scan0 -x -T 00:00:5e:00:53:0a 192.0.2.10 192.0.2.11` |
| same | `-I scan0 -x -s 192.0.2.99 192.0.2.10` |
| same | `-I scan0 -x --arpspa=dest -r 1 -t 100 192.0.2.10` |
| same | `-I scan0 -x -S 02:00:00:00:00:99 192.0.2.10` |
| same | `-I scan0 -x -u 02:00:00:00:00:98 -r 1 -t 100 192.0.2.10` |
| same | `-I scan0 -x -A 00ff 192.0.2.10` |
| same | `-I scan0 -x -o 2 -r 1 -t 100 192.0.2.10` |
| same | `-I scan0 -x -p 0x86dd -r 1 -t 100 192.0.2.10` |
| same | `-I scan0 -x -M 1 192.0.2.10 192.0.2.11` |
| same | `-I scan0 -x -M 2 -t 100 192.0.2.10 192.0.2.40` |
| same | `-I scan0 -x -d 192.0.2.10` |
| differs (known) | `-I scan0 -x -d 192.0.2.10 192.0.2.11` |
| same | `-I scan0 -x -F ${ip}\|${mac}\|${vendor} 192.0.2.10 192.0.2.20` |
| same | `-I scan0 -x -F ${ip;-15}\|${mac;20}\| 192.0.2.10` |
| same | `-I scan0 -x -F ${ip}\|${vlan} -Q 10 198.51.100.10` |
| same | `-I scan0 -x -D -F ${ip}\|${rtt} 192.0.2.10` |
| same | `-I scan0 -x -v -t 100 192.0.2.10 192.0.2.40` |
| differs (known) | `-I scan0 -x 192.0.2.300` |
| differs (known) | `-I scan0 -N 192.0.2.300` |
| differs (known) | `-I nosuch0 192.0.2.1` |
| differs (known) | `-V` |
