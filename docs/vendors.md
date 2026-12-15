# Vendors

The vendor is looked up by the longest matching prefix of the MAC, so an MA-S or MA-M block wins over the OUI it was carved from. Two files are read, both in arp-scan's format (a hex prefix, a tab and a name):

1. The IEEE registry: `-O FILE`, else `/usr/share/arp-scan-rs/ieee-oui.txt`, else the copy built into the binary.
2. Your own names: `-m FILE`, else `/etc/arp-scan-rs/mac-vendor.txt`, else the built-in default. These win over registry entries of the same length, and prefixes can be any length, like `00:00:0c:07:ac` for HSRP.

Addresses with no entry show `(Unknown)`, or `(Unknown: locally administered)` when the locally administered bit is set. `-q` skips loading the files.

`scripts/update-oui.sh` downloads the MA-L, MA-M and MA-S registries from IEEE and writes them in this format. `make oui` updates `data/ieee-oui.txt` for the next build, and the packages install the script as `/usr/share/arp-scan-rs/update-oui.sh`:

```bash
sudo /usr/share/arp-scan-rs/update-oui.sh /usr/share/arp-scan-rs/ieee-oui.txt
```

`data/ieee-oui.txt` is generated from the IEEE Registration Authority's public listings at <https://standards-oui.ieee.org/>. That data is IEEE's; the MIT license covers the code and `data/mac-vendor.txt`.
