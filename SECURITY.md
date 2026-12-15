# Security

## Reporting a vulnerability

Please don't open a public issue. Use GitHub private vulnerability reporting:
go to the Security tab of this repository and click "Report a vulnerability",
or open https://github.com/rangertaha/arp-scan-rs/security/advisories/new.

Include the version (`arp-scan-rs --version`), how it was installed, and the
steps to reproduce. I'll reply as soon as I can and credit you in the release
notes unless you'd rather not be named.

## Supported versions

Only the latest release gets fixes.

## Scope

arp-scan-rs opens an AF_PACKET socket and the packages give it CAP_NET_RAW,
so any user on the machine can send ARP requests with it. Bugs that let it
send frames the user didn't ask for, read memory it shouldn't, parse received
frames unsafely, or keep privileges after the socket is open are in scope.

## Use

arp-scan-rs is for networks you own or are allowed to scan. Scanning other
people's networks can break their rules or the law. If you don't want every
user on a machine to be able to scan, don't install the package there, or
remove the capability with `sudo setcap -r /usr/bin/arp-scan-rs`.
