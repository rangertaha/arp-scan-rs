# Let users scan without root: the packet socket needs CAP_NET_RAW.
if command -v setcap >/dev/null 2>&1; then
    setcap cap_net_raw+ep /usr/bin/arp-scan-rs || :
fi
