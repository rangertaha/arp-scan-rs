#!/bin/sh
# Runs arp-scan and arp-scan-rs with the same arguments on the fake LAN from
# tests/fakelan.sh and compares stdout, stderr and exit codes. Everything runs
# inside a throwaway user, network and mount namespace (unshare -rnm), so no
# packet reaches a real interface and no root is needed.
#
# Usage: scripts/compare.sh [path/to/arp-scan-rs]
#   ARP_SCAN  the arp-scan to compare with (default: arp-scan)
#   VERBOSE   set to 1 to print both outputs for every case that differs
# Exit status is 1 if a case differs that isn't listed as a known difference.

set -u

RS=${1:-target/release/arp-scan-rs}
ARP_SCAN=${ARP_SCAN:-arp-scan}

if [ "${ARP_SCAN_COMPARE_NS:-}" != 1 ]; then
    command -v "$ARP_SCAN" >/dev/null || { echo "arp-scan is not installed" >&2; exit 2; }
    [ -x "$RS" ] || { echo "$RS not found, run make build" >&2; exit 2; }
    RS=$(realpath "$RS")
    ARP_SCAN=$(command -v "$ARP_SCAN")
    here=$(dirname "$(realpath "$0")")
    export ARP_SCAN_COMPARE_NS=1 ARP_SCAN
    exec unshare -rnm sh "$here/../tests/fakelan.sh" sh "$0" "$RS"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '# hosts\n192.0.2.10\n192.0.2.11\n\n192.0.2.40\n' > "$tmp/hosts"
printf '00:00:5e:00:53:0b\tLocal test name\n' > "$tmp/mac-vendor.txt"

# Known, intended differences (see README). Output is still shown with
# VERBOSE=1 but they don't fail the run.
# Error and warning messages are worded differently.
I="-I scan0"
known="$I -N 192.0.2.300|-I nosuch0 192.0.2.1|$I -x 192.0.2.300"
# arp-scan-rs skips blank lines and # comments in --file; arp-scan warns.
known="$known|$I -x -f $tmp/hosts"
# arp-scan prints "(null)" and a warning when a name can't be found;
# arp-scan-rs prints the address.
known="$known|$I -x -d 192.0.2.10 192.0.2.11"
# The version text.
known="$known|-V"

# Masks what changes from run to run: timings, the program name and version,
# and the order of the replies (sorted, with the DUP note counted apart,
# since which of two replies comes first is a race). Messages lose their
# prefix ("WARNING: ", "ERROR: " or "arp-scan-rs: ") so the text is compared.
norm() {
    sed -E \
        -e 's#^(WARNING: |ERROR: |arp-scan-rs: )##' \
        -e 's#^Starting arp-scan(-rs)? [0-9.]+ with ([0-9]+) hosts \(https://github.com/[a-z]+/arp-scan(-rs)?\)$#Starting NAME with \2 hosts#' \
        -e 's#^Ending arp-scan(-rs)? [0-9.]+: ([0-9]+) hosts scanned in [0-9.]+ seconds \([0-9.]+ hosts/sec\)\. ([0-9]+) responded$#Ending NAME: \2 hosts scanned in T seconds (R hosts/sec). \3 responded#' \
        -e 's#^[0-9]+ packets received by filter, ([0-9]+) packets dropped by kernel$#P packets received by filter, \1 packets dropped by kernel#' \
        -e 's#RTT=[0-9.]+ ms#RTT=T ms#' \
        -e 's#^(.*[0-9])\|[0-9]+\.[0-9]+$#\1|T#' |
        awk '/ \(DUP: [0-9]+\)/ { dup++; sub(/ \(DUP: [0-9]+\)/, "") } { print } END { if (dup) print "DUP lines: " dup }' |
        sort
}

same=0
known_diff=0
diff_count=0

run_case() {
    args=$1
    # shellcheck disable=SC2086
    "$ARP_SCAN" $args >"$tmp/a.out" 2>"$tmp/a.err"; a=$?
    # shellcheck disable=SC2086
    "$RS" $args >"$tmp/b.out" 2>"$tmp/b.err"; b=$?
    norm <"$tmp/a.out" >"$tmp/a.n"; norm <"$tmp/b.out" >"$tmp/b.n"
    norm <"$tmp/a.err" >"$tmp/a.en"; norm <"$tmp/b.err" >"$tmp/b.en"

    status=same
    if [ "$a" != "$b" ] || ! cmp -s "$tmp/a.n" "$tmp/b.n" || ! cmp -s "$tmp/a.en" "$tmp/b.en"; then
        status=differs
    fi
    case "|$known|" in
        *"|$args|"*) [ $status = differs ] && status="differs (known)" ;;
    esac
    case $status in
        same) same=$((same + 1)) ;;
        differs) diff_count=$((diff_count + 1)) ;;
        *) known_diff=$((known_diff + 1)) ;;
    esac
    printf '%-17s %s\n' "$status" "$(echo "$args" | sed "s#$tmp/##g")"
    if [ "$status" = differs ] || { [ "$status" != same ] && [ "${VERBOSE:-0}" = 1 ]; }; then
        echo "  exit: arp-scan $a, arp-scan-rs $b"
        diff -u "$tmp/a.n" "$tmp/b.n" | sed -e '1,2d' -e 's/^/  /'
        diff -u "$tmp/a.en" "$tmp/b.en" | sed -e '1,2d' -e 's/^/  /'
    fi
}

run_case "$I 192.0.2.0/24"
run_case "$I -x 192.0.2.10 192.0.2.30"
run_case "$I -q 192.0.2.8/29"
run_case "$I -x -q 192.0.2.30"
run_case "$I -x -g 192.0.2.30"
run_case "$I -x -D 192.0.2.10 192.0.2.30"
run_case "$I -x -q -D 192.0.2.10"
run_case "$I -l -t 100 -r 1"
run_case "$I -x 192.0.2.8:255.255.255.248"
run_case "$I -x 192.0.2.10-192.0.2.20"
run_case "$I -x 192.0.2.77/30"
run_case "$I -x -N 192.0.2.10"
run_case "$I -x -R 192.0.2.8/29"
run_case "$I -x -r 1 -t 100 192.0.2.40"
run_case "$I -x -b 2 -t 50 192.0.2.10 192.0.2.40"
run_case "$I -x -i 5 192.0.2.10 192.0.2.11"
run_case "$I -x -B 1M 192.0.2.10 192.0.2.11"
run_case "$I -x -f $tmp/hosts"
run_case "$I -x -m $tmp/mac-vendor.txt 192.0.2.10 192.0.2.11"
run_case "$I -x -Q 10 198.51.100.10"
run_case "$I -x -Q 10 192.0.2.10"
run_case "$I -x -T 00:00:5e:00:53:0a 192.0.2.10 192.0.2.11"
run_case "$I -x -s 192.0.2.99 192.0.2.10"
run_case "$I -x --arpspa=dest -r 1 -t 100 192.0.2.10"
run_case "$I -x -S 02:00:00:00:00:99 192.0.2.10"
run_case "$I -x -u 02:00:00:00:00:98 -r 1 -t 100 192.0.2.10"
run_case "$I -x -A 00ff 192.0.2.10"
run_case "$I -x -o 2 -r 1 -t 100 192.0.2.10"
run_case "$I -x -p 0x86dd -r 1 -t 100 192.0.2.10"
run_case "$I -x -M 1 192.0.2.10 192.0.2.11"
run_case "$I -x -M 2 -t 100 192.0.2.10 192.0.2.40"
run_case "$I -x -d 192.0.2.10"
run_case "$I -x -d 192.0.2.10 192.0.2.11"
run_case "$I -x -F \${ip}|\${mac}|\${vendor} 192.0.2.10 192.0.2.20"
run_case "$I -x -F \${ip;-15}|\${mac;20}| 192.0.2.10"
run_case "$I -x -F \${ip}|\${vlan} -Q 10 198.51.100.10"
run_case "$I -x -D -F \${ip}|\${rtt} 192.0.2.10"
run_case "$I -x -v -t 100 192.0.2.10 192.0.2.40"
run_case "$I -x 192.0.2.300"
run_case "$I -N 192.0.2.300"
run_case "-I nosuch0 192.0.2.1"
run_case "-V"

echo
echo "$same same, $known_diff known differences, $diff_count unexpected differences"
[ "$diff_count" = 0 ]
