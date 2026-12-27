//! End to end scans of a fake LAN (tests/fakelan.sh) inside a throwaway user,
//! network and mount namespace (`unshare -rnm`), so no host interface or
//! network is touched and no root is needed. Each test skips itself when
//! unprivileged user namespaces, ip or nsenter aren't available.

use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

const BIN: &str = env!("CARGO_BIN_EXE_arp-scan-rs");
const FAKELAN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fakelan.sh");

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn usable() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        let ok = Command::new("unshare")
            .args(["-rnm", "sh", FAKELAN, "true"])
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success());
        if !ok {
            eprintln!(
                "skipped: can't build the fake LAN (needs unshare, ip, nsenter and user namespaces)"
            );
        }
        ok
    })
}

fn finish(o: Output) -> Run {
    Run {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// Runs a shell script on the fake LAN; `$BIN` is arp-scan-rs.
fn sh(script: &str) -> Option<Run> {
    if !usable() {
        return None;
    }
    let o = Command::new("unshare")
        .args(["-rnm", "sh", FAKELAN, "sh", "-c", script])
        .env("BIN", BIN)
        .env("TMPDIR", std::env::temp_dir())
        .stdin(Stdio::null())
        .output()
        .expect("run unshare");
    Some(finish(o))
}

/// Runs arp-scan-rs on the fake LAN with -I scan0 and the given arguments.
fn scan(args: &[&str]) -> Option<Run> {
    scan_with_stdin(args, "")
}

fn scan_with_stdin(args: &[&str], input: &str) -> Option<Run> {
    if !usable() {
        return None;
    }
    let mut child = Command::new("unshare")
        .args(["-rnm", "sh", FAKELAN, BIN, "-I", "scan0"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run unshare");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    Some(finish(child.wait_with_output().unwrap()))
}

/// Replaces every run of digits (and dots between them) with N.
fn shape(s: &str) -> String {
    let mut out = String::new();
    let mut in_num = false;
    for c in s.chars() {
        if c.is_ascii_digit() || (in_num && c == '.') {
            if !in_num {
                out.push('N');
                in_num = true;
            }
        } else {
            in_num = false;
            out.push(c);
        }
    }
    out
}

fn sorted_lines(s: &str) -> Vec<String> {
    let mut v: Vec<String> = s.lines().map(str::to_string).collect();
    v.sort();
    v
}

const ALL_ROWS: [&str; 6] = [
    "192.0.2.10\t00:00:5e:00:53:0a\tICANN, IANA Department",
    "192.0.2.11\t00:00:5e:00:53:0b\tICANN, IANA Department",
    "192.0.2.20\t52:54:00:12:34:56\tQEMU",
    "192.0.2.30\t00:00:5e:00:53:1e\tICANN, IANA Department",
    "192.0.2.30\t02:00:00:00:00:1e\t(Unknown: locally administered)",
    "192.0.2.50\t00:00:5e:00:53:32\tICANN, IANA Department",
];

/// The rows without the DUP note, which goes on whichever of the two
/// 192.0.2.30 replies comes second.
fn without_dup(lines: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = lines.iter().map(|l| l.replace(" (DUP: 2)", "")).collect();
    v.sort();
    v
}

#[test]
fn scans_a_subnet() {
    let Some(r) = scan(&["192.0.2.0/24"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stderr, "");
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(
        lines[0],
        "Interface: scan0, type: EN10MB, MAC: 02:00:00:00:00:01, IPv4: 192.0.2.1"
    );
    assert_eq!(
        lines[1],
        "Starting arp-scan-rs 0.1.0 with 256 hosts (https://github.com/rangertaha/arp-scan-rs)"
    );
    let rows = &lines[2..lines.len() - 3];
    assert_eq!(without_dup(rows), ALL_ROWS);
    assert_eq!(rows.iter().filter(|l| l.ends_with(" (DUP: 2)")).count(), 1);
    assert_eq!(lines[lines.len() - 3], "");
    assert_eq!(
        shape(lines[lines.len() - 2]),
        "N packets received by filter, N packets dropped by kernel"
    );
    let last = lines[lines.len() - 1];
    assert_eq!(
        shape(last),
        "Ending arp-scan-rs N: N hosts scanned in N seconds (N hosts/sec). N responded"
    );
    assert!(last.contains(": 256 hosts scanned in "), "{last}");
    assert!(last.ends_with(". 5 responded"), "{last}");
    // The silent host is up but never answers.
    assert!(!r.stdout.contains("192.0.2.40"));
}

#[test]
fn plain_quiet_and_ignoredups() {
    let Some(r) = scan(&["-x", "-q", "-g", "192.0.2.10", "192.0.2.30"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{}", r.stdout);
    assert_eq!(lines[0], "192.0.2.10\t00:00:5e:00:53:0a");
    assert!(lines[1].starts_with("192.0.2.30\t"), "{}", lines[1]);
    assert!(!lines[1].contains('\t') || lines[1].matches('\t').count() == 1);
}

#[test]
fn rtt_and_verbose() {
    let Some(r) = scan(&["-x", "-D", "-v", "-t", "50", "192.0.2.10", "192.0.2.40"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        shape(&r.stdout),
        "N\tN:N:Ne:N:N:Na\tICANN, IANA Department\tRTT=N ms\n"
    );
    assert_eq!(r.stderr, "---\tPass 1 complete\n---\tPass 2 complete\n");
}

#[test]
fn format_template() {
    let fmt = "${ip;-12}|${MAC}|${vendor;-8}|${dup}|${name}|${vlan}|${rtt}";
    let Some(r) = scan(&["-x", "-F", fmt, "192.0.2.10", "192.0.2.20"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout,
        "192.0.2.10  |00:00:5e:00:53:0a|ICANN, IANA Department||||\n\
         192.0.2.20  |52:54:00:12:34:56|QEMU    ||||\n"
    );
    // Quiet with a template that only needs the address and MAC.
    let Some(r) = scan(&["-q", "--plain", "--format=${ip},${mac}", "192.0.2.11"]) else {
        return;
    };
    assert_eq!(r.stdout, "192.0.2.11,00:00:5e:00:53:0b\n");
}

#[test]
fn json_document() {
    let Some(r) = scan(&["--json", "-D", "192.0.2.8/29", "192.0.2.30"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    let v: serde_json::Value = serde_json::from_str(&r.stdout).expect("JSON");
    assert_eq!(v["format"], 1);
    assert_eq!(v["interface"]["name"], "scan0");
    assert_eq!(v["interface"]["mac"], "02:00:00:00:00:01");
    assert_eq!(v["interface"]["ipv4"], "192.0.2.1");
    let hosts = v["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 4, "{hosts:?}");
    assert_eq!(hosts[0]["ip"], "192.0.2.10");
    assert_eq!(hosts[0]["vendor"], "ICANN, IANA Department");
    assert!(hosts[0]["rtt_ms"].as_f64().unwrap() >= 0.0);
    assert_eq!(hosts.iter().filter(|h| h["dup"] == 2).count(), 1);
    let s = &v["summary"];
    assert_eq!(s["scanned"], 9);
    assert_eq!(s["responded"], 3);
    assert!(s["requests_sent"].as_u64().unwrap() >= 9);
    assert!(s["packets_received"].as_u64().unwrap() >= 4);
    assert_eq!(s["packets_dropped"], 0);
}

#[test]
fn vlan_tagged_requests() {
    let Some(r) = scan(&["-x", "-Q", "10", "198.51.100.10", "192.0.2.10"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    // Only the VLAN interface of 192.0.2.50 sees tagged requests.
    assert_eq!(
        r.stdout,
        "198.51.100.10\t00:00:5e:00:53:32\tICANN, IANA Department (802.1Q VLAN=10)\n"
    );
    let Some(r) = scan(&["-x", "-F", "${ip} ${vlan}", "-Q", "10", "198.51.100.10"]) else {
        return;
    };
    assert_eq!(r.stdout, "198.51.100.10 10\n");
}

#[test]
fn localnet_with_one_try() {
    let Some(r) = scan(&["-l", "-t", "100", "-r", "1", "-B", "2M"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains(" with 256 hosts "), "{}", r.stdout);
    assert!(r.stdout.contains("\n192.0.2.50\t00:00:5e:00:53:32\t"));
    assert!(r.stdout.ends_with(". 5 responded\n"));
}

#[test]
fn resolve_names() {
    let Some(r) = scan(&["-x", "-d", "192.0.2.10", "192.0.2.11"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = sorted_lines(&r.stdout);
    // /etc/hosts in the namespace names only 192.0.2.10.
    assert_eq!(
        lines,
        [
            "192.0.2.11\t00:00:5e:00:53:0b\tICANN, IANA Department",
            "host10.test\t00:00:5e:00:53:0a\tICANN, IANA Department",
        ]
    );
    let Some(r) = scan(&["-x", "-d", "-F", "${name}=${ip}", "192.0.2.10"]) else {
        return;
    };
    assert_eq!(r.stdout, "host10.test=192.0.2.10\n");
}

#[test]
fn unicast_destination_and_source_options() {
    // Sent to one MAC, only that host sees the request.
    let Some(r) = scan(&[
        "-x",
        "-T",
        "00:00:5e:00:53:0a",
        "-S",
        "02:00:00:00:00:99",
        "-s",
        "192.0.2.99",
        "-A",
        "00ff",
        "192.0.2.10",
        "192.0.2.11",
    ]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout,
        "192.0.2.10\t00:00:5e:00:53:0a\tICANN, IANA Department\n"
    );
    // Replies to another --arpsha address only reach scan0 through the
    // bridge flooding them, and are kept in promiscuous mode, like arp-scan.
    let Some(r) = scan(&["-x", "-q", "-u", "02:00:00:00:00:98", "192.0.2.10"]) else {
        return;
    };
    assert_eq!(r.stdout, "192.0.2.10\t00:00:5e:00:53:0a\n");
    // --arpspa dest: each request claims to come from its own target, which
    // Linux hosts don't answer.
    let Some(r) = scan(&["-x", "-t", "50", "-r", "1", "--arpspa=dest", "192.0.2.10"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "");
}

#[test]
fn targets_from_files_and_stdin() {
    let input = "# fake LAN\n192.0.2.10\n\n192.0.2.20 192.0.2.40\n";
    let Some(r) = scan_with_stdin(&["-x", "-q", "-t", "50", "-f", "-"], input) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        sorted_lines(&r.stdout),
        [
            "192.0.2.10\t00:00:5e:00:53:0a",
            "192.0.2.20\t52:54:00:12:34:56"
        ]
    );
    let Some(r) = sh(
        "printf '192.0.2.11\\n' > \"$TMPDIR/list\"; \"$BIN\" -I scan0 -x -q -f \"$TMPDIR/list\" 192.0.2.10; rm -f \"$TMPDIR/list\"",
    ) else {
        return;
    };
    assert_eq!(
        sorted_lines(&r.stdout),
        [
            "192.0.2.10\t00:00:5e:00:53:0a",
            "192.0.2.11\t00:00:5e:00:53:0b"
        ]
    );
}

#[test]
fn random_order_and_limit() {
    let Some(r) = scan(&["-x", "-q", "-R", "--randomseed", "7", "192.0.2.8/29"]) else {
        return;
    };
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        sorted_lines(&r.stdout),
        [
            "192.0.2.10\t00:00:5e:00:53:0a",
            "192.0.2.11\t00:00:5e:00:53:0b"
        ]
    );
    let Some(r) = scan(&[
        "-x",
        "-q",
        "-R",
        "-t",
        "50",
        "-M",
        "2",
        "192.0.2.10",
        "192.0.2.40",
    ]) else {
        return;
    };
    assert_eq!(r.code, 1);
    assert_eq!(r.stdout, "192.0.2.10\t00:00:5e:00:53:0a\n");
    let Some(r) = scan(&["-x", "-q", "-M", "1", "192.0.2.10", "192.0.2.40"]) else {
        return;
    };
    assert_eq!(r.code, 0);
}

#[test]
fn vendor_files() {
    let script = "printf '00005E\\tFrom the OUI file\\n' > \"$TMPDIR/oui\"
        printf '# local\\n00:00:5e:00:53:0b\\tLocal name\\n' > \"$TMPDIR/mac\"
        \"$BIN\" -I scan0 -x -O \"$TMPDIR/oui\" -m \"$TMPDIR/mac\" 192.0.2.10 192.0.2.11 192.0.2.20
        echo rc=$?
        \"$BIN\" -I scan0 -x -O \"$TMPDIR/missing\" 192.0.2.10
        echo rc=$?
        rm -f \"$TMPDIR/oui\" \"$TMPDIR/mac\"";
    let Some(r) = sh(script) else { return };
    let mut lines: Vec<&str> = r.stdout.lines().collect();
    lines[..3].sort();
    assert_eq!(
        lines,
        [
            "192.0.2.10\t00:00:5e:00:53:0a\tFrom the OUI file",
            "192.0.2.11\t00:00:5e:00:53:0b\tLocal name",
            // Not in either file, and 52 has the locally administered bit.
            "192.0.2.20\t52:54:00:12:34:56\t(Unknown: locally administered)",
            "rc=0",
            "rc=1",
        ]
    );
    assert!(
        r.stderr.starts_with("arp-scan-rs: can't read "),
        "{}",
        r.stderr
    );
}

#[test]
fn rate_limit_spaces_requests() {
    // 20 hosts 20 ms apart take at least 380 ms, plus the timeout.
    let Some(r) = scan(&[
        "--json",
        "-r",
        "1",
        "-t",
        "10",
        "-i",
        "20",
        "192.0.2.100-192.0.2.119",
    ]) else {
        return;
    };
    let v: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    let secs = v["summary"]["elapsed_s"].as_f64().unwrap();
    assert!(secs >= 0.38, "{secs}");
    // 336 kbit/s: 2 ms per request.
    let Some(r) = scan(&[
        "--json",
        "-r",
        "1",
        "-t",
        "10",
        "-B",
        "336K",
        "192.0.2.100-192.0.2.149",
    ]) else {
        return;
    };
    let v: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    let secs = v["summary"]["elapsed_s"].as_f64().unwrap();
    assert!(secs >= 0.098, "{secs}");
}

#[test]
fn bad_targets_and_interfaces() {
    let Some(r) = scan(&["-N", "192.0.2.300", "host.test"]) else {
        return;
    };
    assert_eq!(r.code, 1);
    assert_eq!(
        r.stdout,
        "Interface: scan0, type: EN10MB, MAC: 02:00:00:00:00:01, IPv4: 192.0.2.1\n"
    );
    assert_eq!(
        r.stderr,
        "arp-scan-rs: \"192.0.2.300\" is not a valid IPv4 address - target ignored\n\
         arp-scan-rs: \"host.test\" is not a valid IPv4 address - target ignored\n\
         arp-scan-rs: no hosts to process\n"
    );
    let Some(r) = sh(
        "\"$BIN\" -I br0 -x -t 50 -r 1 192.0.2.10; echo rc=$?; \"$BIN\" -I nope 192.0.2.1; echo rc=$?",
    ) else {
        return;
    };
    // br0 is an Ethernet interface too (the bridge), and reaches the hosts.
    assert!(
        r.stdout.starts_with("192.0.2.10\t00:00:5e:00:53:0a\t"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.ends_with("rc=0\nrc=1\n"), "{}", r.stdout);
    assert_eq!(
        r.stderr,
        "arp-scan-rs: br0 has no IPv4 address, using 0.0.0.0 as the source address; set one with --arpspa\n\
         arp-scan-rs: interface nope not found\n"
    );
}

#[test]
fn interface_without_address_or_capability() {
    let script = "ip link add bare0 type veth peer name bare0p
        ip link set bare0p master br0 up
        ip link set bare0 address 02:00:00:00:00:02 up
        \"$BIN\" -I bare0 -x -t 50 -r 1 192.0.2.10; echo rc=$?
        \"$BIN\" -I bare0 -x -s 192.0.2.98 192.0.2.10; echo rc=$?
        \"$BIN\" -I bare0 -l; echo rc=$?
        if command -v setpriv >/dev/null; then
            setpriv --bounding-set=-net_raw \"$BIN\" -I scan0 192.0.2.10; echo rc=$?
        else
            echo 'arp-scan-rs: can'\"'\"'t open a packet socket on scan0: Operation not permitted (os error 1). It needs CAP_NET_RAW: ...' >&2; echo rc=1
        fi";
    let Some(r) = sh(script) else { return };
    // Without an address the requests claim 0.0.0.0, which Linux answers.
    assert_eq!(
        r.stdout,
        "192.0.2.10\t00:00:5e:00:53:0a\tICANN, IANA Department\nrc=0\n\
         192.0.2.10\t00:00:5e:00:53:0a\tICANN, IANA Department\nrc=0\n\
         Interface: bare0, type: EN10MB, MAC: 02:00:00:00:00:02, IPv4: (none)\n\
         rc=1\nrc=1\n"
    );
    let err: Vec<&str> = r.stderr.lines().collect();
    assert_eq!(
        err[0],
        "arp-scan-rs: bare0 has no IPv4 address, using 0.0.0.0 as the source address; set one with --arpspa"
    );
    assert_eq!(
        err[1],
        "arp-scan-rs: --localnet needs an IPv4 address on bare0"
    );
    assert!(
        err[2].starts_with("arp-scan-rs: can't open a packet socket on scan0: Operation not permitted (os error 1). It needs CAP_NET_RAW: "),
        "{}",
        err[2]
    );
}

#[test]
fn bad_arpspa() {
    let Some(r) = scan(&["-s", "nope", "192.0.2.10"]) else {
        return;
    };
    assert_eq!(r.code, 1);
    assert_eq!(
        r.stderr,
        "arp-scan-rs: --arpspa: \"nope\" is not an IPv4 address or \"dest\"\n"
    );
}
