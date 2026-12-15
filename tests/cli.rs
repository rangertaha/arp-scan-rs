//! Command line checks that stop before a socket is opened, so they run in
//! the normal namespace without sending anything. Scans are in netns.rs.

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_arp-scan-rs");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn help_and_version() {
    let o = run(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    let help = out(&o);
    for opt in [
        "--interface",
        "--localnet",
        "--file",
        "--retry",
        "--timeout",
        "--backoff",
        "--interval",
        "--bandwidth",
        "--random",
        "--randomseed",
        "--numeric",
        "--resolve",
        "--quiet",
        "--plain",
        "--ignoredups",
        "--rtt",
        "--format",
        "--json",
        "--ouifile",
        "--macfile",
        "--arpspa",
        "--srcaddr",
        "--destaddr",
        "--vlan",
        "--limit",
        "setcap cap_net_raw+ep",
        "networks you own or are allowed to scan",
    ] {
        assert!(help.contains(opt), "{opt} missing from --help");
    }
    assert!(!help.contains("--man"));
    assert!(!help.contains("--completions"));
    let o = run(&["-h"]);
    assert_eq!(o.status.code(), Some(0));
    let o = run(&["-V"]);
    assert_eq!(out(&o), "arp-scan-rs 0.1.0\n");
    assert_eq!(out(&run(&["--version"])), "arp-scan-rs 0.1.0\n");
}

#[test]
fn man_page_and_completions() {
    let o = run(&["--man"]);
    assert_eq!(o.status.code(), Some(0));
    let man = out(&o);
    assert!(man.starts_with(".ie \\n(.g .ds Aq"), "{}", &man[..40]);
    assert!(man.contains(".TH arp-scan-rs 1"));
    assert!(man.contains("arpspa"));
    for (shell, needle) in [
        ("bash", "_arp__scan__rs()"),
        ("zsh", "#compdef arp-scan-rs"),
        ("fish", "complete -c arp-scan-rs"),
    ] {
        let o = run(&["--completions", shell]);
        assert_eq!(o.status.code(), Some(0), "{shell}");
        assert!(out(&o).contains(needle), "{shell}");
    }
    assert_eq!(run(&["--completions", "tcsh"]).status.code(), Some(1));
}

#[test]
fn usage_errors_exit_1() {
    for (args, msg) in [
        (
            &[][..],
            "arp-scan-rs: no targets: give hosts on the command line, --file or --localnet\n",
        ),
        (
            &["-l", "192.0.2.1"],
            "arp-scan-rs: --localnet can't be used with --file or targets on the command line\n",
        ),
        (
            &["-l", "-f", "-"],
            "arp-scan-rs: --localnet can't be used with --file or targets on the command line\n",
        ),
        (
            &["-F", "${nope}", "192.0.2.1"],
            "arp-scan-rs: --format: unknown field ${nope}\n",
        ),
        (
            &["-I", "nosuch0", "192.0.2.1"],
            "arp-scan-rs: interface nosuch0 not found\n",
        ),
        (
            &["-I", "lo", "192.0.2.1"],
            "arp-scan-rs: interface lo is not an Ethernet interface (hardware type 772)\n",
        ),
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert_eq!(err(&o), msg, "{args:?}");
        assert_eq!(out(&o), "");
    }
}

#[test]
fn bad_option_values_exit_1() {
    for args in [
        &["-r", "0", "192.0.2.1"][..],
        &["-i", "10", "-B", "1M", "192.0.2.1"],
        &["-Q", "5000", "192.0.2.1"],
        &["-T", "ff:ff", "192.0.2.1"],
        &["--json", "-F", "${ip}", "192.0.2.1"],
        &["--no-such-option"],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(err(&o).starts_with("error: "), "{args:?}: {}", err(&o));
    }
}
