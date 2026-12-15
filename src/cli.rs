//! The command line, with arp-scan's option names.

use std::time::Duration;

use clap::{ArgAction, Parser};

use crate::frame::Mac;

const ABOUT: &str = "Send ARP requests to hosts on the local network and show the ones that answer";

const AFTER: &str = "\
Targets are IPv4 addresses, names, CIDR blocks (192.0.2.0/24, network and \
broadcast included), ranges (192.0.2.10-192.0.2.20) and network:mask \
(192.0.2.0:255.255.255.0).

Opening the packet socket needs CAP_NET_RAW: run as root, or give the binary \
the capability with `sudo setcap cap_net_raw+ep $(command -v arp-scan-rs)`. \
Only scan networks you own or are allowed to scan.

Exit status: 0 when the scan ran, 1 on errors, and 1 when --limit is given \
and fewer hosts answered.";

#[derive(Debug, Parser)]
#[command(
    name = "arp-scan-rs",
    version,
    about = ABOUT,
    after_help = AFTER,
    max_term_width = 100
)]
pub struct Cli {
    /// Targets: addresses, names, CIDR blocks, start-end ranges or network:mask
    #[arg(value_name = "HOST")]
    pub targets: Vec<String>,

    /// Network interface to use (default: the lowest numbered one that is up, not loopback)
    #[arg(short = 'I', long, value_name = "IFACE")]
    pub interface: Option<String>,

    /// Scan every address of the interface's subnet
    #[arg(short = 'l', long)]
    pub localnet: bool,

    /// Read targets from FILE, one or more per line ("-" for stdin)
    #[arg(short = 'f', long, value_name = "FILE")]
    pub file: Option<String>,

    /// Total number of requests per host
    #[arg(short = 'r', long, value_name = "N", default_value_t = 2, value_parser = clap::value_parser!(u32).range(1..))]
    pub retry: u32,

    /// Wait for the first reply, in ms; later tries wait longer by --backoff
    #[arg(short = 't', long, value_name = "MS", default_value_t = 500, value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout: u64,

    /// Multiply the timeout by this for each retry
    #[arg(short = 'b', long, value_name = "F", default_value_t = 1.5, value_parser = parse_backoff)]
    pub backoff: f64,

    /// Minimum time between requests: ms, or µs with a "u" suffix (500u)
    #[arg(short = 'i', long, value_name = "TIME", value_parser = parse_interval, conflicts_with = "bandwidth")]
    pub interval: Option<Duration>,

    /// Outgoing bandwidth in bits per second, with an optional K or M suffix [default: 256000]
    #[arg(short = 'B', long, value_name = "BPS", value_parser = parse_bandwidth)]
    pub bandwidth: Option<u64>,

    /// Scan the hosts in random order
    #[arg(short = 'R', long)]
    pub random: bool,

    /// Seed for --random, for a repeatable order
    #[arg(long, value_name = "N", value_parser = parse_int::<u64>)]
    pub randomseed: Option<u64>,

    /// Targets must be IP addresses, not names
    #[arg(short = 'N', long)]
    pub numeric: bool,

    /// Show the reverse DNS name of each host that answers
    #[arg(short = 'd', long)]
    pub resolve: bool,

    /// Only show the address and MAC of each host; don't load vendor files
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Leave out the header and footer lines
    #[arg(short = 'x', long)]
    pub plain: bool,

    /// Don't show duplicate replies
    #[arg(short = 'g', long)]
    pub ignoredups: bool,

    /// Show the round trip time of each reply
    #[arg(short = 'D', long)]
    pub rtt: bool,

    /// Output template, e.g. '${ip}\t${mac}\t${vendor}' (fields: ip, name, mac, hdrmac, vendor, padding, framing, vlan, proto, dup, rtt; ${field;width})
    #[arg(short = 'F', long, value_name = "FORMAT")]
    pub format: Option<String>,

    /// Print one JSON document with the replies and the summary instead of text
    #[arg(long, conflicts_with = "format")]
    pub json: bool,

    /// IEEE registry file [default: /usr/share/arp-scan-rs/ieee-oui.txt, else built in]
    #[arg(short = 'O', long, value_name = "FILE")]
    pub ouifile: Option<String>,

    /// Local MAC to vendor file [default: /etc/arp-scan-rs/mac-vendor.txt, else built in]
    #[arg(short = 'm', long, value_name = "FILE")]
    pub macfile: Option<String>,

    /// Source IPv4 address in the ARP packet, or "dest" for the target's own address
    #[arg(short = 's', long, value_name = "ADDR")]
    pub arpspa: Option<String>,

    /// Source MAC address in the Ethernet header
    #[arg(short = 'S', long, value_name = "MAC", value_parser = parse_mac)]
    pub srcaddr: Option<Mac>,

    /// Destination MAC address in the Ethernet header [default: ff:ff:ff:ff:ff:ff]
    #[arg(short = 'T', long, value_name = "MAC", value_parser = parse_mac)]
    pub destaddr: Option<Mac>,

    /// Sender MAC address in the ARP packet
    #[arg(short = 'u', long, value_name = "MAC", value_parser = parse_mac)]
    pub arpsha: Option<Mac>,

    /// Target MAC address in the ARP packet [default: 00:00:00:00:00:00]
    #[arg(short = 'w', long, value_name = "MAC", value_parser = parse_mac)]
    pub arptha: Option<Mac>,

    /// ARP hardware type
    #[arg(short = 'H', long, value_name = "N", default_value = "1", value_parser = parse_int::<u16>)]
    pub arphrd: u16,

    /// ARP protocol type
    #[arg(short = 'p', long, value_name = "N", default_value = "0x0800", value_parser = parse_int::<u16>)]
    pub arppro: u16,

    /// ARP hardware address length field
    #[arg(short = 'a', long, value_name = "N", default_value = "6", value_parser = parse_int::<u8>)]
    pub arphln: u8,

    /// ARP protocol address length field
    #[arg(short = 'P', long, value_name = "N", default_value = "4", value_parser = parse_int::<u8>)]
    pub arppln: u8,

    /// ARP operation
    #[arg(short = 'o', long, value_name = "N", default_value = "1", value_parser = parse_int::<u16>)]
    pub arpop: u16,

    /// Ethernet type field
    #[arg(short = 'y', long, value_name = "N", default_value = "0x0806", value_parser = parse_int::<u16>)]
    pub prototype: u16,

    /// Bytes to add after the ARP packet, as hex
    #[arg(short = 'A', long, value_name = "HEX", value_parser = parse_hex)]
    pub padding: Option<Bytes>,

    /// Tag requests with this 802.1Q VLAN id (0 to 4095)
    #[arg(short = 'Q', long, value_name = "ID", value_parser = parse_vlan)]
    pub vlan: Option<u16>,

    /// Stop after N hosts have answered; exit with 1 if fewer did
    #[arg(short = 'M', long, value_name = "N", value_parser = parse_int::<usize>)]
    pub limit: Option<usize>,

    /// Accepted for arp-scan compatibility; whole frames are always read
    #[arg(short = 'n', long, value_name = "N", value_parser = parse_int::<u32>)]
    pub snap: Option<u32>,

    /// Send tries when the interface queue is full
    #[arg(short = 'Y', long = "retry-send", value_name = "N", default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..))]
    pub retry_send: u32,

    /// Wait between send tries: ms, or µs with a "u" suffix
    #[arg(short = 'E', long = "retry-send-interval", value_name = "TIME", default_value = "5", value_parser = parse_interval)]
    pub retry_send_interval: Duration,

    /// More messages on stderr (pass ends); give twice for each request
    #[arg(short = 'v', long, action = ArgAction::Count)]
    pub verbose: u8,

    /// Print the man page and exit
    #[arg(long, hide = true)]
    pub man: bool,

    /// Print shell completions (bash, zsh, fish, elvish, powershell) and exit
    #[arg(long, hide = true, value_name = "SHELL")]
    pub completions: Option<clap_complete::Shell>,
}

/// Bytes given as hex on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

/// A decimal integer, or hex with a 0x prefix, like arp-scan's <i>.
pub fn parse_int<T: TryFrom<u64>>(s: &str) -> Result<T, String> {
    let s = s.trim();
    let n = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => s.parse::<u64>(),
    }
    .map_err(|_| format!("{s:?} is not a number"))?;
    T::try_from(n).map_err(|_| format!("{s} is out of range"))
}

fn parse_backoff(s: &str) -> Result<f64, String> {
    match s.parse::<f64>() {
        Ok(f) if f.is_finite() && f > 0.0 => Ok(f),
        _ => Err(format!("{s:?} is not a positive number")),
    }
}

/// Milliseconds, or microseconds with a "u" suffix.
pub fn parse_interval(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let (num, micros) = match s.strip_suffix(['u', 'U']) {
        Some(n) => (n, true),
        None => (s.strip_suffix("ms").unwrap_or(s), false),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| format!("{s:?} is not a time in ms (or µs with a u suffix)"))?;
    Ok(if micros {
        Duration::from_micros(n)
    } else {
        Duration::from_millis(n)
    })
}

/// Bits per second, with K or M for thousands or millions.
pub fn parse_bandwidth(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('k' | 'K') => (&s[..s.len() - 1], 1_000),
        Some('m' | 'M') => (&s[..s.len() - 1], 1_000_000),
        _ => (s, 1),
    };
    match num.parse::<u64>() {
        Ok(n) if n > 0 => n
            .checked_mul(mult)
            .ok_or_else(|| format!("{s} is too large")),
        _ => Err(format!("{s:?} is not a bandwidth in bits per second")),
    }
}

pub fn parse_mac(s: &str) -> Result<Mac, String> {
    Mac::parse(s).ok_or_else(|| format!("{s:?} is not a MAC address like 01:23:45:67:89:ab"))
}

fn parse_hex(s: &str) -> Result<Bytes, String> {
    let s = s.trim();
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{s:?} is not an even number of hex digits"));
    }
    Ok(Bytes(
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digits"))
            .collect(),
    ))
}

fn parse_vlan(s: &str) -> Result<u16, String> {
    let v: u16 = parse_int(s)?;
    if v > 4095 {
        return Err(format!("{v} is not a VLAN id (0 to 4095)"));
    }
    Ok(v)
}

impl Cli {
    /// The gap between requests: --interval, or the time a minimum size
    /// Ethernet frame (with preamble, FCS and inter-frame gap, 84 bytes)
    /// takes at --bandwidth.
    pub fn send_interval(&self) -> Duration {
        if let Some(i) = self.interval {
            return i;
        }
        let bps = self.bandwidth.unwrap_or(256_000);
        Duration::from_nanos(84 * 8 * 1_000_000_000 / bps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn cli(args: &[&str]) -> Cli {
        Cli::try_parse_from([&["arp-scan-rs"], args].concat()).unwrap()
    }

    #[test]
    fn command_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn defaults() {
        let c = cli(&["192.0.2.1"]);
        assert_eq!(c.retry, 2);
        assert_eq!(c.timeout, 500);
        assert_eq!(c.backoff, 1.5);
        assert_eq!(c.arphrd, 1);
        assert_eq!(c.arppro, 0x0800);
        assert_eq!(c.arphln, 6);
        assert_eq!(c.arppln, 4);
        assert_eq!(c.arpop, 1);
        assert_eq!(c.prototype, 0x0806);
        assert_eq!(c.retry_send, 20);
        assert_eq!(c.retry_send_interval, Duration::from_millis(5));
        assert_eq!(c.send_interval(), Duration::from_micros(2625));
    }

    #[test]
    fn arp_scan_spellings() {
        let c = cli(&[
            "-I",
            "eth9",
            "--retry=3",
            "-t",
            "100",
            "-b",
            "2",
            "-i",
            "250u",
            "-R",
            "--randomseed=0x10",
            "-N",
            "-d",
            "-q",
            "-x",
            "-g",
            "-D",
            "-s",
            "dest",
            "-S",
            "02:00:00:00:00:99",
            "-T",
            "00-00-5E-00-53-0A",
            "-Q",
            "10",
            "-A",
            "dead",
            "-M",
            "3",
            "-vv",
            "--arpop=0x2",
            "192.0.2.0/24",
        ]);
        assert_eq!(c.interface.as_deref(), Some("eth9"));
        assert_eq!(c.retry, 3);
        assert_eq!(c.backoff, 2.0);
        assert_eq!(c.send_interval(), Duration::from_micros(250));
        assert_eq!(c.randomseed, Some(16));
        assert!(c.random && c.numeric && c.resolve && c.quiet && c.plain && c.ignoredups && c.rtt);
        assert_eq!(c.arpspa.as_deref(), Some("dest"));
        assert_eq!(c.srcaddr.unwrap().to_string(), "02:00:00:00:00:99");
        assert_eq!(c.destaddr.unwrap().to_string(), "00:00:5e:00:53:0a");
        assert_eq!(c.vlan, Some(10));
        assert_eq!(c.padding, Some(Bytes(vec![0xde, 0xad])));
        assert_eq!(c.limit, Some(3));
        assert_eq!(c.verbose, 2);
        assert_eq!(c.arpop, 2);
        assert_eq!(c.targets, ["192.0.2.0/24"]);
    }

    #[test]
    fn bad_values() {
        for args in [
            &["-r", "0", "h"][..],
            &["-t", "0", "h"],
            &["-b", "0", "h"],
            &["-b", "x", "h"],
            &["-i", "5", "-B", "1M", "h"],
            &["-i", "fast", "h"],
            &["-B", "0", "h"],
            &["-B", "99999999999999999M", "h"],
            &["-S", "nope", "h"],
            &["-A", "abc", "h"],
            &["-A", "zz", "h"],
            &["-Q", "4096", "h"],
            &["-Q", "x", "h"],
            &["-H", "65536", "h"],
            &["--json", "-F", "${ip}", "h"],
        ] {
            let all = [&["arp-scan-rs"], args].concat();
            assert!(Cli::try_parse_from(&all).is_err(), "{args:?}");
        }
    }

    #[test]
    fn value_parsers() {
        assert_eq!(parse_int::<u16>("0x806"), Ok(0x806));
        assert_eq!(parse_int::<u16>("2048"), Ok(2048));
        assert!(parse_int::<u8>("256").is_err());
        assert_eq!(parse_interval("10"), Ok(Duration::from_millis(10)));
        assert_eq!(parse_interval("10ms"), Ok(Duration::from_millis(10)));
        assert_eq!(parse_interval("10u"), Ok(Duration::from_micros(10)));
        assert_eq!(parse_bandwidth("256000"), Ok(256_000));
        assert_eq!(parse_bandwidth("64K"), Ok(64_000));
        assert_eq!(parse_bandwidth("1m"), Ok(1_000_000));
        let c = cli(&["-B", "1M", "h"]);
        assert_eq!(c.send_interval(), Duration::from_nanos(672_000));
    }
}
