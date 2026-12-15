//! Target lists: addresses, names, CIDR blocks (network and broadcast
//! included), start-end ranges and network:mask, like arp-scan.

use std::collections::HashSet;
use std::io::BufRead;
use std::net::{Ipv4Addr, ToSocketAddrs};

use anyhow::{Result, bail};

/// The most addresses one scan takes (a /12).
pub const MAX_HOSTS: u64 = 1 << 20;

/// What a target spec expands to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spec {
    /// An inclusive range of addresses, also used for single addresses.
    Range(u32, u32),
    /// A name to look up.
    Name(String),
}

/// Parses one target. Ranges and blocks are only taken when every part is
/// a dotted quad, so a name with a dash in it stays a name.
pub fn parse(s: &str) -> Result<Spec> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty target");
    }
    if let Some((addr, bits)) = s.split_once('/') {
        let addr = ip(addr).ok_or_else(|| anyhow::anyhow!("{s}: bad address in CIDR block"))?;
        let bits: u32 = bits
            .parse()
            .ok()
            .filter(|b| *b <= 32)
            .ok_or_else(|| anyhow::anyhow!("{s}: prefix length must be 0 to 32"))?;
        let mask = prefix_mask(bits);
        let net = u32::from(addr) & mask;
        return Ok(Spec::Range(net, net | !mask));
    }
    if let Some((addr, mask)) = s.split_once(':') {
        let (Some(addr), Some(mask)) = (ip(addr), ip(mask)) else {
            bail!("{s}: expected network:mask with dotted quads");
        };
        let mask = u32::from(mask);
        if mask.leading_ones() + mask.trailing_zeros() != 32 {
            bail!("{s}: {} is not a valid netmask", Ipv4Addr::from(mask));
        }
        let net = u32::from(addr) & mask;
        return Ok(Spec::Range(net, net | !mask));
    }
    if let Some((a, b)) = s.split_once('-')
        && let (Some(a), Some(b)) = (ip(a), ip(b))
    {
        let (a, b) = (u32::from(a), u32::from(b));
        if a > b {
            bail!("{s}: range start is after its end");
        }
        return Ok(Spec::Range(a, b));
    }
    match ip(s) {
        Some(a) => Ok(Spec::Range(a.into(), a.into())),
        None => Ok(Spec::Name(s.to_string())),
    }
}

/// A strict dotted quad: four decimal parts, no leading `+` or spaces.
fn ip(s: &str) -> Option<Ipv4Addr> {
    s.parse().ok()
}

pub fn prefix_mask(bits: u32) -> u32 {
    if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    }
}

/// Looks up the first IPv4 address of a name.
pub fn resolve(name: &str) -> Result<Ipv4Addr> {
    let addrs = (name, 0).to_socket_addrs().map_err(|e| {
        let e = e.to_string();
        let e = e
            .strip_prefix("failed to lookup address information: ")
            .unwrap_or(&e);
        anyhow::anyhow!("can't resolve {name}: {e}")
    })?;
    for a in addrs {
        if let std::net::SocketAddr::V4(v4) = a {
            return Ok(*v4.ip());
        }
    }
    bail!("can't resolve {name}: no IPv4 address")
}

/// Builds the host list. Specs that can't be used are reported to `warn` and
/// skipped, like arp-scan; repeated addresses are kept once, in the order
/// first given. Fails if the list would be longer than MAX_HOSTS.
pub fn expand(
    specs: &[String],
    numeric: bool,
    mut warn: impl FnMut(String),
) -> Result<Vec<Ipv4Addr>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for s in specs {
        let (a, b) = match parse(s) {
            Ok(Spec::Range(a, b)) => {
                if let Some((addr, _)) = s.trim().split_once('/')
                    && addr.parse::<Ipv4Addr>().is_ok_and(|x| u32::from(x) != a)
                {
                    warn(format!("host part of {} is non-zero", s.trim()));
                }
                (a, b)
            }
            Ok(Spec::Name(n)) if numeric => {
                warn(format!(
                    "\"{n}\" is not a valid IPv4 address - target ignored"
                ));
                continue;
            }
            Ok(Spec::Name(n)) => match resolve(&n) {
                Ok(a) => (a.into(), a.into()),
                Err(e) => {
                    warn(format!("{e} - target ignored"));
                    continue;
                }
            },
            Err(e) => {
                warn(format!("{e} - target ignored"));
                continue;
            }
        };
        if out.len() as u64 + u64::from(b - a) + 1 > MAX_HOSTS {
            bail!("too many hosts: at most {MAX_HOSTS} addresses can be scanned at once");
        }
        for n in a..=b {
            if seen.insert(n) {
                out.push(Ipv4Addr::from(n));
            }
        }
    }
    Ok(out)
}

/// Reads targets from a file (or stdin for "-"): whitespace separated, with
/// blank lines and lines starting with `#` skipped.
pub fn read_list(r: impl BufRead) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for line in r.lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.extend(line.split_whitespace().map(str::to_string));
    }
    Ok(out)
}

/// Every address of the interface's subnet, network and broadcast included.
pub fn localnet(addr: Ipv4Addr, mask: Ipv4Addr) -> Result<Vec<Ipv4Addr>> {
    let m = u32::from(mask);
    let net = u32::from(addr) & m;
    let last = net | !m;
    if u64::from(last - net) + 1 > MAX_HOSTS {
        bail!(
            "{addr}/{} has more than {MAX_HOSTS} addresses, give a smaller range",
            m.count_ones()
        );
    }
    Ok((net..=last).map(Ipv4Addr::from).collect())
}

/// Shuffles the host list (Fisher-Yates) with a seeded generator, so a seed
/// given with --randomseed always gives the same order.
pub fn shuffle(hosts: &mut [Ipv4Addr], seed: u64) {
    let mut rng = SplitMix64(seed);
    for i in (1..hosts.len()).rev() {
        let j = (rng.next() % (i as u64 + 1)) as usize;
        hosts.swap(i, j);
    }
}

/// SplitMix64, enough for shuffling a scan order.
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> u32 {
        s.parse::<Ipv4Addr>().unwrap().into()
    }

    fn range(a: &str, b: &str) -> Spec {
        Spec::Range(ip(a), ip(b))
    }

    #[test]
    fn single_addresses_and_names() {
        assert_eq!(parse("192.0.2.1").unwrap(), range("192.0.2.1", "192.0.2.1"));
        assert_eq!(
            parse(" 192.0.2.1 ").unwrap(),
            range("192.0.2.1", "192.0.2.1")
        );
        assert_eq!(
            parse("router.example").unwrap(),
            Spec::Name("router.example".into())
        );
        assert_eq!(parse("my-host").unwrap(), Spec::Name("my-host".into()));
        assert_eq!(
            parse("192.0.2.300").unwrap(),
            Spec::Name("192.0.2.300".into())
        );
        assert!(parse("").is_err());
    }

    #[test]
    fn cidr_blocks_include_network_and_broadcast() {
        assert_eq!(
            parse("192.0.2.0/24").unwrap(),
            range("192.0.2.0", "192.0.2.255")
        );
        // Host bits are ignored.
        assert_eq!(
            parse("192.0.2.77/29").unwrap(),
            range("192.0.2.72", "192.0.2.79")
        );
        assert_eq!(
            parse("192.0.2.5/32").unwrap(),
            range("192.0.2.5", "192.0.2.5")
        );
        assert_eq!(
            parse("10.0.0.0/0").unwrap(),
            range("0.0.0.0", "255.255.255.255")
        );
        assert_eq!(
            parse("198.51.100.0/31").unwrap(),
            range("198.51.100.0", "198.51.100.1")
        );
        for bad in [
            "192.0.2.0/33",
            "192.0.2.0/",
            "192.0.2/24",
            "192.0.2.0/x",
            "host/24",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn network_and_mask() {
        assert_eq!(
            parse("192.0.2.8:255.255.255.248").unwrap(),
            range("192.0.2.8", "192.0.2.15")
        );
        assert_eq!(
            parse("192.0.2.9:255.255.255.248").unwrap(),
            range("192.0.2.8", "192.0.2.15")
        );
        assert_eq!(
            parse("203.0.113.0:255.255.255.255").unwrap(),
            range("203.0.113.0", "203.0.113.0")
        );
        let err = parse("192.0.2.0:255.0.255.0").unwrap_err().to_string();
        assert_eq!(
            err,
            "192.0.2.0:255.0.255.0: 255.0.255.0 is not a valid netmask"
        );
        assert!(parse("192.0.2.0:24").is_err());
    }

    #[test]
    fn start_end_ranges() {
        assert_eq!(
            parse("192.0.2.10-192.0.2.12").unwrap(),
            range("192.0.2.10", "192.0.2.12")
        );
        assert_eq!(
            parse("192.0.2.255-192.0.3.1").unwrap(),
            range("192.0.2.255", "192.0.3.1")
        );
        assert_eq!(
            parse("192.0.2.12-192.0.2.10").unwrap_err().to_string(),
            "192.0.2.12-192.0.2.10: range start is after its end"
        );
        // Not two dotted quads: a name.
        assert_eq!(
            parse("192.0.2.1-9").unwrap(),
            Spec::Name("192.0.2.1-9".into())
        );
    }

    #[test]
    fn expand_keeps_order_and_drops_repeats() {
        let specs: Vec<String> = [
            "192.0.2.3",
            "192.0.2.1-192.0.2.4",
            "192.0.2.2/31",
            "192.0.2.5/32",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut warnings = Vec::new();
        let hosts = expand(&specs, true, |w| warnings.push(w)).unwrap();
        let hosts: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
        assert_eq!(
            hosts,
            [
                "192.0.2.3",
                "192.0.2.1",
                "192.0.2.2",
                "192.0.2.4",
                "192.0.2.5"
            ]
        );
        assert!(warnings.is_empty());
        expand(&["192.0.2.77/30".into()], true, |w| warnings.push(w)).unwrap();
        assert_eq!(warnings, ["host part of 192.0.2.77/30 is non-zero"]);
    }

    #[test]
    fn expand_warns_and_skips() {
        let specs: Vec<String> = ["nosuchhost.invalid", "192.0.2.0/40", "192.0.2.9"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut warnings = Vec::new();
        let hosts = expand(&specs, true, |w| warnings.push(w)).unwrap();
        assert_eq!(hosts, [Ipv4Addr::new(192, 0, 2, 9)]);
        assert_eq!(
            warnings,
            [
                "\"nosuchhost.invalid\" is not a valid IPv4 address - target ignored",
                "192.0.2.0/40: prefix length must be 0 to 32 - target ignored"
            ]
        );
        warnings.clear();
        let hosts = expand(&specs[..1], false, |w| warnings.push(w)).unwrap();
        assert!(hosts.is_empty());
        assert!(
            warnings[0].starts_with("can't resolve nosuchhost.invalid: "),
            "{warnings:?}"
        );
        assert!(warnings[0].ends_with(" - target ignored"));
    }

    #[test]
    fn expand_resolves_names() {
        let hosts = expand(&["localhost".to_string()], false, |w| panic!("{w}")).unwrap();
        assert_eq!(hosts.len(), 1);
        assert!(hosts[0].is_loopback());
        assert!(resolve("nosuchhost.invalid").is_err());
    }

    #[test]
    fn expand_limit() {
        assert_eq!(
            expand(&["10.0.0.0/12".into()], true, |_| {}).unwrap().len(),
            1 << 20
        );
        let err = expand(&["10.0.0.0/11".into()], true, |_| {}).unwrap_err();
        assert!(err.to_string().starts_with("too many hosts"), "{err}");
    }

    #[test]
    fn list_files() {
        let text = "# hosts\n192.0.2.1\n\n  192.0.2.2 192.0.2.8/30\n#192.0.2.9\n";
        let list = read_list(text.as_bytes()).unwrap();
        assert_eq!(list, ["192.0.2.1", "192.0.2.2", "192.0.2.8/30"]);
    }

    #[test]
    fn local_subnet() {
        let hosts = localnet(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(255, 255, 255, 248),
        )
        .unwrap();
        assert_eq!(hosts.len(), 8);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 0, 2, 0));
        assert_eq!(hosts[7], Ipv4Addr::new(192, 0, 2, 7));
        let one = localnet(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        )
        .unwrap();
        assert_eq!(one, [Ipv4Addr::new(192, 0, 2, 1)]);
        assert!(localnet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(255, 0, 0, 0)).is_err());
    }

    #[test]
    fn shuffle_is_a_seeded_permutation() {
        let orig: Vec<Ipv4Addr> = (0..64u32)
            .map(|n| Ipv4Addr::from(0xc000_0200 + n))
            .collect();
        let mut a = orig.clone();
        let mut b = orig.clone();
        shuffle(&mut a, 42);
        shuffle(&mut b, 42);
        assert_eq!(a, b);
        assert_ne!(a, orig);
        let mut sorted = a.clone();
        sorted.sort();
        assert_eq!(sorted, orig);
        let mut c = orig.clone();
        shuffle(&mut c, 43);
        assert_ne!(a, c);
        shuffle(&mut [], 1);
    }

    #[test]
    fn masks() {
        assert_eq!(prefix_mask(0), 0);
        assert_eq!(prefix_mask(24), 0xffff_ff00);
        assert_eq!(prefix_mask(32), u32::MAX);
    }
}
