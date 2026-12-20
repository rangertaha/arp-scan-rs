//! The scan loop: sends one request at a time, at most one per interval,
//! going round the host list in passes like arp-scan. A host that hasn't
//! answered gets its next request when its timeout runs out; each retry waits
//! `backoff` times longer. The scan ends when every host has answered or run
//! out of tries and timed out.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::frame::{self, ARPOP_REPLY, Packet};

/// A frame read from the link.
#[derive(Debug, Clone)]
pub struct Received {
    pub data: Vec<u8>,
    /// VLAN id the kernel took off the frame.
    pub vlan: Option<u16>,
    pub at: Instant,
}

/// Where frames go out and come in: the packet socket, or a fake in tests.
pub trait Link {
    fn send(&mut self, frame: &[u8]) -> io::Result<()>;
    /// Waits up to `timeout` and returns the frames that arrived.
    fn recv(&mut self, timeout: Duration) -> io::Result<Vec<Received>>;
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Total tries per host.
    pub retry: u32,
    pub timeout: Duration,
    pub backoff: f64,
    pub interval: Duration,
    /// Stop once this many hosts have answered.
    pub limit: Option<usize>,
}

/// A reply matched to a host in the list.
#[derive(Debug, Clone)]
pub struct Response {
    pub packet: Packet,
    /// Which reply this is from the host: 1 for the first, 2 or more for
    /// duplicates.
    pub count: u32,
    /// Time from the last request sent to the host until this reply.
    pub rtt: Option<Duration>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub hosts: usize,
    /// Hosts that answered at least once.
    pub responded: usize,
    pub sent: u64,
    pub elapsed: Duration,
}

struct Host {
    ip: Ipv4Addr,
    sent: u32,
    received: u32,
    last_sent: Option<Instant>,
    live: bool,
}

/// The wait after the `n`th request (1 based): timeout * backoff^(n-1).
pub fn host_timeout(cfg: &Config, n: u32) -> Duration {
    let exp = n.saturating_sub(1).min(64) as i32;
    let factor = cfg.backoff.powi(exp).min(1e6);
    // Duration::mul_f64 panics past Duration::MAX, which a huge --timeout
    // reaches; wait as long as a Duration can instead.
    Duration::try_from_secs_f64(cfg.timeout.as_secs_f64() * factor).unwrap_or(Duration::MAX)
}

/// Runs the scan. `request` builds the frame for a host. `on_reply` gets each
/// reply from a host in the list; `on_pass` the number of each finished pass.
pub fn run(
    link: &mut dyn Link,
    hosts: &[Ipv4Addr],
    cfg: &Config,
    mut request: impl FnMut(Ipv4Addr) -> Vec<u8>,
    mut on_reply: impl FnMut(Response),
    mut on_pass: impl FnMut(u32),
) -> io::Result<Summary> {
    let start = Instant::now();
    let mut list: Vec<Host> = hosts
        .iter()
        .map(|&ip| Host {
            ip,
            sent: 0,
            received: 0,
            last_sent: None,
            live: true,
        })
        .collect();
    let index: HashMap<Ipv4Addr, usize> = hosts.iter().enumerate().map(|(i, &h)| (h, i)).collect();
    let mut live = list.len();
    let mut responded = 0usize;
    let mut sent = 0u64;
    let mut cursor = 0usize;
    let mut pass = Pass {
        number: 1,
        sent: false,
    };
    let mut last_send: Option<Instant> = None;
    let limit_hit = |responded: usize| cfg.limit.is_some_and(|l| responded >= l);

    while live > 0 && !limit_hit(responded) {
        let now = Instant::now();
        let gap_done = last_send.is_none_or(|t| now.duration_since(t) >= cfg.interval);
        let mut wait = cfg.interval;
        if gap_done {
            // The host at the cursor, skipping those that are done.
            while !list[cursor].live {
                cursor = advance(cursor, list.len(), &mut pass, &mut on_pass);
            }
            let h = &mut list[cursor];
            let due = match h.last_sent {
                None => Some(Duration::ZERO),
                Some(t) => host_timeout(cfg, h.sent).checked_sub(now.duration_since(t)),
            };
            match due {
                Some(d) if !d.is_zero() => wait = d,
                _ if h.sent >= cfg.retry => {
                    // Out of tries and timed out.
                    h.live = false;
                    live -= 1;
                    cursor = advance(cursor, list.len(), &mut pass, &mut on_pass);
                    continue;
                }
                _ => {
                    link.send(&request(h.ip))?;
                    let t = Instant::now();
                    h.sent += 1;
                    h.last_sent = Some(t);
                    last_send = Some(t);
                    sent += 1;
                    pass.sent = true;
                    cursor = advance(cursor, list.len(), &mut pass, &mut on_pass);
                }
            }
        } else if let Some(t) = last_send {
            wait = cfg.interval.saturating_sub(now.duration_since(t));
        }
        for r in link.recv(wait)? {
            let Some(packet) = frame::parse(&r.data, r.vlan) else {
                continue;
            };
            if packet.arp.op != ARPOP_REPLY {
                continue;
            }
            let Some(&i) = index.get(&packet.arp.spa) else {
                continue;
            };
            let h = &mut list[i];
            if h.sent == 0 {
                continue;
            }
            h.received += 1;
            if h.received == 1 {
                responded += 1;
                if h.live {
                    h.live = false;
                    live -= 1;
                }
            }
            let rtt = h.last_sent.map(|t| r.at.saturating_duration_since(t));
            on_reply(Response {
                packet,
                count: h.received,
                rtt,
            });
        }
    }
    Ok(Summary {
        hosts: list.len(),
        responded,
        sent,
        elapsed: start.elapsed(),
    })
}

/// A trip round the host list. Passes that only find hosts timing out
/// aren't reported.
struct Pass {
    number: u32,
    sent: bool,
}

fn advance(cursor: usize, len: usize, pass: &mut Pass, on_pass: &mut impl FnMut(u32)) -> usize {
    if cursor + 1 >= len {
        if pass.sent {
            on_pass(pass.number);
        }
        pass.number += 1;
        pass.sent = false;
        0
    } else {
        cursor + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Arp, Ether, Mac, build};
    use std::collections::VecDeque;

    const OURS: Mac = Mac([2, 0, 0, 0, 0, 1]);
    const SPA: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    /// Answers requests for the addresses in `hosts` with one reply per MAC,
    /// `delay` later, and records what was sent.
    struct FakeLan {
        hosts: Vec<(Ipv4Addr, Vec<Mac>)>,
        sent: Vec<(Instant, Ipv4Addr)>,
        pending: VecDeque<Received>,
        /// Requests to ignore before answering, per address.
        drop_first: HashMap<Ipv4Addr, u32>,
        extra: Vec<Vec<u8>>,
    }

    impl FakeLan {
        fn new(hosts: Vec<(Ipv4Addr, Vec<Mac>)>) -> Self {
            FakeLan {
                hosts,
                sent: Vec::new(),
                pending: VecDeque::new(),
                drop_first: HashMap::new(),
                extra: Vec::new(),
            }
        }
    }

    fn reply_frame(ip: Ipv4Addr, mac: Mac) -> Vec<u8> {
        let mut arp = Arp::request(mac, ip, SPA);
        arp.op = ARPOP_REPLY;
        arp.tha = OURS;
        let eth = Ether {
            dst: OURS,
            src: mac,
            proto: frame::ETH_P_ARP,
            vlan: None,
        };
        build(&eth, &arp, &[])
    }

    impl Link for FakeLan {
        fn send(&mut self, f: &[u8]) -> io::Result<()> {
            let p = frame::parse(f, None).expect("a valid request");
            let ip = p.arp.tpa;
            self.sent.push((Instant::now(), ip));
            if let Some(n) = self.drop_first.get_mut(&ip)
                && *n > 0
            {
                *n -= 1;
                return Ok(());
            }
            for (h, macs) in &self.hosts {
                if *h == ip {
                    for m in macs {
                        self.pending.push_back(Received {
                            data: reply_frame(ip, *m),
                            vlan: None,
                            at: Instant::now(),
                        });
                    }
                }
            }
            Ok(())
        }

        fn recv(&mut self, timeout: Duration) -> io::Result<Vec<Received>> {
            let mut out: Vec<Received> = self.pending.drain(..).collect();
            for d in self.extra.drain(..) {
                out.push(Received {
                    data: d,
                    vlan: None,
                    at: Instant::now(),
                });
            }
            if out.is_empty() {
                std::thread::sleep(timeout.min(Duration::from_millis(5)));
            }
            Ok(out)
        }
    }

    fn ip(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, n)
    }

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0x5e, 0, 0x53, n])
    }

    fn req(ip: Ipv4Addr) -> Vec<u8> {
        let eth = Ether {
            dst: Mac::BROADCAST,
            src: OURS,
            proto: frame::ETH_P_ARP,
            vlan: None,
        };
        build(&eth, &Arp::request(OURS, SPA, ip), &[])
    }

    fn cfg(retry: u32, timeout_ms: u64) -> Config {
        Config {
            retry,
            timeout: Duration::from_millis(timeout_ms),
            backoff: 1.5,
            interval: Duration::from_micros(100),
            limit: None,
        }
    }

    #[test]
    fn replies_duplicates_and_silent_hosts() {
        let mut lan = FakeLan::new(vec![
            (ip(10), vec![mac(10)]),
            (ip(30), vec![mac(30), mac(31)]),
        ]);
        let hosts = [ip(10), ip(20), ip(30)];
        let mut seen = Vec::new();
        let mut passes = Vec::new();
        let s = run(
            &mut lan,
            &hosts,
            &cfg(3, 20),
            req,
            |r| seen.push((r.packet.arp.spa, r.packet.arp.sha, r.count)),
            |p| passes.push(p),
        )
        .unwrap();
        assert_eq!(
            seen,
            [
                (ip(10), mac(10), 1),
                (ip(30), mac(30), 1),
                (ip(30), mac(31), 2)
            ]
        );
        assert_eq!(s.hosts, 3);
        assert_eq!(s.responded, 2);
        // Each answering host once, the silent one three times.
        assert_eq!(s.sent, 5);
        let silent: Vec<Instant> = lan
            .sent
            .iter()
            .filter(|(_, h)| *h == ip(20))
            .map(|(t, _)| *t)
            .collect();
        assert_eq!(silent.len(), 3);
        // Backoff: the second wait is longer than the first.
        let first = silent[1] - silent[0];
        let second = silent[2] - silent[1];
        assert!(first >= Duration::from_millis(20), "{first:?}");
        assert!(second >= Duration::from_millis(30), "{second:?}");
        assert!(s.elapsed >= first + second + Duration::from_millis(45));
        assert_eq!(passes, [1, 2, 3]);
    }

    #[test]
    fn retry_until_answered() {
        let mut lan = FakeLan::new(vec![(ip(5), vec![mac(5)])]);
        lan.drop_first.insert(ip(5), 1);
        let mut rtts = Vec::new();
        let s = run(
            &mut lan,
            &[ip(5)],
            &cfg(2, 10),
            req,
            |r| rtts.push(r.rtt),
            |_| {},
        )
        .unwrap();
        assert_eq!(s.responded, 1);
        assert_eq!(s.sent, 2);
        assert_eq!(rtts.len(), 1);
        // Measured from the second request, not the first.
        assert!(rtts[0].unwrap() < Duration::from_millis(10));
    }

    #[test]
    fn one_try_means_no_retries() {
        let mut lan = FakeLan::new(vec![]);
        let s = run(
            &mut lan,
            &[ip(1), ip(2)],
            &cfg(1, 5),
            req,
            |_| panic!(),
            |_| {},
        )
        .unwrap();
        assert_eq!(s.sent, 2);
        assert_eq!(s.responded, 0);
    }

    #[test]
    fn limit_stops_early() {
        let mut lan = FakeLan::new((1..=20).map(|n| (ip(n), vec![mac(n)])).collect());
        let hosts: Vec<Ipv4Addr> = (1..=200).map(ip).collect();
        let mut c = cfg(2, 500);
        c.limit = Some(3);
        let s = run(&mut lan, &hosts, &c, req, |_| {}, |_| {}).unwrap();
        assert!(s.responded >= 3);
        assert!(s.sent < 200);
        assert!(s.elapsed < Duration::from_millis(400));
    }

    #[test]
    fn ignores_strangers_requests_and_garbage() {
        let mut lan = FakeLan::new(vec![]);
        // A reply from a host not in the list, a request, and a non-ARP frame.
        lan.extra.push(reply_frame(ip(99), mac(99)));
        lan.extra.push(req(ip(7)));
        lan.extra.push(vec![0u8; 60]);
        let s = run(&mut lan, &[ip(7)], &cfg(1, 5), req, |_| panic!(), |_| {}).unwrap();
        assert_eq!(s.responded, 0);
    }

    #[test]
    fn interval_spaces_requests() {
        let mut lan = FakeLan::new(vec![]);
        let hosts: Vec<Ipv4Addr> = (1..=5).map(ip).collect();
        let mut c = cfg(1, 1);
        c.interval = Duration::from_millis(10);
        run(&mut lan, &hosts, &c, req, |_| {}, |_| {}).unwrap();
        for w in lan.sent.windows(2) {
            assert!(w[1].0 - w[0].0 >= Duration::from_millis(10));
        }
    }

    #[test]
    fn timeouts_grow_by_backoff() {
        let c = cfg(3, 100);
        assert_eq!(host_timeout(&c, 1), Duration::from_millis(100));
        assert_eq!(host_timeout(&c, 2), Duration::from_millis(150));
        assert_eq!(host_timeout(&c, 3), Duration::from_millis(225));
        assert_eq!(host_timeout(&c, 0), Duration::from_millis(100));
        // Regression: a huge --timeout times the backoff overflowed Duration
        // and panicked instead of waiting as long as a Duration can.
        let c = Config {
            backoff: 1000.0,
            ..cfg(3, u64::MAX)
        };
        assert_eq!(host_timeout(&c, 2), Duration::MAX);
    }

    #[test]
    fn send_errors_stop_the_scan() {
        struct Broken;
        impl Link for Broken {
            fn send(&mut self, _: &[u8]) -> io::Result<()> {
                Err(io::Error::other("link down"))
            }
            fn recv(&mut self, _: Duration) -> io::Result<Vec<Received>> {
                Ok(Vec::new())
            }
        }
        let err = run(&mut Broken, &[ip(1)], &cfg(1, 1), req, |_| {}, |_| {}).unwrap_err();
        assert_eq!(err.to_string(), "link down");
        let s = run(&mut Broken, &[], &cfg(1, 1), req, |_| {}, |_| {}).unwrap();
        assert_eq!(
            s,
            Summary {
                elapsed: s.elapsed,
                ..Default::default()
            }
        );
    }
}
