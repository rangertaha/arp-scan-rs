//! Ethernet frames carrying ARP (RFC 826), built and parsed by hand.
//!
//! Requests are Ethernet II, optionally with an 802.1Q tag. Replies are
//! decoded from Ethernet II, 802.1Q and 802.2 LLC/SNAP framing.

use std::fmt;
use std::net::Ipv4Addr;

pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ARPHRD_ETHER: u16 = 1;
pub const ARPOP_REQUEST: u16 = 1;
pub const ARPOP_REPLY: u16 = 2;
/// Length of an Ethernet/IPv4 ARP packet.
pub const ARP_LEN: usize = 28;
const ETH_HDR: usize = 14;
const VLAN_TAG: usize = 4;
const SNAP_HDR: usize = 8;
/// RFC 1042 LLC/SNAP header up to the type field.
const SNAP: [u8; 6] = [0xaa, 0xaa, 0x03, 0, 0, 0];

/// A 48 bit Ethernet address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const BROADCAST: Mac = Mac([0xff; 6]);
    pub const ZERO: Mac = Mac([0; 6]);

    /// Parses `01:23:45:67:89:ab` or `01-23-45-67-89-ab`, any case.
    pub fn parse(s: &str) -> Option<Mac> {
        let parts: Vec<&str> = s.split([':', '-']).collect();
        if parts.len() != 6 {
            return None;
        }
        let mut mac = [0u8; 6];
        for (b, p) in mac.iter_mut().zip(&parts) {
            if p.is_empty() || p.len() > 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            *b = u8::from_str_radix(p, 16).ok()?;
        }
        Some(Mac(mac))
    }

    /// Bit 1 of the first octet: set by the owner, not assigned by IEEE.
    pub fn is_local(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// Upper case hex without separators, as the vendor files use.
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02X}")).collect()
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

/// The fields of an ARP packet. Lengths are only written to `hln` and `pln`;
/// the address fields are always 6 and 4 bytes, like arp-scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arp {
    pub hrd: u16,
    pub pro: u16,
    pub hln: u8,
    pub pln: u8,
    pub op: u16,
    pub sha: Mac,
    pub spa: Ipv4Addr,
    pub tha: Mac,
    pub tpa: Ipv4Addr,
}

impl Arp {
    /// A plain Ethernet/IPv4 request for `tpa`.
    pub fn request(sha: Mac, spa: Ipv4Addr, tpa: Ipv4Addr) -> Arp {
        Arp {
            hrd: ARPHRD_ETHER,
            pro: ETH_P_IP,
            hln: 6,
            pln: 4,
            op: ARPOP_REQUEST,
            sha,
            spa,
            tha: Mac::ZERO,
            tpa,
        }
    }

    pub fn encode(&self) -> [u8; ARP_LEN] {
        let mut p = [0u8; ARP_LEN];
        p[0..2].copy_from_slice(&self.hrd.to_be_bytes());
        p[2..4].copy_from_slice(&self.pro.to_be_bytes());
        p[4] = self.hln;
        p[5] = self.pln;
        p[6..8].copy_from_slice(&self.op.to_be_bytes());
        p[8..14].copy_from_slice(&self.sha.0);
        p[14..18].copy_from_slice(&self.spa.octets());
        p[18..24].copy_from_slice(&self.tha.0);
        p[24..28].copy_from_slice(&self.tpa.octets());
        p
    }

    pub fn decode(p: &[u8]) -> Option<Arp> {
        if p.len() < ARP_LEN {
            return None;
        }
        let be = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]);
        let mac = |i: usize| Mac(p[i..i + 6].try_into().expect("6 bytes"));
        let ip = |i: usize| Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]);
        Some(Arp {
            hrd: be(0),
            pro: be(2),
            hln: p[4],
            pln: p[5],
            op: be(6),
            sha: mac(8),
            spa: ip(14),
            tha: mac(18),
            tpa: ip(24),
        })
    }
}

/// The Ethernet header of an outgoing request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ether {
    pub dst: Mac,
    pub src: Mac,
    /// The type field after the addresses (and the VLAN tag), normally ARP.
    pub proto: u16,
    /// 802.1Q VLAN id, 0 to 4095.
    pub vlan: Option<u16>,
}

/// Builds a whole frame: header, optional VLAN tag, ARP packet and padding.
pub fn build(eth: &Ether, arp: &Arp, padding: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(ETH_HDR + VLAN_TAG + ARP_LEN + padding.len());
    f.extend_from_slice(&eth.dst.0);
    f.extend_from_slice(&eth.src.0);
    if let Some(id) = eth.vlan {
        f.extend_from_slice(&ETH_P_8021Q.to_be_bytes());
        f.extend_from_slice(&(id & 0x0fff).to_be_bytes());
    }
    f.extend_from_slice(&eth.proto.to_be_bytes());
    f.extend_from_slice(&arp.encode());
    f.extend_from_slice(padding);
    f
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    EthernetII,
    LlcSnap,
}

/// A decoded ARP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Source address in the Ethernet header.
    pub src: Mac,
    pub dst: Mac,
    pub vlan: Option<u16>,
    pub framing: Framing,
    pub arp: Arp,
    /// Bytes after the ARP packet, usually zeros added to reach 60 bytes.
    pub padding: Vec<u8>,
}

impl Packet {
    /// The padding as hex if any byte of it is not zero.
    pub fn padding_hex(&self) -> Option<String> {
        self.padding
            .iter()
            .any(|&b| b != 0)
            .then(|| self.padding.iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// Parses an ARP frame. `vlan` is the tag the kernel took off the frame, if
/// any; a tag still in the frame is read from it. Anything that isn't ARP
/// returns None.
pub fn parse(f: &[u8], vlan: Option<u16>) -> Option<Packet> {
    if f.len() < ETH_HDR {
        return None;
    }
    let be = |i: usize| u16::from_be_bytes([f[i], f[i + 1]]);
    let dst = Mac(f[0..6].try_into().ok()?);
    let src = Mac(f[6..12].try_into().ok()?);
    let mut vlan = vlan;
    let mut off = 12;
    if be(off) == ETH_P_8021Q {
        if f.len() < off + VLAN_TAG + 2 {
            return None;
        }
        vlan = Some(be(off + 2) & 0x0fff);
        off += VLAN_TAG;
    }
    let mut framing = Framing::EthernetII;
    let ty = be(off);
    off += 2;
    if ty <= 1500 {
        // 802.3 length field: only LLC/SNAP carrying ARP is understood.
        if f.len() < off + SNAP_HDR || f[off..off + 6] != SNAP {
            return None;
        }
        if be(off + 6) != ETH_P_ARP {
            return None;
        }
        framing = Framing::LlcSnap;
        off += SNAP_HDR;
    } else if ty != ETH_P_ARP {
        return None;
    }
    let arp = Arp::decode(&f[off..])?;
    Some(Packet {
        src,
        dst,
        vlan,
        framing,
        arp,
        padding: f[off + ARP_LEN..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: Mac = Mac([0x02, 0, 0, 0, 0, 0x01]);

    /// An ARP reply from 192.0.2.10 (00:00:5e:00:53:0a) to 192.0.2.1, as a
    /// Linux host sends it: Ethernet II, no padding.
    const REPLY: [u8; 42] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // dst
        0x00, 0x00, 0x5e, 0x00, 0x53, 0x0a, // src
        0x08, 0x06, // ARP
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02, // ether, ipv4, 6, 4, reply
        0x00, 0x00, 0x5e, 0x00, 0x53, 0x0a, 192, 0, 2, 10, // sha, spa
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 192, 0, 2, 1, // tha, tpa
    ];

    #[test]
    fn request_frame_bytes() {
        let eth = Ether {
            dst: Mac::BROADCAST,
            src: SHA,
            proto: ETH_P_ARP,
            vlan: None,
        };
        let arp = Arp::request(
            SHA,
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 10),
        );
        let f = build(&eth, &arp, &[]);
        let want: [u8; 42] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x06, //
            0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, //
            0x02, 0, 0, 0, 0, 0x01, 192, 0, 2, 1, //
            0, 0, 0, 0, 0, 0, 192, 0, 2, 10,
        ];
        assert_eq!(f, want);
    }

    #[test]
    fn request_with_vlan_and_padding() {
        let eth = Ether {
            dst: Mac::BROADCAST,
            src: SHA,
            proto: ETH_P_ARP,
            vlan: Some(0x1005),
        };
        let arp = Arp::request(SHA, Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(198, 51, 100, 7));
        let f = build(&eth, &arp, &[0xde, 0xad]);
        assert_eq!(f.len(), 14 + 4 + 28 + 2);
        assert_eq!(&f[12..18], &[0x81, 0x00, 0x00, 0x05, 0x08, 0x06]);
        assert_eq!(&f[f.len() - 2..], &[0xde, 0xad]);
        let p = parse(&f, None).unwrap();
        assert_eq!(p.vlan, Some(5));
        assert_eq!(p.arp, arp);
        assert_eq!(p.padding_hex().as_deref(), Some("dead"));
    }

    #[test]
    fn parse_reply_fixture() {
        let p = parse(&REPLY, None).unwrap();
        assert_eq!(p.src.to_string(), "00:00:5e:00:53:0a");
        assert_eq!(p.dst, SHA);
        assert_eq!(p.framing, Framing::EthernetII);
        assert_eq!(p.vlan, None);
        assert_eq!(p.arp.op, ARPOP_REPLY);
        assert_eq!(p.arp.sha, p.src);
        assert_eq!(p.arp.spa, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(p.arp.tpa, Ipv4Addr::new(192, 0, 2, 1));
        assert!(p.padding.is_empty());
        assert_eq!(p.padding_hex(), None);
    }

    #[test]
    fn parse_kernel_vlan_and_zero_padding() {
        let mut f = REPLY.to_vec();
        f.resize(60, 0);
        let p = parse(&f, Some(10)).unwrap();
        assert_eq!(p.vlan, Some(10));
        assert_eq!(p.padding.len(), 18);
        assert_eq!(p.padding_hex(), None);
    }

    #[test]
    fn parse_llc_snap() {
        let mut f = REPLY[..12].to_vec();
        f.extend_from_slice(&[0x00, 0x24]); // 802.3 length
        f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x06]);
        f.extend_from_slice(&REPLY[14..]);
        let p = parse(&f, None).unwrap();
        assert_eq!(p.framing, Framing::LlcSnap);
        assert_eq!(p.arp.spa, Ipv4Addr::new(192, 0, 2, 10));
        // LLC without SNAP, or SNAP carrying something else.
        let mut bad = f.clone();
        bad[14] = 0x42;
        assert!(parse(&bad, None).is_none());
        let mut ip = f.clone();
        ip[21] = 0x00;
        assert!(parse(&ip, None).is_none());
        assert!(parse(&f[..20], None).is_none());
    }

    #[test]
    fn parse_rejects_other_frames() {
        let mut ipv4 = REPLY;
        ipv4[13] = 0x00;
        assert!(parse(&ipv4, None).is_none());
        assert!(parse(&REPLY[..41], None).is_none());
        assert!(parse(&REPLY[..13], None).is_none());
        let mut tagged = REPLY[..12].to_vec();
        tagged.extend_from_slice(&[0x81, 0x00, 0x00]);
        assert!(parse(&tagged, None).is_none());
    }

    #[test]
    fn arp_round_trip() {
        let a = Arp {
            hrd: 6,
            pro: 0x86dd,
            hln: 8,
            pln: 16,
            op: 9,
            sha: Mac([1, 2, 3, 4, 5, 6]),
            spa: Ipv4Addr::new(10, 1, 2, 3),
            tha: Mac([6, 5, 4, 3, 2, 1]),
            tpa: Ipv4Addr::new(10, 3, 2, 1),
        };
        assert_eq!(Arp::decode(&a.encode()), Some(a));
        assert_eq!(Arp::decode(&[0; 27]), None);
    }

    #[test]
    fn mac_parse_and_print() {
        let m = Mac::parse("00-00-5E-00-53-0A").unwrap();
        assert_eq!(m.to_string(), "00:00:5e:00:53:0a");
        assert_eq!(m.hex(), "00005E00530A");
        assert_eq!(Mac::parse("0:0:5e:0:53:a"), Some(m));
        assert!(!m.is_local());
        assert!(Mac([0x02, 0, 0, 0, 0, 0]).is_local());
        for bad in [
            "",
            "00:00:5e:00:53",
            "00:00:5e:00:53:0a:01",
            "00:00:5e:00:53:xx",
            "000:0:5e:0:53:a",
            "00::5e:00:53:0a",
            "+0:00:5e:00:53:0a",
            "00:00:5e:00:53:+a",
        ] {
            assert_eq!(Mac::parse(bad), None, "{bad}");
        }
    }
}
