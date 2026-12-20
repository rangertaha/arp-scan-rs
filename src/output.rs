//! Output lines in arp-scan's formats, --format templates, and JSON.

use std::time::Duration;

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

use crate::frame::{ETH_P_IP, Framing};
use crate::scan::Response;

/// Everything that can be shown about one reply.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Row {
    pub ip: String,
    /// Reverse DNS name, with --resolve.
    pub name: Option<String>,
    pub mac: String,
    /// Ethernet source address, when it differs from the ARP sender address.
    pub hdrmac: Option<String>,
    /// None with --quiet.
    pub vendor: Option<String>,
    pub padding: Option<String>,
    pub framing: Option<String>,
    pub vlan: Option<u16>,
    /// ARP protocol type, when it isn't IPv4.
    pub proto: Option<u16>,
    /// Reply number for duplicates (2 or more).
    pub dup: Option<u32>,
    /// Round trip time in ms, with --rtt.
    pub rtt: Option<f64>,
}

impl Row {
    /// Collects the fields of a reply. `vendor` is None with --quiet.
    pub fn new(r: &Response, vendor: Option<String>, name: Option<String>, rtt: bool) -> Row {
        let p = &r.packet;
        Row {
            ip: p.arp.spa.to_string(),
            name,
            mac: p.arp.sha.to_string(),
            hdrmac: (p.src != p.arp.sha).then(|| p.src.to_string()),
            vendor,
            padding: p.padding_hex(),
            framing: (p.framing == Framing::LlcSnap).then(|| "802.2 LLC/SNAP".to_string()),
            vlan: p.vlan,
            proto: (p.arp.pro != ETH_P_IP).then_some(p.arp.pro),
            dup: (r.count > 1).then_some(r.count),
            rtt: if rtt { r.rtt.map(ms) } else { None },
        }
    }

    /// The default line: address (or name), MAC and vendor, tab separated,
    /// then notes about the frame. With --quiet only the address and MAC.
    pub fn line(&self) -> String {
        let who = self.name.as_deref().unwrap_or(&self.ip);
        let Some(vendor) = &self.vendor else {
            return format!("{who}\t{}", self.mac);
        };
        let mut s = format!("{who}\t{}\t{vendor}", self.mac);
        if let Some(h) = &self.hdrmac {
            s.push_str(&format!(" ({h})"));
        }
        if let Some(p) = &self.padding {
            s.push_str(&format!(" Padding={p}"));
        }
        if let Some(f) = &self.framing {
            s.push_str(&format!(" ({f})"));
        }
        if let Some(v) = self.vlan {
            s.push_str(&format!(" (802.1Q VLAN={v})"));
        }
        if let Some(p) = self.proto {
            s.push_str(&format!(" (ARP Proto=0x{p:04x})"));
        }
        if let Some(d) = self.dup {
            s.push_str(&format!(" (DUP: {d})"));
        }
        if let Some(r) = self.rtt {
            s.push_str(&format!("\tRTT={r:.3} ms"));
        }
        s
    }

    /// The text of a --format field, empty if it has no value here.
    fn field(&self, f: Field) -> String {
        match f {
            Field::Ip => self.ip.clone(),
            Field::Name => self.name.clone().unwrap_or_default(),
            Field::Mac => self.mac.clone(),
            Field::HdrMac => self.hdrmac.clone().unwrap_or_default(),
            Field::Vendor => self.vendor.clone().unwrap_or_default(),
            Field::Padding => self.padding.clone().unwrap_or_default(),
            Field::Framing => self.framing.clone().unwrap_or_default(),
            Field::Vlan => self.vlan.map(|v| v.to_string()).unwrap_or_default(),
            Field::Proto => self.proto.map(|p| format!("0x{p:04x}")).unwrap_or_default(),
            Field::Dup => self.dup.map(|d| d.to_string()).unwrap_or_default(),
            Field::Rtt => self.rtt.map(|r| format!("{r:.3}")).unwrap_or_default(),
        }
    }

    pub fn json(&self) -> Value {
        let mut m = Map::new();
        m.insert("ip".into(), json!(self.ip));
        if let Some(n) = &self.name {
            m.insert("name".into(), json!(n));
        }
        m.insert("mac".into(), json!(self.mac));
        if let Some(v) = &self.vendor {
            m.insert("vendor".into(), json!(v));
        }
        let opt = [
            ("hdr_mac", self.hdrmac.as_ref().map(|v| json!(v))),
            ("padding", self.padding.as_ref().map(|v| json!(v))),
            ("framing", self.framing.as_ref().map(|v| json!(v))),
            ("vlan", self.vlan.map(|v| json!(v))),
            ("proto", self.proto.map(|p| json!(format!("0x{p:04x}")))),
            ("dup", self.dup.map(|v| json!(v))),
            (
                "rtt_ms",
                self.rtt.map(|v| json!((v * 1000.0).round() / 1000.0)),
            ),
        ];
        for (k, v) in opt {
            if let Some(v) = v {
                m.insert(k.into(), v);
            }
        }
        Value::Object(m)
    }
}

pub fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Ip,
    Name,
    Mac,
    HdrMac,
    Vendor,
    Padding,
    Framing,
    Vlan,
    Proto,
    Dup,
    Rtt,
}

impl Field {
    fn parse(s: &str) -> Option<Field> {
        Some(match s.to_ascii_lowercase().as_str() {
            "ip" => Field::Ip,
            "name" => Field::Name,
            "mac" => Field::Mac,
            "hdrmac" => Field::HdrMac,
            "vendor" => Field::Vendor,
            "padding" => Field::Padding,
            "framing" => Field::Framing,
            "vlan" => Field::Vlan,
            "proto" => Field::Proto,
            "dup" => Field::Dup,
            "rtt" => Field::Rtt,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Text(String),
    /// A field and its width: right aligned, or left aligned if negative.
    Field(Field, i32),
}

/// A parsed --format string: text with `${field;width}` references and
/// `\n`, `\r`, `\t` and `\` escapes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template(Vec<Part>);

impl Template {
    pub fn parse(s: &str) -> Result<Template> {
        let mut parts = Vec::new();
        let mut text = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some('n') => text.push('\n'),
                    Some('r') => text.push('\r'),
                    Some('t') => text.push('\t'),
                    Some(other) => text.push(other),
                    None => text.push('\\'),
                },
                '$' if chars.peek() == Some(&'{') => {
                    chars.next();
                    let mut spec = String::new();
                    loop {
                        match chars.next() {
                            Some('}') => break,
                            Some(c) => spec.push(c),
                            None => bail!("--format: missing }} after ${{{spec}"),
                        }
                    }
                    let (name, width) = match spec.split_once(';') {
                        Some((n, w)) => {
                            // format! panics on a width past u16::MAX.
                            let w: i32 = w
                                .trim()
                                .parse()
                                .ok()
                                .filter(|w: &i32| w.unsigned_abs() <= u32::from(u16::MAX))
                                .ok_or_else(|| {
                                    anyhow::anyhow!("--format: bad width in ${{{spec}}}")
                                })?;
                            (n, w)
                        }
                        None => (spec.as_str(), 0),
                    };
                    let Some(f) = Field::parse(name.trim()) else {
                        bail!("--format: unknown field ${{{name}}}");
                    };
                    if !text.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut text)));
                    }
                    parts.push(Part::Field(f, width));
                }
                c => text.push(c),
            }
        }
        if !text.is_empty() {
            parts.push(Part::Text(text));
        }
        Ok(Template(parts))
    }

    pub fn render(&self, row: &Row) -> String {
        let mut out = String::new();
        for p in &self.0 {
            match p {
                Part::Text(t) => out.push_str(t),
                Part::Field(f, w) => {
                    let v = row.field(*f);
                    let width = w.unsigned_abs() as usize;
                    if *w < 0 {
                        out.push_str(&format!("{v:<width$}"));
                    } else {
                        out.push_str(&format!("{v:>width$}"));
                    }
                }
            }
        }
        out
    }

    /// Fields used that --quiet leaves empty.
    pub fn needs_vendor(&self) -> bool {
        self.0
            .iter()
            .any(|p| matches!(p, Part::Field(Field::Vendor, _)))
    }
}

/// The two summary lines printed after the replies.
pub fn footer(
    name: &str,
    version: &str,
    packets: (u32, u32),
    hosts: usize,
    elapsed: Duration,
    responded: usize,
) -> String {
    let secs = elapsed.as_secs_f64();
    let rate = if secs > 0.0 { hosts as f64 / secs } else { 0.0 };
    format!(
        "{} packets received by filter, {} packets dropped by kernel\n\
         Ending {name} {version}: {hosts} hosts scanned in {secs:.3} seconds ({rate:.2} hosts/sec). {responded} responded",
        packets.0, packets.1
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{self, Arp, Ether, Mac, build};
    use std::net::Ipv4Addr;

    fn response(count: u32) -> Response {
        let sha = Mac([0, 0, 0x5e, 0, 0x53, 0x0a]);
        let mut arp = Arp::request(
            sha,
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 1),
        );
        arp.op = frame::ARPOP_REPLY;
        let eth = Ether {
            dst: Mac([2, 0, 0, 0, 0, 1]),
            src: sha,
            proto: frame::ETH_P_ARP,
            vlan: None,
        };
        Response {
            packet: frame::parse(&build(&eth, &arp, &[]), None).unwrap(),
            count,
            rtt: Some(Duration::from_micros(1234)),
        }
    }

    #[test]
    fn default_line() {
        let row = Row::new(
            &response(1),
            Some("ICANN, IANA Department".into()),
            None,
            false,
        );
        assert_eq!(
            row.line(),
            "192.0.2.10\t00:00:5e:00:53:0a\tICANN, IANA Department"
        );
        let quiet = Row::new(&response(2), None, None, true);
        assert_eq!(quiet.line(), "192.0.2.10\t00:00:5e:00:53:0a");
        let named = Row::new(
            &response(1),
            Some("V".into()),
            Some("host.example".into()),
            false,
        );
        assert!(named.line().starts_with("host.example\t00:00:5e"));
    }

    #[test]
    fn notes_dup_and_rtt() {
        let mut r = response(3);
        r.packet.src = Mac([0, 0, 0x5e, 0, 0x53, 0xff]);
        r.packet.padding = vec![0, 1];
        r.packet.framing = Framing::LlcSnap;
        r.packet.vlan = Some(10);
        r.packet.arp.pro = 0x86dd;
        let row = Row::new(&r, Some("V".into()), None, true);
        assert_eq!(
            row.line(),
            "192.0.2.10\t00:00:5e:00:53:0a\tV (00:00:5e:00:53:ff) Padding=0001 (802.2 LLC/SNAP) \
             (802.1Q VLAN=10) (ARP Proto=0x86dd) (DUP: 3)\tRTT=1.234 ms"
        );
        let v = row.json();
        assert_eq!(v["hdr_mac"], "00:00:5e:00:53:ff");
        assert_eq!(v["padding"], "0001");
        assert_eq!(v["framing"], "802.2 LLC/SNAP");
        assert_eq!(v["vlan"], 10);
        assert_eq!(v["proto"], "0x86dd");
        assert_eq!(v["dup"], 3);
        assert_eq!(v["rtt_ms"], 1.234);
    }

    #[test]
    fn json_plain_reply() {
        let row = Row::new(&response(1), Some("V".into()), Some("h".into()), false);
        assert_eq!(
            row.json().to_string(),
            r#"{"ip":"192.0.2.10","name":"h","mac":"00:00:5e:00:53:0a","vendor":"V"}"#
        );
    }

    #[test]
    fn templates() {
        let row = Row::new(
            &response(2),
            Some("ICANN, IANA Department".into()),
            None,
            true,
        );
        let t = Template::parse("${ip},${MAC},\"${vendor}\"").unwrap();
        assert_eq!(
            t.render(&row),
            "192.0.2.10,00:00:5e:00:53:0a,\"ICANN, IANA Department\""
        );
        assert!(t.needs_vendor());
        let t = Template::parse("|${ip;-15}|${mac}|${rtt;8}|${dup}|${name}|${vlan}|").unwrap();
        assert_eq!(
            t.render(&row),
            "|192.0.2.10     |00:00:5e:00:53:0a|   1.234|2|||"
        );
        assert!(!t.needs_vendor());
        let t = Template::parse(r"a\tb\nc\rd\\e\$f\").unwrap();
        assert_eq!(t.render(&row), "a\tb\nc\rd\\e$f\\");
        let t = Template::parse("${hdrmac}${padding}${framing}${proto} $5 ${ip; 3}").unwrap();
        assert_eq!(t.render(&row), " $5 192.0.2.10");
    }

    #[test]
    fn template_errors() {
        let e = |s: &str| Template::parse(s).unwrap_err().to_string();
        assert_eq!(e("${nope}"), "--format: unknown field ${nope}");
        assert_eq!(e("${ip;x}"), "--format: bad width in ${ip;x}");
        assert_eq!(e("${ip"), "--format: missing } after ${ip");
        assert_eq!(Template::parse("").unwrap(), Template(vec![]));
        // Regression: widths past u16::MAX parsed, then panicked in format!
        // on the first reply.
        for spec in ["${ip;65536}", "${ip;-65536}", "${ip;-2147483648}"] {
            if let Ok(t) = Template::parse(spec) {
                t.render(&Row::default());
            }
            assert_eq!(e(spec), format!("--format: bad width in {spec}"));
        }
        assert!(Template::parse("${ip;65535}").is_ok());
        assert!(Template::parse("${ip;-65535}").is_ok());
    }

    #[test]
    fn footer_lines() {
        let f = footer(
            "arp-scan-rs",
            "0.1.0",
            (5, 0),
            256,
            Duration::from_millis(1997),
            4,
        );
        assert_eq!(
            f,
            "5 packets received by filter, 0 packets dropped by kernel\n\
             Ending arp-scan-rs 0.1.0: 256 hosts scanned in 1.997 seconds (128.19 hosts/sec). 4 responded"
        );
        assert!(footer("a", "b", (0, 0), 0, Duration::ZERO, 0).contains("(0.00 hosts/sec)"));
    }
}
