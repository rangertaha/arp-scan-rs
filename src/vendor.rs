//! MAC prefix to vendor lookup from an IEEE registry file (ieee-oui.txt) and
//! a file of local additions (mac-vendor.txt), both in arp-scan's format: a
//! hex prefix, a tab and a name on each line.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::frame::Mac;

/// The IEEE MA-L, MA-M and MA-S registries, from scripts/update-oui.sh.
const BUILTIN_OUI: &str = include_str!("../data/ieee-oui.txt");
/// The default local additions.
const BUILTIN_MAC: &str = include_str!("../data/mac-vendor.txt");

/// Where the packages install the files.
pub const SYSTEM_OUI: &str = "/usr/share/arp-scan-rs/ieee-oui.txt";
pub const SYSTEM_MAC: &str = "/etc/arp-scan-rs/mac-vendor.txt";

/// The registry file is under 2 MB. Anything far bigger (or endless, like
/// /dev/zero) isn't one.
const MAX_FILE: u64 = 64 << 20;

#[derive(Debug, Default)]
pub struct Vendors {
    /// Upper case hex prefix (1 to 12 digits) to name.
    map: HashMap<String, String>,
}

impl Vendors {
    /// Loads the registry and the local file, each from the path given, or
    /// the installed copy, or the copy built into the binary. Entries from the
    /// local file win over registry entries of the same length.
    pub fn load(oui: Option<&Path>, mac: Option<&Path>) -> Result<Vendors> {
        let mut v = Vendors::default();
        v.add_text(&source(oui, SYSTEM_OUI, BUILTIN_OUI)?);
        v.add_text(&source(mac, SYSTEM_MAC, BUILTIN_MAC)?);
        Ok(v)
    }

    /// Adds the entries of a vendor file. Lines that aren't a hex prefix and
    /// a name are skipped, like comments.
    pub fn add_text(&mut self, text: &str) {
        for line in text.lines() {
            if let Some((prefix, name)) = parse_line(line) {
                self.map.insert(prefix, name.to_string());
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// The name for the longest prefix of `mac` in the table.
    pub fn lookup(&self, mac: &Mac) -> Option<&str> {
        let hex = mac.hex();
        (1..=12)
            .rev()
            .find_map(|n| self.map.get(&hex[..n]))
            .map(String::as_str)
    }

    /// The vendor text arp-scan shows: the name, or "(Unknown)", or
    /// "(Unknown: locally administered)" for an address set by its owner.
    pub fn describe(&self, mac: &Mac) -> String {
        match self.lookup(mac) {
            Some(name) => name.to_string(),
            None if mac.is_local() => "(Unknown: locally administered)".to_string(),
            None => "(Unknown)".to_string(),
        }
    }
}

/// The text of the file given, else the installed file, else the built-in copy.
fn source(given: Option<&Path>, system: &str, builtin: &str) -> Result<String> {
    if let Some(path) = given {
        return read_limited(path).with_context(|| format!("can't read {}", path.display()));
    }
    let system = Path::new(system);
    if system.is_file()
        && let Ok(text) = read_limited(system)
    {
        return Ok(text);
    }
    Ok(builtin.to_string())
}

fn read_limited(path: &Path) -> Result<String> {
    let mut buf = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_FILE {
        bail!("larger than {} MiB", MAX_FILE >> 20);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Splits "PREFIX<tab>Name" into an upper case hex prefix and the name. The
/// prefix may use `:`, `-` or `.` between digits.
fn parse_line(line: &str) -> Option<(String, &str)> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.starts_with('#') {
        return None;
    }
    let (prefix, name) = line.split_once(['\t', ' '])?;
    let hex: String = prefix
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    let name = name.trim();
    if hex.is_empty() || hex.len() > 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if name.is_empty() {
        return None;
    }
    Some((hex.to_ascii_uppercase(), name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> Mac {
        Mac::parse(s).unwrap()
    }

    #[test]
    fn parse_lines() {
        assert_eq!(
            parse_line("00005E\tICANN, IANA Department"),
            Some(("00005E".into(), "ICANN, IANA Department"))
        );
        assert_eq!(
            parse_line("52:54:00\tQEMU\r"),
            Some(("525400".into(), "QEMU"))
        );
        assert_eq!(
            parse_line("0a-00-27 VirtualBox"),
            Some(("0A0027".into(), "VirtualBox"))
        );
        assert_eq!(parse_line("# 000000\tcomment"), None);
        assert_eq!(parse_line(""), None);
        assert_eq!(parse_line("zz\tnope"), None);
        assert_eq!(parse_line("0123456789abc\ttoo long"), None);
        assert_eq!(parse_line("000000\t   "), None);
        assert_eq!(parse_line("000000"), None);
    }

    #[test]
    fn longest_prefix_wins() {
        let mut v = Vendors::default();
        v.add_text("70B3D5\tIEEE Registration Authority\n70B3D5001\tSOREDI touch systems GmbH\n8C1F64A\tMA-M block\n");
        assert_eq!(
            v.lookup(&mac("70:b3:d5:00:10:01")),
            Some("SOREDI touch systems GmbH")
        );
        assert_eq!(
            v.lookup(&mac("70:b3:d5:00:20:01")),
            Some("IEEE Registration Authority")
        );
        assert_eq!(v.lookup(&mac("8c:1f:64:a1:00:00")), Some("MA-M block"));
        assert_eq!(v.lookup(&mac("8c:1f:64:b1:00:00")), None);
        assert_eq!(v.len(), 3);
    }

    #[test]
    fn local_file_overrides_and_adds() {
        let mut v = Vendors::default();
        v.add_text("525400\tRegistry name\n");
        v.add_text("52:54:00\tQEMU\n00:00:0c:07:ac\tHSRP\n02\tany local\n");
        assert_eq!(v.lookup(&mac("52:54:00:12:34:56")), Some("QEMU"));
        assert_eq!(v.lookup(&mac("00:00:0c:07:ac:01")), Some("HSRP"));
        assert_eq!(v.describe(&mac("02:00:00:00:00:01")), "any local");
    }

    #[test]
    fn unknown_vendors() {
        let v = Vendors::default();
        assert_eq!(v.len(), 0);
        assert_eq!(v.describe(&mac("00:00:5e:00:53:01")), "(Unknown)");
        assert_eq!(
            v.describe(&mac("02:00:00:00:00:1e")),
            "(Unknown: locally administered)"
        );
    }

    #[test]
    fn builtin_tables() {
        let mut v = Vendors::default();
        v.add_text(BUILTIN_OUI);
        assert!(v.len() > 50_000, "{}", v.len());
        assert_eq!(
            v.describe(&mac("00:00:5e:00:53:0a")),
            "ICANN, IANA Department"
        );
        // An MA-S block inside an IEEE Registration Authority OUI.
        assert_eq!(
            v.lookup(&mac("70:b3:d5:00:10:00")),
            Some("SOREDI touch systems GmbH")
        );
        v.add_text(BUILTIN_MAC);
        assert_eq!(v.describe(&mac("52:54:00:12:34:56")), "QEMU");
    }

    #[test]
    fn files_given_or_missing() {
        let dir = std::env::temp_dir().join(format!("arp-scan-rs-vendor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let oui = dir.join("oui.txt");
        let local = dir.join("mac.txt");
        std::fs::write(&oui, "00005E\tFrom the test file\n").unwrap();
        std::fs::write(&local, "00:00:5e:00:53\tDocumentation\n").unwrap();
        let v = Vendors::load(Some(&oui), Some(&local)).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v.describe(&mac("00:00:5e:00:53:01")), "Documentation");
        assert_eq!(v.describe(&mac("00:00:5e:00:01:01")), "From the test file");
        let err = Vendors::load(Some(&dir.join("missing")), None).unwrap_err();
        assert!(format!("{err:#}").starts_with("can't read "), "{err:#}");
        // A directory isn't a file and can't be read.
        assert!(Vendors::load(Some(&dir), None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        // The defaults always load something.
        assert!(Vendors::load(None, None).unwrap().len() > 50_000);
    }
}
