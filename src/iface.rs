//! Network interfaces from getifaddrs(3): index, flags, hardware type, MAC
//! and first IPv4 address.

use std::ffi::CStr;
use std::io;
use std::net::Ipv4Addr;

use anyhow::{Result, anyhow, bail};

use crate::frame::{ARPHRD_ETHER, Mac};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub flags: u32,
    /// ARPHRD_* hardware type, 1 for Ethernet.
    pub hatype: u16,
    pub mac: Option<Mac>,
    /// First IPv4 address and its netmask.
    pub addr: Option<(Ipv4Addr, Ipv4Addr)>,
}

impl Interface {
    pub fn is_up(&self) -> bool {
        self.flags & libc::IFF_UP as u32 != 0
    }

    pub fn is_loopback(&self) -> bool {
        self.flags & libc::IFF_LOOPBACK as u32 != 0
    }
}

/// Lists the interfaces, sorted by index.
pub fn list() -> io::Result<Vec<Interface>> {
    let mut list: Vec<Interface> = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills head with a list that is freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: cur is a node of the list returned by getifaddrs.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let pos = match list.iter().position(|i| i.name == name) {
            Some(p) => p,
            None => {
                list.push(Interface {
                    name,
                    flags: ifa.ifa_flags,
                    ..Default::default()
                });
                list.len() - 1
            }
        };
        let entry = &mut list[pos];
        if ifa.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: ifa_addr is non-null and sa_family gives its real type.
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        match family {
            libc::AF_PACKET => {
                // SAFETY: an AF_PACKET address is a sockaddr_ll.
                let ll = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_ll) };
                entry.index = ll.sll_ifindex as u32;
                entry.hatype = ll.sll_hatype;
                if ll.sll_halen == 6 {
                    entry.mac = Some(Mac(ll.sll_addr[..6].try_into().expect("6 bytes")));
                }
            }
            libc::AF_INET if entry.addr.is_none() && !ifa.ifa_netmask.is_null() => {
                // SAFETY: AF_INET addresses and their netmasks are sockaddr_in.
                let (sin, mask) = unsafe {
                    (
                        &*(ifa.ifa_addr as *const libc::sockaddr_in),
                        &*(ifa.ifa_netmask as *const libc::sockaddr_in),
                    )
                };
                entry.addr = Some((
                    Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                    Ipv4Addr::from(u32::from_be(mask.sin_addr.s_addr)),
                ));
            }
            _ => {}
        }
    }
    // SAFETY: head came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    list.sort_by_key(|i| i.index);
    Ok(list)
}

/// The interface named with -I, or like arp-scan the lowest numbered one
/// that is up and isn't loopback. It has to be an Ethernet interface that is
/// up and has a MAC address.
pub fn pick(list: &[Interface], name: Option<&str>) -> Result<Interface> {
    let iface = match name {
        Some(n) => list
            .iter()
            .find(|i| i.name == n)
            .ok_or_else(|| anyhow!("interface {n} not found"))?,
        None => list
            .iter()
            .find(|i| i.index != 0 && i.is_up() && !i.is_loopback())
            .ok_or_else(|| anyhow!("no interface is up, use -I to pick one"))?,
    };
    if iface.index == 0 {
        bail!("interface {} has no link layer", iface.name);
    }
    if iface.hatype != ARPHRD_ETHER || iface.mac.is_none() {
        bail!(
            "interface {} is not an Ethernet interface (hardware type {})",
            iface.name,
            iface.hatype
        );
    }
    if !iface.is_up() {
        bail!("interface {} is down", iface.name);
    }
    Ok(iface.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, index: u32, flags: i32, hatype: u16) -> Interface {
        Interface {
            name: name.into(),
            index,
            flags: flags as u32,
            hatype,
            mac: Some(Mac([2, 0, 0, 0, 0, index as u8])),
            addr: Some((
                "192.0.2.1".parse().unwrap(),
                "255.255.255.0".parse().unwrap(),
            )),
        }
    }

    #[test]
    fn picks_lowest_up_non_loopback() {
        let up = libc::IFF_UP;
        let list = vec![
            iface("lo", 1, up | libc::IFF_LOOPBACK, 772),
            iface("eth1", 2, 0, 1),
            iface("eth0", 3, up, 1),
            iface("eth2", 4, up, 1),
        ];
        assert_eq!(pick(&list, None).unwrap().name, "eth0");
        assert_eq!(pick(&list, Some("eth2")).unwrap().name, "eth2");
        let err = |n: Option<&str>, l: &[Interface]| pick(l, n).unwrap_err().to_string();
        assert_eq!(
            err(Some("lo"), &list),
            "interface lo is not an Ethernet interface (hardware type 772)"
        );
        assert_eq!(err(Some("eth1"), &list), "interface eth1 is down");
        assert_eq!(err(Some("nope"), &list), "interface nope not found");
        assert_eq!(
            err(None, &list[..2]),
            "no interface is up, use -I to pick one"
        );
        let mut tun = iface("tun0", 5, up, 65534);
        tun.mac = None;
        assert!(err(Some("tun0"), &[tun]).starts_with("interface tun0 is not an Ethernet"));
        let bare = iface("bare", 0, up, 1);
        assert_eq!(
            err(Some("bare"), &[bare]),
            "interface bare has no link layer"
        );
    }

    #[test]
    fn lists_loopback() {
        let list = list().unwrap();
        let lo = list
            .iter()
            .find(|i| i.is_loopback())
            .expect("a loopback interface");
        assert!(lo.index > 0);
        assert!(list.windows(2).all(|w| w[0].index <= w[1].index));
    }
}
