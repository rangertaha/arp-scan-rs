//! An AF_PACKET raw socket bound to one interface. Opening it needs
//! CAP_NET_RAW.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::frame::{ETH_P_8021Q, ETH_P_ARP};
use crate::scan::{Link, Received};

const ETH_P_ALL: u16 = 0x0003;
const SOL_PACKET: i32 = 263;
const PACKET_ADD_MEMBERSHIP: i32 = 1;
const PACKET_STATISTICS: i32 = 6;
const PACKET_MR_PROMISC: u16 = 1;
const PACKET_AUXDATA: i32 = 8;
const PACKET_OTHERHOST: u8 = 3;
const PACKET_OUTGOING: u8 = 4;
const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
/// Ancillary load of the packet type (SKF_AD_OFF + SKF_AD_PKTTYPE).
const AD_PKTTYPE: u32 = (-0x1000i32 + 4) as u32;

#[repr(C)]
#[derive(Default)]
struct TpacketStats {
    packets: u32,
    drops: u32,
}

#[repr(C)]
struct PacketMreq {
    ifindex: i32,
    kind: u16,
    alen: u16,
    address: [u8; 8],
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct TpacketAuxdata {
    status: u32,
    len: u32,
    snaplen: u32,
    mac: u16,
    net: u16,
    vlan_tci: u16,
    vlan_tpid: u16,
}

/// Classic BPF opcodes.
const LD_H_ABS: u16 = 0x28;
const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const RET_K: u16 = 0x06;

const fn op(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

const FILTER_LEN: usize = 14;
/// Index of the instruction that drops frames for other hosts.
const OTHERHOST_CHECK: usize = 2;

/// Keeps ARP frames sent to this host: Ethernet II, 802.1Q tagged, and RFC
/// 1042 LLC/SNAP. Frames this host sends, and frames for other hosts that
/// reach it anyway, are dropped. Like arp-scan's pcap filter, it keeps the
/// packet counts meaningful and the socket quiet on a busy link.
const FILTER: [libc::sock_filter; FILTER_LEN] = [
    op(LD_W_ABS, 0, 0, AD_PKTTYPE),
    op(JEQ_K, 11, 0, PACKET_OUTGOING as u32),  // drop
    op(JEQ_K, 10, 0, PACKET_OTHERHOST as u32), // drop
    op(LD_H_ABS, 0, 0, 12),
    op(JEQ_K, 7, 0, ETH_P_ARP as u32), // accept
    op(JEQ_K, 0, 2, ETH_P_8021Q as u32),
    op(LD_H_ABS, 0, 0, 16),
    op(JEQ_K, 4, 5, ETH_P_ARP as u32), // accept or drop
    op(LD_W_ABS, 0, 0, 14),
    op(JEQ_K, 0, 3, 0xaaaa_0300),
    op(LD_H_ABS, 0, 0, 20),
    op(JEQ_K, 0, 1, ETH_P_ARP as u32),
    op(RET_K, 0, 0, 0xffff),
    op(RET_K, 0, 0, 0),
];

pub struct PacketSocket {
    fd: OwnedFd,
    index: u32,
    /// Send tries when the device queue is full, and the wait between them.
    tries: u32,
    gap: Duration,
    /// Keep frames sent to other hosts (in promiscuous mode, for --arpsha).
    other_hosts: bool,
}

fn check(rc: i32) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn link_addr(index: u32, proto: u16, dst: &[u8]) -> libc::sockaddr_ll {
    // SAFETY: sockaddr_ll is plain data; all zero is a valid value.
    let mut sa: libc::sockaddr_ll = unsafe { zeroed() };
    sa.sll_family = libc::AF_PACKET as u16;
    sa.sll_protocol = proto.to_be();
    sa.sll_ifindex = index as i32;
    sa.sll_halen = 6;
    sa.sll_addr[..6].copy_from_slice(&dst[..6]);
    sa
}

impl PacketSocket {
    /// Opens the socket, attaches the filter and only then binds it to the
    /// interface, so no frame gets in unfiltered. With `promisc` the
    /// interface is put in promiscuous mode for as long as the socket is
    /// open, and frames for other hosts are kept: replies to an --arpsha
    /// address that isn't the interface's own only arrive that way.
    pub fn open(index: u32, promisc: bool) -> io::Result<PacketSocket> {
        // SAFETY: plain socket(2) call; protocol 0 receives nothing until bind.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        check(fd)?;
        // SAFETY: fd is a fresh descriptor owned from here on.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let one: i32 = 1;
        let mut filter = FILTER;
        if promisc {
            // Compare the packet type with a value it never has.
            filter[OTHERHOST_CHECK].k = u32::MAX;
        }
        let prog = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        let mreq = PacketMreq {
            ifindex: index as i32,
            kind: PACKET_MR_PROMISC,
            alen: 0,
            address: [0; 8],
        };
        let sa = link_addr(index, ETH_P_ALL, &[0; 6]);
        // SAFETY: each pointer is valid for the size passed with it.
        unsafe {
            check(libc::setsockopt(
                fd.as_raw_fd(),
                SOL_PACKET,
                PACKET_AUXDATA,
                &one as *const i32 as *const libc::c_void,
                size_of::<i32>() as u32,
            ))?;
            check(libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                &prog as *const libc::sock_fprog as *const libc::c_void,
                size_of::<libc::sock_fprog>() as u32,
            ))?;
            check(libc::bind(
                fd.as_raw_fd(),
                &sa as *const libc::sockaddr_ll as *const libc::sockaddr,
                size_of::<libc::sockaddr_ll>() as u32,
            ))?;
            if promisc {
                check(libc::setsockopt(
                    fd.as_raw_fd(),
                    SOL_PACKET,
                    PACKET_ADD_MEMBERSHIP,
                    &mreq as *const PacketMreq as *const libc::c_void,
                    size_of::<PacketMreq>() as u32,
                ))?;
            }
        }
        Ok(PacketSocket {
            fd,
            index,
            tries: 20,
            gap: Duration::from_millis(5),
            other_hosts: promisc,
        })
    }

    pub fn set_send_retry(&mut self, tries: u32, gap: Duration) {
        self.tries = tries.max(1);
        self.gap = gap;
    }

    /// Packets the filter kept and packets the kernel dropped, since the
    /// socket was opened (or the last call).
    pub fn stats(&self) -> io::Result<(u32, u32)> {
        let mut st = TpacketStats::default();
        let mut len = size_of::<TpacketStats>() as u32;
        // SAFETY: st and len are valid for writes of len bytes.
        check(unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                SOL_PACKET,
                PACKET_STATISTICS,
                &mut st as *mut TpacketStats as *mut libc::c_void,
                &mut len,
            )
        })?;
        Ok((st.packets, st.drops))
    }

    /// Reads one frame if there is one. None when nothing is waiting.
    fn read_one(&self, buf: &mut [u8]) -> io::Result<Option<Received>> {
        // SAFETY: sockaddr_ll and msghdr are plain data; zero is valid.
        let mut from: libc::sockaddr_ll = unsafe { zeroed() };
        let mut cbuf = [0u64; 8];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        // SAFETY: as above.
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_name = &mut from as *mut libc::sockaddr_ll as *mut libc::c_void;
        msg.msg_namelen = size_of::<libc::sockaddr_ll>() as u32;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = size_of::<[u64; 8]>() as _;
        // SAFETY: msg points at buffers that live for the call.
        let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.kind() {
                io::ErrorKind::WouldBlock => Ok(None),
                io::ErrorKind::Interrupted => Ok(None),
                _ => Err(e),
            };
        }
        let at = Instant::now();
        let mut vlan = None;
        // SAFETY: the CMSG macros walk the control buffer filled by recvmsg.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == SOL_PACKET && (*c).cmsg_type == PACKET_AUXDATA {
                    let aux: TpacketAuxdata =
                        std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const TpacketAuxdata);
                    if aux.status & TP_STATUS_VLAN_VALID != 0 || aux.vlan_tci != 0 {
                        vlan = Some(aux.vlan_tci & 0x0fff);
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        if from.sll_pkttype == PACKET_OUTGOING
            || (from.sll_pkttype == PACKET_OTHERHOST && !self.other_hosts)
        {
            return Ok(Some(Received {
                data: Vec::new(),
                vlan: None,
                at,
            }));
        }
        let n = (n as usize).min(buf.len());
        Ok(Some(Received {
            data: buf[..n].to_vec(),
            vlan,
            at,
        }))
    }
}

impl Link for PacketSocket {
    fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        let sa = link_addr(self.index, ETH_P_ARP, &frame[..6]);
        // Like arp-scan, try again a few times when the device queue is full.
        let mut tries = 0;
        loop {
            // SAFETY: frame and sa are valid for the duration of the call.
            let rc = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    frame.as_ptr() as *const libc::c_void,
                    frame.len(),
                    0,
                    &sa as *const libc::sockaddr_ll as *const libc::sockaddr,
                    size_of::<libc::sockaddr_ll>() as u32,
                )
            };
            if rc >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            let busy = matches!(
                e.raw_os_error(),
                Some(libc::ENOBUFS) | Some(libc::EAGAIN) | Some(libc::EINTR)
            );
            tries += 1;
            if !busy || tries >= self.tries {
                return Err(e);
            }
            std::thread::sleep(self.gap);
        }
    }

    fn recv(&mut self, timeout: Duration) -> io::Result<Vec<Received>> {
        let mut fds = [libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        // ppoll takes the wait to the nanosecond; poll would round each
        // sub-millisecond gap up to a whole millisecond.
        let ts = libc::timespec {
            tv_sec: timeout.as_secs().min(i32::MAX as u64) as libc::time_t,
            tv_nsec: timeout.subsec_nanos() as _,
        };
        // SAFETY: fds is a valid array of one pollfd and ts a valid timespec.
        let rc = unsafe { libc::ppoll(fds.as_mut_ptr(), 1, &ts, std::ptr::null()) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(Vec::new());
            }
            return Err(e);
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        while let Some(r) = self.read_one(&mut buf)? {
            if !r.data.is_empty() {
                out.push(r);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_jumps_stay_in_the_program() {
        for (i, ins) in FILTER.iter().enumerate() {
            if ins.code == JEQ_K {
                assert!(i + 1 + (ins.jt as usize) < FILTER.len(), "{i}");
                assert!(i + 1 + (ins.jf as usize) < FILTER.len(), "{i}");
            }
        }
        assert_eq!(FILTER[OTHERHOST_CHECK].k, PACKET_OTHERHOST as u32);
        assert_eq!(FILTER[12].k, 0xffff);
        assert_eq!(FILTER[13].k, 0);
    }

    #[test]
    fn open_without_privileges_or_bad_index() {
        // Either the socket can't be opened at all (no CAP_NET_RAW), or
        // binding to an index that doesn't exist fails.
        assert!(PacketSocket::open(u32::MAX >> 1, false).is_err());
        assert!(PacketSocket::open(u32::MAX >> 1, true).is_err());
    }
}
