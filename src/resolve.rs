//! Reverse DNS names for --resolve, through getnameinfo(3).

use std::ffi::CStr;
use std::net::Ipv4Addr;

/// The name of an address, or None if it has none or the lookup fails.
pub fn name_of(ip: Ipv4Addr) -> Option<String> {
    // SAFETY: sockaddr_in is plain data; all zero is a valid value.
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr.s_addr = u32::from(ip).to_be();
    let mut host = [0 as libc::c_char; 1025];
    // SAFETY: sa and host are valid for the sizes passed.
    let rc = unsafe {
        libc::getnameinfo(
            &sa as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as u32,
            host.as_mut_ptr(),
            host.len() as u32,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: getnameinfo wrote a NUL-terminated string into host.
    let name = unsafe { CStr::from_ptr(host.as_ptr()) };
    Some(name.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_has_a_name() {
        // /etc/hosts names 127.0.0.1 on any usual system.
        assert!(name_of(Ipv4Addr::LOCALHOST).is_some_and(|n| !n.is_empty()));
    }
}
