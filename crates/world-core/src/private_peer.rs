use std::{io, net::IpAddr};

pub(crate) fn is_private_unicast(ip: IpAddr) -> bool {
    !crate::dns::is_fake(ip)
        && match ip {
            IpAddr::V4(ip) => ip.is_private(),
            IpAddr::V6(ip) => ip.is_unique_local(),
        }
}

pub(crate) fn check(ip: IpAddr) -> io::Result<()> {
    if !is_private_unicast(ip) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(target_os = "linux")]
    for interface in nix::ifaddrs::getifaddrs()? {
        let address = |addr: nix::sys::socket::SockaddrStorage| {
            addr.as_sockaddr_in()
                .map(|addr| IpAddr::V4(addr.ip()))
                .or_else(|| addr.as_sockaddr_in6().map(|addr| IpAddr::V6(addr.ip())))
        };
        if [interface.address, interface.broadcast]
            .into_iter()
            .flatten()
            .filter_map(address)
            .any(|local| local == ip)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}
