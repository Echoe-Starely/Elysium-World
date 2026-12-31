//! Linux TCP TPROXY preserves the packet destination on the accepted socket.
use std::io;
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};

use crate::socks::Target;
#[cfg(target_os = "linux")]
mod packet;
#[cfg(target_os = "linux")]
pub(crate) mod proxy_quic;
#[cfg(target_os = "linux")]
mod udp;
#[cfg(target_os = "linux")]
pub(crate) use packet::Ingress as UdpIngress;

#[cfg(target_os = "linux")]
pub(crate) fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    if address.port() == 0
        || !matches!(
            address.ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TPROXY requires a fixed loopback endpoint",
        ));
    }
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if address.is_ipv4() {
        socket.set_ip_transparent_v4(true)?;
    } else {
        socket.set_only_v6(true)?;
        socket.set_ip_transparent_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(crate::TCP_BACKLOG as i32)?;
    TcpListener::from_std(socket.into())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn bind(_: SocketAddr) -> io::Result<TcpListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TPROXY requires Linux",
    ))
}

pub(crate) fn destination(client: &TcpStream) -> io::Result<Target> {
    original_target(client.local_addr()?)
}

fn original_target(destination: SocketAddr) -> io::Result<Target> {
    let ip = destination.ip();
    let local_only = match destination {
        SocketAddr::V4(addr) => {
            addr.ip().octets()[0] == 0 || addr.ip().is_link_local() || addr.ip().is_broadcast()
        }
        SocketAddr::V6(addr) => {
            addr.scope_id() != 0
                || addr.ip().is_unicast_link_local()
                || addr.ip().to_ipv4_mapped().is_some()
        }
    };
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || local_only {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-forwardable transparent destination",
        ));
    }
    Target::from_ip(ip, destination.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_transparent_ip_and_port_in_both_families() {
        for value in ["192.0.2.22:443", "[2001:db8::22]:8443"] {
            assert_eq!(
                original_target(value.parse().unwrap()).unwrap().to_string(),
                value
            );
        }
    }

    #[test]
    fn direct_connections_to_the_loopback_listener_are_refused() {
        for value in [
            "127.0.0.1:6500",
            "[::1]:6500",
            "[ff02::1]:53",
            "[::ffff:127.0.0.1]:6500",
            "[fe80::1]:6500",
            "192.0.2.1:0",
            "[2001:db8::1]:0",
        ] {
            assert!(original_target(value.parse().unwrap()).is_err());
        }
    }
}
