//! A received datagram includes the original destination and the client's ingress
//! interface. Responses and errors are always sent back through that interface.
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::ptr;
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;

#[derive(Clone, Copy, Eq, PartialEq, Hash, Debug)]
pub(super) struct Endpoints {
    pub client: SocketAddr,
    pub destination: SocketAddr,
    interface: NonZeroU32,
}

fn option(socket: &Socket, level: i32, option: i32) -> io::Result<()> {
    let enabled: libc::c_int = 1;
    // Linux takes a pointer to an int for these boolean socket options.
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            ptr::from_ref(&enabled).cast(),
            size_of::<i32>() as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn socket(address: SocketAddr) -> io::Result<Socket> {
    let s = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if address.is_ipv4() {
        s.set_ip_transparent_v4(true)?;
    } else {
        s.set_only_v6(true)?;
        s.set_ip_transparent_v6(true)?;
    }
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    Ok(s)
}
pub(crate) struct Ingress(AsyncFd<Socket>);
impl Ingress {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let s = socket(addr)?;
        if addr.is_ipv4() {
            option(&s, libc::IPPROTO_IP, libc::IP_PKTINFO)?;
            option(&s, libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR)?;
        } else {
            option(&s, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)?;
            option(&s, libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR)?;
        }
        s.bind(&addr.into())?;
        // This Socket owns a stable fd; it is never replaced or deregistered
        // during the AsyncFd lifetime.
        Ok(Self(unsafe { AsyncFd::register(s) }?))
    }
    pub(super) async fn receive(&self, buf: &mut [u8]) -> io::Result<(Endpoints, usize)> {
        self.0
            .async_io(tokio::io::Interest::READABLE, |s| receive(s, buf))
            .await
    }
}

unsafe fn address(data: *const u8, len: usize) -> Option<SocketAddr> {
    if len < size_of::<libc::sa_family_t>() {
        return None;
    }
    // Both sender and ancillary addresses are produced by Linux. The caller
    // supplies their kernel-reported length, and every read checks it first.
    let family = unsafe { ptr::read_unaligned(data.cast::<libc::sa_family_t>()) } as i32;
    match family {
        libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
            let a = unsafe { ptr::read_unaligned(data.cast::<libc::sockaddr_in>()) };
            Some(SocketAddr::new(
                Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()).into(),
                u16::from_be(a.sin_port),
            ))
        }
        libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
            let a = unsafe { ptr::read_unaligned(data.cast::<libc::sockaddr_in6>()) };
            Some(
                std::net::SocketAddrV6::new(
                    Ipv6Addr::from(a.sin6_addr.s6_addr),
                    u16::from_be(a.sin6_port),
                    0,
                    a.sin6_scope_id,
                )
                .into(),
            )
        }
        _ => None,
    }
}
fn receive(s: &Socket, buf: &mut [u8]) -> io::Result<(Endpoints, usize)> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete UDP routing metadata",
        )
    };
    let mut client: libc::sockaddr_storage = unsafe { zeroed() };
    let mut control = [0usize; 32];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = ptr::from_mut(&mut client).cast();
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // All msg buffers remain live and exclusive through this call.
    let n = unsafe { libc::recvmsg(s.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(bad());
    }
    let client = unsafe { address(ptr::from_ref(&client).cast(), msg.msg_namelen as usize) }
        .ok_or_else(bad)?;
    let mut destination = None;
    let mut interface = None;
    // Iterate only the kernel-generated cmsgs in the aligned buffer. The
    // structure length is checked before accessing each typed payload.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let header = &*c;
            let len = (header.cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
            let data = libc::CMSG_DATA(c);
            match (header.cmsg_level, header.cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_ORIGDSTADDR)
                | (libc::IPPROTO_IPV6, libc::IPV6_ORIGDSTADDR) => destination = address(data, len),
                (libc::IPPROTO_IP, libc::IP_PKTINFO) if len >= size_of::<libc::in_pktinfo>() => {
                    interface = NonZeroU32::new(
                        ptr::read_unaligned(data.cast::<libc::in_pktinfo>())
                            .ipi_ifindex
                            .try_into()
                            .unwrap_or(0),
                    );
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                    if len >= size_of::<libc::in6_pktinfo>() =>
                {
                    interface = NonZeroU32::new(
                        ptr::read_unaligned(data.cast::<libc::in6_pktinfo>()).ipi6_ifindex,
                    );
                }
                _ => (),
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    let destination = destination.ok_or_else(bad)?;
    if client.is_ipv4() != destination.is_ipv4()
        || super::original_target(client).is_err()
        || super::original_target(destination).is_err()
    {
        return Err(bad());
    }
    Ok((
        Endpoints {
            client,
            destination,
            interface: interface.ok_or_else(bad)?,
        },
        n as usize,
    ))
}

impl Endpoints {
    fn bind_to_client_interface(&self, s: &Socket) -> io::Result<()> {
        if self.client.is_ipv4() {
            s.bind_device_by_index_v4(Some(self.interface))
        } else {
            s.bind_device_by_index_v6(Some(self.interface))
        }
    }
    pub(super) fn reply_socket(&self) -> io::Result<UdpSocket> {
        let s = socket(self.destination)?;
        self.bind_to_client_interface(&s)?;
        // Keep this socket unconnected. Linux must deliver subsequent client
        // datagrams to TPROXY, not to an established reverse UDP socket.
        s.bind(&self.destination.into())?;
        UdpSocket::from_std(s.into())
    }
    pub(super) fn unreachable_quote(&self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let payload_len = payload.len();
        let udp_len = u16::try_from(8 + payload_len)
            .map_err(|_| io::Error::other("UDP datagram too long"))?;
        let mut pseudo = Vec::with_capacity(40);
        let (icmp, protocol) = match (self.client.ip(), self.destination.ip()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                pseudo.extend_from_slice(&src.octets());
                pseudo.extend_from_slice(&dst.octets());
                pseudo.extend_from_slice(&[0, 17]);
                pseudo.extend_from_slice(&udp_len.to_be_bytes());
                let mut header = [0u8; 20];
                header[0] = 0x45;
                header[2..4].copy_from_slice(&((20 + 8 + payload_len) as u16).to_be_bytes());
                header[8] = 64;
                header[9] = 17;
                header[12..16].copy_from_slice(&src.octets());
                header[16..20].copy_from_slice(&dst.octets());
                let sum = checksum(&header);
                header[10..12].copy_from_slice(&sum.to_be_bytes());
                let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
                icmp.extend_from_slice(&header);
                (icmp, Protocol::ICMPV4)
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                pseudo.extend_from_slice(&src.octets());
                pseudo.extend_from_slice(&dst.octets());
                pseudo.extend_from_slice(&u32::from(udp_len).to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, 17]);
                let mut header = [0u8; 40];
                header[0] = 0x60;
                header[4..6].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
                header[6] = 17;
                header[7] = 64;
                header[8..24].copy_from_slice(&src.octets());
                header[24..40].copy_from_slice(&dst.octets());
                let mut icmp = vec![1, 4, 0, 0, 0, 0, 0, 0];
                icmp.extend_from_slice(&header);
                (icmp, Protocol::ICMPV6)
            }
            _ => return Err(io::Error::other("address family mismatch")),
        };
        let mut icmp = icmp;
        let mut udp = [0u8; 8];
        udp[..2].copy_from_slice(&self.client.port().to_be_bytes());
        udp[2..4].copy_from_slice(&self.destination.port().to_be_bytes());
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        let sum = internet_sum(&pseudo) + internet_sum(&udp) + internet_sum(payload);
        let udp_sum = finish_checksum(sum);
        udp[6..8].copy_from_slice(&(if udp_sum == 0 { 0xffff } else { udp_sum }).to_be_bytes());
        icmp.extend_from_slice(&udp);
        icmp.extend_from_slice(&payload[..payload_len.min(64)]);
        if protocol == Protocol::ICMPV4 {
            let sum = checksum(&icmp);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        } // Linux supplies the outer ICMPv6 pseudo-header checksum.
        Ok(icmp)
    }
    pub(super) fn unreachable(&self, icmp: &[u8]) -> io::Result<()> {
        let protocol = if self.client.is_ipv4() {
            Protocol::ICMPV4
        } else {
            Protocol::ICMPV6
        };
        let s = Socket::new(Domain::for_address(self.client), Type::RAW, Some(protocol))?;
        s.set_nonblocking(true)?;
        self.bind_to_client_interface(&s)?;
        s.send_to(icmp, &SocketAddr::new(self.client.ip(), 0).into())?;
        Ok(())
    }
}
fn checksum(bytes: &[u8]) -> u16 {
    finish_checksum(internet_sum(bytes))
}
fn internet_sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)])))
        .sum()
}
fn finish_checksum(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ipv6_error_quotes_valid_udp_checksum_and_original_ports() {
        let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dest: Ipv6Addr = "fdfe:dcba:9876::42".parse().unwrap();
        let path = Endpoints {
            client: SocketAddr::new(source.into(), 49002),
            destination: SocketAddr::new(dest.into(), 443),
            interface: NonZeroU32::MIN,
        };
        let mut payload = vec![0x35; 1201];
        payload[0] = 0xc0;
        let quote = path.unreachable_quote(&payload).unwrap();
        assert_eq!(&quote[..2], &[1, 4]);
        let udp = &quote[48..56];
        assert_eq!(&udp[..2], &49002u16.to_be_bytes());
        assert_eq!(&udp[2..4], &443u16.to_be_bytes());
        assert_ne!(&udp[6..8], &[0, 0]);
        assert_eq!(&quote[56..], &payload[..64]);
        let mut wire = source.octets().to_vec();
        wire.extend(dest.octets());
        wire.extend(1209u32.to_be_bytes());
        wire.extend([0, 0, 0, 17]);
        wire.extend(udp);
        wire.extend(payload);
        assert_eq!(checksum(&wire), 0);
    }
}
