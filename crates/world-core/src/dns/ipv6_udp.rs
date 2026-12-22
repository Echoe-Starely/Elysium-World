use super::DatagramPeer;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrIn6, recvmsg, sendmsg,
};
use std::io::{self, IoSlice, IoSliceMut};
use std::net::SocketAddrV6;
use std::os::fd::AsRawFd;
use tokio::io::Interest;
use tokio::net::UdpSocket;

// A LAN can gain a new prefix after boot. REDIRECT chooses a current LAN
// address for each DNS flow. Returning UDP from that same address lets
// conntrack restore the resolver address that the client originally queried.
pub(super) async fn receive(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, DatagramPeer)> {
    let mut control = nix::cmsg_space!(libc::in6_pktinfo);
    socket
        .async_io(Interest::READABLE, || {
            let mut iov = [IoSliceMut::new(buf)];
            let packet = recvmsg::<SockaddrIn6>(
                socket.as_raw_fd(),
                &mut iov,
                Some(&mut control),
                MsgFlags::MSG_DONTWAIT,
            )?;
            let addr = packet
                .address
                .ok_or_else(|| io::Error::other("missing DNS client address"))?;
            let info = packet
                .cmsgs()?
                .find_map(|msg| match msg {
                    ControlMessageOwned::Ipv6PacketInfo(info) => Some(info),
                    _ => None,
                })
                .ok_or_else(|| io::Error::other("missing IPv6 DNS destination"))?;
            Ok((
                packet.bytes,
                DatagramPeer {
                    addr: addr.into(),
                    packet_info: Some(info),
                },
            ))
        })
        .await
}

pub(super) async fn reply(
    socket: &UdpSocket,
    addr: SocketAddrV6,
    info: &libc::in6_pktinfo,
    bytes: &[u8],
) -> io::Result<usize> {
    let destination = SockaddrIn6::from(addr);
    socket
        .async_io(Interest::WRITABLE, || {
            Ok(sendmsg(
                socket.as_raw_fd(),
                &[IoSlice::new(bytes)],
                &[ControlMessage::Ipv6PacketInfo(info)],
                MsgFlags::MSG_DONTWAIT,
                Some(&destination),
            )?)
        })
        .await
}
