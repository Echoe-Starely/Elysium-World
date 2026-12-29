//! SSR transport envelopes. The ticket exchange is SSR framing, not a TLS session.
use super::{
    auth::{check, tag},
    bad, now, random,
};
use crate::{BoxStream, obfs::bridge};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub enum Mode {
    Plain,
    Random,
    Http(&'static str),
    Ticket,
}
impl Mode {
    pub fn parse(mode: &str) -> io::Result<Self> {
        match mode {
            "plain" => Ok(Self::Plain),
            "http_simple" => Ok(Self::Http("GET")),
            "http_post" => Ok(Self::Http("POST")),
            "random_head" => Ok(Self::Random),
            "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => Ok(Self::Ticket),
            _ => Err(bad()),
        }
    }
    pub async fn open(
        self,
        mut remote: BoxStream,
        host: &str,
        port: u16,
        key: &[u8],
        first: Vec<u8>,
    ) -> io::Result<BoxStream> {
        match self {
            Self::Random => {
                let mut hello = random(rand::random_range(4..=99));
                hello.extend((!crc32fast::hash(&hello)).to_le_bytes());
                remote.write_all(&hello).await?;
                let mut reply = [0u8; 512];
                if remote.read(&mut reply).await? == 0 {
                    return Err(bad());
                }
                remote.write_all(&first).await?;
                Ok(remote)
            }
            Self::Plain => {
                remote.write_all(&first).await?;
                Ok(remote)
            }
            Self::Http(method) => {
                let mut path = String::new();
                use std::fmt::Write;
                for b in &first {
                    write!(&mut path, "%{b:02x}").unwrap();
                }
                let header = format!(
                    "{method} /{path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
                );
                remote.write_all(header.as_bytes()).await?;
                Ok(bridge(move |local| async move {
                    let (mut from, mut to) = tokio::io::split(local);
                    let (mut rx, mut tx) = tokio::io::split(remote);
                    let send = async {
                        tokio::io::copy(&mut from, &mut tx).await?;
                        tx.shutdown().await
                    };
                    let receive = async {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            if head.len() >= 16384 {
                                return Err(bad());
                            }
                            head.push(rx.read_u8().await?);
                        }
                        if !head.starts_with(b"HTTP/1.") {
                            return Err(bad());
                        }
                        tokio::io::copy(&mut rx, &mut to).await?;
                        to.shutdown().await
                    };
                    tokio::try_join!(send, receive)?;
                    Ok(())
                }))
            }
            Self::Ticket => ticket(remote, host, key, first).await,
        }
    }
}
fn sized(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u16).to_be_bytes());
    out.extend(b);
}
async fn ticket(
    mut wire: BoxStream,
    host: &str,
    key: &[u8],
    first: Vec<u8>,
) -> io::Result<BoxStream> {
    let sid = random(32);
    let auth = Zeroizing::new([key, &sid].concat());
    let sign = |msg: &[u8]| tag(false, &auth, msg)[..10].to_vec();
    let mut hello = vec![3, 3];
    hello.extend(now()?.to_be_bytes());
    hello.extend(random(18));
    hello.extend(sign(&hello[2..]));
    hello.push(32);
    hello.extend(sid);
    sized(
        &mut hello,
        &[0xc0, 0x2f, 0xc0, 0x2b, 0xc0, 0x30, 0xc0, 0x2c],
    );
    hello.extend([1, 0]);
    let mut extensions = Vec::new();
    if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
        let mut entry = vec![0];
        sized(&mut entry, host.as_bytes());
        let mut names = vec![];
        sized(&mut names, &entry);
        extensions.extend([0, 0]);
        sized(&mut extensions, &names);
    }
    extensions.extend([0, 35]);
    sized(&mut extensions, &random(192));
    extensions.extend([
        0, 13, 0, 6, 0, 4, 4, 1, 4, 3, 0, 10, 0, 6, 0, 4, 0, 23, 0, 24,
    ]);
    sized(&mut hello, &extensions);
    let mut handshake = vec![1, 0];
    sized(&mut handshake, &hello);
    let mut request = vec![22, 3, 1];
    sized(&mut request, &handshake);
    wire.write_all(&request).await?;
    let mut response = Vec::new();
    let mut changed = false;
    // A peer can send a new session ticket between its hello and change-cipher-spec.
    for _ in 0..4 {
        let mut hdr = [0; 5];
        wire.read_exact(&mut hdr).await?;
        let n = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if hdr[1..3] != [3, 3] || !matches!(hdr[0], 20 | 22) || !(1..=16384).contains(&n) {
            return Err(bad());
        }
        response.extend(hdr);
        let start = response.len();
        response.resize(start + n, 0);
        wire.read_exact(&mut response[start..]).await?;
        if changed {
            if hdr[0] != 22 || n < 10 {
                return Err(bad());
            }
            check(
                &sign(response.get(11..33).ok_or_else(bad)?),
                response.get(33..43).ok_or_else(bad)?,
            )?;
            let (body, mac) = response.split_at(response.len() - 10);
            check(&sign(body), mac)?;
            let mut finish = vec![20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 32];
            finish.extend(random(22));
            finish.extend(sign(&finish));
            finish.extend([23, 3, 3]);
            sized(&mut finish, &first);
            wire.write_all(&finish).await?;
            return Ok(bridge(move |local| async move {
                let (mut from, mut to) = tokio::io::split(local);
                let (mut rx, mut tx) = tokio::io::split(wire);
                let send = async {
                    let mut data = vec![0; 8197];
                    loop {
                        let n = from.read(&mut data[5..]).await?;
                        if n == 0 {
                            break;
                        }
                        data[..5].copy_from_slice(&[23, 3, 3, (n >> 8) as u8, n as u8]);
                        tx.write_all(&data[..5 + n]).await?;
                    }
                    tx.shutdown().await
                };
                let receive = async {
                    let mut data = vec![0; 16384];
                    loop {
                        if rx.read(&mut data[..1]).await? == 0 {
                            break;
                        }
                        if data[0] != 23 || rx.read_u16().await? != 0x303 {
                            return Err(bad());
                        }
                        let n = rx.read_u16().await? as usize;
                        if n > data.len() {
                            return Err(bad());
                        }
                        rx.read_exact(&mut data[..n]).await?;
                        to.write_all(&data[..n]).await?;
                    }
                    to.shutdown().await
                };
                tokio::try_join!(send, receive)?;
                Ok(())
            }));
        }
        changed = hdr[0] == 20;
    }
    Err(bad())
}
