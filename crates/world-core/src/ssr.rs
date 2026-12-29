//! ShadowsocksR client. Profile options select only compiled-in framing modes.
mod auth;
mod chain;
mod cipher;
mod envelope;

use crate::{BoxStream, dns::provider_hosts::Endpoint, obfs::bridge, socks::Target};
use auth::Auth;
use cipher::Method;
use envelope::Mode;
use rand::RngCore;
use serde::Deserialize;
use std::{
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid SSR profile or message")
}
fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    rand::rng().fill_bytes(&mut b);
    b
}
fn now() -> io::Result<u32> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs() as u32)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Raw {
    #[serde(rename = "name")]
    _name: String,
    #[serde(rename = "type")]
    _kind: String,
    server: String,
    port: u16,
    password: String,
    cipher: String,
    udp: Option<bool>,
    protocol: Option<String>,
    obfs: Option<String>,
    #[serde(alias = "protocolparam", alias = "protocol_param")]
    protocol_param: Option<String>,
    #[serde(alias = "obfsparam", alias = "obfs_param")]
    obfs_param: Option<String>,
    tfo: Option<bool>,
    mptcp: Option<bool>,
    ip_version: Option<String>,
}
struct Suite {
    method: Method,
    key: Zeroizing<Vec<u8>>,
    auth: Auth,
    mode: Mode,
    host: String,
}
#[derive(Clone)]
pub struct Settings {
    server: Target,
    suite: Arc<Suite>,
    pub udp: bool,
}
impl Settings {
    pub fn parse(doc: &serde_json::Value) -> io::Result<Self> {
        let p: Raw = serde_json::from_value(doc.clone()).map_err(|_| bad())?;
        if p.password.is_empty()
            || p.tfo == Some(true)
            || p.mptcp == Some(true)
            || p.ip_version.is_some_and(|v| v != "dual")
        {
            return Err(bad());
        }
        let server = Target::new(&p.server, p.port)?;
        let (method, key) = Method::parse(&p.cipher, &p.password)?;
        let mode = Mode::parse(p.obfs.as_deref().unwrap_or("plain"))?;
        let host = p.obfs_param.filter(|s| !s.is_empty()).unwrap_or(p.server);
        if host.len() > 2048
            || host.split(',').any(|s| {
                s.is_empty()
                    || s.len() > 255
                    || !s
                        .bytes()
                        .all(|v| v.is_ascii_alphanumeric() || b"-.:_[]".contains(&v))
            })
        {
            return Err(bad());
        }
        let auth = Auth::new(
            p.protocol.as_deref().unwrap_or("origin"),
            p.protocol_param.as_deref().unwrap_or_default(),
            &key,
            matches!(mode, Mode::Ticket),
        )?;
        if matches!(method, Method::None) && auth.chain.is_none() {
            return Err(bad());
        }
        Ok(Self {
            server,
            suite: Arc::new(Suite {
                method,
                key,
                mode,
                host,
                auth,
            }),
            udp: p.udp.unwrap_or(false),
        })
    }
    pub fn build(&self) -> io::Result<Front> {
        Ok(Front {
            peer: self.server.to_string().into(),
            opts: self.clone(),
        })
    }
}
pub struct Front {
    pub peer: Endpoint,
    opts: Settings,
}
impl Front {
    pub async fn open(&self, target: &Target) -> io::Result<BoxStream> {
        let suite = self.opts.suite.clone();
        let wire = self.peer.stream(self.peer.resolve().await?, None).await?;
        let mut addr = Vec::new();
        target.append_address(&mut addr);
        let iv = random(suite.method.iv_len());
        let mut enc = suite.method.stream(&suite.key, &iv, true)?;
        let (mut start, mut transmit, mut receive) = if suite.auth.chain.is_some() {
            let (frame, tx, rx) = chain::start(&suite.auth, &iv, &suite.key, &addr)?;
            (frame, Some(tx), Some(rx))
        } else {
            (suite.auth.start(&addr, &iv, &suite.key)?, None, None)
        };
        enc(&mut start)?;
        let hosts: Vec<_> = suite.host.split(',').collect();
        let host = hosts[rand::random_range(0..hosts.len())];
        let remote = suite
            .mode
            .open(
                wire,
                host,
                self.opts.server.port(),
                &suite.key,
                [iv.clone(), start].concat(),
            )
            .await?;
        Ok(bridge(move |local| async move {
            let (mut from, mut to) = tokio::io::split(local);
            let (mut rx, mut tx) = tokio::io::split(remote);
            let send = async {
                let mut seq = if transmit.is_some() { 2u32 } else { 1u32 };
                let mut data = vec![0; if transmit.is_some() { 2800 } else { 8000 }];
                loop {
                    let n = from.read(&mut data).await?;
                    if n == 0 {
                        break;
                    }
                    let mut packet = match &mut transmit {
                        Some(state) => state.encode(&suite.auth, seq, &data[..n])?,
                        None => suite.auth.encode(seq, &data[..n]),
                    };
                    enc(&mut packet)?;
                    tx.write_all(&packet).await?;
                    seq = seq.checked_add(1).ok_or_else(bad)?;
                }
                tx.shutdown().await
            };
            let recv = async {
                let mut incoming = vec![0; iv.len()];
                rx.read_exact(&mut incoming).await?;
                if !iv.is_empty() && iv == incoming {
                    return Err(bad());
                }
                let mut dec = suite.method.stream(&suite.key, &incoming, false)?;
                let mut data = vec![0; 16384];
                let mut pending = Vec::new();
                let mut seq = 1u32;
                loop {
                    let n = rx.read(&mut data).await?;
                    if n == 0 {
                        if !pending.is_empty() {
                            return Err(bad());
                        }
                        break;
                    }
                    dec(&mut data[..n])?;
                    pending.extend(&data[..n]);
                    let mut used = 0;
                    while used < pending.len() {
                        let decoded = match &mut receive {
                            Some(state) => state.decode(&suite.auth, seq, &mut pending[used..])?,
                            None => suite.auth.decode(seq, &pending[used..])?,
                        };
                        let Some((msg, n)) = decoded else { break };
                        to.write_all(msg).await?;
                        used += n;
                        seq = seq.checked_add(1).ok_or_else(bad)?;
                    }
                    pending.drain(..used);
                }
                to.shutdown().await
            };
            tokio::try_join!(send, recv)?;
            Ok(())
        }))
    }
    pub async fn datagrams(&self, target: &Target) -> io::Result<Datagrams> {
        if !self.opts.udp {
            return Err(bad());
        }
        let peer = self
            .peer
            .resolve()
            .await?
            .into_iter()
            .next()
            .ok_or_else(bad)?;
        let socket = self.peer.datagrams(peer).await?;
        Ok(Datagrams {
            socket,
            suite: self.opts.suite.clone(),
            target: target.clone(),
        })
    }
}
pub struct Datagrams {
    socket: crate::front_dial::DatagramSocket,
    suite: Arc<Suite>,
    target: Target,
}
impl Datagrams {
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        let suite = &self.suite;
        let mut body = Vec::new();
        self.target.append_address(&mut body);
        body.extend(data);
        if suite.auth.chain.is_some() {
            chain::udp_send(&suite.auth, &suite.key, &mut body)?
        } else {
            suite.auth.udp_send(&mut body)
        }
        let mut packet = random(suite.method.iv_len());
        suite.method.stream(&suite.key, &packet, true)?(&mut body)?;
        packet.extend(body);
        self.socket.send(&packet).await?;
        Ok(())
    }
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        let suite = &self.suite;
        let mut packet = vec![0; 65535];
        loop {
            let n = self.socket.recv(&mut packet).await?;
            if n <= suite.method.iv_len() {
                continue;
            }
            let (iv, msg) = packet[..n].split_at_mut(suite.method.iv_len());
            suite.method.stream(&suite.key, iv, false)?(msg)?;
            let mut body = msg.to_vec();
            let valid = if suite.auth.chain.is_some() {
                chain::udp_recv(&suite.auth, &suite.key, &mut body)
            } else {
                suite.auth.udp_recv(&mut body, &suite.key)
            };
            if valid.is_err() {
                continue;
            }
            let mut payload = body.as_slice();
            if let Ok(source) = crate::socks::read_target(&mut payload).await
                && self.target.matches_reply(&source)
            {
                return Ok(payload.to_vec());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_authenticated_records_and_wrong_tags() {
        for name in ["auth_sha1_v4", "auth_aes128_sha1", "auth_aes128_md5"] {
            let a = Auth::new(name, "", &[1; 32], false).unwrap();
            let mut msg = a.encode(2, b"fixture");
            for i in 0..msg.len() {
                assert!(a.decode(2, &msg[..i]).unwrap().is_none())
            }
            assert_eq!(
                a.decode(2, &msg).unwrap(),
                Some((&b"fixture"[..], msg.len()))
            );
            *msg.last_mut().unwrap() ^= 1;
            assert!(a.decode(2, &msg).is_err());
            assert!(a.decode(2, &[0; 4]).is_err());
        }
    }
    #[test]
    fn stream_cipher_preserves_state_across_arbitrary_segments() {
        for name in [
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "chacha20",
            "chacha20-ietf",
            "rc4-md5",
            "rc4-md5-6",
        ] {
            let (method, key) = Method::parse(name, "test-only").unwrap();
            let iv = random(method.iv_len());
            let mut enc = method.stream(&key, &iv, true).unwrap();
            let mut dec = method.stream(&key, &iv, false).unwrap();
            let reference = random(512);
            let mut buf = reference.clone();
            for chunk in buf.chunks_mut(13) {
                enc(chunk).unwrap()
            }
            assert_ne!(reference, buf);
            for chunk in buf.chunks_mut(29) {
                dec(chunk).unwrap()
            }
            assert_eq!(reference, buf);
        }
    }
    #[test]
    fn chain_rejects_invalid_datagrams() {
        let key = [0x42; 16];
        for name in ["auth_chain_a", "auth_chain_b"] {
            let a = Auth::new(name, "", &key, false).unwrap();
            for n in 0..64 {
                let mut packet = vec![0; n];
                // An arbitrary one-byte suffix can coincide with the legacy tag.
                if n > 0 {
                    packet[n - 1] = auth::tag(true, &key, &packet[..n - 1])[0] ^ 1;
                }
                assert!(chain::udp_recv(&a, &key, &mut packet).is_err());
            }
        }
    }
}
