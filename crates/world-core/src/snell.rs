//! Snell versions 1–6. Records are authenticated independently per direction.
mod v6;
use crate::{
    BoxStream,
    dns::provider_hosts::Endpoint,
    obfs::{Simple, bridge},
    socks::Target,
};
use argon2::{Algorithm, Argon2, Params, Version};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::Deserialize;
use std::{io, net::IpAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::{Mutex, mpsc},
    task::JoinHandle,
};
use zeroize::Zeroizing;

const MAX: usize = 16383;
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Snell profile or record",
    )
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
    psk: String,
    version: Option<u8>,
    mode: Option<String>,
    udp: Option<bool>,
    obfs_opts: Option<serde_json::Value>,
    client_fingerprint: Option<String>,
    tfo: Option<bool>,
    mptcp: Option<bool>,
    ip_version: Option<String>,
    reuse: Option<bool>,
}
#[derive(Clone)]
pub struct Settings {
    server: Target,
    key: Arc<Zeroizing<String>>,
    version: u8,
    profile: Option<Arc<v6::Profile>>,
    obfs: Option<Simple>,
    outer: Option<Arc<crate::outer::Outer>>,
    pub udp: bool,
}
impl Settings {
    pub fn parse(doc: &serde_json::Value) -> io::Result<Self> {
        let p: Raw = serde_json::from_value(doc.clone()).map_err(|_| bad())?;
        let version = p.version.unwrap_or(1);
        if !(1..=6).contains(&version)
            || p.psk.is_empty()
            || p.tfo == Some(true)
            || p.mptcp == Some(true)
            || p.reuse == Some(true)
            || p.ip_version.is_some_and(|v| v != "dual")
        {
            return Err(bad());
        }
        let profile = match (version, p.mode.as_deref()) {
            (6, _) if !(12..=255).contains(&p.psk.len()) => {
                return Err(bad());
            }
            (6, None | Some("default")) => Some(Arc::new(v6::Profile::new(p.psk.as_bytes()))),
            (6, Some("unshaped")) | (_, None) => None,
            _ => return Err(bad()),
        };
        let mut obfs = None;
        let mut outer = None;
        let tls_profile = p
            .client_fingerprint
            .filter(|s| !matches!(s.as_str(), "" | "none"));
        match p.obfs_opts {
            Some(mut v) if matches!(v["mode"].as_str(), Some("shadow-tls" | "restls" | "jls")) => {
                let kind = v
                    .as_object_mut()
                    .ok_or_else(bad)?
                    .remove("mode")
                    .ok_or_else(bad)?;
                outer = Some(crate::outer::Outer::parse_snell(
                    kind.as_str().ok_or_else(bad)?,
                    v,
                    tls_profile,
                )?);
            }
            Some(v) if tls_profile.is_none() && version != 6 => {
                obfs = Some(Simple::parse(&v, p.port)?)
            }
            None if tls_profile.is_none() => (),
            _ => return Err(bad()),
        }
        Ok(Self {
            server: Target::new(&p.server, p.port)?,
            key: Arc::new(Zeroizing::new(p.psk)),
            version,
            profile,
            obfs,
            outer,
            udp: version >= 3 && p.udp.unwrap_or(true),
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
struct State {
    key: LessSafeKey,
    sequence: u64,
    v4: bool,
}
impl State {
    fn new(opts: &Settings, salt: &[u8; 16]) -> io::Result<Self> {
        let mut material = Zeroizing::new([0u8; 32]);
        let params = Params::new(8, 3, 1, Some(32)).map_err(|_| bad())?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(opts.key.as_bytes(), salt, &mut material[..])
            .map_err(|_| bad())?;
        let alg = if opts.version == 1 {
            &aead::CHACHA20_POLY1305
        } else {
            &aead::AES_128_GCM
        };
        let key = UnboundKey::new(alg, &material[..alg.key_len()]).map_err(|_| bad())?;
        Ok(Self {
            key: LessSafeKey::new(key),
            sequence: 0,
            v4: opts.version >= 4,
        })
    }
    fn nonce(&mut self) -> io::Result<Nonce> {
        let mut b = [0; 12];
        b[..8].copy_from_slice(&self.sequence.to_le_bytes());
        self.sequence = self.sequence.checked_add(1).ok_or_else(bad)?;
        Ok(Nonce::assume_unique_for_key(b))
    }
    fn seal(&mut self, b: &mut Vec<u8>, aad: &[u8]) -> io::Result<()> {
        let n = self.nonce()?;
        self.key
            .seal_in_place_append_tag(n, Aad::from(aad), b)
            .map_err(|_| bad())
    }
    fn open(&mut self, b: &mut [u8], aad: &[u8]) -> io::Result<()> {
        let n = self.nonce()?;
        self.key
            .open_in_place(n, Aad::from(aad), b)
            .map(|_| ())
            .map_err(|_| bad())
    }
}
fn interleave(b: &mut [u8], offset: usize) {
    let (prefix, body) = b.split_at_mut(offset);
    for (a, b) in prefix.iter_mut().zip(body).step_by(2) {
        std::mem::swap(a, b)
    }
}
struct Writer {
    opts: Settings,
    tx: WriteHalf<BoxStream>,
    state: State,
    salt: Option<[u8; 16]>,
}
impl Writer {
    fn append_salt(&mut self, wire: &mut Vec<u8>) {
        if let Some(salt) = self.salt.take() {
            if let Some(profile) = &self.opts.profile {
                wire.extend(profile.pack(salt))
            } else {
                wire.extend(salt)
            }
        }
    }
    async fn record(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() || data.len() > MAX {
            return Err(bad());
        }
        use rand::RngCore;
        let seq = (self.state.sequence / 2) as u32 as usize;
        let profile = self.opts.profile.as_deref();
        let mut prefix = vec![0; profile.map_or(0, |p| p.prefix_len(seq))];
        let padding = match self.opts.version {
            4 | 5 if self.state.sequence == 0 => rand::random_range(256..=511usize),
            6 if profile.is_some() && seq < 4 => rand::random_range(48..=224),
            _ => 0,
        };
        let mut pad = vec![0; padding];
        rand::rng().fill_bytes(&mut prefix);
        rand::rng().fill_bytes(&mut pad);
        let mut head = if self.state.v4 {
            let mut h = vec![4, 0, 0];
            h.extend((padding as u16).to_be_bytes());
            h
        } else {
            vec![]
        };
        head.extend((data.len() as u16).to_be_bytes());
        self.state.seal(&mut head, &prefix)?;
        let mut payload = data.to_vec();
        self.state
            .seal(&mut payload, if profile.is_some() { &pad } else { &[] })?;
        let mut wire = Vec::with_capacity(16 + head.len() + padding + payload.len());
        self.append_salt(&mut wire);
        wire.extend(prefix);
        wire.extend(head);
        let start = wire.len();
        wire.extend(pad);
        wire.extend(payload);
        if let Some(p) = self.opts.profile.as_deref() {
            let (pad, data) = wire[start..].split_at_mut(padding);
            p.interleave(seq, pad, data);
        } else {
            interleave(&mut wire[start..], padding)
        }
        self.tx.write_all(&wire).await?;
        self.tx.flush().await
    }
}
struct Reader {
    rx: ReadHalf<BoxStream>,
    opts: Settings,
    state: Option<State>,
    sent_salt: [u8; 16],
}
impl Reader {
    async fn record(&mut self) -> io::Result<Vec<u8>> {
        let profile = self.opts.profile.as_deref();
        if self.state.is_none() {
            let mut salt = [0; 16];
            if let Some(p) = profile {
                let mut block = vec![0; p.salt_len()];
                self.rx.read_exact(&mut block).await?;
                salt = p.unpack(&block);
            } else {
                self.rx.read_exact(&mut salt).await?;
            }
            if salt == self.sent_salt {
                return Err(bad());
            }
            self.state = Some(State::new(&self.opts, &salt)?);
        }
        let state = self.state.as_mut().unwrap();
        let seq = (state.sequence / 2) as u32 as usize;
        let mut prefix = vec![0; profile.map_or(0, |p| p.prefix_len(seq))];
        let mut head = [0; 23];
        let n = if state.v4 { 7 } else { 2 };
        if prefix.is_empty() {
            if self.rx.read(&mut head[..1]).await? == 0 {
                return Ok(Vec::new());
            }
            self.rx.read_exact(&mut head[1..n + 16]).await?;
        } else {
            if self.rx.read(&mut prefix[..1]).await? == 0 {
                return Ok(Vec::new());
            }
            self.rx.read_exact(&mut prefix[1..]).await?;
            self.rx.read_exact(&mut head[..n + 16]).await?;
        }
        state.open(&mut head[..n + 16], &prefix)?;
        let len = u16::from_be_bytes([head[n - 2], head[n - 1]]) as usize;
        let pad = if state.v4 {
            if head[0] != 4 {
                return Err(bad());
            }
            u16::from_be_bytes([head[3], head[4]]) as usize
        } else {
            0
        };
        if self.opts.version == 6 {
            if profile.is_none() && (pad != 0 || head[1..3] != [0, 0]) {
                return Err(bad());
            }
        } else if pad > MAX || len > MAX || (len == 0 && pad != 0) {
            return Err(bad());
        }
        if len == 0 {
            if pad > 0 {
                self.rx.read_exact(&mut vec![0; pad]).await?;
            }
            return Ok(Vec::new());
        }
        let mut body = vec![0; pad + len + 16];
        self.rx.read_exact(&mut body).await?;
        if let Some(p) = profile {
            let (padding, data) = body.split_at_mut(pad);
            p.interleave(seq, padding, data);
            state.open(data, padding)?;
        } else {
            interleave(&mut body, pad);
            state.open(&mut body[pad..], &[])?;
        }
        body.copy_within(pad..pad + len, 0);
        body.truncate(len);
        Ok(body)
    }
    async fn reply(&mut self) -> io::Result<Vec<u8>> {
        let frame = self.record().await?;
        if frame.first() != Some(&0) {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        Ok(frame[1..].to_vec())
    }
}
impl Front {
    async fn start(&self) -> io::Result<(Reader, Writer)> {
        // Finish the Snell KDF before the outer TLS handshake. Some relays
        // require the authenticated request immediately after that handshake.
        let salt = rand::random::<[u8; 16]>();
        let state = State::new(&self.opts, &salt)?;
        let peers = self.peer.resolve().await?;
        let socket = self.peer.stream(peers, None).await?;
        let wire: BoxStream = if let Some(tls) = &self.opts.outer {
            tls.open(socket).await?
        } else if let Some(obfs) = &self.opts.obfs {
            obfs.wrap(socket)
        } else {
            socket
        };
        let (rx, tx) = tokio::io::split(wire);
        let writer = Writer {
            opts: self.opts.clone(),
            tx,
            state,
            salt: Some(salt),
        };
        Ok((
            Reader {
                rx,
                opts: self.opts.clone(),
                state: None,
                sent_salt: salt,
            },
            writer,
        ))
    }
    pub async fn open(&self, target: &Target) -> io::Result<BoxStream> {
        let host = target
            .ip()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| target.domain().unwrap().to_owned());
        let mut cmd = vec![
            1,
            if self.opts.version == 2 { 5 } else { 1 },
            0,
            u8::try_from(host.len()).map_err(|_| bad())?,
        ];
        cmd.extend(host.as_bytes());
        cmd.extend(target.port().to_be_bytes());
        let (mut reader, mut writer) = self.start().await?;
        if matches!(
            self.opts.outer.as_deref(),
            Some(
                crate::outer::Outer::Shadow { .. }
                    | crate::outer::Outer::Verified(_)
                    | crate::outer::Outer::Restls(_)
            )
        ) {
            // Start ShadowTLS handoff or Restls responses with the salt.
            // The peer is still reading Snell and cannot start its timed
            // TCP peek yet. Keep the destination and early data together.
            let mut prelude = Vec::new();
            writer.append_salt(&mut prelude);
            writer.tx.write_all(&prelude).await?;
            writer.tx.flush().await?;
        }
        Ok(bridge(move |local| async move {
            let (mut from, mut to) = tokio::io::split(local);
            let send = async {
                let mut buf = vec![0; MAX];
                // Coalesce early application data without stalling a server-first protocol.
                if let Ok(n) = tokio::time::timeout(
                    std::time::Duration::from_millis(10),
                    from.read(&mut buf[..MAX - cmd.len()]),
                )
                .await
                {
                    cmd.extend(&buf[..n?]);
                }
                writer.record(&cmd).await?;
                loop {
                    let n = from.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    writer.record(&buf[..n]).await?;
                }
                writer.tx.shutdown().await
            };
            let receive = async {
                // The first reply may include application data.
                to.write_all(&reader.reply().await?).await?;
                loop {
                    let packet = reader.record().await?;
                    if packet.is_empty() {
                        break;
                    }
                    to.write_all(&packet).await?;
                }
                to.shutdown().await
            };
            tokio::try_join!(send, receive)?;
            Ok(())
        }))
    }
    pub async fn datagrams(&self, target: &Target) -> io::Result<Datagrams> {
        if !self.opts.udp {
            return Err(bad());
        }
        let (mut reader, mut writer) = self.start().await?;
        writer.record(&[1, 6, 0]).await?;
        if !reader.reply().await?.is_empty() {
            return Err(bad());
        }
        let mut addr = vec![1];
        match target.ip() {
            Some(IpAddr::V4(ip)) => {
                addr.extend([0, 4]);
                addr.extend(ip.octets())
            }
            Some(IpAddr::V6(ip)) => {
                addr.extend([0, 6]);
                addr.extend(ip.octets())
            }
            None => {
                let name = target.domain().unwrap();
                addr.push(name.len() as u8);
                addr.extend(name.as_bytes())
            }
        }
        addr.extend(target.port().to_be_bytes());
        let (tx, rx) = mpsc::channel(8);
        let expected = target.clone();
        let task = tokio::spawn(async move {
            while let Ok(mut packet) = reader.record().await {
                if packet.is_empty() {
                    break;
                }
                packet[0] = match packet[0] {
                    4 => 1,
                    6 => 4,
                    _ => continue,
                };
                let mut data = &packet[..];
                if let Ok(src) = crate::socks::read_target(&mut data).await
                    && expected.matches_reply(&src)
                    && tx.send(data.to_vec()).await.is_err()
                {
                    break;
                }
            }
        });
        Ok(Datagrams {
            writer: Mutex::new(writer),
            addr,
            rx: Mutex::new(rx),
            task,
        })
    }
}
pub struct Datagrams {
    writer: Mutex<Writer>,
    addr: Vec<u8>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    task: JoinHandle<()>,
}
impl Drop for Datagrams {
    fn drop(&mut self) {
        self.task.abort()
    }
}
impl Datagrams {
    pub async fn send(&self, body: &[u8]) -> io::Result<()> {
        let mut packet = self.addr.clone();
        packet.extend(body);
        self.writer.lock().await.record(&packet).await
    }
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}
