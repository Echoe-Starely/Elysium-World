//! Native userspace extension codec. World still owns endpoint selection,
//! DNS policy and the same bounded TCP/IP stack as plain WireGuard.
use super::{Config, bad, legacy};
use awgtun::{
    amnezia::Amnezia3Config,
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use serde_json::Value;
use std::{
    fmt::Write as _,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{self, MissedTickBehavior},
};
use xray_wireguard::{Client, Error, Netstack, TcpStream, UdpSession};

pub(super) struct Options {
    codec: Amnezia3Config,
    legacy: Option<Arc<legacy::Plan>>,
    reserved: Vec<[u8; 3]>,
}

pub(super) fn parse(
    value: Option<Value>,
    reserved: Vec<[u8; 3]>,
    mtu: u16,
) -> io::Result<Option<Arc<Options>>> {
    let has_reserved = reserved.iter().any(|r| *r != [0; 3]);
    let Some(value) = value else {
        return Ok(has_reserved.then(|| {
            Arc::new(Options {
                codec: Amnezia3Config::wireguard_compatible(),
                legacy: None,
                reserved,
            })
        }));
    };
    // Amnezia owns all four header bytes. Reject conflicting reserved bytes.
    if has_reserved {
        return Err(bad());
    }
    let fields = value.as_object().ok_or_else(bad)?;
    let version = match fields.get("version") {
        None => 0,
        Some(Value::String(v)) if v == "1.5" => 1,
        Some(v) if v.as_f64() == Some(1.5) => 1,
        Some(Value::String(v)) => v.parse::<u8>().map_err(|_| bad())?,
        Some(v) => v.as_u64().and_then(|n| n.try_into().ok()).ok_or_else(bad)?,
    };
    if version > 3 {
        return Err(bad());
    }
    let old = version == 1
        || fields.iter().any(|(k, v)| {
            matches!(k.as_str(), "j1" | "j2" | "j3" | "itime")
                || (matches!(k.as_str(), "i1" | "i2" | "i3" | "i4" | "i5")
                    && v.as_str()
                        .is_some_and(|s| s.contains("<c>") || s.contains("<wt ")))
        });
    if old && version >= 2 {
        return Err(bad());
    }
    let mut options = zeroize::Zeroizing::new(String::new());
    for (key, raw) in fields {
        let field = key.as_str();
        match field {
            "version" => continue,
            "j1" | "j2" | "j3" | "itime" | "i1" | "i2" | "i3" | "i4" | "i5" if old => continue,
            "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" | "h1" | "h2" | "h3" | "h4"
            | "i1" | "i2" | "i3" | "i4" | "i5" => (),
            "header-protection-key"
            | "content-padding-addition"
            | "rekey-after-time"
            | "rekey-timeout"
            | "reject-after-time"
            | "keepalive-timeout"
            | "max-handshake-attempts"
            | "random-trailers"
            | "disable-cookies"
                if version == 3 =>
            {
                ()
            }
            _ => return Err(bad()),
        }
        let text = match raw {
            Value::String(s)
                if s.len() <= 4096 && !s.chars().any(char::is_control) && !s.is_empty() =>
            {
                s.clone()
            }
            Value::Number(n) if n.is_u64() => n.to_string(),
            Value::Bool(b) if matches!(field, "random-trailers" | "disable-cookies") => {
                b.to_string()
            }
            _ => return Err(bad()),
        };
        if field == "header-protection-key" {
            let key = zeroize::Zeroizing::new(STANDARD.decode(text).map_err(|_| bad())?);
            if key.len() != 32 || key.iter().all(|b| *b == 0) {
                return Err(bad());
            }
            options.push_str("header_protection_key=");
            for b in key.iter() {
                write!(options, "{b:02x}").unwrap();
            }
            options.push('\n');
        } else {
            writeln!(options, "{}={text}", field.replace('-', "_")).unwrap();
        }
    }
    let mut codec = Amnezia3Config::parse(&options).map_err(|_| bad())?;
    codec.mtu = u32::from(mtu);
    codec.junk.validate_for_mtu(mtu.into()).map_err(|_| bad())?;
    let pads = &codec.paddings;
    if codec.junk.count > 128
        || [pads.s1, pads.s2, pads.s3, pads.s4]
            .into_iter()
            .any(|v| v > mtu)
        || codec
            .init_packets
            .active_chains()
            .any(|chain| chain.encoded_len_for_init() > usize::from(mtu))
    {
        return Err(bad());
    }
    let legacy = old
        .then(|| legacy::Plan::parse(fields, &codec, mtu).map(Arc::new))
        .transpose()?;
    Ok(Some(Arc::new(Options {
        codec,
        reserved,
        legacy,
    })))
}

#[derive(Clone)]
pub(super) enum Engine {
    Standard(Client),
    Extended(Arc<Device>),
}

pub(super) struct Device {
    stack: Netstack,
    tasks: Vec<JoinHandle<()>>,
}
impl Drop for Device {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Engine {
    pub async fn start(
        config: Config,
        extension: Option<&Options>,
        endpoint: &crate::dns::provider_hosts::Endpoint,
    ) -> io::Result<Self> {
        // Use the userspace packet path for chained standard peers too.
        // Each peer keeps its own addresses, allowed IPs and association.
        #[cfg(world_clients)]
        let standard = (endpoint.via.is_some() && extension.is_none()).then(|| Options {
            codec: Amnezia3Config::wireguard_compatible(),
            legacy: None,
            reserved: vec![[0; 3]; config.peers.len()],
        });
        #[cfg(world_clients)]
        let extension = extension.or(standard.as_ref());
        let Some(ext) = extension else {
            return Client::start(config, None)
                .await
                .map(Self::Standard)
                .map_err(io::Error::other);
        };
        let (stack, mut packets) =
            Netstack::start(config.addresses.clone(), config.mtu).map_err(io::Error::other)?;
        let mut device = Device {
            stack,
            tasks: vec![],
        };
        let config = Arc::new(config);
        let mut senders = Vec::new();
        for (index, peer) in config.peers.iter().enumerate() {
            let socket = endpoint.datagrams(peer.endpoint).await?;
            let tunnel = Tunn::new_with_amnezia3(
                StaticSecret::from(*config.secret_key.expose_bytes()),
                PublicKey::from(*peer.public_key.expose_bytes()),
                peer.preshared_key.as_ref().map(|k| *k.expose_bytes()),
                (peer.keepalive != 0).then_some(peer.keepalive),
                rand::random::<u32>() >> 8,
                None,
                ext.codec.clone(),
            )
            .map_err(|_| bad())?;
            let (tx, rx) = mpsc::channel(128);
            senders.push(tx);
            let worker = Worker {
                socket,
                tunnel,
                config: config.clone(),
                index,
                reserved: ext.reserved[index],
                legacy: ext.legacy.clone(),
                incoming: packets.incoming.clone(),
            };
            device.tasks.push(tokio::spawn(worker.run(rx)));
        }
        device.tasks.push(tokio::spawn(async move {
            while let Some(packet) = packets.outgoing.recv().await {
                if let Some(index) = Tunn::dst_address(&packet).and_then(|ip| route(&config, ip)) {
                    // Backpressure on one peer must not stall DNS or other peers.
                    let _ = senders[index].try_send(packet);
                }
            }
        }));
        Ok(Self::Extended(Arc::new(device)))
    }
    pub fn is_live(&self) -> bool {
        match self {
            Self::Standard(c) => c.is_live(),
            Self::Extended(d) => d.stack.is_live() && d.tasks.iter().all(|t| !t.is_finished()),
        }
    }
    pub async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, Error> {
        match self {
            Self::Standard(c) => c.connect(addr).await,
            Self::Extended(d) => d.stack.connect(addr).await,
        }
    }
    pub async fn open_udp(&self, addr: SocketAddr) -> Result<UdpSession, Error> {
        match self {
            Self::Standard(c) => c.open_udp(addr).await,
            Self::Extended(d) => d.stack.open_udp(addr).await,
        }
    }
}

// Use the same longest-prefix match in both directions. An authenticated
// packet from a broader peer cannot claim an address owned by a narrower one.
fn route(config: &Config, ip: IpAddr) -> Option<usize> {
    config
        .peers
        .iter()
        .enumerate()
        .flat_map(|(index, p)| p.allowed_ips.iter().map(move |net| (index, net)))
        .filter(|(_, net)| net.contains(ip))
        .max_by_key(|(_, net)| net.prefix_length())
        .map(|(i, _)| i)
}

struct Worker {
    socket: crate::front_dial::DatagramSocket,
    tunnel: Tunn,
    config: Arc<Config>,
    index: usize,
    reserved: [u8; 3],
    legacy: Option<Arc<legacy::Plan>>,
    incoming: mpsc::Sender<Bytes>,
}
impl Worker {
    async fn run(mut self, mut outgoing: mpsc::Receiver<Bytes>) {
        let peer = self.config.peers[self.index].endpoint.ip();
        let mut legacy = legacy::State::default();
        let mut clock = time::interval(Duration::from_millis(250));
        clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut input = vec![0; 65536];
        let mut output = vec![0; 65536];
        loop {
            let mut result = tokio::select! {
                _=clock.tick()=>self.tunnel.update_timers(&mut output),
                item=outgoing.recv()=>{
                    let Some(packet)=item else {return;};
                    self.tunnel.encapsulate(&packet,&mut output)
                }
                received=self.socket.recv(&mut input)=>{
                    let Ok(n)=received else{return;};
                    if n<4 {continue}
                    if self.reserved!=[0;3]{input[1..4].fill(0);}
                    self.tunnel.decapsulate(Some(peer),&input[..n],&mut output)
                }
            };
            loop {
                match result {
                    TunnResult::Done | TunnResult::Err(_) => break,
                    TunnResult::WriteToNetwork(packet) => {
                        if let Some(plan) = &self.legacy {
                            for extra in legacy.before(plan, packet).await {
                                if self.socket.send(&extra).await.is_err() {
                                    return;
                                }
                                legacy.sent();
                            }
                        }
                        // I-packets and junk precede the handshake datagram.
                        while let Some(extra) = self.tunnel.poll_outgoing_packet() {
                            legacy.sent();
                            if self.socket.send(&extra).await.is_err() {
                                return;
                            }
                        }
                        if self.reserved != [0; 3] {
                            packet[1..4].copy_from_slice(&self.reserved);
                        }
                        legacy.sent();
                        if self.socket.send(packet).await.is_err() {
                            return;
                        }
                    }
                    TunnResult::WriteToTunnelV4(data, ip) => {
                        self.receive(data, ip.into());
                        break;
                    }
                    TunnResult::WriteToTunnelV6(data, ip) => {
                        self.receive(data, ip.into());
                        break;
                    }
                }
                result = self.tunnel.decapsulate(None, &[], &mut output);
            }
        }
    }
    fn receive(&self, data: &[u8], source: IpAddr) {
        if route(&self.config, source) == Some(self.index)
            && Tunn::dst_address(data).is_some_and(|ip| self.config.addresses.contains(&ip))
        {
            let _ = self.incoming.try_send(Bytes::copy_from_slice(data));
        }
    }
}

#[test]
fn validates_wireguard_extensions() {
    use serde_json::json;
    for doc in [
        json!({"j1":"<rd 16>", "itime":"120","i1":"<c><wt 10><r 8>"}),
        json!({"version":"1.5","i1":"<b 0x1><t>","j1":"<rc 8>"}),
        json!({"version":2,"h1":"10-15","h2":98,"i1":"<r 12>","jc":2,"jmin":32,"jmax":100}),
        json!({"version":3,"content-padding-addition":"8-16","random-trailers":true}),
    ] {
        assert!(parse(Some(doc), vec![[0; 3]], 1408).is_ok());
    }
    for doc in [
        json!({"version":2,"disable-cookies":true}),
        json!({"version":4}),
        json!({"h1":"100\njc=2"}),
        json!({"h1":"101-106","h2":"102-104"}),
        json!({"jc":65535}),
        json!({"i1":"<r 15000>"}),
        json!({"version":3,"header-protection-key":"bad"}),
        json!({"j1":"legacy"}),
        json!({"itime":-1}),
        json!({"j2":"<r 2>"}),
        json!({"j1":"<wt 5001><c>"}),
        json!({"j1":"<c><c>"}),
        json!({"j1":"<r 900><r 900>"}),
        json!({"version":3,"j1":"<r 100>"}),
    ] {
        assert!(parse(Some(doc), vec![[0; 3]], 1408).is_err());
    }
    assert!(parse(Some(json!({"jc":3})), vec![[1; 3]], 1408).is_err());
}
