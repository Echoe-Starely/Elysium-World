use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};

pub(super) async fn dispatch(
    conn: Connection,
    channels: Channels,
    interval: Duration,
    version: u8,
) {
    let mut timer = tokio::time::interval_at(Instant::now() + interval, interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut streams = FuturesUnordered::new();
    loop {
        let frame = tokio::select! {
            _=timer.tick()=>{let _=conn.send_datagram(Bytes::copy_from_slice(&[version,4]));continue}
            result=conn.read_datagram()=>match result{Ok(b)=>b,Err(_)=>break},
            result=conn.accept_uni(),if streams.len()<16=>{
                let Ok(mut rx)=result else {break};
                streams.push(async move{tokio::time::timeout(Duration::from_secs(4),rx.read_to_end(65800)).await});
                continue
            },
            result=streams.next(),if !streams.is_empty()=>match result{
                Some(Ok(Ok(bytes)))=>Bytes::from(bytes),_=>continue
            }
        };
        if frame.len() < 11 || frame[..2] != [version, 2] {
            continue;
        }
        let id = if version == 4 {
            if frame[2..4] != [0, 0] {
                continue;
            }
            u16::from_be_bytes([frame[4], frame[5]])
        } else {
            u16::from_be_bytes([frame[2], frame[3]])
        };
        if let Some(tx) = channels.lock().unwrap().get(&id) {
            let _ = tx.try_send(frame);
        }
    }
    channels.lock().unwrap().clear();
}

fn source(data: &[u8]) -> Option<Target> {
    let (kind, rest) = data.split_first()?;
    let (host, port) = match kind {
        0 => {
            let (&n, h) = rest.split_first()?;
            (
                std::str::from_utf8(h.get(..n as usize)?).ok()?.to_owned(),
                h.get(n as usize..)?,
            )
        }
        1 => (
            std::net::Ipv4Addr::from(<[u8; 4]>::try_from(rest.get(..4)?).ok()?).to_string(),
            rest.get(4..)?,
        ),
        2 => (
            std::net::Ipv6Addr::from(<[u8; 16]>::try_from(rest.get(..16)?).ok()?).to_string(),
            rest.get(16..)?,
        ),
        _ => return None,
    };
    Target::new(&host, u16::from_be_bytes(port.try_into().ok()?)).ok()
}

struct Parts {
    time: Instant,
    parts: Vec<Option<Bytes>>,
    len: usize,
}
#[derive(Default)]
pub(super) struct Fragments(HashMap<u16, Parts>);
impl Fragments {
    fn add(&mut self, b: Bytes, target: &Target) -> Option<Vec<u8>> {
        if b.len() < 11 {
            return None;
        }
        let id = u16::from_be_bytes([b[4], b[5]]);
        let (count, idx) = (b[6] as usize, b[7] as usize);
        let n = u16::from_be_bytes([b[8], b[9]]) as usize;
        let start = b.len().checked_sub(n)?;
        if count == 0 || idx >= count || start < 11 || n > 65507 {
            return None;
        }
        let addr = &b[10..start];
        if !(idx != 0 && addr == [255]) && !target.matches_reply(&source(addr)?) {
            return None;
        }
        if count == 1 {
            return Some(b[start..].to_vec());
        }
        self.0
            .retain(|_, v| v.time.elapsed() < Duration::from_secs(3));
        if self.0.len() >= 8 && !self.0.contains_key(&id) {
            return None;
        }
        let state = self.0.entry(id).or_insert_with(|| Parts {
            time: Instant::now(),
            parts: vec![None; count],
            len: 0,
        });
        if state.parts.len() != count || state.parts[idx].is_some() || state.len + n > 65507 {
            return None;
        }
        state.parts[idx] = Some(b.slice(start..));
        state.len += n;
        if state.parts.iter().any(Option::is_none) {
            return None;
        }
        let mut out = Vec::with_capacity(state.len);
        for piece in self.0.remove(&id)?.parts.into_iter().flatten() {
            out.extend(piece)
        }
        Some(out)
    }
}
impl Datagrams {
    pub async fn send(&self, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() || payload.len() > 65507 {
            return Err(bad());
        }
        let conn = &self.session.connection;
        let limit = if self.reliable {
            self.limit
        } else {
            self.limit.min(conn.max_datagram_size().ok_or_else(bad)?)
        };
        let mut addr = Vec::new();
        address(&self.target, &mut addr);
        if self.session.version == 4 {
            // v4 has a 32-bit association ID and no fragmentation fields.
            if 8 + addr.len() + payload.len() > limit {
                return Err(bad());
            }
            let mut frame = vec![4, 2];
            frame.extend(u32::from(self.id).to_be_bytes());
            frame.extend((payload.len() as u16).to_be_bytes());
            frame.extend(addr);
            frame.extend(payload);
            return self.submit(frame).await;
        }
        let size = limit
            .checked_sub(10 + addr.len())
            .filter(|v| *v > 0)
            .ok_or_else(bad)?;
        let count = u8::try_from(payload.len().div_ceil(size)).map_err(|_| bad())?;
        let number = self.number.fetch_add(1, Ordering::Relaxed);
        for (idx, part) in payload.chunks(size).enumerate() {
            let mut frame = Vec::with_capacity(10 + addr.len() + part.len());
            frame.extend([5, 2]);
            frame.extend(self.id.to_be_bytes());
            frame.extend(number.to_be_bytes());
            frame.extend([count, idx as u8]);
            frame.extend((part.len() as u16).to_be_bytes());
            if idx == 0 {
                frame.extend(&addr)
            } else {
                frame.push(255)
            }
            frame.extend(part);
            self.submit(frame).await?;
        }
        Ok(())
    }
    async fn submit(&self, frame: Vec<u8>) -> io::Result<()> {
        let conn = &self.session.connection;
        if self.reliable {
            let mut tx = conn.open_uni().await.map_err(io::Error::other)?;
            tx.write_all(&frame).await.map_err(io::Error::other)?;
            tx.finish().map_err(io::Error::other)?;
        } else {
            conn.send_datagram_wait(frame.into())
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        let mut q = self.queue.lock().await;
        loop {
            let b =
                q.0.recv()
                    .await
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
            if self.session.version == 4 {
                let size = u16::from_be_bytes([b[6], b[7]]) as usize;
                if let Some(start) = b.len().checked_sub(size)
                    && start > 8
                    && source(&b[8..start]).is_some_and(|s| self.target.matches_reply(&s))
                {
                    return Ok(b[start..].to_vec());
                }
                continue;
            }
            if let Some(msg) = q.1.add(b, &self.target) {
                return Ok(msg);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(id: u16, idx: u8, host: &[u8], data: &[u8]) -> Bytes {
        let mut out = vec![5, 2, 0, 1];
        out.extend(id.to_be_bytes());
        out.extend([2, idx]);
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(host);
        out.extend(data);
        out.into()
    }

    #[test]
    fn reassembly_checks_source_and_rejects_duplicate_or_malformed_parts() {
        let expected = Target::new("192.0.2.1", 53).unwrap();
        let mut addr = vec![];
        address(&expected, &mut addr);
        let mut q = Fragments::default();
        assert!(q.add(frame(1, 1, &[255], b"second"), &expected).is_none());
        assert!(
            q.add(frame(1, 1, &[255], b"duplicate"), &expected)
                .is_none()
        );
        assert!(
            q.add(frame(1, 0, &[1, 192, 0, 2, 2, 0, 53], b"other"), &expected)
                .is_none()
        );
        assert!(q.add(frame(1, 0, &[255], b"bad"), &expected).is_none());
        assert!(q.add(frame(1, 2, &[255], b"bad"), &expected).is_none());
        assert_eq!(
            q.add(frame(1, 0, &addr, b"first"), &expected).unwrap(),
            b"firstsecond"
        );
        assert!(q.0.is_empty());
        for i in 0..16 {
            assert!(q.add(frame(i, 0, &addr, b"missing"), &expected).is_none());
        }
        assert_eq!(q.0.len(), 8);
    }
}
