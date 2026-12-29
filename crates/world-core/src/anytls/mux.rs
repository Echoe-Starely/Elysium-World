//! Share additional TCP sessions only once the dedicated slots are in use.
//! A client write-half close retains its own stream ID and receive queue.
use super::{AnyTlsFront, Frame, Reader, Session, Stream, delivery::Sink, wire};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::Instant;

const DEDICATED: usize = 16;
const STREAMS: usize = 16;
const LANES: usize = 16;
type Sender = mpsc::Sender<io::Result<Frame>>;

// A single slow target is not evidence of a path change. Require a
// transport-level signal from two different established TLS sockets.
#[cfg(target_os = "linux")]
#[derive(Default)]
enum PathState {
    #[default]
    Stable,
    Seen {
        seq: u64,
        at: Instant,
    },
    Cooling(Instant),
}

pub(super) struct Pool {
    #[cfg(target_os = "linux")]
    path: Mutex<PathState>,
    dedicated: Arc<Semaphore>,
    next: AtomicUsize,
    groups: [Mutex<Vec<Weak<Group>>>; LANES],
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            path: Mutex::default(),
            dedicated: Arc::new(Semaphore::new(DEDICATED)),
            next: AtomicUsize::new(0),
            groups: Default::default(),
        }
    }
}

impl Pool {
    pub fn dedicated(&self) -> Option<OwnedSemaphorePermit> {
        self.dedicated.clone().try_acquire_owned().ok()
    }

    fn group(&self) -> Arc<Group> {
        // Many half-closed streams can still occupy all dedicated slots.
        // Spread later uploads over independent TLS writers, even in a
        // short burst that would fit in a single group.
        let lane = self.next.fetch_add(1, Ordering::Relaxed) % LANES;
        self.group_in_lane(lane)
    }

    fn group_in_lane(&self, lane: usize) -> Arc<Group> {
        // Only a pending open or a live stream retains a strong reference.
        // A group's final lease releases its TLS socket and reader immediately.
        let mut groups = self.groups[lane].lock().expect("AnyTLS group lock");
        groups.retain(|g| g.strong_count() != 0);
        for weak in groups.iter().rev() {
            if weak.strong_count() < STREAMS
                && let Some(group) = weak.upgrade()
                && group.routes.available()
            {
                return group;
            }
        }
        let group = Arc::new(Group::default());
        groups.push(Arc::downgrade(&group));
        group
    }

    #[cfg(target_os = "linux")]
    fn note_slow_session(&self, seq: u64) {
        let mut path = self.path.lock().expect("AnyTLS path lock");
        let now = Instant::now();
        match *path {
            PathState::Cooling(at) if now.duration_since(at) < Duration::from_secs(30) => return,
            PathState::Seen { seq: other, at }
                if seq != other && now.duration_since(at) <= Duration::from_millis(300) =>
            {
                *path = PathState::Cooling(now);
            }
            _ => {
                *path = PathState::Seen { seq, at: now };
                return;
            }
        }
        drop(path);
        // Existing leases, including pending opens and half-closed streams,
        // own their groups. Only forget weak candidates for *future* opens.
        // New TLS connections are created lazily, never by a background probe.
        for lane in &self.groups {
            lane.lock().expect("AnyTLS group lock").clear();
        }
    }

    pub async fn open(&self, front: &AnyTlsFront, request: &[u8]) -> io::Result<Stream> {
        let group = self.group();
        let mut gate = group.gate.clone().lock_owned().await;
        if group
            .routes
            .table
            .lock()
            .expect("AnyTLS routes lock")
            .closed
        {
            return Err(wire::closed());
        }
        if gate.is_none() {
            let session = front.new_session(Some(group.routes.clone())).await?;
            *gate = Some(session);
        } else {
            crate::timing::front_reuse(true);
        }
        crate::timing::stage("anytls-stream");
        let base = gate.as_mut().unwrap();
        // A timeout waiting behind a busy writer must not cause a late dial.
        // Reserve the output before consuming an ID or the initial SETTINGS.
        let mut output = base.writer.reserve().await;
        let (id, bytes) = base.begin(request);
        #[cfg(target_os = "linux")]
        let probe = if id > 1 {
            base.writer
                .sample()
                .filter(wire::TcpSample::quiet)
                .map(|sample| (Instant::now(), sample))
        } else {
            None
        };
        let events = group.routes.register(id)?;
        let session = Session {
            inbound: base.inbound.clone(),
            seq: base.seq,
            next_stream: 0,
            initial_settings: None,
            writer: base.writer.clone(),
            events,
            reader: Reader::Shared(Lease { group, id }),
        };
        let stream = Stream::new(session, id, Weak::new(), front.options.half_close_timeout);
        // Only submission is serialized, never the target's ACK. Cancellation
        // after submission must not put a partial SYN in front of other streams.
        // The detached task owns the stream, so cancellation also queues FIN.
        let mut stream = tokio::spawn(async move {
            let sent = output.send(&bytes).await;
            drop(output);
            if sent.is_err() {
                stream.session.as_ref().unwrap().break_group();
                gate.take();
            }
            drop(gate);
            sent?;
            Ok::<_, io::Error>(stream)
        })
        .await
        .map_err(|_| wire::closed())??;
        let session = stream.session.as_mut().unwrap();
        session.ack(id).await?;
        #[cfg(target_os = "linux")]
        if let Some((started, before)) = probe
            && started.elapsed() >= Duration::from_millis(4)
            && session
                .writer
                .sample()
                .is_some_and(|after| after.slower_than(before))
        {
            self.note_slow_session(session.seq);
        }
        Ok(stream)
    }
}

#[derive(Default)]
struct Group {
    gate: Arc<AsyncMutex<Option<Session>>>,
    routes: Arc<Routes>,
}

pub(super) struct Lease {
    group: Arc<Group>,
    id: u32,
}

impl Lease {
    // Called once, after ACK and the local success reply. The server might
    // already have sent data. A queued or in-flight frame always goes first.
    pub fn attach(&self, sink: Sink) {
        let mut table = self.group.routes.table.lock().expect("AnyTLS routes lock");
        if !table.stalled
            && let Some(slot) = table.streams.get_mut(&self.id)
            && slot.events.capacity() == slot.events.max_capacity()
            && !slot.events.is_closed()
        {
            slot.sink = Some(sink);
        }
    }

    pub fn detach(&self) {
        let mut table = self.group.routes.table.lock().expect("AnyTLS routes lock");
        if let Some(slot) = table.streams.get_mut(&self.id) {
            slot.sink = None;
        }
    }

    pub fn close(&self) {
        self.group.routes.close();
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.group
            .routes
            .table
            .lock()
            .expect("AnyTLS routes lock")
            .streams
            .remove(&self.id);
    }
}

#[derive(Default)]
pub(super) struct Routes {
    table: Mutex<Table>,
    pub(super) inbound: Arc<wire::ReadState>,
}

struct Slot {
    events: Sender,
    sink: Option<Sink>,
}

#[derive(Default)]
struct Table {
    streams: BTreeMap<u32, Slot>,
    last: u32,
    closed: bool,
    stalled: bool,
}

impl Routes {
    fn available(&self) -> bool {
        let table = self.table.lock().expect("AnyTLS routes lock");
        !table.closed && !table.stalled && table.last != u32::MAX
    }

    fn register(&self, id: u32) -> io::Result<mpsc::Receiver<io::Result<Frame>>> {
        let mut table = self.table.lock().expect("AnyTLS routes lock");
        if table.closed || id <= table.last {
            return Err(wire::closed());
        }
        let (tx, rx) = mpsc::channel(2);
        table.last = id;
        table.streams.insert(
            id,
            Slot {
                events: tx,
                sink: None,
            },
        );
        Ok(rx)
    }

    pub fn close(&self) {
        let streams = {
            let mut table = self.table.lock().expect("AnyTLS routes lock");
            table.closed = true;
            std::mem::take(&mut table.streams)
        };
        drop(streams);
    }

    pub async fn dispatch(&self, frame: Frame) -> io::Result<()> {
        let (tx, event, _waiting) = {
            let mut table = self.table.lock().expect("AnyTLS routes lock");
            let Some(slot) = table.streams.get_mut(&frame.id) else {
                // A late frame for a retired ID must not reach a new stream.
                return if frame.id <= table.last {
                    Ok(())
                } else {
                    Err(wire::invalid())
                };
            };
            let sender = &slot.events;
            match super::delivery::offer(&mut slot.sink, sender, frame) {
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(event)) => {
                    let tx = sender.clone();
                    table.stalled = true;
                    (tx, event, self.inbound.waiting())
                }
            }
        };
        // Apply backpressure to this group instead of dropping a reply.
        // Other groups and the dedicated streams continue independently.
        let _ = tx.send(event).await;
        self.table.lock().expect("AnyTLS routes lock").stalled = false;
        Ok(())
    }
}

pub(super) struct Guard(pub Arc<Routes>);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[cfg(test)]
mod tests {
    use super::super::delivery::sockets;
    use super::*;

    fn bytes(id: u32, byte: u8) -> Frame {
        Frame {
            kind: wire::DATA,
            id,
            data: vec![byte],
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn path_change_renews_only_future_opens_once_per_cooldown() {
        let pool = Pool::default();
        let old = pool.group_in_lane(0);
        let neighbor = pool.group_in_lane(1);
        let mut rx = old.routes.register(1).unwrap();
        pool.note_slow_session(4);
        pool.note_slow_session(4);
        assert!(Arc::ptr_eq(&old, &pool.group_in_lane(0)));
        tokio::time::advance(Duration::from_millis(301)).await;
        pool.note_slow_session(5);
        assert!(Arc::ptr_eq(&old, &pool.group_in_lane(0)));
        pool.note_slow_session(6);
        let new = pool.group_in_lane(0);
        assert!(!Arc::ptr_eq(&old, &new));
        assert!(!Arc::ptr_eq(&neighbor, &pool.group_in_lane(1)));
        old.routes.dispatch(bytes(1, 42)).await.unwrap();
        assert_eq!(rx.recv().await.unwrap().unwrap().data, [42]);
        pool.note_slow_session(7);
        pool.note_slow_session(8);
        assert!(Arc::ptr_eq(&new, &pool.group_in_lane(0)));
        tokio::time::advance(Duration::from_secs(30)).await;
        pool.note_slow_session(9);
        pool.note_slow_session(10);
        assert!(!Arc::ptr_eq(&new, &pool.group_in_lane(0)));
    }

    #[tokio::test]
    async fn queued_server_greeting_cannot_be_overtaken_by_a_later_frame() {
        let group = Pool::default().group();
        let mut rx = group.routes.register(1).unwrap();
        let lease = Lease { group, id: 1 };
        lease.group.routes.dispatch(bytes(1, 1)).await.unwrap();
        let (socket, _peer) = sockets().await;
        let (sink, _writer, last) = super::super::delivery::output(1, socket);
        lease.attach(sink);
        lease.group.routes.dispatch(bytes(1, 2)).await.unwrap();
        assert_eq!(rx.try_recv().unwrap().unwrap().data, [1]);
        assert_eq!(rx.try_recv().unwrap().unwrap().data, [2]);
        assert_eq!(last(), None);
    }

    #[tokio::test]
    async fn direct_delivery_is_scoped_to_one_stream_and_stops_at_half_close() {
        use tokio::io::AsyncReadExt;
        let group = Pool::default().group();
        let mut rx = group.routes.register(1).unwrap();
        let mut other = group.routes.register(2).unwrap();
        let lease = Lease { group, id: 1 };
        let (socket, mut peer) = sockets().await;
        let (sink, _writer, last) = super::super::delivery::output(1, socket);
        lease.attach(sink);
        lease.group.routes.dispatch(bytes(2, 2)).await.unwrap();
        assert_eq!(other.try_recv().unwrap().unwrap().data, [2]);
        assert_eq!(last(), None);
        lease.group.routes.dispatch(bytes(1, 3)).await.unwrap();
        assert!(last().is_some());
        assert!(rx.is_empty());
        assert_eq!(peer.read_u8().await.unwrap(), 3);
        lease.detach();
        lease.group.routes.dispatch(bytes(1, 4)).await.unwrap();
        assert_eq!(rx.try_recv().unwrap().unwrap().data, [4]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_short_socket_write_queues_exactly_the_tail_before_later_data() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let group = Pool::default().group();
        let mut rx = group.routes.register(1).unwrap();
        let lease = Lease { group, id: 1 };
        let (socket, mut peer) = sockets().await;
        let (sink, mut writer, last) = super::super::delivery::output(1, socket);
        lease.attach(sink);
        let mut data = bytes(1, 0);
        data.data = (0..65535).map(|n| (n % 251) as u8).collect();
        let expected = data.data.clone();
        lease.group.routes.dispatch(data).await.unwrap();
        let tail = rx.try_recv().unwrap().unwrap().data;
        assert!(last().is_some() && !tail.is_empty() && tail.len() < expected.len());
        assert!(expected.ends_with(&tail));
        lease.group.routes.dispatch(bytes(1, 5)).await.unwrap();
        let next = rx.try_recv().unwrap().unwrap().data;
        assert_eq!(next, [5]);
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                async {
                    writer.write_all(&tail).await.unwrap();
                    writer.write_all(&next).await.unwrap();
                    writer.shutdown().await.unwrap();
                },
                async { peer.read_to_end(&mut received).await.unwrap() }
            );
        })
        .await
        .unwrap();
        assert_eq!(received.len(), expected.len() + 1);
        assert!(received.starts_with(&expected));
        assert_eq!(received.last(), Some(&5));
    }

    #[tokio::test]
    async fn saturated_receiver_preserves_order_and_stops_new_admissions() {
        let pool = Pool::default();
        let group = pool.group();
        let mut first = group.routes.register(1).unwrap();
        let mut second = group.routes.register(2).unwrap();
        group.routes.dispatch(bytes(1, 1)).await.unwrap();
        group.routes.dispatch(bytes(1, 2)).await.unwrap();
        let mut third = Box::pin(group.routes.dispatch(bytes(1, 3)));
        assert!(futures_util::poll!(&mut third).is_pending());
        assert!(!Arc::ptr_eq(&group, &pool.group_in_lane(0)));
        assert_eq!(first.recv().await.unwrap().unwrap().data, [1]);
        third.await.unwrap();
        group.routes.dispatch(bytes(2, 4)).await.unwrap();
        assert_eq!(first.recv().await.unwrap().unwrap().data, [2]);
        assert_eq!(first.recv().await.unwrap().unwrap().data, [3]);
        assert_eq!(second.recv().await.unwrap().unwrap().data, [4]);
    }

    #[tokio::test]
    async fn retired_ids_never_reach_replacements_and_peer_failure_drains_queued_bytes() {
        let group = Pool::default().group();
        let old = group.routes.register(1).unwrap();
        drop(Lease {
            group: group.clone(),
            id: 1,
        });
        let mut rx = group.routes.register(2).unwrap();
        assert!(group.routes.register(1).is_err());
        group.routes.dispatch(bytes(1, 3)).await.unwrap();
        assert!(old.is_closed() && rx.is_empty());
        group.routes.dispatch(bytes(2, 4)).await.unwrap();
        assert!(group.routes.dispatch(bytes(3, 5)).await.is_err());
        drop(Guard(group.routes.clone()));
        assert!(!group.routes.available());
        assert_eq!(rx.recv().await.unwrap().unwrap().data, [4]);
        assert!(rx.recv().await.is_none());
        assert!(group.routes.register(3).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn group_backpressure_is_excluded_from_a_siblings_half_close_timeout() {
        let group = Pool::default().group();
        let mut stalled = group.routes.register(1).unwrap();
        let events = group.routes.register(2).unwrap();
        let (socket, _peer) = tokio::io::duplex(32);
        let (_, out) = tokio::io::split(Box::new(socket) as crate::BoxStream);
        let session = Session {
            inbound: group.routes.inbound.clone(),
            seq: 0,
            next_stream: 0,
            initial_settings: None,
            writer: wire::Writer::new(
                out,
                Arc::new(super::super::Scheme::default()),
                group.routes.inbound.clone(),
            ),
            events,
            reader: Reader::Shared(Lease {
                group: group.clone(),
                id: 2,
            }),
        };
        let mut client = Stream::new(session, 2, Weak::new(), Some(2));
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client.shutdown().await.unwrap();
        group.routes.dispatch(bytes(1, 1)).await.unwrap();
        group.routes.dispatch(bytes(1, 2)).await.unwrap();
        let mut third = Box::pin(group.routes.dispatch(bytes(1, 3)));
        assert!(futures_util::poll!(&mut third).is_pending());
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(futures_util::poll!(&mut Box::pin(client.read_u8())).is_pending());
        stalled.recv().await.unwrap().unwrap();
        third.await.unwrap();
        group.routes.dispatch(bytes(2, 42)).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 42);
        let now = Instant::now();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(now.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test]
    async fn cancelled_stream_unblocks_dispatch_and_failed_cleanup_wakes_siblings() {
        use tokio::io::AsyncWriteExt;
        for write_data in [false, true] {
            let group = Pool::default().group();
            let events = group.routes.register(1).unwrap();
            let mut sibling = group.routes.register(2).unwrap();
            let (socket, peer) = tokio::io::duplex(1);
            let (_, out) = tokio::io::split(Box::new(socket) as crate::BoxStream);
            let session = Session {
                inbound: group.routes.inbound.clone(),
                seq: 0,
                next_stream: 0,
                initial_settings: None,
                writer: wire::Writer::new(
                    out,
                    Arc::new(super::super::Scheme::default()),
                    group.routes.inbound.clone(),
                ),
                events,
                reader: Reader::Shared(Lease {
                    group: group.clone(),
                    id: 1,
                }),
            };
            let mut client = Stream::new(session, 1, Weak::new(), None);
            if write_data {
                client.write_all(b"pending data").await.unwrap();
                assert!(client.pending.is_some());
            }
            group.routes.dispatch(bytes(1, 1)).await.unwrap();
            group.routes.dispatch(bytes(1, 2)).await.unwrap();
            let mut blocked = Box::pin(group.routes.dispatch(bytes(1, 3)));
            assert!(futures_util::poll!(&mut blocked).is_pending());
            drop(client);
            assert!(matches!(
                futures_util::poll!(&mut blocked),
                std::task::Poll::Ready(Ok(()))
            ));
            group.routes.dispatch(bytes(2, 42)).await.unwrap();
            assert_eq!(sibling.recv().await.unwrap().unwrap().data, [42]);
            drop(peer);
            assert!(
                tokio::time::timeout(Duration::from_secs(2), sibling.recv())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(!group.routes.available());
        }
    }

    #[test]
    fn slots_are_bounded_and_groups_expire_on_last_drop() {
        let pool = Pool::default();
        let permits: Vec<_> = (0..DEDICATED).map(|_| pool.dedicated().unwrap()).collect();
        assert!(pool.dedicated().is_none());
        let leases: Vec<_> = (0..STREAMS * LANES).map(|_| pool.group()).collect();
        for (i, group) in leases.iter().take(LANES).enumerate() {
            assert!(leases[..i].iter().all(|other| !Arc::ptr_eq(other, group)));
            assert!(Arc::ptr_eq(group, &leases[i + LANES]));
        }
        let weak = Arc::downgrade(&leases[0]);
        assert_eq!(weak.strong_count(), STREAMS);
        assert!(!Arc::ptr_eq(&leases[0], &pool.group()));
        drop(leases);
        assert!(weak.upgrade().is_none());
        drop(permits);
        assert!(pool.dedicated().is_some());
    }
}
