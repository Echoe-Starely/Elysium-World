//! Packet driver shared by HY2 and TUIC for a selected predecessor.
//! No OS UDP socket is created for a routed QUIC session.
use crate::{Route, dns, udp_route::Framed};
use std::{
    io,
    net::SocketAddr,
    sync::Mutex,
    task::{Context, Poll, ready},
};
use tokio::{io::ReadBuf, sync::mpsc, task::JoinHandle};

type Packet = (SocketAddr, Vec<u8>);
type Path = (SocketAddr, Framed);
const BACKLOG: usize = 64;

pub(super) struct Queue {
    pub bind: SocketAddr,
    outgoing: mpsc::Sender<Packet>,
    incoming: Mutex<mpsc::Receiver<Packet>>,
    worker: JoinHandle<io::Result<()>>,
}
impl Drop for Queue {
    fn drop(&mut self) {
        self.worker.abort()
    }
}
fn closed() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}
impl Queue {
    pub fn new(bind: SocketAddr, via: &Route) -> Self {
        let (tx, outgoing) = mpsc::channel(BACKLOG);
        let (incoming, rx) = mpsc::channel(BACKLOG);
        let worker = tokio::spawn(dns::scope(
            dns::active(),
            run(via.clone(), outgoing, incoming),
        ));
        Self {
            bind,
            outgoing: tx,
            incoming: Mutex::new(rx),
            worker,
        }
    }
    pub async fn writable(&self) -> io::Result<()> {
        let _permit = self.outgoing.reserve().await.map_err(|_| closed())?;
        Ok(())
    }
    pub fn try_send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        use mpsc::error::TrySendError;
        let permit = self.outgoing.try_reserve().map_err(|e| match e {
            TrySendError::Full(_) => io::Error::from(io::ErrorKind::WouldBlock),
            TrySendError::Closed(_) => closed(),
        })?;
        permit.send((peer, data.to_vec()));
        Ok(data.len())
    }
    pub fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let (peer, data) =
            ready!(self.incoming.lock().unwrap().poll_recv(cx)).ok_or_else(closed)?;
        if data.len() > buf.remaining() {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        buf.put_slice(&data);
        Poll::Ready(Ok(peer))
    }
}

async fn read(path: &Option<Path>) -> io::Result<Packet> {
    let Some((addr, flow)) = path else {
        return std::future::pending().await;
    };
    Ok((*addr, flow.recv().await?))
}

async fn run(
    via: Route,
    mut rx: mpsc::Receiver<Packet>,
    tx: mpsc::Sender<Packet>,
) -> io::Result<()> {
    // Port hopping may still deliver replies on the preceding association.
    // Retire it on the next hop, keeping memory bounded even for long sessions.
    let mut current: Option<Path> = None;
    let mut previous: Option<Path> = None;
    loop {
        let response = tokio::select! {
            outbound=rx.recv()=>{
                let Some((peer,payload))=outbound else {return Ok(())};
                if current.as_ref().map(|p|p.0)!=Some(peer) {
                    if previous.as_ref().map(|p|p.0)==Some(peer) {
                        std::mem::swap(&mut current,&mut previous);
                    }else{
                        previous=current.take();
                        current=Some((peer,Framed::chained(&via,&peer.to_string().parse()?)));
                    }
                }
                current.as_ref().unwrap().1.send(&payload).await?;
                continue
            }
            packet=read(&current)=>packet?,
            packet=read(&previous)=>match packet{
                Ok(data)=>data,
                Err(_)=>{previous=None;continue}
            }
        };
        tx.send(response).await.map_err(|_| closed())?;
    }
}
