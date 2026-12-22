use super::padding::Scheme;
use std::{
    io,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    sync::{mpsc, oneshot},
    time::timeout,
};

pub(super) const WASTE: u8 = 0;
pub(super) const SYN: u8 = 1;
pub(super) const DATA: u8 = 2;
pub(super) const FIN: u8 = 3;
pub(super) const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const PADDING: u8 = 6;
pub(super) const ACK: u8 = 7;
const HEART_REQUEST: u8 = 8;
const HEART_RESPONSE: u8 = 9;
const SERVER_SETTINGS: u8 = 10;

pub(super) type SharedScheme = Arc<RwLock<Arc<Scheme>>>;
pub(super) type Writer = mpsc::Sender<Write>;

pub(super) struct Frame {
    pub kind: u8,
    pub id: u32,
    pub data: Vec<u8>,
}

pub(super) fn header(buf: &mut Vec<u8>, cmd: u8, sid: u32, len: u16) {
    buf.push(cmd);
    buf.extend_from_slice(&sid.to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
}

pub(super) fn append(buf: &mut Vec<u8>, kind: u8, id: u32, data: &[u8]) {
    header(
        buf,
        kind,
        id,
        u16::try_from(data.len()).expect("bounded AnyTLS frame payload"),
    );
    buf.extend_from_slice(data);
}

pub(super) fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "AnyTLS session closed")
}

pub(super) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid AnyTLS frame")
}

pub(super) struct Write {
    bytes: Vec<u8>,
    result: oneshot::Sender<io::Result<()>>,
}

pub(super) async fn send(writer: &Writer, bytes: Vec<u8>) -> io::Result<()> {
    let (result, ack) = oneshot::channel();
    writer
        .send(Write { bytes, result })
        .await
        .map_err(|_| closed())?;
    ack.await.map_err(|_| closed())?
}

pub(super) async fn write_loop<W: AsyncWrite + Unpin>(
    mut out: W,
    mut commands: mpsc::Receiver<Write>,
    scheme: Arc<Scheme>,
) {
    let mut index = 1usize;
    while let Some(cmd) = commands.recv().await {
        let result = timeout(
            Duration::from_secs(30),
            scheme.write(&mut out, index, &cmd.bytes),
        )
        .await
        .map_err(io::Error::from)
        .and_then(|v| v);
        let failed = result.is_err();
        let _ = cmd.result.send(result);
        if failed {
            break;
        }
        index = index.saturating_add(1);
    }
}

pub(super) async fn read_loop<R: AsyncRead + Unpin>(
    mut input: R,
    events: &mpsc::Sender<io::Result<Frame>>,
    writer: Writer,
    schemes: SharedScheme,
) -> io::Result<()> {
    let mut v2 = false;
    loop {
        let cmd = input.read_u8().await?;
        let id = input.read_u32().await?;
        let length = usize::from(input.read_u16().await?);
        match cmd {
            WASTE => (),
            PADDING if id == 0 && length <= 8192 => (),
            SERVER_SETTINGS | ALERT if id == 0 && length <= 4096 => (),
            HEART_REQUEST | HEART_RESPONSE if v2 && length == 0 => (),
            ACK if v2 && id != 0 && length <= 4096 => (),
            FIN if id != 0 && length == 0 => (),
            DATA if id != 0 => (),
            _ => return Err(invalid()),
        }
        let mut data = vec![0; length];
        input.read_exact(&mut data).await?;
        match cmd {
            WASTE | HEART_RESPONSE => (),
            PADDING => {
                let next = Scheme::parse(&data)?;
                *schemes.write().expect("padding lock poisoned") = Arc::new(next);
            }
            SERVER_SETTINGS => {
                let settings = std::str::from_utf8(&data).map_err(|_| invalid())?;
                if !settings.lines().any(|line| {
                    line.strip_prefix("v=")
                        .and_then(|v| v.parse::<u32>().ok())
                        .is_some_and(|v| v >= 2)
                }) {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "AnyTLS v2 server required",
                    ));
                }
                v2 = true;
            }
            HEART_REQUEST => {
                let mut bytes = Vec::new();
                append(&mut bytes, HEART_RESPONSE, id, &[]);
                send(&writer, bytes).await?;
            }
            ALERT => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "AnyTLS front rejected session",
                ));
            }
            DATA | ACK | FIN => events
                .send(Ok(Frame {
                    kind: cmd,
                    id,
                    data,
                }))
                .await
                .map_err(|_| closed())?,
            _ => unreachable!(),
        }
    }
}
