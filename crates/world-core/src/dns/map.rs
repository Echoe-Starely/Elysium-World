use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use sha2::{Digest, Sha256};

use crate::socks::Target;

const V4: u32 = u32::from_be_bytes([198, 18, 0, 0]);
const V6: u128 = 0xfdfe_dcba_9876_0000_0000_0000_0000_0000;
const LAST_SLOT: u32 = (1 << 17) - 2;
const MAGIC: &[u8; 8] = b"WF-IP01\n";
const RECORD_BYTES: usize = 40;
const HEADER_BYTES: usize = 24;
type Fingerprint = [u8; 32];

fn damaged() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidData,
        "invalid or incomplete fake IP state",
    )
}

fn open_file(path: &Path, create: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(create);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(damaged());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 || meta.nlink() != 1
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "fake IP state must be private",
            ));
        }
    }
    Ok(file)
}

struct Ledger {
    // A TCP connection only needs the committed index. Never queue its lookup
    // behind an allocating DNS request waiting for durable storage.
    ids: RwLock<HashMap<Fingerprint, u32>>,
    namespace: [u8; 16],
    writer: Mutex<Writer>,
}

struct Writer {
    file: File,
    marker: File,
    write_failed: bool,
}

impl Ledger {
    fn open(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        let parent = path.parent().ok_or_else(damaged)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(parent)?;
            if !meta.is_dir()
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o077 != 0
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "fake IP state needs an owner-only directory",
                ));
            }
        }
        // A missing ledger with a surviving marker must never silently reissue old slots.
        let mut marker_path = path.as_os_str().to_owned();
        marker_path.push(".namespace");
        let marker_path = Path::new(&marker_path);
        let mut file = match open_file(path, false) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let mut marker = open_file(marker_path, true)?;
                let namespace: [u8; 16] = rand::random();
                marker.write_all(&namespace)?;
                marker.sync_all()?;
                let mut file = open_file(path, true)?;
                file.try_lock().map_err(io::Error::other)?;
                file.write_all(MAGIC)?;
                file.write_all(&namespace)?;
                file.sync_all()?;
                #[cfg(unix)]
                File::open(parent)?.sync_all()?;
                return Ok(Self {
                    ids: RwLock::default(),
                    namespace,
                    writer: Mutex::new(Writer {
                        file,
                        marker,
                        write_failed: false,
                    }),
                });
            }
            Err(err) => return Err(err),
        };
        file.try_lock().map_err(io::Error::other)?;
        let size = usize::try_from(file.metadata()?.len()).map_err(|_| damaged())?;
        if size < HEADER_BYTES
            || size > HEADER_BYTES + LAST_SLOT as usize * RECORD_BYTES
            || !(size - HEADER_BYTES).is_multiple_of(RECORD_BYTES)
        {
            return Err(damaged());
        }
        let mut buf = Vec::with_capacity(size);
        (&mut file).take(size as u64 + 1).read_to_end(&mut buf)?;
        if buf.len() != size || &buf[..MAGIC.len()] != MAGIC {
            return Err(damaged());
        }
        let namespace: [u8; 16] = buf[MAGIC.len()..HEADER_BYTES].try_into().unwrap();
        let mut marker = open_file(marker_path, false)?;
        let mut expected = [0u8; 16];
        marker.read_exact(&mut expected)?;
        let issued = marker
            .metadata()?
            .len()
            .checked_sub(16)
            .ok_or_else(damaged)?;
        let records = (size - HEADER_BYTES) / RECORD_BYTES;
        if issued > records as u64 || expected != namespace {
            return Err(damaged());
        }
        let mut ids = HashMap::new();
        for (index, rec) in buf[HEADER_BYTES..].chunks_exact(RECORD_BYTES).enumerate() {
            let slot = index as u32 + 1;
            let fingerprint = rec[..32].try_into().unwrap();
            if rec[32..] != Self::checksum(&namespace, slot, &fingerprint)
                || ids.insert(fingerprint, slot).is_some()
            {
                return Err(damaged());
            }
        }
        // A crash between the two syncs can leave an additional valid, unissued
        // record. Reserve its identity before considering it for future queries.
        if issued < records as u64 {
            marker.set_len(16 + records as u64)?;
            marker.sync_all()?;
        }
        Ok(Self {
            ids: RwLock::new(ids),
            namespace,
            writer: Mutex::new(Writer {
                file,
                marker,
                write_failed: false,
            }),
        })
    }

    fn checksum(namespace: &[u8; 16], slot: u32, key: &Fingerprint) -> [u8; 8] {
        let mut hash = Sha256::new();
        hash.update(namespace);
        hash.update(slot.to_be_bytes());
        hash.update(key);
        hash.finalize()[..8].try_into().unwrap()
    }

    fn fingerprint(&self, name: &str) -> Fingerprint {
        let mut hash = Sha256::new();
        hash.update(self.namespace);
        hash.update(name.as_bytes());
        hash.finalize().into()
    }

    fn assign(&self, name: &str, last: u32) -> io::Result<u32> {
        let key = self.fingerprint(name);
        let mut writer = self.writer.lock().unwrap();
        let ids = self.ids.read().unwrap();
        if let Some(slot) = ids.get(&key) {
            return Ok(*slot);
        }
        let slot = ids.len() as u32 + 1;
        drop(ids);
        if slot > last {
            return Err(io::Error::other("fake IP pool exhausted"));
        }
        if writer.write_failed {
            return Err(damaged());
        }
        let mut record = [0; RECORD_BYTES];
        record[..32].copy_from_slice(&key);
        record[32..].copy_from_slice(&Self::checksum(&self.namespace, slot, &key));
        // Do not reply until this name owns the slot on disk. A failed write cannot
        // be followed by another append at a partially advanced offset.
        if let Err(err) = writer
            .file
            .write_all(&record)
            .and_then(|()| writer.file.sync_data())
            // The length of the private marker records the highest issued slot.
            // Losing entire records at the end of the ledger must be detectable.
            .and_then(|()| writer.marker.set_len(16 + u64::from(slot)))
            .and_then(|()| writer.marker.sync_all())
        {
            writer.write_failed = true;
            return Err(err);
        }
        self.ids.write().unwrap().insert(key, slot);
        Ok(slot)
    }
}

#[derive(Default)]
struct Names {
    forward: HashMap<Arc<str>, u32>,
    reverse: HashMap<u32, Arc<str>>,
}

impl Names {
    fn bind(&mut self, name: Arc<str>, slot: u32) -> io::Result<()> {
        match (self.forward.get(&name), self.reverse.get(&slot)) {
            (Some(&old_slot), Some(old_name)) if old_slot == slot && old_name == &name => Ok(()),
            (None, None) => {
                self.forward.insert(name.clone(), slot);
                self.reverse.insert(slot, name);
                Ok(())
            }
            _ => Err(damaged()),
        }
    }
}

pub(crate) struct FakeIp {
    ledger: Ledger,
    names: RwLock<Names>,
    offset: u32,
}

impl FakeIp {
    #[cfg(test)]
    pub fn open(path: &Path) -> io::Result<Arc<Self>> {
        Self::open_for_migration(path, false)
    }
    pub fn open_for_migration(path: &Path, reserve_r1224: bool) -> io::Result<Arc<Self>> {
        // r1224 hands clients 198.18/16. Never assign one of those cached
        // addresses to a different destination, even on a clean first boot.
        let offset = if reserve_r1224 { 1 << 16 } else { 0 };
        let ledger = Ledger::open(path)?;
        if ledger.ids.read().unwrap().len() > (LAST_SLOT - offset) as usize {
            return Err(damaged());
        }
        Ok(Arc::new(Self {
            ledger,
            names: RwLock::default(),
            offset,
        }))
    }

    /// Ledger slots are contiguous, one-based, and never reused. Exclude the
    /// old pool, reserved endpoints and future slots before reading client data.
    pub(crate) fn issued(&self, ip: IpAddr) -> bool {
        fake_slot(ip).is_some_and(|slot| {
            slot > self.offset && slot - self.offset <= self.ledger.ids.read().unwrap().len() as u32
        })
    }

    /// A client-supplied name is only evidence for a specific pre-existing
    /// binding. Never allocate a slot or persist the name on this path.
    pub(crate) fn recover(&self, ip: IpAddr, name: &str) -> io::Result<()> {
        let deny = || io::Error::new(ErrorKind::PermissionDenied, "fake IP binding mismatch");
        let slot = fake_slot(ip)
            .filter(|&slot| slot > self.offset)
            .ok_or_else(deny)?;
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let key = self.ledger.fingerprint(&name);
        if self.ledger.ids.read().unwrap().get(&key) != Some(&(slot - self.offset)) {
            return Err(deny());
        }
        self.names.write().unwrap().bind(name.into(), slot)
    }

    pub(super) async fn address(self: &Arc<Self>, name: String, ipv6: bool) -> io::Result<IpAddr> {
        let cached = self
            .names
            .read()
            .unwrap()
            .forward
            .get(name.as_str())
            .copied();
        let slot = match cached {
            Some(slot) => slot,
            None => {
                let map = self.clone();
                tokio::task::spawn_blocking(move || {
                    let slot = map.ledger.assign(&name, LAST_SLOT - map.offset)? + map.offset;
                    map.names.write().unwrap().bind(name.into(), slot)?;
                    Ok::<_, io::Error>(slot)
                })
                .await
                .map_err(io::Error::other)??
            }
        };
        Ok(if ipv6 {
            Ipv6Addr::from(V6 + slot as u128).into()
        } else {
            Ipv4Addr::from(V4 + slot).into()
        })
    }
}

fn fake_slot(ip: IpAddr) -> Option<u32> {
    match ip {
        IpAddr::V4(ip) => (u32::from(ip) & !0x1ffff == V4).then_some(u32::from(ip) & 0x1ffff),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => fake_slot(ip.into()),
            None => (u128::from(ip) & !0xffff_ffff == V6).then_some(u128::from(ip) as u32),
        },
    }
}

pub(crate) fn is_fake(ip: IpAddr) -> bool {
    fake_slot(ip).is_some()
}

/// Apply this before rule selection for every ingress, even if DNS is disabled.
pub(crate) fn restore(map: Option<&FakeIp>, target: Target) -> io::Result<Target> {
    // An explicit SOCKS client can also encode a numeric host as ATYP=DOMAIN.
    let numeric = target
        .ip()
        .or_else(|| target.domain()?.trim_end_matches('.').parse().ok());
    let Some(slot) = numeric.and_then(fake_slot) else {
        return Ok(target);
    };
    let name = map
        .and_then(|map| map.names.read().unwrap().reverse.get(&slot).cloned())
        .ok_or_else(|| io::Error::new(ErrorKind::PermissionDenied, "unmapped fake IP"))?;
    Target::new(&name, target.port())
}
