use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::sync::Arc;

use crate::runtime::Runtime;

#[cfg(any(target_os = "linux", test))]
const MANAGEMENT_FRAME_LIMIT: usize = 4 * 1024 * 1024;

#[cfg(any(target_os = "linux", test))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Reply {
    Result(serde_json::Value),
    Error(String),
}

#[cfg(any(target_os = "linux", test))]
impl Reply {
    fn trim_reset_details(&mut self) -> bool {
        let Self::Result(value) = self else { return false };
        let Some(fields) = value.get_mut("diagnostics") else { return false };
        let mut changed = false;
        // Preserve every history row, its position and the original reset metadata.
        for history in ["recentPathEvents", "recentDials"] {
            let Some(rows) = fields.get_mut(history).and_then(|v| v.as_array_mut()) else { continue };
            for row in rows.iter_mut().filter_map(|v| v.as_object_mut()) {
                for key in ["resetSide", "resetOperation", "relayMs"] {
                    changed |= row.remove(key).is_some();
                }
            }
        }
        changed
    }

    fn into_frame(mut self) -> io::Result<Vec<u8>> {
        let mut frame = serde_json::to_vec(&self)?;
        // Drop optional status fields newest first to keep previously readable replies.
        if frame.len() >= MANAGEMENT_FRAME_LIMIT
            && let Self::Result(value) = &mut self
            && let Some(fields) = value.get_mut("diagnostics").and_then(|v| v.as_object_mut())
            && fields.remove("udpRecheck").is_some()
        {
            frame.clear();
            serde_json::to_writer(&mut frame, &self)?;
        }
        if frame.len() >= MANAGEMENT_FRAME_LIMIT && self.trim_reset_details() {
            frame.clear();
            serde_json::to_writer(&mut frame, &self)?;
        }
        for name in [
            "proxyQuic", "dnsUpstreams", "dnsVerification",
            "udpPolicyRejections", "udpDomainRecovery", "udpIngress", "domainRecovery",
            "flowCapacity", "admissionDenials",
        ] {
            if frame.len() < MANAGEMENT_FRAME_LIMIT { break; }
            if let Self::Result(value) = &mut self
                && let Some(fields) = value.get_mut("diagnostics").and_then(|v| v.as_object_mut())
                && fields.remove(name).is_some()
            {
                frame.clear();
                serde_json::to_writer(&mut frame, &self)?;
            }
        }
        // elysiumd's native_request_at counts the terminating newline in its
        // 4 MiB limit. Serialize ordinary replies once. Trim only the new,
        // newest-first optional history if the complete frame would overflow.
        let mut size = frame.len() + 1;
        if size > MANAGEMENT_FRAME_LIMIT
            && let Self::Result(value) = &mut self
            && let Some(fields) = value.get_mut("diagnostics").and_then(|v| v.as_object_mut())
            && let Some(rows) = fields
                .get_mut("recentDirectDials")
                .and_then(|v| v.as_array_mut())
        {
            while size > MANAGEMENT_FRAME_LIMIT {
                let Some(oldest) = rows.pop() else { break };
                size -= serde_json::to_vec(&oldest)?.len() + usize::from(!rows.is_empty());
            }
            // At the exact boundary, even the empty optional member may be
            // too large for a status that fit before direct history existed.
            if size > MANAGEMENT_FRAME_LIMIT {
                fields.remove("recentDirectDials");
            }
            frame.clear();
            serde_json::to_writer(&mut frame, &self)?;
        }
        frame.push(b'\n');
        Ok(frame)
    }
}

#[cfg(test)]
mod frame_tests {
    use super::*;
    use serde_json::{Value, json};

    fn status(rows: &Value, padding: usize) -> Value {
        json!({"nodes": "x".repeat(padding), "diagnostics": {"recentDials": [], "recentDirectDials": rows}})
    }

    #[test]
    fn drop_udp_recheck_then_reset_details_without_displacing_older_status_fields() {
        let mut legacy = status(&json!(["new", "old"]), 0);
        legacy["diagnostics"]["proxyQuic"] = json!({"fallback": 1});
        legacy["diagnostics"]["recentPathEvents"] = json!([
            {"id":"3","kind":"tcp-reset","phase":"relay","ageMs":1},
            {"id":"2","kind":"udp-error","reason":"timeout"},
            {"id":"1","kind":"tcp-reset","phase":"dial","ageMs":9}
        ]);
        legacy["diagnostics"]["recentDials"] = json!([
            {"connectionId":"7","resetPhase":"relay","resetAgeMs":1},
            {"connectionId":"6","result":"ok"}
        ]);
        let mut details = legacy.clone();
        for history in ["recentPathEvents", "recentDials"] {
            let row = &mut details["diagnostics"][history][0];
            row["resetSide"] = json!("client");
            row["resetOperation"] = json!("read");
            row["relayMs"] = json!(42);
        }
        let dial = &mut details["diagnostics"]["recentPathEvents"][2];
        dial["resetSide"] = json!("upstream");
        dial["resetOperation"] = json!("connect");
        let mut current = details.clone();
        current["diagnostics"]["udpRecheck"] = json!({"matched": 4});
        for mut expected in [current.clone(), details, legacy] {
            let size = Reply::Result(expected.clone()).into_frame().unwrap().len();
            expected["nodes"] = "x".repeat(MANAGEMENT_FRAME_LIMIT - size).into();
            current["nodes"] = expected["nodes"].clone();
            let frame = Reply::Result(current.clone()).into_frame().unwrap();
            assert_eq!(frame.len(), MANAGEMENT_FRAME_LIMIT);
            assert_eq!(frame.last(), Some(&b'\n'));
            assert_eq!(serde_json::from_slice::<Value>(&frame).unwrap()["result"], expected);
        }
    }

    #[test]
    fn trim_dns_health_and_failures_before_existing_rejection_history() {
        let history = json!({"diagnostics":{"udpPolicyRejections":{"groups":[{"count":7}]}}});
        let mut failures = history.clone();
        failures["diagnostics"]["dnsVerification"] = json!({"failures":[{"count":4}]});
        let mut all = failures.clone();
        all["diagnostics"]["dnsUpstreams"] = json!({"primary":[{"state":"cooldown"}]});
        for mut expected in [failures, history] {
            let mut input = all.clone();
            expected["nodes"] = json!("");
            let size = Reply::Result(expected.clone()).into_frame().unwrap().len();
            expected["nodes"] = "x".repeat(MANAGEMENT_FRAME_LIMIT - size).into();
            input["nodes"] = expected["nodes"].clone();
            let frame = Reply::Result(input).into_frame().unwrap();
            assert_eq!(frame.len(), MANAGEMENT_FRAME_LIMIT);
            assert_eq!(serde_json::from_slice::<Value>(&frame).unwrap()["result"], expected);
        }
    }

    #[test]
    fn udp_rejection_groups_yield_to_recovery_then_ingress_at_the_frame_limit() {
        let mut legacy = status(&json!(["new", "old"]), 0);
        legacy["diagnostics"]["udpIngress"] = json!({"ipv4": {"received": 32}});
        let mut recovery = legacy.clone();
        recovery["diagnostics"]["udpDomainRecovery"] = json!({"verified": 2});
        let mut current = recovery.clone();
        current["diagnostics"]["udpPolicyRejections"] = json!({"groups": [{"count": 3}]});
        let ordinary = Reply::Result(current.clone()).into_frame().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&ordinary).unwrap()["result"], current);
        for mut expected in [recovery, legacy] {
            let size = Reply::Result(expected.clone()).into_frame().unwrap().len();
            expected["nodes"] = "p".repeat(MANAGEMENT_FRAME_LIMIT - size).into();
            current["nodes"] = expected["nodes"].clone();
            let frame = Reply::Result(current.clone()).into_frame().unwrap();
            assert_eq!(frame.len(), MANAGEMENT_FRAME_LIMIT);
            assert_eq!(serde_json::from_slice::<Value>(&frame).unwrap()["result"], expected);
        }
    }

    #[test]
    fn udp_ingress_is_optional_before_any_existing_diagnostics_are_trimmed() {
        let mut legacy = status(&json!(["new", "old"]), 0);
        legacy["diagnostics"]["domainRecovery"] = json!(&*crate::domain_recovery::COUNTS);
        legacy["diagnostics"]["flowCapacity"] = json!({"udp": 8192});
        legacy["diagnostics"]["admissionDenials"] = json!({"transparentUdp": {"poolFull": 1}});
        let counters = json!({
            "ipv4": crate::diagnostics::UdpIngress::default(),
            "ipv6": crate::diagnostics::UdpIngress::default(),
        });
        let mut current = legacy.clone();
        current["diagnostics"]["udpIngress"] = counters;
        let normal = Reply::Result(current.clone()).into_frame().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&normal).unwrap()["result"], current);

        let size = Reply::Result(legacy.clone()).into_frame().unwrap().len();
        legacy["nodes"] = "p".repeat(MANAGEMENT_FRAME_LIMIT - size).into();
        current["nodes"] = legacy["nodes"].clone();
        let frame = Reply::Result(current).into_frame().unwrap();
        assert_eq!(frame.len(), MANAGEMENT_FRAME_LIMIT);
        assert_eq!(frame.last(), Some(&b'\n'));
        assert_eq!(serde_json::from_slice::<Value>(&frame).unwrap()["result"], legacy);
    }

    #[test]
    fn optional_domain_counts_preserve_flow_capacity_at_the_limit() {
        let mut legacy = status(&json!(["dial"]), 0);
        legacy["diagnostics"]["flowCapacity"] = json!({"tcp":512});
        let size = Reply::Result(legacy.clone()).into_frame().unwrap().len();
        legacy["nodes"] = "p".repeat(MANAGEMENT_FRAME_LIMIT - size).into();
        let mut current = legacy.clone();
        current["diagnostics"]["domainRecovery"] = json!(&*crate::domain_recovery::COUNTS);
        let frame = Reply::Result(current).into_frame().unwrap();
        assert_eq!(frame.len(), MANAGEMENT_FRAME_LIMIT);
        assert_eq!(serde_json::from_slice::<Value>(&frame).unwrap()["result"], legacy);
    }

    #[test]
    fn optional_flow_capacity_preserves_the_exact_limit_frame_with_admission_counts() {
        let mut legacy = status(&json!(["dial"]), 0);
        legacy["diagnostics"]["admissionDenials"] = json!({"socks":{"poolFull":1}});
        let size = Reply::Result(legacy.clone()).into_frame().unwrap().len();
        legacy["nodes"] = "p".repeat(MANAGEMENT_FRAME_LIMIT - size).into();
        let mut current = legacy.clone();
        current["diagnostics"]["flowCapacity"] = json!({"tcp":512});
        let frame = Reply::Result(current).into_frame().unwrap();
        assert_eq!(frame.len(), MANAGEMENT_FRAME_LIMIT);
        assert_eq!(serde_json::from_slice::<Value>(&frame).unwrap()["result"], legacy);
    }

    #[test]
    fn optional_admission_counts_preserve_existing_exact_limit_status() {
        let rows = json!(["dial"]);
        let base = Reply::Result(status(&rows, 0)).into_frame().unwrap();
        let legacy = status(&rows, MANAGEMENT_FRAME_LIMIT - base.len());
        let mut with_counts = legacy.clone();
        with_counts["diagnostics"]["admissionDenials"] = json!({"socks":{"poolFull":0}});
        let frame = Reply::Result(with_counts).into_frame().unwrap();
        assert_eq!(frame.len(), MANAGEMENT_FRAME_LIMIT);
        assert_eq!(serde_json::from_slice::<Value>(&frame).unwrap()["result"], legacy);
    }

    #[test]
    fn ordinary_status_frame_keeps_all_history_and_newline() {
        let value = status(&json!([{"id":"new"}, {"id":"old"}]), 0);
        let frame = Reply::Result(value.clone()).into_frame().unwrap();
        assert_eq!(frame.last(), Some(&b'\n'));
        assert_eq!(
            serde_json::from_slice::<Value>(&frame).unwrap(),
            json!({"result": value})
        );
    }

    #[test]
    fn near_limit_status_prefers_the_newest_rows_then_preserves_legacy_fields() {
        let rows = json!(["new", "older with \"quotes\"", "最早"]);
        let mut two = rows.clone();
        two.as_array_mut().unwrap().pop();
        let size = Reply::Result(status(&two, 0)).into_frame().unwrap().len();
        let padding = MANAGEMENT_FRAME_LIMIT - size;
        let frame = Reply::Result(status(&rows, padding)).into_frame().unwrap();
        assert_eq!(frame.len(), MANAGEMENT_FRAME_LIMIT);
        assert_eq!(
            serde_json::from_slice::<Value>(&frame).unwrap()["result"],
            status(&two, padding)
        );

        let mut legacy = status(&json!([]), 0);
        legacy["diagnostics"]
            .as_object_mut()
            .unwrap()
            .remove("recentDirectDials");
        let padding =
            MANAGEMENT_FRAME_LIMIT - Reply::Result(legacy.clone()).into_frame().unwrap().len();
        legacy["nodes"] = "x".repeat(padding).into();
        let frame = Reply::Result(status(&rows, padding)).into_frame().unwrap();
        assert_eq!(frame.len(), MANAGEMENT_FRAME_LIMIT);
        assert_eq!(
            serde_json::from_slice::<Value>(&frame).unwrap()["result"],
            legacy
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::runtime::Operation;
    use std::fs::{self, File, OpenOptions};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::PathBuf;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::Semaphore;
    use tokio::time::timeout;

    pub(crate) struct Control {
        listener: UnixListener,
        path: PathBuf,
        _lock: File,
    }
    impl Drop for Control {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    const REQUEST_LIMIT: usize = 8192;
    // Includes bounded group labels, node metadata and the displayed rule preview.
    const RESPONSE_LIMIT: usize = 16 * 1024 * 1024;
    async fn read_line(stream: &mut UnixStream, limit: usize, seconds: u64) -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        timeout(
            Duration::from_secs(seconds),
            BufReader::new(stream.take(limit as u64 + 1)).read_until(b'\n', &mut buf),
        )
        .await??;
        if buf.len() > limit || buf.pop() != Some(b'\n') {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid control message length",
            ));
        }
        Ok(buf)
    }
    impl Control {
        pub fn bind(path: &Path) -> io::Result<Self> {
            let dir = path
                .parent()
                .ok_or_else(|| io::Error::other("missing socket directory"))?;
            let metadata = fs::symlink_metadata(dir)?;
            // geteuid has no arguments or memory side effects.
            let uid = unsafe { libc::geteuid() };
            if !metadata.is_dir() || metadata.mode() & 0o077 != 0 || metadata.uid() != uid {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "control socket needs an owner-only directory",
                ));
            }
            let mut lock_path = path.as_os_str().to_owned();
            lock_path.push(".lock");
            let lock = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(lock_path)?;
            lock.try_lock().map_err(|_| {
                io::Error::new(ErrorKind::AddrInUse, "control socket already owned")
            })?;
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_socket() && meta.uid() == uid => {
                    match std::os::unix::net::UnixStream::connect(path) {
                        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                            fs::remove_file(path)?
                        }
                        _ => {
                            return Err(io::Error::new(
                                ErrorKind::AddrInUse,
                                "control socket in use",
                            ));
                        }
                    }
                }
                Ok(_) => {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        "control path already exists",
                    ));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
            let listener = UnixListener::bind(path)?;
            let server = Self {
                listener,
                path: path.into(),
                _lock: lock,
            };
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            Ok(server)
        }
        pub async fn serve(self, runtime: Arc<Runtime>) -> io::Result<()> {
            let slots = Arc::new(Semaphore::new(16));
            loop {
                let (mut stream, _) = match self.listener.accept().await {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("control listener: {:?}", e.kind());
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        continue;
                    }
                };
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let runtime = Arc::clone(&runtime);
                tokio::spawn(async move {
                    let _slot = slot;
                    let input = read_line(&mut stream, REQUEST_LIMIT, 5).await?;
                    let reply = match serde_json::from_slice::<Operation>(&input) {
                        Ok(op) => match runtime.change(op).await {
                            Ok(value) => Reply::Result(value),
                            Err(e) => Reply::Error(e.to_string()),
                        },
                        Err(_) => Reply::Error("invalid control request".into()),
                    };
                    let data = reply.into_frame()?;
                    timeout(Duration::from_secs(5), stream.write_all(&data)).await??;
                    Ok::<_, io::Error>(())
                });
            }
        }
    }
    pub(crate) async fn cli(args: &[OsString]) -> io::Result<()> {
        let usage = || {
            io::Error::new(
                ErrorKind::InvalidInput,
                "usage: ctl <socket> status | select <group> <member> | apply <profile> | refresh | mode <rule|global|direct> | probe <name> | connections",
            )
        };
        let Some((path, words)) = args.split_first() else {
            return Err(usage());
        };
        let words = words
            .iter()
            .map(|s| s.to_str().ok_or_else(usage))
            .collect::<io::Result<Vec<_>>>()?;
        let op = match words.as_slice() {
            ["status"] => Operation::Status,
            ["refresh"] => Operation::Refresh,
            ["connections"] => Operation::Connections,
            ["probe", name] => Operation::Probe {
                name: (*name).into(),
            },
            ["probe-pair", name] => Operation::ProbePair {
                name: (*name).into(),
            },
            ["mode", mode] => Operation::Mode {
                mode: match *mode {
                    "rule" => crate::runtime::Mode::Rule,
                    "direct" => crate::runtime::Mode::Direct,
                    "global" => crate::runtime::Mode::Global,
                    _ => return Err(usage()),
                },
            },
            ["apply", id] => Operation::Apply { id: (*id).into() },
            ["select", group, member] => Operation::Select {
                group: (*group).into(),
                member: (*member).into(),
            },
            _ => return Err(usage()),
        };
        let mut stream = UnixStream::connect(Path::new(path)).await?;
        let mut data = serde_json::to_vec(&op)?;
        data.push(b'\n');
        stream.write_all(&data).await?;
        let reply = serde_json::from_slice(&read_line(&mut stream, RESPONSE_LIMIT, 180).await?)?;
        match reply {
            Reply::Result(value) => {
                println!("{value}");
                Ok(())
            }
            Reply::Error(message) => Err(io::Error::other(message)),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::DirBuilderExt;

        #[tokio::test]
        async fn socket_owner_survives_second_start_and_recovers_stale_socket() {
            let dir = std::env::temp_dir().join(format!("wctl-{:x}", rand::random::<u64>()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let path = dir.join("control");
            let server = Control::bind(&path).unwrap();
            assert_eq!(
                Control::bind(&path).err().unwrap().kind(),
                ErrorKind::AddrInUse
            );
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            drop(server);
            drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
            drop(Control::bind(&path).unwrap());
            assert!(!path.exists());
            fs::write(&path, b"fixture").unwrap();
            assert_eq!(
                Control::bind(&path).err().unwrap().kind(),
                ErrorKind::AlreadyExists
            );
            assert_eq!(fs::read(&path).unwrap(), b"fixture");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                Control::bind(&path).err().unwrap().kind(),
                ErrorKind::PermissionDenied
            );
            fs::remove_file(path).unwrap();
            fs::remove_file(dir.join("control.lock")).unwrap();
            fs::remove_dir(dir).unwrap();
        }
    }
}
#[cfg(target_os = "linux")]
pub(crate) use linux::{Control, cli};

#[cfg(not(target_os = "linux"))]
pub(crate) struct Control;
#[cfg(not(target_os = "linux"))]
fn unsupported() -> io::Error {
    io::Error::new(
        ErrorKind::Unsupported,
        "managed control socket requires Linux",
    )
}
#[cfg(not(target_os = "linux"))]
impl Control {
    pub fn bind(_: &Path) -> io::Result<Self> {
        Err(unsupported())
    }
    pub async fn serve(self, _: Arc<Runtime>) -> io::Result<()> {
        Err(unsupported())
    }
}
#[cfg(not(target_os = "linux"))]
pub(crate) async fn cli(_: &[OsString]) -> io::Result<()> {
    Err(unsupported())
}
