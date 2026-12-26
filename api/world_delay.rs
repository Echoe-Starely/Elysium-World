//! Bounded real Mihomo URL tests through its private Unix controller.
use super::*;
use std::{
    os::unix::net::UnixStream,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

const RUNTIME: &str = "/tmp/elysium-world-core";
const CONTROL: &str = "/tmp/elysium-world-control";
const MAX_RESPONSE: usize = 8192;
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
static TARGETS: Mutex<
    Option<(
        String,
        (u64, u64, i64, i64, u64),
        std::collections::HashSet<String>,
    )>,
> = Mutex::new(None);
static OBSERVED: Mutex<Option<(String, Instant, serde_json::Value)>> = Mutex::new(None);

struct Permit;
impl Permit {
    fn acquire() -> io::Result<Self> {
        IN_FLIGHT
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 2).then_some(n + 1)
            })
            .map(|_| Self)
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "World delay test busy"))
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::Release);
    }
}

fn changed() -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, "World generation changed")
}
fn valid_target(value: &str) -> bool {
    matches!(value, "DIRECT" | "REJECT")
        || value.len() == 65
            && matches!(value.as_bytes()[0], b'N' | b'G')
            && valid_generation(&value[1..])
}

fn targets(directory: &File, generation: &str, target: &str) -> io::Result<()> {
    let config = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(format!(
            "/proc/self/fd/{}/mihomo.json",
            directory.as_raw_fd()
        ))?;
    let m = config.metadata()?;
    if !m.is_file()
        || m.uid() != 0
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
        || m.len() > 16 * 1024 * 1024
    {
        return Err(refused("untrusted World runtime configuration"));
    }
    let identity = (m.dev(), m.ino(), m.mtime(), m.mtime_nsec(), m.len());
    let mut cache = TARGETS
        .lock()
        .map_err(|_| refused("World targets unavailable"))?;
    if cache
        .as_ref()
        .is_none_or(|(id, stamp, _)| id != generation || *stamp != identity)
    {
        let mut bytes = Vec::new();
        config.take(16 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        if value["external-controller-unix"] != format!("{CONTROL}/{generation}.sock") {
            return Err(changed());
        }
        let mut names = std::collections::HashSet::from(["DIRECT".to_owned(), "REJECT".to_owned()]);
        for key in ["proxies", "proxy-groups"] {
            let values = value[key]
                .as_array()
                .ok_or_else(|| refused("invalid World target catalog"))?;
            if values.len() > 10_130 {
                return Err(refused("World target limit exceeded"));
            }
            names.extend(
                values
                    .iter()
                    .filter_map(|n| n["name"].as_str())
                    .filter(|name| valid_target(name))
                    .map(str::to_owned),
            );
        }
        *cache = Some((generation.into(), identity, names));
    }
    if !cache
        .as_ref()
        .is_some_and(|(_, _, names)| names.contains(target))
    {
        return Err(changed());
    }
    Ok(())
}

fn receive(
    mut stream: UnixStream,
    path: &str,
    limit: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes())?;
    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "World controller timed out",
            ));
        }
        stream.set_read_timeout(Some(
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        ))?;
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if bytes.len() + read > limit {
            return Err(refused("World controller response too large"));
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
    Ok(bytes)
}

fn exchange(stream: UnixStream, target: &str) -> io::Result<Option<u64>> {
    // Fixed URL, expected HTTP status and timeout. No destination supplied by clients.
    let path = format!(
        "/proxies/{target}/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000&expected=204"
    );
    parse_response(&receive(
        stream,
        &path,
        MAX_RESPONSE,
        Duration::from_secs(7),
    )?)
}

pub(super) fn controller(generation: &str) -> io::Result<UnixStream> {
    let directory = control_directory()?;
    let socket = format!("/proc/self/fd/{}/{generation}.sock", directory.as_raw_fd());
    let metadata = fs::symlink_metadata(&socket)?;
    if !metadata.file_type().is_socket() || metadata.uid() != 0 {
        return Err(refused("untrusted World controller socket"));
    }
    let stream = UnixStream::connect(socket)?;
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    } != 0
        || credentials.uid != 0
        || fs::read_link(format!("/proc/{}/exe", credentials.pid))? != Path::new(CORE)
    {
        return Err(refused("World controller process changed"));
    }
    Ok(stream)
}

fn response_body(bytes: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let boundary = bytes
        .windows(4)
        .position(|v| v == b"\r\n\r\n")
        .ok_or_else(|| refused("invalid World controller response"))?;
    let headers = std::str::from_utf8(&bytes[..boundary])
        .map_err(|_| refused("invalid World controller headers"))?;
    let mut lines = headers.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.strip_prefix("HTTP/1.1 "))
        .and_then(|line| line.split_whitespace().next())
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| refused("invalid World controller status"))?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| refused("invalid World controller header"))?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(refused("unsupported World controller transfer"));
            }
            chunked = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(refused("duplicate World controller length"));
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| refused("invalid World controller length"))?,
            );
        }
    }
    let body = &bytes[boundary + 4..];
    if chunked {
        if length.is_some() {
            return Err(refused("ambiguous World controller response"));
        }
        let mut position = 0;
        let mut decoded = Vec::new();
        loop {
            let line_end = body[position..]
                .windows(2)
                .position(|v| v == b"\r\n")
                .ok_or_else(|| refused("truncated World controller chunk"))?;
            let text = std::str::from_utf8(&body[position..position + line_end])
                .map_err(|_| refused("invalid World controller chunk"))?;
            if text.is_empty() || text.len() > 8 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(refused("invalid World controller chunk"));
            }
            let size = usize::from_str_radix(text, 16)
                .map_err(|_| refused("invalid World controller chunk"))?;
            position += line_end + 2;
            if size == 0 {
                if body.get(position..) != Some(b"\r\n") {
                    return Err(refused("invalid World controller trailers"));
                }
                return Ok((status, decoded));
            }
            let end = position
                .checked_add(size)
                .filter(|end| *end <= body.len())
                .ok_or_else(|| refused("truncated World controller chunk"))?;
            if body.get(end..end + 2) != Some(b"\r\n") {
                return Err(refused("truncated World controller chunk"));
            }
            decoded.extend_from_slice(&body[position..end]);
            position = end + 2;
        }
    }
    if length.is_some_and(|length| length != body.len()) {
        return Err(refused("truncated World controller response"));
    }
    Ok((status, body.to_vec()))
}

fn parse_response(bytes: &[u8]) -> io::Result<Option<u64>> {
    let (status, body) = response_body(bytes)?;
    match status {
        200 => {
            let value: serde_json::Value = serde_json::from_slice(&body)?;
            value["delay"]
                .as_u64()
                .filter(|n| (1..=5000).contains(n))
                .map(Some)
                .ok_or_else(|| refused("invalid World delay result"))
        }
        503 | 504 => Ok(None),
        404 => Err(changed()),
        _ => Err(refused("World controller refused test")),
    }
}

fn observations(generation: &str) -> io::Result<serde_json::Value> {
    let mut cache = OBSERVED
        .lock()
        .map_err(|_| refused("World observation unavailable"))?;
    if let Some((id, at, value)) = cache.as_ref()
        && id == generation
        && at.elapsed() < Duration::from_secs(1)
    {
        return Ok(value.clone());
    }
    let bytes = receive(
        controller(generation)?,
        "/proxies",
        16 * 1024 * 1024,
        Duration::from_secs(3),
    )?;
    let (status, body) = response_body(&bytes)?;
    if status != 200 {
        return Err(refused("World observation refused"));
    }
    let value: serde_json::Value = serde_json::from_slice(&body)?;
    let proxies = value["proxies"]
        .as_object()
        .filter(|v| v.len() <= 10_140)
        .ok_or_else(|| refused("invalid World observation"))?;
    // Keep only public IDs, current choices and numeric delay history. Discard
    // controller-specific configuration, URLs and other private metadata.
    let mut safe = serde_json::Map::new();
    for (id, proxy) in proxies.iter().filter(|(id, _)| valid_target(id)) {
        let now = proxy["now"].as_str().filter(|id| valid_target(id));
        let delay = proxy["history"]
            .as_array()
            .and_then(|h| h.last())
            .and_then(|h| h["delay"].as_u64())
            .filter(|n| (1..=60_000).contains(n));
        safe.insert(id.clone(), serde_json::json!({"now":now,"delay":delay}));
    }
    let value = serde_json::Value::Object(safe);
    *cache = Some((generation.into(), Instant::now(), value.clone()));
    Ok(value)
}

pub(super) fn observe_groups(value: &mut serde_json::Value, generation: &str) -> io::Result<()> {
    let observed = observations(generation)?;
    let targets = value.as_object_mut().and_then(|v| v.remove("targets"));
    if let Some(groups) = value["groups"].as_array_mut() {
        let targets = targets
            .as_ref()
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| refused("World target labels unavailable"))?;
        for group in groups {
            let id = group["id"]
                .as_str()
                .ok_or_else(|| refused("invalid World group"))?
                .to_owned();
            if group["type"] == "load-balance" {
                group["selectionAvailable"] = false.into();
                continue;
            }
            let selected = observed[&id]["now"]
                .as_str()
                .and_then(|id| targets.get(id))
                .ok_or_else(|| refused("World group selection unavailable"))?
                .clone();
            let mut final_id = selected["id"]
                .as_str()
                .ok_or_else(|| refused("invalid World selected target"))?
                .to_owned();
            let mut seen = std::collections::HashSet::new();
            while final_id.starts_with('G') {
                if !seen.insert(final_id.clone()) || seen.len() > 128 {
                    return Err(refused("cyclic World observation"));
                }
                let Some(next) = observed[&final_id]["now"].as_str() else {
                    break;
                };
                final_id = next.to_owned();
            }
            group["selected"] = selected;
            group["finalTarget"] = targets
                .get(&final_id)
                .ok_or_else(|| refused("unknown World final target"))?
                .clone();
            group["selectionAvailable"] = true.into();
        }
    }
    if let Some(members) = value["members"].as_array_mut() {
        for member in members {
            let id = member["id"].as_str().unwrap_or_default().to_owned();
            member["delay"] = observed[&id]["delay"].clone();
        }
    }
    Ok(())
}

pub(super) fn world_runtime_connections(generation: &str) -> io::Result<serde_json::Value> {
    if !valid_generation(generation) {
        return Err(refused("invalid World generation"));
    }
    let home = Home::open(false)?;
    let policy = home.policy()?;
    if !policy.enabled || policy.generation.as_deref() != Some(generation) {
        return Err(changed());
    }
    let (status, body) = response_body(&receive(
        controller(generation)?,
        "/connections",
        2 * 1024 * 1024,
        Duration::from_secs(3),
    )?)?;
    if status != 200 {
        return Err(refused("World controller refused connections"));
    }
    let value: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| refused("invalid World connections"))?;
    let items = value["connections"]
        .as_array()
        .filter(|items| items.len() <= 512)
        .ok_or_else(|| refused("invalid World connections"))?;
    let safe = items.iter().map(|item| {
        let text = |value: &serde_json::Value, max: usize| value.as_str()
            .filter(|value| value.len() <= max && !value.chars().any(char::is_control))
            .map(str::to_owned);
        let metadata = &item["metadata"];
        let chains = item["chains"].as_array().map(|chains| chains.iter()
            .filter_map(|chain| text(chain, 128)).take(16).collect::<Vec<_>>())
            .unwrap_or_default();
        serde_json::json!({
            "id": text(&item["id"], 128),
            "target": text(&metadata["host"], 256).or_else(|| text(&metadata["destinationIP"], 64)),
            "source": text(&metadata["sourceIP"], 64),
            "network": text(&metadata["network"], 16),
            "rule": text(&item["rule"], 256),
            "chains": chains,
            "upload": item["upload"].as_u64().unwrap_or(0),
            "download": item["download"].as_u64().unwrap_or(0),
            "start": text(&item["start"], 64),
        })
    }).collect::<Vec<_>>();
    Ok(serde_json::json!({"schemaVersion":1,"generation":generation,"connections":safe}))
}

pub fn world_runtime_delay(
    generation: &str,
    target: &str,
    allowed: impl Fn() -> bool,
) -> io::Result<serde_json::Value> {
    if !valid_generation(generation) || !valid_target(target) || !allowed() {
        return Err(refused("invalid World test"));
    }
    let _permit = Permit::acquire()?;
    let home = Home::open(false)?;
    let policy = home.policy()?;
    if !policy.enabled || policy.generation.as_deref() != Some(generation) {
        return Err(changed());
    }
    let runtime = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(RUNTIME)?;
    let meta = runtime.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o7777 != 0o700 {
        return Err(refused("untrusted World controller directory"));
    }
    targets(&runtime, generation, target)?;
    let stream = controller(generation)?;
    // No repeated /proc enumeration, core hashing or network mutation for each node.
    let delay = if target == "REJECT" {
        None
    } else {
        exchange(stream, target)?
    };
    if let Ok(mut cache) = OBSERVED.lock() {
        *cache = None;
    }
    let current = home.policy()?;
    if current.generation != policy.generation || !current.enabled || !allowed() {
        return Err(changed());
    }
    home.validate()?;
    Ok(serde_json::json!({"schemaVersion":1,"generation":generation,"target":target,"delay":delay}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delay_results_do_not_treat_timeout_as_zero_or_accept_unbounded_output() {
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"delay\":43}").unwrap(),
            Some(43)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 504 Gateway Timeout\r\n\r\n{}").unwrap(),
            None
        );
        for response in [
            b"HTTP/1.1 200 OK\r\n\r\n{\"delay\":0}".as_slice(),
            b"HTTP/1.1 200 OK\r\n\r\n{\"delay\":5001}",
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}",
        ] {
            assert!(parse_response(response).is_err());
        }
        assert_eq!(
            parse_response(b"HTTP/1.1 404 Not Found\r\n\r\n{}")
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
    }
    #[test]
    fn test_target_is_an_opaque_current_name_never_an_endpoint() {
        assert!(valid_target(&format!("N{}", "a".repeat(64))));
        assert!(valid_target("DIRECT"));
        for target in ["../configs", "https://example.com", "n012", "World", "\r\n"] {
            assert!(!valid_target(target));
        }
    }
    #[test]
    fn large_controller_snapshots_support_bounded_chunked_bodies() {
        assert_eq!(response_body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{\"dela\r\n6\r\ny\":43}\r\n0\r\n\r\n").unwrap().1, b"{\"delay\":43}");
        for bad in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffff\r\nx",
        ] {
            assert!(response_body(bad).is_err());
        }
    }
    #[test]
    fn unix_controller_receives_only_fixed_url_and_timeout() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            let mut buffer = [0; 1024];
            let read = server.read(&mut buffer).unwrap();
            let request = std::str::from_utf8(&buffer[..read]).unwrap();
            assert!(request.starts_with("GET /proxies/DIRECT/delay?"));
            assert!(request.contains("timeout=5000&expected=204"));
            server.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"delay\":27}").unwrap();
        });
        assert_eq!(exchange(client, "DIRECT").unwrap(), Some(27));
        worker.join().unwrap();
    }

    #[test]
    fn controller_slow_response_has_one_total_deadline() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            let mut bytes = [0; 1024];
            let _ = server.read(&mut bytes);
            for _ in 0..20 {
                if server.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let at = Instant::now();
        assert!(receive(client, "/proxies", 8192, Duration::from_millis(60)).is_err());
        assert!(at.elapsed() < Duration::from_millis(250));
        worker.join().unwrap();
    }
}
