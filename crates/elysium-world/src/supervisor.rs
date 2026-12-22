//! Native lifetime owner. The HTTP gateway must authorize before invoking it.
use crate::{
    OnProxyFailure,
    core::{self, MihomoConfiguration},
    routing::{self, NetworkSession},
    subscription::{PersistentStore, SourceId},
};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read},
    net::IpAddr,
    num::NonZeroU64,
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}
struct Signals(libc::sighandler_t, libc::sighandler_t);
impl Signals {
    fn install() -> io::Result<Self> {
        STOP.store(false, Ordering::Relaxed);
        let term = unsafe { libc::signal(libc::SIGTERM, stop_signal as *const () as usize) };
        if term == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
        let int = unsafe { libc::signal(libc::SIGINT, stop_signal as *const () as usize) };
        if int == libc::SIG_ERR {
            unsafe { libc::signal(libc::SIGTERM, term) };
            return Err(io::Error::last_os_error());
        }
        Ok(Self(term, int))
    }
}
impl Drop for Signals {
    fn drop(&mut self) {
        unsafe {
            libc::signal(libc::SIGTERM, self.0);
            libc::signal(libc::SIGINT, self.1);
        }
    }
}

struct Core(Child, bool);
impl Core {
    fn stop(&mut self) -> io::Result<()> {
        if self.1 {
            return Ok(());
        }
        if self.0.try_wait()?.is_some() {
            self.1 = true;
            return Ok(());
        }
        if unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if self.0.try_wait()?.is_some() {
                self.1 = true;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.0.kill()?;
        self.0.wait()?;
        self.1 = true;
        Ok(())
    }
}
impl Drop for Core {
    fn drop(&mut self) {
        if !self.1 {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn read_bounded(path: impl AsRef<Path>) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err(io::Error::other("World observation exceeded limit"));
    }
    String::from_utf8(bytes).map_err(io::Error::other)
}
fn core_ready(pid: u32) -> io::Result<bool> {
    let inodes: HashSet<String> = fs::read_dir(format!("/proc/{pid}/fd"))?
        .filter_map(Result::ok)
        .filter_map(|entry| fs::read_link(entry.path()).ok())
        .filter_map(|path| {
            path.to_str()
                .and_then(|text| {
                    text.strip_prefix("socket:[")
                        .and_then(|text| text.strip_suffix(']'))
                })
                .map(str::to_owned)
        })
        .collect();
    let mut tcp = HashSet::new();
    let mut udp = HashSet::new();
    for name in ["tcp", "tcp6", "udp", "udp6"] {
        let input = read_bounded(format!("/proc/net/{name}"))?;
        for line in input.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 10 || !inodes.contains(fields[9]) {
                continue;
            }
            let port = fields[1]
                .rsplit(':')
                .next()
                .and_then(|text| u16::from_str_radix(text, 16).ok());
            if let Some(port) = port {
                if name.starts_with("tcp") && fields[3] == "0A" {
                    tcp.insert(port);
                }
                if name.starts_with("udp") {
                    udp.insert(port);
                }
            }
        }
    }
    Ok([17890, 17893, 17894].iter().all(|port| tcp.contains(port))
        && [17893, 17894].iter().all(|port| udp.contains(port)))
}

pub fn observe(supervisor: u32) -> io::Result<bool> {
    routing::check_platform()?;
    // The OpenWrt kernel exposes process stat records without PROC_CHILDREN.
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Ok(child) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let process = entry.path();
        let Some(identity) = core_process_identity(&process, supervisor) else {
            continue;
        };
        if core_ready(child).unwrap_or(false)
            && routing::overlay_active()?
            && core_process_identity(&process, supervisor) == Some(identity)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn core_process_identity(process: &Path, supervisor: u32) -> Option<u64> {
    if fs::read_link(process.join("exe")).ok()? != Path::new("/usr/lib/elysium/world/mihomo") {
        return None;
    }
    let stat = read_bounded(process.join("stat")).ok()?;
    let (parent, started) = process_parent_and_start(&stat)?;
    (parent == supervisor).then_some(started)
}

fn process_parent_and_start(stat: &str) -> Option<(u32, u64)> {
    let (_, fields) = stat.rsplit_once(") ")?;
    let mut fields = fields.split_whitespace();
    let _state = fields.next()?;
    let parent = fields.next()?.parse().ok()?;
    // Fields 5 through 21 precede the process start time in field 22.
    let started = fields.nth(17)?.parse().ok()?;
    Some((parent, started))
}

pub struct Options<'a> {
    pub state: &'a Path,
    pub source: &'a SourceId,
    pub core: &'a Path,
    pub runtime: &'a Path,
    pub network: &'a Path,
    pub failure: OnProxyFailure,
    pub resolvers: &'a [IpAddr],
    pub retain_policy_on_stop: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Stopped,
    CoreExited,
    PlatformChanged,
}

/// Reports readiness after the owned process opened every required socket and
/// the overlay was installed. Callback output must remain credential-free.
pub fn run(options: Options<'_>, on_ready: impl FnOnce(NonZeroU64, u32)) -> io::Result<Outcome> {
    routing::check_platform()?;
    if options.state == options.runtime
        || options.state == options.network
        || options.runtime == options.network
    {
        return Err(io::Error::other(
            "World private directories must be distinct",
        ));
    }
    let _signals = Signals::install()?;
    let mut network = NetworkSession::open(options.network)?;
    network.recover(false)?;
    let storage = PersistentStore::open(options.state).map_err(io::Error::other)?;
    let store = storage.load().map_err(io::Error::other)?;
    let mut configuration =
        MihomoConfiguration::for_runtime_route(&store, options.source, options.resolvers)
            .map_err(io::Error::other)?;
    // The directory is opened as private (0700) by check(). No TCP API is
    // exposed. Only the authenticated gateway reaches this local socket.
    let control = Path::new("/tmp/elysium-world-control");
    drop(PersistentStore::open(control).map_err(io::Error::other)?);
    configuration
        .set_controller_unix(&control.join(
            format!("{}.sock", options.state.file_name().unwrap_or_default().to_string_lossy()),
        ))
        .map_err(io::Error::other)?;
    drop(storage);
    drop(store);
    let file = configuration
        .check(options.core, options.runtime)
        .map_err(io::Error::other)?;
    drop(configuration);
    if STOP.load(Ordering::Relaxed) {
        network.recover(!options.retain_policy_on_stop)?;
        return Ok(Outcome::Stopped);
    }
    let mut random = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let lease = NonZeroU64::new(u64::from_ne_bytes(random))
        .ok_or_else(|| io::Error::other("World activation identity unavailable"))?;
    let result = (|| {
        network.prepare(lease, options.failure)?;
        core::check_binary(options.core).map_err(io::Error::other)?;
        let mut command = Command::new(options.core);
        command
            .args(["-d"])
            .arg(options.runtime)
            .arg("-f")
            .arg(file)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("HOME", options.runtime)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let parent = unsafe { libc::getpid() };
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::Error::other(
                        "World supervisor exited before core execution",
                    ));
                }
                Ok(())
            });
        }
        let mut child = Core(command.spawn()?, false);
        eprintln!("elysium-world: core started");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if STOP.load(Ordering::Relaxed) {
                network.recover(!options.retain_policy_on_stop)?;
                child.stop()?;
                return Ok(Outcome::Stopped);
            }
            if child.0.try_wait()?.is_some() {
                child.1 = true;
                eprintln!("elysium-world: core exited during startup");
                return Ok(Outcome::CoreExited);
            }
            if core_ready(child.0.id()).unwrap_or(false) {
                eprintln!("elysium-world: core listeners ready");
                break;
            }
            if Instant::now() >= deadline {
                eprintln!("elysium-world: core readiness timed out");
                return Err(io::Error::other(
                    "World core did not open its required listeners",
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        network.activate()?;
        on_ready(lease, child.0.id());
        let mut platform_check = Instant::now();
        loop {
            if STOP.load(Ordering::Relaxed) {
                network.recover(!options.retain_policy_on_stop)?;
                child.stop()?;
                eprintln!("elysium-world: core stopped");
                return Ok(Outcome::Stopped);
            }
            if child.0.try_wait()?.is_some() {
                child.1 = true;
                eprintln!("elysium-world: core exited");
                return Ok(Outcome::CoreExited);
            }
            if platform_check.elapsed() >= Duration::from_millis(250) {
                if routing::check_platform().is_err() {
                    child.stop()?;
                    return Ok(Outcome::PlatformChanged);
                }
                platform_check = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    })();
    let cleanup =
        network.recover(matches!(result, Ok(Outcome::Stopped)) && !options.retain_policy_on_stop);
    cleanup?;
    result
}

#[cfg(test)]
mod tests {
    use super::process_parent_and_start;

    #[test]
    fn stat_identifies_parent_and_start_even_with_a_parenthesis_in_the_name() {
        let stat = format!("5189 (core) worker) S 5084{} 787 0", " 0".repeat(17));
        assert_eq!(process_parent_and_start(&stat), Some((5084, 787)));
        assert_eq!(process_parent_and_start("5189 (mihomo) S 5084"), None);
    }
}
