//! Fixed local tools with bounded output and a deadline. No command shell.
use std::{
    io::{self, Read},
    os::fd::AsRawFd,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Running(Child, bool);
impl Drop for Running {
    fn drop(&mut self) {
        if !self.1 {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub(crate) fn run(binary: &str, arguments: &[&str]) -> io::Result<Vec<u8>> {
    if !matches!(binary, "/sbin/ip" | "/usr/sbin/nft") {
        return Err(io::Error::other("unapproved World network tool"));
    }
    let child = Command::new(binary)
        .args(arguments)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut running = Running(child, false);
    let mut stream = running
        .0
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing tool output"))?;
    let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut status = None;
    let mut eof = false;
    loop {
        for _ in 0..8 {
            match stream.read(&mut buffer) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(count) => {
                    if bytes.len() + count > 131072 {
                        return Err(io::Error::other("World tool output exceeded limit"));
                    }
                    bytes.extend_from_slice(&buffer[..count]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        if status.is_none() {
            status = running.0.try_wait()?;
            running.1 = status.is_some();
        }
        if let Some(status) = status
            && eof
        {
            return if status.success() {
                Ok(bytes)
            } else {
                Err(io::Error::other("World network tool rejected operation"))
            };
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "World network tool timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
