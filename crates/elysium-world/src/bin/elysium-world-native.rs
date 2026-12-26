//! Forward the entire preparation transaction to a capable signed World core.
//! Older installed cores still need the system's compatibility implementation.
use std::io;

#[cfg(target_os = "linux")]
fn main() -> io::Result<()> {
    use std::{os::unix::process::CommandExt, path::Path, process::Command};

    let core = Path::new("/usr/lib/elysium/world/world-core");
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if core.try_exists()? {
        let probe = Command::new(core)
            .args(["supports", "native-prepare-v1"])
            .output()?;
        if probe.status.success() {
            if probe.stdout != b"native-prepare-v1\n" {
                return Err(io::Error::other("unexpected World preparation protocol"));
            }
            // Never retry a rejected candidate with a different implementation.
            return Err(Command::new(core)
                .arg("native-prepare-v1")
                .args(args)
                .exec());
        }
        // Legacy cores report invalid multi-argument commands as a usage error.
        if probe.status.code() != Some(1)
            || !String::from_utf8_lossy(&probe.stderr).contains("usage: world-core ")
        {
            return Err(io::Error::other(
                "World preparation capability check failed",
            ));
        }
    }
    elysium_world::native_prepare::run(&args)
}

#[cfg(not(target_os = "linux"))]
fn main() -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Linux required"))
}
