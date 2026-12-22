//! Opt-in native development backend, separate from the installed World service.
use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::Command;

pub(super) const USAGE: &str = "elysium-world core-lab run <absolute-settings> | ctl <absolute-socket> status|select GROUP MEMBER|apply PROFILE|refresh";

fn command(executable: &Path, arguments: &[OsString]) -> io::Result<Command> {
    let mut child = Command::new(executable.with_file_name("world-core"));
    match arguments {
        [op, settings] if op == "run" && Path::new(settings).is_absolute() => {
            child.arg(settings);
        }
        [op, socket, _, ..] if op == "ctl" && Path::new(socket).is_absolute() => {
            // Pass names verbatim. The core validates every operation and owns its receipt.
            child.args(arguments);
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
    Ok(child)
}

#[cfg(target_os = "linux")]
pub(super) fn execute(arguments: &[OsString]) -> std::process::ExitCode {
    use std::os::unix::process::CommandExt;
    let result = std::env::current_exe().and_then(|path| command(&path, arguments));
    let error = match result {
        // Keep the core's PID, signal handling, diagnostics, JSON output, and exit status.
        Ok(mut child) => child.exec(),
        Err(error) => error,
    };
    eprintln!("World core-lab: {error}");
    std::process::ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn uses_only_the_sibling_core_and_preserves_every_argument() {
        let directory = std::env::current_dir().unwrap();
        let executable = directory.join("elysium-world");
        let socket = directory.join("control.sock").into_os_string();
        let config = directory.join("settings.json").into_os_string();
        let launch = command(&executable, &["run".into(), config.clone()]).unwrap();
        assert_eq!(
            launch.get_program(),
            directory.join("world-core").as_os_str()
        );
        assert_eq!(launch.get_args().collect::<Vec<_>>(), [&config]);
        for operation in [
            vec!["status"],
            vec!["select", "前置 节点", "JP | 02"],
            vec!["refresh"],
            vec!["apply", "Tokyo Work"],
        ] {
            let mut args = vec!["ctl".into(), socket.clone()];
            args.extend(operation.into_iter().map(OsString::from));
            let request = command(&executable, &args).unwrap();
            assert_eq!(request.get_program(), launch.get_program());
            assert_eq!(
                request.get_args().collect::<Vec<_>>(),
                args.iter()
                    .map(OsString::as_os_str)
                    .collect::<Vec<&OsStr>>()
            );
        }
    }

    #[test]
    fn missing_or_relative_endpoints_are_rejected() {
        for argv in [
            vec!["ctl", "relative.sock", "refresh"],
            vec!["run"],
            vec!["run", "relative.json"],
        ] {
            let arguments = argv.into_iter().map(OsString::from).collect::<Vec<_>>();
            assert!(command(Path::new("elysium-world"), &arguments).is_err());
        }
    }
}
