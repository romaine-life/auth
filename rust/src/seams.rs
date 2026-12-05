//! The comparison's stand-ins (tests/compare.rs). A build with the `compare` feature runs
//! the programs and changes the folders the environment names in place of the machine's own
//! (sshd's folder, ssh, sshd, id, the browser); without it every one is the real thing, as in
//! the Go program. The Go side of the comparison is built with the same names.

use crate::Error;

/// The stand-in the environment names under `name`, in a comparison build only.
pub(crate) fn program(name: &str) -> Option<String> {
    if cfg!(feature = "compare") {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    } else {
        let _ = name;
        None
    }
}

/// A stand-in for a program romaine-auth runs and waits on, its output dropped.
pub(crate) fn run_quiet(program: &str, args: &[&str]) -> Result<(), Error> {
    let status = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if !status.success() {
        return Err(format!("exit status {}", status.code().unwrap_or(-1)).into());
    }
    Ok(())
}
