//! romaine-auth: a home machine's own commands with auth.romaine.life. It enrolls the
//! machine, signs a person in, makes tokens for other tools, calls OpenBao and OpenProject as
//! the machine, opens SSH with a short-lived certificate, installs SSH trust on a host, asks
//! for Azure and break-glass grants and decides them, enrolls the agents' own account, joins
//! the tailnet and keeps the PC sign-in certificate. Each part is the Go program's
//! (app/romaine-auth and internal/client before AUT-18) carried over one function at a time,
//! compared with it in tests/compare.rs.
//!
//! In the world it is ordos's romaine-auth role: [`run`] with the role's arguments.

use std::ffi::OsString;
use std::io::{Read, Write};

mod client;
mod cmd;
mod exec;
mod gojs;
mod seams;
mod signal;

/// What a command fails with: printed as `romaine-auth: <it>`, exit 1.
pub(crate) type Error = Box<dyn std::error::Error + Send + Sync>;

/// A failure in these words.
pub(crate) fn fail<T>(text: impl Into<String>) -> Result<T, Error> {
    Err(text.into().into())
}

/// ordos's romaine-auth role: `args` are its arguments, after the role's name. It answers
/// 0, or 1 once it has printed why it failed.
pub fn run(args: Vec<OsString>) -> i32 {
    // Go reads Windows' UTF-16 command line with U+FFFD for a lone surrogate.
    let args: Vec<String> = args
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    match cmd::run(&args) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "romaine-auth: {e}");
            1
        }
    }
}

/// Go's `fmt.Println` to standard output: a failed write is ignored, as Go ignores it.
pub(crate) fn println(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

/// Go's `fmt.Fprint(os.Stderr, ...)`.
pub(crate) fn eprint(text: &str) {
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// Go's `io.ReadAll(io.LimitReader(r, n))`: what was read, or the read's failure.
pub(crate) fn read_limited(r: &mut dyn Read, n: u64) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    Read::take(r, n).read_to_end(&mut out)?;
    Ok(out)
}
