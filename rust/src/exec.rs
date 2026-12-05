//! Go's os/exec as the Go program used it: a program found on PATH as `exec.LookPath` finds
//! it (PATHEXT on Windows, so `az` is `az.cmd`), run under a context that kills it when the
//! context ends (`exec.CommandContext`), and its failure in Go's words.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::{Arc, Mutex};

use authclient::Cancel;

/// Go's `exec.LookPath`, failing in Go's words.
pub(crate) fn look_path(name: &str) -> Result<PathBuf, String> {
    let not_found = || {
        if cfg!(windows) {
            format!(
                "exec: {}: executable file not found in %PATH%",
                gostrings::strconv::quote(name)
            )
        } else {
            format!(
                "exec: {}: executable file not found in $PATH",
                gostrings::strconv::quote(name)
            )
        }
    };
    let has_sep = if cfg!(windows) {
        name.contains(['\\', '/', ':'])
    } else {
        name.contains('/')
    };
    if has_sep {
        return find_executable(Path::new(name)).ok_or_else(|| {
            format!(
                "exec: {}: {}",
                gostrings::strconv::quote(name),
                missing_text()
            )
        });
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        if dir.as_os_str().is_empty() || dir.is_relative() {
            continue;
        }
        if let Some(found) = find_executable(&dir.join(name)) {
            return Ok(found);
        }
    }
    Err(not_found())
}

fn missing_text() -> &'static str {
    if cfg!(windows) {
        "The system cannot find the file specified."
    } else {
        "no such file or directory"
    }
}

#[cfg(windows)]
fn find_executable(path: &Path) -> Option<PathBuf> {
    let exts: Vec<String> = match std::env::var("PATHEXT") {
        Ok(v) if !v.is_empty() => v
            .split(';')
            .filter(|e| !e.is_empty())
            .map(|e| {
                let e = e.to_lowercase();
                if e.starts_with('.') {
                    e
                } else {
                    format!(".{e}")
                }
            })
            .collect(),
        _ => [".com", ".exe", ".bat", ".cmd"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    if exts.iter().any(|e| name.ends_with(e.as_str())) && path.is_file() {
        return Some(path.to_path_buf());
    }
    for e in &exts {
        let mut p = path.as_os_str().to_owned();
        p.push(e);
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(not(windows))]
fn find_executable(path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::metadata(path).ok()?;
    (m.is_file() && m.permissions().mode() & 0o111 != 0).then(|| path.to_path_buf())
}

/// Go's `*exec.ExitError` text for a program that ran and failed.
pub(crate) fn exit_text(status: ExitStatus) -> Option<String> {
    if status.success() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Some(format!("signal: {}", signal_name(sig)));
        }
    }
    Some(format!(
        "exit status {}",
        status.code().unwrap_or(-1) as u32 as i32
    ))
}

#[cfg(unix)]
fn signal_name(sig: i32) -> String {
    let s = unsafe { libc::strsignal(sig) };
    if s.is_null() {
        return format!("signal {sig}");
    }
    let text = unsafe { std::ffi::CStr::from_ptr(s) }
        .to_string_lossy()
        .into_owned();
    // Go's table spells them in lower case ("killed", "terminated").
    text.to_lowercase()
}

/// Waits for `child`, killing it once `cancel` ends, as `exec.CommandContext` does.
pub(crate) fn wait_under(cancel: &Cancel, child: Child) -> std::io::Result<ExitStatus> {
    let child = Arc::new(Mutex::new(child));
    let watch = cancel.child();
    let killer = {
        let (child, watch) = (child.clone(), watch.clone());
        std::thread::spawn(move || {
            watch.wait();
            if let Ok(mut c) = child.lock()
                && matches!(c.try_wait(), Ok(None))
            {
                let _ = c.kill();
            }
        })
    };
    let status = loop {
        // try_wait under the lock, waiting outside it so the killer can take it.
        if let Some(s) = child.lock().unwrap().try_wait()? {
            break s;
        }
        let id = child.lock().unwrap().id();
        wait_pid(id);
    };
    watch.cancel();
    let _ = killer.join();
    Ok(status)
}

/// Blocks until the process ends, without reaping it.
#[cfg(windows)]
fn wait_pid(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if h.is_null() {
            std::thread::sleep(std::time::Duration::from_millis(20));
            return;
        }
        WaitForSingleObject(h, INFINITE);
        CloseHandle(h);
    }
}

#[cfg(unix)]
fn wait_pid(pid: u32) {
    // waitid with WNOWAIT leaves the child to try_wait.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOWAIT,
        );
    }
}

/// Go's `cmd.Run()` on a prepared command under `cancel`: the program's failure in Go's
/// words.
pub(crate) fn run(cancel: &Cancel, cmd: &mut Command) -> Result<(), String> {
    if cancel.ended().is_some() {
        return Err(cancel.ended().map(|e| e.to_string()).unwrap_or_default());
    }
    let child = cmd.spawn().map_err(|e| goos::os_text(&e))?;
    let status = wait_under(cancel, child).map_err(|e| goos::os_text(&e))?;
    match exit_text(status) {
        Some(text) => Err(text),
        None => Ok(()),
    }
}

/// Go's `cmd.CombinedOutput()` under `cancel`: standard output and error in one buffer, in
/// the order written, and the failure in Go's words.
pub(crate) fn combined_output(cancel: &Cancel, cmd: &mut Command) -> (Vec<u8>, Result<(), String>) {
    if let Some(e) = cancel.ended() {
        return (Vec::new(), Err(e.to_string()));
    }
    let (mut reader, writer) = match std::io::pipe() {
        Ok(p) => p,
        Err(e) => return (Vec::new(), Err(goos::os_text(&e))),
    };
    let err_writer = match writer.try_clone() {
        Ok(w) => w,
        Err(e) => return (Vec::new(), Err(goos::os_text(&e))),
    };
    cmd.stdout(writer).stderr(err_writer);
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (Vec::new(), Err(goos::os_text(&e))),
    };
    // The command holds the pipe's writing ends until it is dropped.
    drop(std::mem::replace(cmd, Command::new("")));
    let collector = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = std::io::Read::read_to_end(&mut reader, &mut out);
        out
    });
    let status = wait_under(cancel, child);
    let out = collector.join().unwrap_or_default();
    match status {
        Err(e) => (out, Err(goos::os_text(&e))),
        Ok(s) => match exit_text(s) {
            Some(text) => (out, Err(text)),
            None => (out, Ok(())),
        },
    }
}
