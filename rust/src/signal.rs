//! Go's `signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)`: an interrupt or a
//! termination ends the command's context instead of the process, so a wait or a call in
//! progress fails with `context canceled` and the command prints that and exits 1.

use std::sync::OnceLock;

use authclient::Cancel;

static RUN: OnceLock<Cancel> = OnceLock::new();

/// The command's context, ended by Ctrl+C (Ctrl+Break, the console closing, logoff or
/// shutdown on Windows; SIGINT or SIGTERM elsewhere).
pub(crate) fn notify() -> Cancel {
    RUN.get_or_init(|| {
        let cancel = Cancel::new();
        install(cancel.clone());
        cancel
    })
    .clone()
}

#[cfg(windows)]
fn install(cancel: Cancel) {
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    };
    static CANCEL: OnceLock<Cancel> = OnceLock::new();
    let _ = CANCEL.set(cancel);
    unsafe extern "system" fn handler(event: u32) -> i32 {
        match event {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => {
                if let Some(c) = CANCEL.get() {
                    c.cancel();
                }
                1
            }
            CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
                if let Some(c) = CANCEL.get() {
                    c.cancel();
                }
                // As Go's runtime does, hold the event until the process has ended, so it
                // ends by its own exit rather than Windows' default.
                loop {
                    std::thread::park();
                }
            }
            _ => 0,
        }
    }
    unsafe {
        SetConsoleCtrlHandler(Some(handler), 1);
    }
}

#[cfg(unix)]
fn install(cancel: Cancel) {
    use signal_hook::consts::{SIGINT, SIGTERM};
    if let Ok(mut signals) = signal_hook::iterator::Signals::new([SIGINT, SIGTERM]) {
        std::thread::spawn(move || {
            for _ in signals.forever() {
                cancel.cancel();
            }
        });
    }
}
