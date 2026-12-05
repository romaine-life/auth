//! Opening the sign-in page: the Go's browser.go, browser_windows.go and browser_other.go.

use at_language::{OutsideOpen, Program, World, WorldError};

use crate::Error;

/// Go's openBrowser: the sign-in page opened. In a world it is handed to the PC by the world
/// romaine-auth runs in (OutsideOpen), outside every job the world holds, so the browser is
/// no longer the world's and outlives the pane that asked (kb
/// ordos-windows-apps-handed-to-windows). A romaine-auth in no world (a task or service past
/// the fence) has no container to leave and opens it as the PC does.
pub(super) fn open_browser(target: &str) -> Result<(), Error> {
    if let Some(open) = crate::seams::program("COMPARE_OPEN") {
        return crate::seams::run_quiet(&open, &[target]);
    }
    let mine = match World::connect_caller() {
        Ok(mine) => mine,
        // Go's ErrNoWorld, alone or with the worlds it couldn't ask.
        Err(WorldError::Closed(why)) if why.starts_with("this process is in no world") => {
            return open_outside_world(target);
        }
        Err(e) => return Err(e.to_string().into()),
    };
    mine.world.outside_open(OutsideOpen {
        program: Some(Program {
            argv: vec![target.to_string()],
            ..Default::default()
        }),
    })?;
    Ok(())
}

/// The page opened by Windows' shell, as ShellExecute's "open" does it, on a thread with COM
/// initialized for it.
#[cfg(windows)]
fn open_outside_world(target: &str) -> Result<(), Error> {
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let target: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
    let verb: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
    std::thread::scope(|s| {
        s.spawn(|| {
            // S_FALSE (1) also initializes COM and needs its CoUninitialize.
            let hr = unsafe {
                CoInitializeEx(
                    std::ptr::null(),
                    (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
                )
            };
            if hr < 0 {
                return Err(goos::os_text(&std::io::Error::from_raw_os_error(hr)).into());
            }
            let h = unsafe {
                ShellExecuteW(
                    std::ptr::null_mut(),
                    verb.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    SW_SHOWNORMAL,
                )
            };
            let failed = (h as isize) <= 32;
            let err = std::io::Error::last_os_error();
            unsafe { CoUninitialize() };
            if failed {
                return Err(goos::os_text(&err).into());
            }
            Ok(())
        })
        .join()
        .unwrap_or_else(|_| Err("opening the browser failed".into()))
    })
}

#[cfg(not(windows))]
fn open_outside_world(target: &str) -> Result<(), Error> {
    let program = if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else {
        "xdg-open"
    };
    let status = std::process::Command::new(program).arg(target).status()?;
    if !status.success() {
        return Err(format!("exit status {}", status.code().unwrap_or(-1)).into());
    }
    Ok(())
}
