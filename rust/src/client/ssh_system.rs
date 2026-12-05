//! What SSH host setup asks of the system: the Go's ssh-reload_*.go and ssh-security_*.go,
//! its host paths and `os.Hostname`.

use authclient::Cancel;

use crate::Error;

/// Go's hostPaths: the host's sshd configuration folder and sshd program.
pub(crate) fn host_paths() -> (String, String) {
    if let (Some(root), Some(sshd)) = (
        crate::seams::program("COMPARE_SSH_ROOT"),
        crate::seams::program("COMPARE_SSHD"),
    ) {
        return (root, sshd);
    }
    if cfg!(windows) {
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        (
            gopath::join(&[&env("ProgramData"), "ssh"]),
            gopath::join(&[&env("SystemRoot"), "System32", "OpenSSH", "sshd.exe"]),
        )
    } else {
        ("/etc/ssh".to_string(), "/usr/sbin/sshd".to_string())
    }
}

/// Go's os.Hostname.
#[cfg(windows)]
pub(crate) fn hostname() -> Result<String, Error> {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsHostname, GetComputerNameExW,
    };
    let mut buf = vec![0u16; 256];
    let mut n = buf.len() as u32;
    if unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut n) } == 0 {
        let e = std::io::Error::last_os_error();
        return Err(goos::os_text(&e).into());
    }
    Ok(String::from_utf16_lossy(&buf[..n as usize]))
}

#[cfg(unix)]
pub(crate) fn hostname() -> Result<String, Error> {
    // Go reads /proc/sys/kernel/hostname on Linux, else uname's nodename.
    if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let s = s.trim_end_matches('\n');
        if !s.is_empty() {
            return Ok(s.to_string());
        }
    }
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let name = unsafe { std::ffi::CStr::from_ptr(u.nodename.as_ptr()) };
    Ok(name.to_string_lossy().into_owned())
}

/// Go's requireHostAdmin.
#[cfg(windows)]
pub(crate) fn require_host_admin() -> Result<(), Error> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let elevated = unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            false
        } else {
            let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut n = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut e as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut n,
            );
            CloseHandle(token);
            ok != 0 && e.TokenIsElevated != 0
        }
    };
    if !elevated {
        return Err("SSH host setup requires an elevated administrator".into());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn require_host_admin() -> Result<(), Error> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("SSH host setup requires root".into());
    }
    Ok(())
}

/// Go's protectHostPath: SYSTEM and Administrators alone, inherited by what a folder holds.
#[cfg(windows)]
pub(crate) fn protect_host_path(path: &str, directory: bool) -> Result<(), Error> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    let inheritance = if directory { "OICI" } else { "" };
    let sddl = format!("D:P(A;{inheritance};FA;;;SY)(A;{inheritance};FA;;;BA)");
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let sddl = wide(&sddl);
    let errno = |code: u32| -> Error {
        goos::os_text(&std::io::Error::from_raw_os_error(code as i32)).into()
    };
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(goos::os_text(&std::io::Error::last_os_error()).into());
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut acl: *mut ACL = std::ptr::null_mut();
        if GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) == 0 {
            let e = std::io::Error::last_os_error();
            LocalFree(sd as _);
            return Err(goos::os_text(&e).into());
        }
        let path = wide(path);
        let rc = SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl,
            std::ptr::null(),
        );
        LocalFree(sd as _);
        if rc != 0 {
            return Err(errno(rc));
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn protect_host_path(path: &str, directory: bool) -> Result<(), Error> {
    chmod(path, if directory { 0o755 } else { 0o644 })
}

/// Go's os.Chmod, failing in Go's words.
#[cfg(unix)]
pub(crate) fn chmod(path: &str, mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| goos::path_error("chmod", path, e).into())
}

/// Go's reloadSSH on Windows: sshd stopped and started again through the service manager,
/// within 15 seconds of its stop.
#[cfg(windows)]
pub(crate) fn reload_ssh(cancel: &Cancel) -> Result<(), Error> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
        SERVICE_STATUS, SERVICE_STOPPED, StartServiceW,
    };
    let last = || -> Error { goos::os_text(&std::io::Error::last_os_error()).into() };
    unsafe {
        let m = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if m.is_null() {
            return Err(last());
        }
        let name: Vec<u16> = "sshd".encode_utf16().chain(Some(0)).collect();
        let s = OpenServiceW(m, name.as_ptr(), SERVICE_ALL_ACCESS);
        if s.is_null() {
            let e = last();
            CloseServiceHandle(m);
            return Err(e);
        }
        let result = (|| -> Result<(), Error> {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            if QueryServiceStatus(s, &mut status) == 0 {
                return Err(last());
            }
            if status.dwCurrentState == SERVICE_RUNNING
                && ControlService(s, SERVICE_CONTROL_STOP, &mut status) == 0
            {
                return Err(last());
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            while std::time::Instant::now() < deadline {
                let mut state: SERVICE_STATUS = std::mem::zeroed();
                if QueryServiceStatus(s, &mut state) == 0 {
                    return Err(last());
                }
                if state.dwCurrentState == SERVICE_STOPPED {
                    if StartServiceW(s, 0, std::ptr::null()) == 0 {
                        return Err(last());
                    }
                    return Ok(());
                }
                if let Err(e) = cancel.sleep(std::time::Duration::from_millis(100)) {
                    return Err(e.to_string().into());
                }
            }
            Err("sshd did not stop for configuration reload".into())
        })();
        CloseServiceHandle(s);
        CloseServiceHandle(m);
        result
    }
}

/// Go's reloadSSH on Linux: systemd reloads ssh.service, else sshd.service.
#[cfg(target_os = "linux")]
pub(crate) fn reload_ssh(cancel: &Cancel) -> Result<(), Error> {
    for unit in ["ssh.service", "sshd.service"] {
        if let Ok(path) = crate::exec::look_path("systemctl") {
            let mut cmd = std::process::Command::new(path);
            cmd.args(["reload", unit]);
            if crate::exec::run(cancel, &mut cmd).is_ok() {
                return Ok(());
            }
        }
    }
    Err("SSH configuration installed but systemd could not reload ssh/sshd".into())
}

/// macOS socket activation launches a new sshd with the current config per connection.
#[cfg(target_os = "macos")]
pub(crate) fn reload_ssh(_cancel: &Cancel) -> Result<(), Error> {
    Ok(())
}
