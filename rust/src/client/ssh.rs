//! `romaine-auth ssh`: a fresh key traded for a short-lived certificate, and the system's
//! OpenSSH client run with it, so known-host checks and terminal handling stay OpenSSH's.
//! The Go's ssh.go.

use std::collections::BTreeMap;
use std::io::Write;

use authclient::Cancel;

use super::sshwire::{PublicKey, authorized_key_line, parse_authorized_key, private_key_pem};
use crate::{Error, fail};

/// Go's os.MkdirTemp(dir, prefix + "*"): a new folder in the system's temporary folder.
pub(crate) fn mkdir_temp(prefix: &str) -> Result<String, Error> {
    let dir = goos::temp_dir();
    for _ in 0..10000 {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).map_err(|e| e.to_string())?;
        let name = gopath::join(&[&dir, &format!("{prefix}{}", u32::from_le_bytes(b))]);
        match goos::mkdir(&name, 0o700) {
            Ok(()) => return Ok(name),
            Err(e) if goos::is_exist(&e) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    fail(format!(
        "mkdirtemp {}: too many tries",
        gopath::join(&[&dir, &format!("{prefix}*")])
    ))
}

/// Removes the folder and everything in it when dropped, as Go's `defer os.RemoveAll(dir)`.
struct RemoveAll(String);

impl Drop for RemoveAll {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Go's SSH: `target` reached as `user` with the native client; `tty` asks OpenSSH for a
/// terminal (-t), which an interactive remote command needs.
pub(crate) fn ssh(
    cancel: &Cancel,
    target: &str,
    user: &str,
    tty: bool,
    args: &[String],
) -> Result<(), Error> {
    if target.is_empty() || target.starts_with('-') || user.is_empty() {
        return fail("SSH target and user are required");
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
    let public: [u8; 32] = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let line = authorized_key_line(&public);
    let fields = BTreeMap::from([
        ("audience".to_string(), "ssh".to_string()),
        ("public_key".to_string(), line.trim().to_string()),
        ("target".to_string(), target.to_string()),
        ("user".to_string(), user.to_string()),
    ]);
    let result = authclient::exchange_ctx(cancel, &fields)?;
    match parse_authorized_key(result.certificate.as_bytes()) {
        None => return fail("invalid SSH certificate response"),
        Some((PublicKey::Ed25519Cert(key), _)) if key == public => {}
        Some(_) => return fail("SSH certificate is for a different key"),
    }
    let dir = mkdir_temp("romaine-ssh-")?;
    let _remove = RemoveAll(dir.clone());
    authclient::protect_file(&dir)?;
    let mut check = [0u8; 4];
    getrandom::fill(&mut check).map_err(|e| e.to_string())?;
    let key_path = gopath::join(&[&dir, "identity"]);
    let cert_path = format!("{key_path}-cert.pub");
    let files = [
        (
            key_path.clone(),
            private_key_pem(&seed, &public, u32::from_be_bytes(check)),
        ),
        (
            cert_path.clone(),
            format!("{}\n", result.certificate).into_bytes(),
        ),
    ];
    for (path, data) in files {
        let mut file =
            goos::open_file(&path, goos::O_CREATE | goos::O_EXCL | goos::O_WRONLY, 0o600)?;
        if let Err(e) = authclient::protect_file(&path) {
            drop(file);
            return Err(e);
        }
        let written = file.write_all(&data);
        drop(file);
        written?;
    }
    let binary = match crate::seams::program("COMPARE_SSH") {
        Some(p) => p,
        None if cfg!(windows) => gopath::join(&[
            &std::env::var("SystemRoot").unwrap_or_default(),
            "System32",
            "OpenSSH",
            "ssh.exe",
        ]),
        None => "/usr/bin/ssh".to_string(),
    };
    let mut cmd = std::process::Command::new(&binary);
    cmd.args(ssh_argv(&key_path, &cert_path, user, target, tty, args));
    crate::exec::run(cancel, &mut cmd).map_err(|e| format!("SSH: {e}").into())
}

/// Go's sshArgv: OpenSSH's command line, every option before the target and the remote
/// command after it.
pub(crate) fn ssh_argv(
    key_path: &str,
    cert_path: &str,
    user: &str,
    target: &str,
    tty: bool,
    args: &[String],
) -> Vec<String> {
    let mut argv: Vec<String> = [
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-i",
        key_path,
        "-o",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    argv.push(format!("CertificateFile={cert_path}"));
    if tty {
        argv.push("-t".to_string());
    }
    argv.extend(["-l".to_string(), user.to_string(), target.to_string()]);
    argv.extend(args.iter().cloned());
    argv
}
