//! `ssh-host --user-scope`: auth's CA trusted for the calling Unix account alone, in its own
//! authorized_keys, the system's SSH configuration untouched. The Go's ssh-user.go.

use authclient::Cancel;

use crate::{Error, fail};

#[cfg_attr(not(unix), allow(dead_code))]
const USER_TRUST_START: &str = "# BEGIN auth.romaine.life account trust";
#[cfg_attr(not(unix), allow(dead_code))]
const USER_TRUST_END: &str = "# END auth.romaine.life account trust";

/// Go's sshAuthorizedKeys: authorized_keys with the managed block, naming `principals` and
/// the CA `key`, in place of any earlier one.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn ssh_authorized_keys(
    original: &str,
    key: &[u8; 32],
    principals: &[String],
) -> Result<String, Error> {
    let mut lines: Vec<&str> = Vec::new();
    let (mut in_block, mut seen) = (false, false);
    for line in original.strip_suffix('\n').unwrap_or(original).split('\n') {
        match line.strip_suffix('\r').unwrap_or(line) {
            USER_TRUST_START => {
                if in_block || seen {
                    return fail("duplicate managed SSH account trust block");
                }
                (in_block, seen) = (true, true);
            }
            USER_TRUST_END => {
                if !in_block {
                    return fail("incomplete managed SSH account trust block");
                }
                in_block = false;
            }
            _ => {
                if !in_block {
                    lines.push(line);
                }
            }
        }
    }
    if in_block {
        return fail("incomplete managed SSH account trust block");
    }
    let mut body = lines.join("\n");
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    Ok(format!(
        "{body}{USER_TRUST_START}\ncert-authority,principals=\"{}\" {}\n{USER_TRUST_END}\n",
        principals.join(","),
        super::sshwire::authorized_key_line(key).trim()
    ))
}

/// Go's InstallSSHUserTrust: only the named principals authorized for the calling Unix
/// account. Existing keys are kept and the system SSH configuration is untouched.
pub(crate) fn install_ssh_user_trust(
    cancel: &Cancel,
    user: &str,
    principals: &[String],
) -> Result<(), Error> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return fail("account SSH trust requires macOS or Linux");
    }
    let id = crate::seams::program("COMPARE_ID").unwrap_or_else(|| "/usr/bin/id".to_string());
    let out = std::process::Command::new(id)
        .arg("-un")
        .stderr(std::process::Stdio::null())
        .output();
    let login = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return fail("cannot determine current OS login"),
    };
    let _ = cancel;
    if user != gostrings::strings::trim_space(&login) {
        return fail("account SSH trust can only be installed for the current OS login");
    }
    let hostname = super::ssh_system::hostname()?;
    super::ssh_host::validate_ssh_principals(user, principals, &hostname, &[])?;
    let key = super::ssh_host::fetch_ssh_ca(cancel)?;
    let home = goos::user_home_dir()?;
    write_ssh_user_trust(&home, &key, principals)
}

#[cfg(unix)]
fn write_ssh_user_trust(home: &str, key: &[u8; 32], principals: &[String]) -> Result<(), Error> {
    let dir = gopath::join(&[home, ".ssh"]);
    if let Err(e) = goos::mkdir(&dir, 0o700)
        && !goos::is_exist(&e)
    {
        return Err(e.into());
    }
    let info = goos::lstat(&dir)?;
    if !info.is_dir() || info.is_symlink() {
        return fail("SSH directory must be a real directory");
    }
    super::ssh_system::chmod(&dir, 0o700)?;
    let path = gopath::join(&[&dir, "authorized_keys"]);
    let original = match goos::lstat(&path) {
        Ok(info) => {
            if !info
                .metadata()
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
            {
                return fail("authorized_keys must be a regular file");
            }
            goos::read_file(&path)?
        }
        Err(e) if goos::is_not_exist(&e) => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let body = ssh_authorized_keys(&String::from_utf8_lossy(&original), key, principals)?;
    let mut temp = goos::create_temp(&dir, ".romaine-trust-*")?;
    let name = temp.name().to_string();
    struct Remove(String);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = goos::remove(&self.0);
        }
    }
    let _remove = Remove(name.clone());
    let written = std::io::Write::write_all(&mut temp, body.as_bytes());
    drop(temp);
    written?;
    goos::rename(&name, &path)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_ssh_user_trust(_home: &str, _key: &[u8; 32], _principals: &[String]) -> Result<(), Error> {
    fail("account SSH trust requires macOS or Linux")
}
