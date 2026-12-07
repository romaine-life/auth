//! `ssh-host`: this host's sshd trusting auth's SSH CA for the explicit machine principals
//! of an OS login. The Go's ssh-host.go.

use authclient::Cancel;

use super::ssh_system::{host_paths, hostname, protect_host_path, reload_ssh, require_host_admin};
use super::sshwire::{PublicKey, authorized_key_line, parse_authorized_key};
use crate::{Error, fail};

const TRUST_START: &str = "# BEGIN auth.romaine.life machine trust";
const TRUST_END: &str = "# END auth.romaine.life machine trust";

fn alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

/// Go's loginPattern, `^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$`.
fn local_login(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && alnum(b[0])
        && b[1..]
            .iter()
            .all(|&c| alnum(c) || matches!(c, b'.' | b'_' | b'@' | b'-'))
}

/// Go's domainLoginPattern: a Windows domain account as Win32-OpenSSH names it,
/// `domain\user` (the NetBIOS domain; contrib/win32/win32compat/pwd.c lowercases both), which
/// is what sshd expands %u to: the Claude agents' account, romaine\claude, is one (SES-314).
/// `^[a-zA-Z0-9][a-zA-Z0-9-]{0,14}\\[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`.
pub(crate) fn domain_login(s: &str) -> bool {
    let Some((domain, user)) = s.split_once('\\') else {
        return false;
    };
    let (d, u) = (domain.as_bytes(), user.as_bytes());
    !d.is_empty()
        && d.len() <= 15
        && alnum(d[0])
        && d[1..].iter().all(|&c| alnum(c) || c == b'-')
        && !u.is_empty()
        && u.len() <= 64
        && alnum(u[0])
        && u[1..]
            .iter()
            .all(|&c| alnum(c) || matches!(c, b'.' | b'_' | b'-'))
}

/// Go's validLogin: an OS login ssh-host installs trust for, a local name or a domain account.
pub(crate) fn valid_login(user: &str) -> bool {
    local_login(user) || domain_login(user)
}

/// Go's principalPattern, `^device:[A-Za-z0-9_-]+/[a-z0-9-]+@[a-z0-9.-]+/(.+)$`: its group,
/// the login, or `None` where it doesn't match.
fn principal_login(p: &str) -> Option<&str> {
    let rest = p.strip_prefix("device:")?;
    let (owner, rest) = rest.split_once('/')?;
    if owner.is_empty() || !owner.bytes().all(|c| alnum(c) || c == b'_' || c == b'-') {
        return None;
    }
    let (name, rest) = rest.split_once('@')?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return None;
    }
    let (host, login) = rest.split_once('/')?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
    {
        return None;
    }
    // `(.+)$`: at least one character, none a line break.
    if login.is_empty() || login.contains('\n') {
        return None;
    }
    Some(login)
}

/// Go's hostNamePattern, `^[a-z0-9][a-z0-9.-]{0,252}$`.
fn valid_host_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 253
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
}

/// Go's withoutTrustBlock: sshd_config without the managed trust block.
pub(crate) fn without_trust_block(original: &str) -> Result<String, Error> {
    let mut body = original.replace("\r\n", "\n");
    if let Some(start) = body.find(TRUST_START) {
        let Some(end) = body[start..].find(TRUST_END) else {
            return fail("incomplete managed SSH trust block");
        };
        body = format!(
            "{}{}",
            &body[..start],
            &body[start + end + TRUST_END.len()..]
        );
        body = body.trim_start_matches('\n').to_string();
    }
    Ok(body)
}

/// Go's retiredGlimmungTrust: the hand-placed trust glimmung's remote-run harness used, which
/// SpireLens dropped (SPIRELENS-101): its comment and two directives, naming auth-ca.pub and
/// auth_principals\%u in sshd's own folder. It is removed rather than reconciled (ATR-2);
/// anything else naming a CA or principals still stops the install.
fn retired_glimmung_trust(line: &str, root: &str) -> bool {
    let line = line.trim();
    if line == "# auth.romaine.life is the sole SSH CA issuer (glimmung remote-host execution)" {
        return true;
    }
    let words = line.split_whitespace().collect::<Vec<_>>();
    if words.len() != 2 {
        return false;
    }
    let path = words[1].trim_matches('"').replace('\\', "/").to_lowercase();
    let dir = root.replace('\\', "/").to_lowercase() + "/";
    (words[0].eq_ignore_ascii_case("TrustedUserCAKeys") && path == dir.clone() + "auth-ca.pub")
        || (words[0].eq_ignore_ascii_case("AuthorizedPrincipalsFile")
            && path == dir + "auth_principals/%u")
}

fn without_retired_trust(body: &str, root: &str) -> String {
    body.split('\n')
        .filter(|line| !retired_glimmung_trust(line, root))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Go's SSHConfig: sshd_config with the managed trust block at its top.
pub(crate) fn ssh_config(original: &str, root: &str) -> Result<String, Error> {
    let body = without_trust_block(original)?;
    let body = without_retired_trust(&body, root);
    for line in body.split('\n') {
        let words = line.split_whitespace().collect::<Vec<_>>();
        let Some(first) = words.first() else { continue };
        if first.eq_ignore_ascii_case("TrustedUserCAKeys")
            || first.eq_ignore_ascii_case("AuthorizedPrincipalsFile")
        {
            return fail(
                "existing SSH CA/principal configuration must be reconciled before installing machine trust",
            );
        }
    }
    let path = root.replace('\\', "/");
    Ok(format!(
        "{TRUST_START}\nTrustedUserCAKeys \"{path}/romaine-ca.pub\"\nAuthorizedPrincipalsFile \"{path}/romaine-principals/%u\"\n{TRUST_END}\n{body}"
    ))
}

/// Go's validateSSHPrincipals: each principal is for this login and names this host by its
/// full, short or .local name, or a name the caller gives it (--host), such as the home PC
/// name callers reach a PC by when Windows calls it something else (ATR-2).
pub(crate) fn validate_ssh_principals(
    user: &str,
    principals: &[String],
    hostname: &str,
    names: &[String],
) -> Result<(), Error> {
    if !valid_login(user) || principals.is_empty() {
        return fail("an OS user and explicit machine principals are required");
    }
    let hostname = hostname.to_lowercase();
    let shortname = hostname.split('.').next().unwrap_or("").to_string();
    let mut hosts = vec![
        hostname.clone(),
        shortname.clone(),
        format!("{shortname}.local"),
    ];
    for name in names {
        let name = name.to_lowercase();
        if !valid_host_name(&name) {
            return fail("invalid host name");
        }
        hosts.push(name);
    }
    for p in principals {
        match principal_login(p) {
            Some(m) if valid_login(m) && m == user => {}
            _ => return fail("invalid or mismatched SSH principal"),
        }
        if !hosts.iter().any(|h| p.contains(&format!("@{h}/"))) {
            return fail("SSH principal names another host");
        }
    }
    Ok(())
}

// A release job's certificate (AHT-231) carries RELEASE_PRINCIPAL and the force-command
// RELEASE_COMMAND, both fixed by auth (src/forgejo-actions-auth.ts). A host lists that
// principal only on a line that forces the same command and restricts everything else:
// sshd refuses a login whose certificate and line disagree, so the line must be this one.
const RELEASE_PREFIX: &str = "forgejo-release:";
const RELEASE_PRINCIPAL: &str = "forgejo-release:at-update";
const RELEASE_COMMAND: &str =
    r#""C:\Program Files\at-home\at-update\current\at-update.exe" --task-run"#;

/// Go's ReleasePrincipalLine: the principals line that lets a release job's certificate run
/// at-update, and nothing else, as the login whose principals file holds it.
pub(crate) fn release_principal_line() -> String {
    format!(
        "command=\"{}\",restrict {RELEASE_PRINCIPAL}",
        RELEASE_COMMAND.replace('"', "\\\"")
    )
}

/// Go's PrincipalLines: a principals file's machine principals, one per line or separated
/// by spaces, and the release line, which has spaces of its own and is kept whole.
pub(crate) fn principal_lines(data: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for line in data.split('\n') {
        let line = line.trim();
        if line.contains(RELEASE_PREFIX) {
            lines.push(line.to_string());
        } else {
            lines.extend(line.split_whitespace().map(String::from));
        }
    }
    lines
}

/// Go's principalLineParts: a principals line split into its options and its principal the
/// way sshd does: options end at the first space outside quotes, commas outside quotes
/// separate them, and inside quotes \" is a quote.
fn principal_line_parts(line: &str) -> (Vec<String>, String) {
    let b = line.as_bytes();
    let (mut quoted, mut start, mut options) = (false, 0, Vec::new());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' && quoted && i + 1 < b.len() && b[i + 1] == b'"' {
            i += 1;
        } else if c == b'"' {
            quoted = !quoted;
        } else if c == b',' && !quoted {
            options.push(line[start..i].to_string());
            start = i + 1;
        } else if (c == b' ' || c == b'\t') && !quoted {
            options.push(line[start..i].to_string());
            return (options, line[i..].trim().to_string());
        }
        i += 1;
    }
    (Vec::new(), line.to_string())
}

/// Go's validateReleaseLine: only the release principal with its forced command and
/// restrict, in either order. Bare, it would let a release job's certificate open a shell.
fn validate_release_line(line: &str) -> Result<(), Error> {
    let (options, principal) = principal_line_parts(line);
    if principal != RELEASE_PRINCIPAL {
        return fail("unknown release principal");
    }
    let command = format!("command=\"{}\"", RELEASE_COMMAND.replace('"', "\\\""));
    if options.len() != 2
        || !((options[0] == command && options[1] == "restrict")
            || (options[0] == "restrict" && options[1] == command))
    {
        return fail(format!(
            "the release principal is installed only as: {}",
            release_principal_line()
        ));
    }
    Ok(())
}

/// Go's validateHostPrincipals: a host's principals file, its machine principals as
/// validate_ssh_principals checks them, and at most one release line.
fn validate_host_principals(
    user: &str,
    lines: &[String],
    hostname: &str,
    names: &[String],
) -> Result<(), Error> {
    let mut machines = Vec::new();
    let mut release = 0;
    for line in lines {
        if !line.contains(RELEASE_PREFIX) {
            machines.push(line.clone());
            continue;
        }
        validate_release_line(line)?;
        release += 1;
        if release > 1 {
            return fail("the release principal is listed twice");
        }
    }
    validate_ssh_principals(user, &machines, hostname, names)
}

/// Go's fetchSSHCA: auth's SSH CA key, which must be an Ed25519 key and nothing else.
pub(crate) fn fetch_ssh_ca(cancel: &Cancel) -> Result<[u8; 32], Error> {
    let req =
        netclient::Request::get(&format!("{}/api/ssh/ca", authclient::BASE_URL)).cancel_on(cancel);
    let mut response = match super::request_client().send(req) {
        Ok(r) => r,
        Err(e) => {
            return fail(format!(
                "cannot fetch auth's SSH CA public key: {}",
                e.detail()
            ));
        }
    };
    if response.status() != 200 {
        return fail("auth's SSH CA is not configured");
    }
    let ca = crate::read_limited(response.body(), 16384)?;
    match parse_authorized_key(&ca) {
        Some((PublicKey::Ed25519(key), rest))
            if String::from_utf8_lossy(&rest).trim().is_empty() =>
        {
            Ok(key)
        }
        _ => fail("invalid SSH CA public key"),
    }
}

/// Go's hostLogin: the principals file name sshd looks up for an OS login (%u).
fn host_login(user: &str) -> String {
    if cfg!(windows) {
        user.to_lowercase()
    } else {
        user.to_string()
    }
}

/// Go's principalsPath: the file sshd reads a login's principals from,
/// <root>/romaine-principals/%u. A domain login's %u is domain\user, so on Windows its file
/// is <user> in a <domain> folder.
pub(crate) fn principals_path(root: &str, user: &str) -> String {
    principals_path_on(if cfg!(windows) { "windows" } else { "linux" }, root, user)
}

/// Go's principalsPathOn: principals_path for the OS `goos`. Elsewhere a backslash is a file
/// name's own character, so sshd's %u there is one file.
pub(crate) fn principals_path_on(goos_name: &str, root: &str, user: &str) -> String {
    let mut login = user.to_string();
    if goos_name == "windows" {
        login = user.to_lowercase();
    }
    if goos_name == "windows" && domain_login(&login) {
        let (domain, name) = login.split_once('\\').unwrap_or((&login, ""));
        return gopath::join(&[root, "romaine-principals", domain, name]);
    }
    gopath::join(&[root, "romaine-principals", &login])
}

/// Go's hostTrust: the host SSH trust wanted for one OS login: auth's CA key, the login's
/// principals and the sshd_config block naming both.
struct HostTrust {
    root: String,
    sshd: String,
    user: String,
    original: String,
    config: String,
    ca: Vec<u8>,
    principals: Vec<u8>,
}

fn read_text(path: &str) -> Result<String, std::io::Error> {
    goos::read_file(path).map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn wanted_host_trust(
    cancel: &Cancel,
    user: &str,
    principals: &[String],
    names: &[String],
) -> Result<HostTrust, Error> {
    require_host_admin()?;
    let host = hostname()?;
    validate_host_principals(user, principals, &host, names)?;
    let (root, sshd) = host_paths();
    let original = read_text(&gopath::join(&[&root, "sshd_config"]))?;
    let config = ssh_config(&original, &root)?;
    let key = fetch_ssh_ca(cancel)?;
    Ok(HostTrust {
        user: host_login(user),
        principals: (principals.join("\n") + "\n").into_bytes(),
        root,
        sshd,
        original,
        config,
        ca: authorized_key_line(&key).into_bytes(),
    })
}

impl HostTrust {
    /// Go's differences: each part of the installed trust that is not as wanted.
    fn differences(&self) -> Vec<String> {
        let mut d = Vec::new();
        match goos::read_file(&gopath::join(&[&self.root, "romaine-ca.pub"])) {
            Ok(ca) if ca == self.ca => {}
            _ => d.push("SSH CA key".to_string()),
        }
        match goos::read_file(&principals_path(&self.root, &self.user)) {
            Ok(p) if p == self.principals => {}
            _ => d.push(format!("principals for {}", self.user)),
        }
        if self.original != self.config {
            d.push("sshd_config trust block".to_string());
        }
        d
    }
}

/// Go's SSHHostTrustDifferences: each part of the installed host trust for an OS login that
/// install_ssh_host_trust would change; none means it is current. Like the install, it needs
/// host administrator rights.
pub(crate) fn ssh_host_trust_differences(
    cancel: &Cancel,
    user: &str,
    principals: &[String],
    names: &[String],
) -> Result<Vec<String>, Error> {
    Ok(wanted_host_trust(cancel, user, principals, names)?.differences())
}

fn remove_if_there(path: &str) -> Result<(), Error> {
    match goos::remove(path) {
        Err(e) if !goos::is_not_exist(&e) => Err(e.into()),
        _ => Ok(()),
    }
}

/// Go's os.RemoveAll: the path and everything under it; gone already is no failure.
fn remove_all(path: &str) -> Result<(), Error> {
    match std::fs::symlink_metadata(path) {
        Err(_) => Ok(()),
        Ok(m) if m.is_dir() => {
            std::fs::remove_dir_all(path).map_err(|e| goos::path_error("unlinkat", path, e).into())
        }
        Ok(_) => remove_if_there(path),
    }
}

/// Go's InstallSSHHostTrust: needs host administrator rights. Only explicit
/// target-qualified machine principals, and the release line (release_principal_line), are
/// installed for the given OS login.
pub(crate) fn install_ssh_host_trust(
    cancel: &Cancel,
    user: &str,
    principals: &[String],
    names: &[String],
) -> Result<(), Error> {
    let t = wanted_host_trust(cancel, user, principals, names)?;
    let path = gopath::join(&[&t.root, "sshd_config"]);
    let dir = gopath::join(&[&t.root, "romaine-principals"]);
    goos::mkdir_all(&dir, 0o755)?;
    protect_host_path(&dir, true)?;
    write_host_file(&gopath::join(&[&t.root, "romaine-ca.pub"]), &t.ca)?;
    let file = principals_path(&t.root, &t.user);
    let folder = gopath::dir(&file);
    if folder != dir {
        goos::mkdir_all(&folder, 0o755)?;
        protect_host_path(&folder, true)?;
    }
    write_host_file(&file, &t.principals)?;
    if t.original == t.config {
        return Ok(());
    }
    let backup = format!("{path}.before-romaine");
    if let Err(e) = goos::stat(&backup)
        && goos::is_not_exist(&e)
    {
        goos::write_file(&backup, t.original.as_bytes(), 0o600)?;
    }
    apply_ssh_config(cancel, &t.sshd, &path, &t.original, &t.config)?;
    // The retired trust's files go once sshd no longer names them.
    remove_if_there(&gopath::join(&[&t.root, "auth-ca.pub"]))?;
    remove_all(&gopath::join(&[&t.root, "auth_principals"]))
}

/// Go's InstalledSSHHostLogins: each OS login with installed machine principals. Reading them
/// needs host administrator rights; a host with no principals folder has none, which anyone
/// can see.
pub(crate) fn installed_ssh_host_logins() -> Result<Vec<String>, Error> {
    let (root, _) = host_paths();
    if let Err(e) = goos::stat(&gopath::join(&[&root, "romaine-principals"]))
        && goos::is_not_exist(&e)
    {
        return Ok(Vec::new());
    }
    require_host_admin()?;
    installed_logins(&root)
}

fn installed_logins(root: &str) -> Result<Vec<String>, Error> {
    let entries = match goos::read_dir(&gopath::join(&[root, "romaine-principals"])) {
        Ok(e) => e,
        Err(e) if goos::is_not_exist(&e) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut logins = Vec::new();
    for entry in entries {
        let name = entry.name().to_string();
        if name.starts_with('.') {
            continue;
        }
        if entry.file_type().is_regular() {
            logins.push(name);
            continue;
        }
        // A domain's folder holds its accounts' files: each is the login domain\user.
        if !entry.is_dir() {
            continue;
        }
        let accounts = goos::read_dir(&gopath::join(&[root, "romaine-principals", &name]))?;
        for account in accounts {
            let login = format!("{name}\\{}", account.name());
            if account.file_type().is_regular() && domain_login(&login) {
                logins.push(login);
            }
        }
    }
    Ok(logins)
}

/// Go's RemoveSSHHostTrust: an OS login's machine principals removed. The last login's
/// removal also removes the sshd_config block and auth's CA key, leaving the host with no
/// machine trust. It needs host administrator rights.
pub(crate) fn remove_ssh_host_trust(cancel: &Cancel, user: &str) -> Result<(), Error> {
    require_host_admin()?;
    let (root, sshd) = host_paths();
    remove_host_trust(&root, user, |path, original, config| {
        apply_ssh_config(cancel, &sshd, path, original, config)
    })
}

fn remove_host_trust(
    root: &str,
    user: &str,
    apply: impl Fn(&str, &str, &str) -> Result<(), Error>,
) -> Result<(), Error> {
    if !valid_login(user) {
        return fail("an OS user is required");
    }
    let dir = gopath::join(&[root, "romaine-principals"]);
    let file = principals_path(root, user);
    remove_if_there(&file)?;
    // A domain's folder goes with its last account's file.
    let folder = gopath::dir(&file);
    if folder != dir
        && let Ok(left) = goos::read_dir(&folder)
        && left.is_empty()
    {
        goos::remove(&folder)?;
    }
    let logins = installed_logins(root)?;
    if !logins.is_empty() {
        return Ok(());
    }
    let path = gopath::join(&[root, "sshd_config"]);
    let original = read_text(&path)?;
    let config = without_trust_block(&original)?;
    if config != original {
        apply(&path, &original, &config)?;
    }
    for leftover in [gopath::join(&[root, "romaine-ca.pub"]), dir] {
        remove_if_there(&leftover)?;
    }
    Ok(())
}

/// Go's applySSHConfig: a new sshd_config checked with sshd, written, and the listener
/// reloaded, the original restored if the reload fails.
fn apply_ssh_config(
    cancel: &Cancel,
    sshd: &str,
    path: &str,
    original: &str,
    config: &str,
) -> Result<(), Error> {
    let mut temp = goos::create_temp(&gopath::dir(path), "sshd-check-*")?;
    let name = temp.name().to_string();
    let _remove = RemoveOnDrop(name.clone());
    let written = std::io::Write::write_all(&mut temp, config.as_bytes());
    drop(temp);
    written?;
    let check = cancel.child_with_timeout(std::time::Duration::from_secs(10));
    let mut cmd = std::process::Command::new(sshd);
    cmd.args(["-t", "-f", &name]);
    let (out, err) = crate::exec::combined_output(&check, &mut cmd);
    if err.is_err() {
        return fail(format!(
            "SSH configuration refused: {}",
            String::from_utf8_lossy(&out).trim()
        ));
    }
    write_host_file(path, config.as_bytes())?;
    if let Err(e) = reload_ssh(cancel) {
        if let Err(rollback) = write_host_file(path, original.as_bytes()) {
            return fail(format!("SSH reload and config restore failed: {rollback}"));
        }
        let recovery = authclient::Cancel::with_timeout(std::time::Duration::from_secs(20));
        if let Err(recovery_err) = reload_ssh(&recovery) {
            return fail(format!(
                "SSH config restored but listener recovery failed: {recovery_err}"
            ));
        }
        return fail(format!("SSH config restored after reload failure: {e}"));
    }
    Ok(())
}

struct RemoveOnDrop(String);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = goos::remove(&self.0);
    }
}

/// Go's writeHostFile: written beside its place, protected, and renamed into it.
fn write_host_file(path: &str, data: &[u8]) -> Result<(), Error> {
    let mut file = goos::create_temp(&gopath::dir(path), ".ssh-trust-*")?;
    let name = file.name().to_string();
    let _remove = RemoveOnDrop(name.clone());
    if let Err(e) = protect_host_path(&name, false) {
        drop(file);
        return Err(e);
    }
    let written = std::io::Write::write_all(&mut file, data);
    if let Err(e) = written {
        drop(file);
        return Err(e.into());
    }
    drop(file);
    goos::rename(&name, path)?;
    Ok(())
}

#[cfg(test)]
mod tests;
