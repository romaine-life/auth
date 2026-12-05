//! The command line: the Go's app/romaine-auth package, its `run` and each command's flags,
//! usage errors and output.

use std::collections::BTreeMap;

use authclient::{Cancel, Credentials};
use goflag::{ErrorHandling, FlagSet};

use crate::client;
use crate::{Error, fail, println};

mod agent_device;
mod approvals;
mod azure;
mod break_glass;
mod version;

const USAGE: &str = "use enroll NAME, pc-cert, user-login, whoami [--human], token --out FILE [--audience openproject], home-token --role ROLE --out FILE, bao get|list|post|patch|delete PATH, ssh [-t] --user USER HOST [COMMAND...], azure request --reason TEXT [--session ID] [--minutes N] [--no-wait] | azure wait ID [--json] | azure login, break-glass request --reason TEXT --session ID --scope TEXT [--minutes N] [--no-wait] | break-glass wait ID [--json] | break-glass status --session ID [--json] [--azure] [--all], give --kind break-glass --session ID --minutes N, approve|deny --kind break-glass|azure-access|agent-device ID, agent-device key|request|wait|registration|adopt, cluster token [--session ID], tailnet join [--force], or version";

/// A flag set as the Go made each: `ContinueOnError`, its errors and usage on stderr.
pub(crate) fn flags(name: &str) -> FlagSet {
    FlagSet::new(name, ErrorHandling::ContinueOnError)
}

/// Go's `flags.Parse(args)`: a mistake is the command's error, `flag: help requested` for -h.
pub(crate) fn parse(fs: &mut FlagSet, args: &[String]) -> Result<(), Error> {
    fs.parse(args.iter().cloned())
        .map_err(|e| e.to_string().into())
}

/// Go's opPath: Git Bash rewrites /api/v3/x to C:/Program Files/Git/api/v3/x before this
/// program sees it, which `^[A-Za-z]:/.*?(/api/v3/)` replaced with `$1`.
pub(crate) fn op_path(arg: &str) -> String {
    let b = arg.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'/' {
        return arg.to_string();
    }
    let rest = &arg[3..];
    // `.` stops at a line break; the lazy match takes the first /api/v3/ before one.
    let line = rest.split('\n').next().unwrap_or("");
    match line.find("/api/v3/") {
        Some(i) => format!("/api/v3/{}", &rest[i + "/api/v3/".len()..]),
        None => arg.to_string(),
    }
}

/// The Go's run: every command.
pub(crate) fn run(args: &[String]) -> Result<(), Error> {
    if args.is_empty() {
        return fail(USAGE);
    }
    let cancel = crate::signal::notify();
    let dir = authclient::config_dir();
    match args[0].as_str() {
        "version" => {
            version::print_version(&mut std::io::stdout());
            Ok(())
        }
        "ssh-host" => ssh_host(&cancel, args),
        "grant" => {
            if args.len() != 3 {
                return fail("grant MACHINE-SUBJECT APPS-JSON-FILE");
            }
            let data = goos::read_file(&args[2])?;
            client::admin::set_machine_grants(&cancel, &args[1], &data)
        }
        "enroll" => {
            if args.len() != 2 {
                return fail("enroll needs the machine's name");
            }
            let reg = client::enroll(&cancel, &args[1])?;
            println(&format!("Enrolled machine {} ({}).", reg.name, reg.subject));
            Ok(())
        }
        "pc-cert" => {
            if args.len() != 1 {
                return fail("pc-cert takes no arguments");
            }
            let state = client::pc_cert::install_pc_cert()?;
            println(&state);
            Ok(())
        }
        "user-login" => {
            client::login::user_login(&cancel, &dir)?;
            println("Personal sign-in saved.");
            Ok(())
        }
        "whoami" => {
            let token = if args.len() == 2 && args[1] == "--human" {
                authclient::read_human_token(&dir)?
            } else if args.len() == 1 {
                authclient::read_machine_token(&dir)?
            } else {
                return fail("whoami accepts only --human");
            };
            let claims = authclient::parse_claims(&token)?;
            let b = gojson::marshal(&BTreeMap::from([
                ("subject", claims.sub),
                ("email", claims.email),
                ("name", claims.name),
                ("role", claims.role),
                ("purpose", claims.purpose),
            ]))?;
            println(&String::from_utf8_lossy(&b));
            Ok(())
        }
        "token" => {
            let mut fs = flags("token");
            let out = fs.string("out", "", "protected output file (required)");
            let aud = fs.string("audience", "", "machine token audience");
            parse(&mut fs, &args[1..])?;
            if out.get().is_empty() || fs.narg() != 0 {
                return fail("token requires --out FILE; credentials are never printed");
            }
            // OpenProject answers at home only: its token comes from the machine's own client
            // in OpenBao, as `op` gets it, never from auth.romaine.life's exchange (OPADMIN-23).
            let result: Credentials = if aud.get() == "openproject" {
                authclient::read_openproject_credentials_ctx(&cancel)?
            } else {
                let mut fields = BTreeMap::new();
                if !aud.get().is_empty() {
                    fields.insert("audience".to_string(), aud.get());
                }
                authclient::exchange_ctx(&cancel, &fields)?
            };
            if result.token.is_empty() {
                return fail("exchange returned no token");
            }
            authclient::save(out.get(), &result)
        }
        "tailnet" => {
            let mut fs = flags("tailnet");
            let force = fs.bool(
                "force",
                false,
                "sign in again even when the node is running",
            );
            if args.len() < 2 || args[1] != "join" {
                return fail("tailnet join [--force]");
            }
            parse(&mut fs, &args[2..])?;
            let msg = client::tailnet::join_tailnet(&cancel, force.get())?;
            println(&msg);
            Ok(())
        }
        "azure" => azure::run_azure(&cancel, &args[1..]),
        "break-glass" => break_glass::run_break_glass(&cancel, &args[1..]),
        "give" => break_glass::run_give(&cancel, &args[1..]),
        "agent-device" => agent_device::run_agent_device(&cancel, &args[1..]),
        "cluster" => break_glass::run_cluster(&cancel, &args[1..]),
        "approve" | "deny" => approvals::run_decide(&cancel, &args[0], &args[1..]),
        "home-token" => {
            let mut fs = flags("home-token");
            let out = fs.string("out", "", "protected output file (required)");
            let role = fs.string(
                "role",
                "",
                "the home service's OpenBao token role (required)",
            );
            parse(&mut fs, &args[1..])?;
            if out.get().is_empty() || role.get().is_empty() || fs.narg() != 0 {
                return fail(
                    "home-token requires --role ROLE and --out FILE; credentials are never printed",
                );
            }
            let result = authclient::home_token_ctx(&cancel, &role.get())?;
            authclient::save(out.get(), &result)
        }
        "ssh" => {
            let mut fs = flags("ssh");
            let user = fs.string("user", "", "destination OS login");
            let tty = fs.bool(
                "t",
                false,
                "request a terminal, for an interactive remote command",
            );
            parse(&mut fs, &args[1..])?;
            if fs.narg() < 1 || user.get().is_empty() {
                return fail("ssh [-t] --user USER HOST [COMMAND...]");
            }
            let rest = fs.args()[1..].to_vec();
            client::ssh::ssh(&cancel, fs.arg(0), &user.get(), tty.get(), &rest)
        }
        "op" => {
            if args.len() < 3 || (args[1] != "get" && args[1] != "post" && args[1] != "patch") {
                return fail("op get|post|patch /api/v3/PATH [BODY-FILE]");
            }
            let path = op_path(&args[2]);
            if !path.starts_with("/api/v3/") {
                return fail("an OpenProject API path is required");
            }
            let body = request_body(&args[3..])?;
            let method = args[1].to_ascii_uppercase();
            authclient::openproject_request_ctx(
                &cancel,
                &method,
                &path,
                &body,
                &mut std::io::stdout(),
            )
        }
        "bao" => {
            let method = match args.get(1).map(String::as_str) {
                Some("get") => "GET",
                Some("list") => "LIST",
                Some("post") => "POST",
                Some("patch") => "PATCH",
                Some("delete") => "DELETE",
                _ => "",
            };
            if args.len() < 3 || args.len() > 4 || method.is_empty() {
                return fail(
                    "bao get|list|post|patch|delete PATH [BODY-FILE | --body-stdin], PATH under /v1/ such as secret/data/home/ntfy",
                );
            }
            let body = request_body(&args[3..])?;
            authclient::bao_request_ctx(&cancel, method, &args[2], &body, &mut std::io::stdout())
        }
        _ => fail("unknown command"),
    }
}

/// `ssh-host`: this host's SSH trust in auth's CA for an OS login.
fn ssh_host(cancel: &Cancel, args: &[String]) -> Result<(), Error> {
    let mut fs = flags("ssh-host");
    let user = fs.string("user", "", "local OS login");
    let file = fs.string(
        "principals",
        "",
        "file listing explicit authorized machine principals",
    );
    let user_scope = fs.bool(
        "user-scope",
        false,
        "install trust in the current Unix account's authorized_keys",
    );
    let check = fs.bool(
        "check",
        false,
        "change nothing: print current, or each part of the host trust that differs",
    );
    let installed = fs.bool(
        "installed",
        false,
        "change nothing: print each OS login with installed machine trust, or none",
    );
    let remove = fs.bool(
        "remove",
        false,
        "remove the login's machine trust; the last login's removal also removes the CA key and sshd_config block",
    );
    let host = fs.string(
        "host",
        "",
        "another name callers reach this host by, accepted in principals beside its own",
    );
    parse(&mut fs, &args[1..])?;
    let (user, file, user_scope, check, installed, remove, host) = (
        user.get(),
        file.get(),
        user_scope.get(),
        check.get(),
        installed.get(),
        remove.get(),
        host.get(),
    );
    let usage = || -> Result<(), Error> {
        fail(
            "ssh-host --user USER --principals FILE [--host NAME] [--check | --user-scope], ssh-host --user USER --remove, or ssh-host --installed",
        )
    };
    if installed {
        if !user.is_empty() || !file.is_empty() || check || user_scope || remove || !host.is_empty()
        {
            return usage();
        }
        let mut logins = client::ssh_host::installed_ssh_host_logins()?;
        if logins.is_empty() {
            logins = vec!["none".to_string()];
        }
        println(&logins.join("\n"));
        return Ok(());
    }
    if remove {
        if user.is_empty() || !file.is_empty() || check || user_scope || !host.is_empty() {
            return usage();
        }
        return client::ssh_host::remove_ssh_host_trust(cancel, &user);
    }
    if file.is_empty()
        || user.is_empty()
        || (check && user_scope)
        || (!host.is_empty() && user_scope)
    {
        return usage();
    }
    let names: Vec<String> = if host.is_empty() { vec![] } else { vec![host] };
    let data = goos::read_file(&file)?;
    let data = String::from_utf8_lossy(&data).into_owned();
    if check {
        let mut differences = client::ssh_host::ssh_host_trust_differences(
            cancel,
            &user,
            &client::ssh_host::principal_lines(&data),
            &names,
        )?;
        if differences.is_empty() {
            differences = vec!["current".to_string()];
        }
        println(&differences.join("\n"));
        return Ok(());
    }
    if user_scope {
        let principals: Vec<String> = gostrings::strings::fields(&data)
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        return client::ssh_user::install_ssh_user_trust(cancel, &user, &principals);
    }
    client::ssh_host::install_ssh_host_trust(
        cancel,
        &user,
        &client::ssh_host::principal_lines(&data),
        &names,
    )
}

/// Go's requestBody: an API call's body from the file named, or stdin for --body-stdin,
/// so a secret never goes on the command line. None is an empty body.
fn request_body(args: &[String]) -> Result<Vec<u8>, Error> {
    if args.is_empty() {
        return Ok(Vec::new());
    }
    if args[0] == "--body-stdin" {
        return Ok(crate::read_limited(&mut std::io::stdin(), 10 << 20)?);
    }
    Ok(goos::read_file(&gopath::clean(&args[0]))?)
}

#[cfg(test)]
mod tests;
