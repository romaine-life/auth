//! `romaine-auth break-glass`, `give` and `cluster`: a Claude session's grant past
//! owner-guard, as cluster-admin on the home cluster, on an administrator's approval
//! (AHT-209). The Go's app break-glass.go.

use authclient::Cancel;

use super::approvals::{Decided, Pending, print_json, request_reason, run_wait};
use super::{flags, parse};
use crate::client::approvals::KIND_BREAK_GLASS;
use crate::client::azure::format_unix;
use crate::client::break_glass::{
    BreakGlassGrant, exec_credential, get_cluster_token, give, request_break_glass,
    session_break_glass, session_grants, wait_break_glass,
};
use crate::{Error, eprint, fail, println};

const BREAK_GLASS_USAGE: &str = "use break-glass request --reason TEXT --session ID --scope TEXT [--minutes N] [--no-wait] (ask for a scoped grant and wait for the decision; --scope is the scope asked for, \"<group>\" or \"<group> <target>\", since full break-glass is Nelson's to give; --no-wait prints one JSON line {kind, id, approveUrl, requestExpiresAt, reason, minutes, scope} and returns), break-glass wait ID [--json] (follow a request to its decision), or break-glass status --session ID [--json] [--azure] [--all] (exit 0 with the session's active grant, 1 with none; --azure counts an Azure grant naming the session; --all prints every grant it holds, scoped ones included, --json as one array)";

fn trim(s: &str) -> String {
    gostrings::strings::trim_space(s).to_string()
}

/// Go's runBreakGlass.
pub(crate) fn run_break_glass(cancel: &Cancel, args: &[String]) -> Result<(), Error> {
    if args.is_empty() {
        return fail(BREAK_GLASS_USAGE);
    }
    match args[0].as_str() {
        "request" => {
            let mut fs = flags("break-glass request");
            let reason = fs.string(
                "reason",
                "",
                "what the grant is for, shown to the approver (required)",
            );
            let session = fs.string(
                "session",
                "",
                "the Claude session id the grant is for (required)",
            );
            let minutes = fs.int("minutes", 60, "how long the grant lasts, 15 to 480");
            let scope = fs.string(
                "scope",
                "",
                "the scope asked for, \"<group>\" or \"<group> <target>\" (\"ssh upstairspc\", \"cluster\"); required, since full break-glass is Nelson's to give (ATC-293)",
            );
            let no_wait = fs.bool(
                "no-wait",
                false,
                "file the request, print it as one JSON line and return (AGT-74)",
            );
            parse(&mut fs, &args[1..])?;
            if trim(&reason.get()).is_empty() || trim(&session.get()).is_empty() || fs.narg() != 0 {
                return fail("break-glass request requires --reason TEXT and --session ID");
            }
            let req = request_break_glass(
                cancel,
                &reason.get(),
                &session.get(),
                minutes.get(),
                &trim(&scope.get()),
            )?;
            if no_wait.get() {
                return print_json(&Pending {
                    kind: KIND_BREAK_GLASS.to_string(),
                    id: req.id,
                    approve_url: req.approve_url,
                    request_expires_at: req.request_expires_at,
                    reason: request_reason(&req.reason, &reason.get()),
                    minutes: req.minutes,
                    scope: req.scope,
                });
            }
            let what = if req.scope.is_empty() {
                "break-glass"
            } else {
                req.scope.as_str()
            };
            eprint(&format!(
                "Requested {what} for {} minutes. Approve it at {} (the request lapses at {}).\n",
                req.minutes,
                req.approve_url,
                format_unix(req.request_expires_at)
            ));
            eprint("Waiting for the decision...\n");
            let decided = wait_break_glass(cancel, &req.id)?;
            if decided.status != "approved" {
                return fail(format!("the request was {}", decided.status));
            }
            eprint(&format!(
                "Approved by {} until {}.\n",
                decided.decided_by,
                format_unix(decided.grant_expires_at)
            ));
            Ok(())
        }
        "wait" => run_wait(cancel, KIND_BREAK_GLASS, &args[1..], |c, id| {
            let r = wait_break_glass(c, id)?;
            Ok(Decided {
                kind: KIND_BREAK_GLASS.to_string(),
                id: r.id,
                status: r.status,
                decided_by: r.decided_by,
                grant_expires_at: r.grant_expires_at,
                request_expires_at: r.request_expires_at,
            })
        }),
        "status" => {
            let mut fs = flags("break-glass status");
            let session = fs.string("session", "", "the Claude session id (required)");
            let as_json = fs.bool(
                "json",
                false,
                "print the grant as JSON: {id, kind, session, grantExpiresAt}, with --all an array of them",
            );
            let azure = fs.bool(
                "azure",
                false,
                "count an Azure grant naming the session, kind \"azure\" (AHT-225)",
            );
            let all = fs.bool(
                "all",
                false,
                "every grant the session holds, scoped ones (kind \"scoped\", with scope) included (ATC-293)",
            );
            parse(&mut fs, &args[1..])?;
            if trim(&session.get()).is_empty() || fs.narg() != 0 {
                return fail("break-glass status requires --session ID");
            }
            if all.get() {
                let grants = session_grants(cancel, &trim(&session.get()), azure.get())?;
                return print_grants(&session.get(), &grants, as_json.get());
            }
            let Some(grant) = session_break_glass(cancel, &trim(&session.get()), azure.get())?
            else {
                return fail(format!(
                    "session {} has no active break-glass grant",
                    session.get()
                ));
            };
            if as_json.get() {
                let b = gojson::marshal(&grant)?;
                println(&String::from_utf8_lossy(&b));
            } else {
                let what = if grant.kind == "azure" {
                    "Azure grant"
                } else {
                    "Break-glass grant"
                };
                println(&format!(
                    "{what} {} for session {} until {}.",
                    grant.id,
                    grant.session,
                    format_unix(grant.grant_expires_at)
                ));
            }
            Ok(())
        }
        _ => fail(BREAK_GLASS_USAGE),
    }
}

/// Go's clusterSession: the session a cluster token is for: --session, else the Claude
/// session this runs in.
pub(crate) fn cluster_session(flagged: &str, getenv: impl Fn(&str) -> String) -> String {
    let s = trim(flagged);
    if !s.is_empty() {
        return s;
    }
    trim(&getenv("CLAUDE_CODE_SESSION_ID"))
}

/// Go's printGrants: `break-glass status --all`, every grant the session holds, as one JSON
/// array or a line each, and an error (exit 1) when it holds none.
fn print_grants(session: &str, grants: &[BreakGlassGrant], as_json: bool) -> Result<(), Error> {
    if grants.is_empty() {
        return fail(format!("session {session} has no active grant"));
    }
    if as_json {
        return print_json(&grants);
    }
    for g in grants {
        let what = match g.kind.as_str() {
            "break-glass" => "Break-glass grant".to_string(),
            "azure" => "Azure grant".to_string(),
            "scoped" => format!("Grant for {}", g.scope),
            _ => String::new(),
        };
        let what = if what.is_empty() {
            format!("{} grant", g.kind)
        } else {
            what
        };
        println(&format!(
            "{what} {} for session {} until {}.",
            g.id,
            g.session,
            format_unix(g.grant_expires_at)
        ));
    }
    Ok(())
}

/// Go's runGive: `give --kind break-glass --session ID --minutes N`, Nelson giving a session
/// full break-glass from its window's menu (ATC-293), signed with this PC's device key. It
/// prints auth's answer as one JSON line, {kind, id, status, session, grantExpiresAt}, and
/// exits 0 on a grant.
pub(crate) fn run_give(cancel: &Cancel, args: &[String]) -> Result<(), Error> {
    let mut fs = flags("give");
    let kind = fs.string("kind", "", "break-glass (required)");
    let session = fs.string("session", "", "the Claude session id given it (required)");
    let minutes = fs.int(
        "minutes",
        0,
        "how long the grant lasts, 15 to 480 (required)",
    );
    parse(&mut fs, args)?;
    if kind.get() != KIND_BREAK_GLASS
        || trim(&session.get()).is_empty()
        || minutes.get() == 0
        || fs.narg() != 0
    {
        return fail("give --kind break-glass --session ID --minutes N");
    }
    let g = give(cancel, &kind.get(), &trim(&session.get()), minutes.get())?;
    print_json(&g)
}

/// Go's runCluster: `cluster token [--session ID]`, the home cluster's break-glass token as a
/// kubeconfig exec plugin's ExecCredential, while the Claude session holds a full grant or
/// one scoped to "cluster" (ATC-293). The session is --session, or the CLAUDE_CODE_SESSION_ID
/// of the Claude session it runs in: kubectl hands an exec plugin its own environment.
pub(crate) fn run_cluster(cancel: &Cancel, args: &[String]) -> Result<(), Error> {
    let usage = || -> Result<(), Error> {
        fail(
            "cluster token [--session ID] (an ExecCredential for a kubeconfig exec plugin, while the Claude session, CLAUDE_CODE_SESSION_ID by default, holds a full or cluster grant)",
        )
    };
    if args.is_empty() || args[0] != "token" {
        return usage();
    }
    let mut fs = flags("cluster token");
    let session = fs.string(
        "session",
        "",
        "the Claude session the token is for (default: CLAUDE_CODE_SESSION_ID)",
    );
    parse(&mut fs, &args[1..])?;
    if fs.narg() != 0 {
        return usage();
    }
    let session = cluster_session(&session.get(), |k| std::env::var(k).unwrap_or_default());
    let t = get_cluster_token(cancel, &session)?;
    let b = exec_credential(&t)?;
    println(&String::from_utf8_lossy(&b));
    Ok(())
}
