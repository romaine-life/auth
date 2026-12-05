//! `romaine-auth azure`: Azure access on an administrator's approval (AUT-9). The Go's app
//! azure.go.

use authclient::Cancel;

use super::approvals::{Decided, Pending, print_json, request_reason, run_wait};
use super::{flags, parse};
use crate::client::approvals::KIND_AZURE_ACCESS;
use crate::client::azure::{
    azure_login as az_login, format_unix, get_azure_token, request_azure_access, wait_azure_access,
};
use crate::{Error, eprint, fail};

const AZURE_USAGE: &str = "use azure request --reason TEXT [--session ID] [--minutes N] [--no-wait] (ask for Azure access, wait for approval, then sign in; --no-wait prints one JSON line {kind, id, approveUrl, requestExpiresAt, reason, minutes} and returns, and azure login signs in once it is approved), azure wait ID [--json] (follow a request to its decision), or azure login (sign in while a grant lasts)";

/// Go's runAzure.
pub(crate) fn run_azure(cancel: &Cancel, args: &[String]) -> Result<(), Error> {
    if args.is_empty() {
        return fail(AZURE_USAGE);
    }
    match args[0].as_str() {
        "request" => {
            let mut fs = flags("azure request");
            let reason = fs.string(
                "reason",
                "",
                "what the access is for, shown to the approver (required)",
            );
            let session = fs.string(
                "session",
                "",
                "the Claude session the access is for: owner-guard lets it run az and kubectl while the grant lasts (AHT-225)",
            );
            let minutes = fs.int("minutes", 60, "how long the access lasts, 15 to 480");
            let no_wait = fs.bool(
                "no-wait",
                false,
                "file the request, print it as one JSON line and return, without signing in (AGT-74)",
            );
            parse(&mut fs, &args[1..])?;
            if gostrings::strings::trim_space(&reason.get()).is_empty() || fs.narg() != 0 {
                return fail("azure request requires --reason TEXT");
            }
            let req = request_azure_access(
                cancel,
                &reason.get(),
                gostrings::strings::trim_space(&session.get()),
                minutes.get(),
            )?;
            if no_wait.get() {
                return print_json(&Pending {
                    kind: KIND_AZURE_ACCESS.to_string(),
                    id: req.id,
                    approve_url: req.approve_url,
                    request_expires_at: req.request_expires_at,
                    reason: request_reason(&req.reason, &reason.get()),
                    minutes: req.minutes,
                    scope: String::new(),
                });
            }
            eprint(&format!(
                "Requested Azure access for {} minutes. Approve it at {} (the request lapses at {}).\n",
                req.minutes,
                req.approve_url,
                format_unix(req.request_expires_at)
            ));
            eprint("Waiting for the decision...\n");
            let decided = wait_azure_access(cancel, &req.id)?;
            if decided.status != "approved" {
                return fail(format!("the request was {}", decided.status));
            }
            eprint(&format!(
                "Approved by {} until {}.\n",
                decided.decided_by,
                format_unix(decided.grant_expires_at)
            ));
            azure_login(cancel)
        }
        "wait" => run_wait(cancel, KIND_AZURE_ACCESS, &args[1..], wait_azure),
        "login" => {
            if args.len() != 1 {
                return fail("azure login takes no arguments");
            }
            azure_login(cancel)
        }
        _ => fail(AZURE_USAGE),
    }
}

/// Go's waitAzureAccess: the request's decision as a Decided line.
fn wait_azure(cancel: &Cancel, id: &str) -> Result<Decided, Error> {
    let r = wait_azure_access(cancel, id)?;
    Ok(Decided {
        kind: KIND_AZURE_ACCESS.to_string(),
        id: r.id,
        status: r.status,
        decided_by: r.decided_by,
        grant_expires_at: r.grant_expires_at,
        request_expires_at: r.request_expires_at,
    })
}

/// Go's azureLogin: the Azure CLI signed in with a fresh federation token.
fn azure_login(cancel: &Cancel) -> Result<(), Error> {
    let t = get_azure_token(cancel)?;
    az_login(cancel, &t)?;
    eprint(&format!(
        "Azure CLI signed in as the azure-access identity. Its access token lasts about an hour; run romaine-auth azure login again for more, until the grant ends at {}.\n",
        format_unix(t.grant_expires_at)
    ));
    Ok(())
}
