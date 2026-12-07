//! The pieces strip-owner and at-claude use to present a grant request to Nelson in the
//! session's window and act on his decision (AGT-74): `request --no-wait` files it and prints
//! one JSON line, `wait ID` follows it to its decision, and `approve|deny --kind K ID` decides
//! it with this PC's device key. The Go's app approvals.go.

use authclient::Cancel;

use super::{flags, parse};
use crate::client::approvals::{
    KIND_AGENT_DEVICE, KIND_AZURE_ACCESS, KIND_BREAK_GLASS, decide, is_approval_kind,
};
use crate::client::azure::format_unix;
use crate::{Error, fail, println};

/// The line `request --no-wait` prints: what a window needs to present the request.
/// requestExpiresAt is Unix seconds; scope is a scoped break-glass request's (ATC-293),
/// left out for any other.
#[derive(serde::Serialize)]
pub(crate) struct Pending {
    pub kind: String,
    pub id: String,
    #[serde(rename = "approveUrl")]
    pub approve_url: String,
    #[serde(rename = "requestExpiresAt")]
    pub request_expires_at: i64,
    pub reason: String,
    pub minutes: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scope: String,
}

/// The line `wait ID --json` prints once the request isn't pending: status is approved,
/// denied, expired (lapsed undecided, or a grant already over) or revoked. Times are Unix
/// seconds, 0 when there is none.
#[derive(serde::Serialize, Default)]
pub(crate) struct Decided {
    pub kind: String,
    pub id: String,
    pub status: String,
    #[serde(rename = "decidedBy")]
    pub decided_by: String,
    #[serde(rename = "grantExpiresAt")]
    pub grant_expires_at: i64,
    #[serde(rename = "requestExpiresAt")]
    pub request_expires_at: i64,
}

/// Go's printJSON: one JSON line on standard output.
pub(crate) fn print_json(v: &impl serde::Serialize) -> Result<(), Error> {
    let b = gojson::marshal(v)?;
    println(&String::from_utf8_lossy(&b));
    Ok(())
}

/// Go's requestReason: the reason as auth stored it, or as sent when auth didn't echo it.
pub(crate) fn request_reason(echoed: &str, sent: &str) -> String {
    if !echoed.is_empty() {
        return echoed.to_string();
    }
    sent.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Go's splitID: a leading ID taken off the arguments, so `wait ID --json` and
/// `wait --json ID` both parse.
pub(crate) fn split_id(args: &[String]) -> (String, &[String]) {
    match args.first() {
        Some(a) if !a.starts_with('-') => (a.clone(), &args[1..]),
        _ => (String::new(), args),
    }
}

/// Go's runWait: `<kind> wait ID [--json]`. It returns once the request is decided or has
/// lapsed, and exits 0 whatever the decision; only failing to learn it is an error.
pub(crate) fn run_wait(
    cancel: &Cancel,
    kind: &str,
    args: &[String],
    wait: impl Fn(&Cancel, &str) -> Result<Decided, Error>,
) -> Result<(), Error> {
    let mut fs = flags(&format!("{kind} wait"));
    let as_json = fs.bool(
        "json",
        false,
        "print one line: {kind, id, status, decidedBy, grantExpiresAt, requestExpiresAt}",
    );
    let (mut id, rest) = split_id(args);
    parse(&mut fs, rest)?;
    if id.is_empty() && fs.narg() == 1 {
        id = fs.arg(0).to_string();
    } else if fs.narg() != 0 || id.is_empty() {
        return fail(format!("{kind} wait ID [--json]"));
    }
    let d = wait(cancel, &id)?;
    if as_json.get() {
        return print_json(&d);
    }
    let what = match kind {
        KIND_BREAK_GLASS => "Break-glass",
        KIND_AZURE_ACCESS => "Azure access",
        KIND_AGENT_DEVICE => "Agent device",
        _ => "",
    };
    match d.status.as_str() {
        "approved" if d.grant_expires_at == 0 => {
            println(&format!("{what} {} approved by {}.", d.id, d.decided_by))
        }
        "approved" => println(&format!(
            "{what} {} approved by {} until {}.",
            d.id,
            d.decided_by,
            format_unix(d.grant_expires_at)
        )),
        "denied" | "revoked" => println(&format!(
            "{what} {} {} by {}.",
            d.id, d.status, d.decided_by
        )),
        _ => println(&format!("{what} {} {}.", d.id, d.status)),
    }
    Ok(())
}

/// Go's runDecide: `approve|deny --kind K ID`, the decision signed with this PC's device key.
pub(crate) fn run_decide(cancel: &Cancel, decision: &str, args: &[String]) -> Result<(), Error> {
    let mut fs = flags(decision);
    let kind = fs.string(
        "kind",
        "",
        "break-glass, azure-access or agent-device (required)",
    );
    let (mut id, rest) = split_id(args);
    parse(&mut fs, rest)?;
    if id.is_empty() && fs.narg() == 1 {
        id = fs.arg(0).to_string();
    } else if fs.narg() != 0 {
        id = String::new();
    }
    let kind = kind.get();
    if id.is_empty() || !is_approval_kind(&kind) {
        return fail(format!(
            "{decision} --kind break-glass|azure-access|agent-device ID"
        ));
    }
    let d = decide(cancel, &kind, &id, decision)?;
    match d.status.as_str() {
        "approved" if d.grant_expires_at == 0 => println(&format!(
            "Approved {} {} as {}.",
            d.kind, d.id, d.decided_by
        )),
        "approved" => println(&format!(
            "Approved {} {} as {}, until {}.",
            d.kind,
            d.id,
            d.decided_by,
            format_unix(d.grant_expires_at)
        )),
        "denied" => println(&format!("Denied {} {} as {}.", d.kind, d.id, d.decided_by)),
        _ => return fail(format!("auth answered an unexpected status: {}", d.status)),
    }
    Ok(())
}
