//! Deciding a break-glass, Azure access or agent device request from this PC (AGT-74): the
//! session's window runs `romaine-auth approve|deny --kind K ID`, which signs the decision
//! with the machine's device key (the TPM on Windows) and posts it to auth. auth takes it only
//! from a device on its approver list whose sponsor is an administrator, and records it as
//! the sponsor's decision. The Go's approvals.go.

use std::collections::BTreeMap;

use authclient::{AuthError, Cancel};

use super::azure::azure_call;
use crate::{Error, fail};

/// Where a decision is posted; its assertion is addressed there.
pub(crate) fn decide_url() -> String {
    format!("{}/api/approvals/decide", authclient::BASE_URL)
}

pub(crate) const KIND_BREAK_GLASS: &str = "break-glass";
pub(crate) const KIND_AZURE_ACCESS: &str = "azure-access";
/// A PC's request to enroll its agent device (agent_device.rs, SES-314).
pub(crate) const KIND_AGENT_DEVICE: &str = "agent-device";

/// Whether a decision may name `kind`.
pub(crate) fn is_approval_kind(kind: &str) -> bool {
    matches!(
        kind,
        KIND_BREAK_GLASS | KIND_AZURE_ACCESS | KIND_AGENT_DEVICE
    )
}

gojson::go_struct! {
    /// auth's answer to a decision. grantExpiresAt is Unix seconds, 0 when denied or when the
    /// kind has no grant end (agent-device).
    pub struct Decision as "client.Decision" {
        pub kind: String = "kind" as "string",
        pub id: String = "id" as "string",
        pub status: String = "status" as "string",
        pub decided_by: String = "decidedBy" as "string",
        pub grant_expires_at: i64 = "grantExpiresAt" as "int64",
    }
}

/// The machine key, or the Go's words for why it can't be opened.
pub(crate) fn decision_key() -> Result<Box<dyn authclient::Key>, Error> {
    super::machine_key(false).map_err(|e| -> Error {
        Box::new(AuthError {
            kind: "key".into(),
            detail: format!("the machine key is unavailable or locked: {e}"),
            ..AuthError::default()
        })
    })
}

/// Go's Decide: approves or denies the pending request `id` of `kind`; `decision` is
/// "approve" or "deny".
pub(crate) fn decide(
    cancel: &Cancel,
    kind: &str,
    id: &str,
    decision: &str,
) -> Result<Decision, Error> {
    if !is_approval_kind(kind) {
        return fail(format!(
            "kind must be {KIND_BREAK_GLASS}, {KIND_AZURE_ACCESS} or {KIND_AGENT_DEVICE}"
        ));
    }
    if decision != "approve" && decision != "deny" {
        return fail("decision must be approve or deny");
    }
    if id.is_empty() {
        return fail("a request id is required");
    }
    let reg = super::machine_registration()?;
    let key = decision_key()?;
    let fields = BTreeMap::from([
        ("decision".to_string(), decision.to_string()),
        ("id".to_string(), id.to_string()),
        ("kind".to_string(), kind.to_string()),
    ]);
    let assertion = authclient::sign_assertion(&reg, &*key, &decide_url(), &fields)?;
    let mut body = fields;
    body.insert("assertion".to_string(), assertion);
    azure_call(cancel, "POST", &decide_url(), "", Some(&body))
}
