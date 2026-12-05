//! Break-glass on approval (AHT-209): a Claude session asks auth.romaine.life for a grant, an
//! administrator approves it on auth.romaine.life, and while it lasts owner-guard lets that
//! session past, and the machine's device-token exchange with audience
//! "home-cluster-break-glass" returns a token the home cluster takes as cluster-admin. It
//! shares Azure access's calls (azure.rs): the same machine token, held status requests and
//! refusals.
//!
//! Scoped grants (ATC-293): a request may name a scope ("ssh upstairspc", "cluster"), and
//! the grant lets its session run only that past owner-guard. Full break-glass is Nelson's to
//! give from the session's window (give), not a session's to ask. The Go's break-glass.go.

use std::collections::BTreeMap;

use authclient::Cancel;
use serde_json::json;

use super::approvals::{KIND_BREAK_GLASS, decision_key};
use super::azure::{azure_call, wait_until_decided};
use crate::{Error, fail};

/// The device-token exchange's audience for the cluster token.
pub(crate) const BREAK_GLASS_AUDIENCE: &str = "home-cluster-break-glass";

gojson::go_struct! {
    /// A break-glass request and, once decided, its grant. Times are Unix seconds.
    pub struct BreakGlassRequest as "client.BreakGlassRequest" {
        pub id: String = "id" as "string",
        pub status: String = "status" as "string",
        pub device: String = "device" as "string",
        pub session: String = "session" as "string",
        pub reason: String = "reason" as "string",
        pub minutes: i64 = "minutes" as "int",
        pub scope: String = "scope" as "string",
        pub approve_url: String = "approveUrl" as "string",
        pub request_expires_at: i64 = "requestExpiresAt" as "int64",
        pub grant_expires_at: i64 = "grantExpiresAt" as "int64",
        pub decided_by: String = "decidedBy" as "string",
    }
}

/// One of this machine's active grants, written as the Go wrote it: scope left out when
/// empty. Kind is "break-glass", which waives every one of owner-guard's service rules for
/// the session, "scoped", which waives them for its scope alone (ATC-293), or "azure", an
/// Azure grant naming the session, which waives them for the Azure clients alone (AHT-225).
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub(crate) struct BreakGlassGrant {
    pub id: String,
    pub kind: String,
    pub session: String,
    #[serde(rename = "grantExpiresAt")]
    pub grant_expires_at: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scope: String,
}

impl gojson::Decode for BreakGlassGrant {
    fn decode(&mut self, v: &gojson::Json, go: &str, cx: &mut gojson::Cx) {
        let fields: &mut [(&'static str, &str, &mut dyn gojson::Decode)] = &mut [
            ("id", "string", &mut self.id),
            ("kind", "string", &mut self.kind),
            ("session", "string", &mut self.session),
            ("grantExpiresAt", "int64", &mut self.grant_expires_at),
            ("scope", "string", &mut self.scope),
        ];
        cx.object(v, go, fields)
    }
    fn go_type() -> String {
        "client.BreakGlassGrant".to_string()
    }
}

gojson::go_struct! {
    /// The home cluster's break-glass token and the grant it rides on.
    pub struct ClusterToken as "client.ClusterToken" {
        pub token: String = "token" as "string",
        pub expires_at: i64 = "expires_at" as "int64",
        pub device: String = "device" as "string",
        pub grant_id: String = "grant_id" as "string",
        pub session: String = "session" as "string",
        pub grant_expires_at: i64 = "grant_expires_at" as "int64",
    }
}

/// Go's RequestBreakGlass: a request filed for the Claude session with this machine's
/// token, for `scope` ("ssh upstairspc"), or for full break-glass when it is empty.
pub(crate) fn request_break_glass(
    cancel: &Cancel,
    reason: &str,
    session: &str,
    minutes: i64,
    scope: &str,
) -> Result<BreakGlassRequest, Error> {
    let token = authclient::read_machine_token(authclient::config_dir())?;
    let mut body = BTreeMap::from([
        ("minutes".to_string(), json!(minutes)),
        ("reason".to_string(), json!(reason)),
        ("session".to_string(), json!(session)),
    ]);
    if !scope.is_empty() {
        body.insert("scope".to_string(), json!(scope));
    }
    azure_call(
        cancel,
        "POST",
        &format!("{}/api/break-glass/requests", authclient::BASE_URL),
        &token,
        Some(&body),
    )
}

/// Go's WaitBreakGlass.
pub(crate) fn wait_break_glass(cancel: &Cancel, id: &str) -> Result<BreakGlassRequest, Error> {
    wait_until_decided(
        cancel,
        &format!("{}/api/break-glass/requests", authclient::BASE_URL),
        id,
        |r: &BreakGlassRequest| r.status.as_str(),
    )
}

/// Go's ActiveBreakGlass: this machine's approved, unexpired, unrevoked grants; with
/// `azure`, its Azure grants that name a session too. A grant with no kind is break-glass.
pub(crate) fn active_break_glass(
    cancel: &Cancel,
    azure: bool,
) -> Result<Vec<BreakGlassGrant>, Error> {
    let token = authclient::read_machine_token(authclient::config_dir())?;
    let mut u = format!("{}/api/break-glass/active", authclient::BASE_URL);
    if azure {
        u += "?include=azure";
    }
    // Go filled in the kinds before returning the error too; a caller never reads them then.
    let mut out: Option<Vec<BreakGlassGrant>> = azure_call(cancel, "GET", &u, &token, None::<&()>)?;
    for g in out.iter_mut().flatten() {
        if g.kind.is_empty() {
            g.kind = "break-glass".to_string();
        }
    }
    Ok(out.unwrap_or_default())
}

/// Go's SessionBreakGlass: the session's active break-glass or Azure grant, or none when it
/// has neither: the single grant an owner-guard that predates scoped grants reads, so never a
/// scoped one. A break-glass grant comes before an Azure one, since it waives more; among the
/// same kind, the longest-lasting.
pub(crate) fn session_break_glass(
    cancel: &Cancel,
    session: &str,
    azure: bool,
) -> Result<Option<BreakGlassGrant>, Error> {
    let grants = session_grants(cancel, session, azure)?;
    let better = |g: &BreakGlassGrant, than: &BreakGlassGrant| {
        if (g.kind == "break-glass") != (than.kind == "break-glass") {
            return g.kind == "break-glass";
        }
        g.grant_expires_at > than.grant_expires_at
    };
    let mut found: Option<&BreakGlassGrant> = None;
    for g in &grants {
        if (g.kind == "break-glass" || g.kind == "azure") && found.is_none_or(|f| better(g, f)) {
            found = Some(g);
        }
    }
    Ok(found.cloned())
}

/// Go's SessionGrants: every active grant the session holds, as auth lists them: full
/// break-glass, scoped, and with `azure` its Azure grants. Empty when it holds none.
pub(crate) fn session_grants(
    cancel: &Cancel,
    session: &str,
    azure: bool,
) -> Result<Vec<BreakGlassGrant>, Error> {
    let grants = active_break_glass(cancel, azure)?;
    Ok(grants
        .into_iter()
        .filter(|g| g.session == session)
        .collect())
}

/// Where Nelson's give is posted; its assertion is addressed there.
pub(crate) fn give_url() -> String {
    format!("{}/api/approvals/give", authclient::BASE_URL)
}

gojson::go_struct! {
    /// auth's answer to a give: the approved full grant. grantExpiresAt is Unix seconds.
    pub struct Given as "client.Given" {
        pub kind: String = "kind" as "string",
        pub id: String = "id" as "string",
        pub status: String = "status" as "string",
        pub session: String = "session" as "string",
        pub grant_expires_at: i64 = "grantExpiresAt" as "int64",
    }
}

/// Go's Give: the Claude session given full break-glass for `minutes` (ATC-293), signed with
/// this PC's device key as a decision is. auth takes it only from an approver device whose
/// sponsor is an administrator, and makes the grant at once. The assertion's request_hash
/// covers {kind, minutes, session}, minutes as a decimal string.
pub(crate) fn give(
    cancel: &Cancel,
    kind: &str,
    session: &str,
    minutes: i64,
) -> Result<Given, Error> {
    if kind != KIND_BREAK_GLASS {
        return fail(format!("kind must be {KIND_BREAK_GLASS}"));
    }
    if session.is_empty() {
        return fail("a session id is required");
    }
    let reg = super::machine_registration()?;
    let key = decision_key()?;
    let fields = BTreeMap::from([
        ("kind".to_string(), kind.to_string()),
        ("minutes".to_string(), minutes.to_string()),
        ("session".to_string(), session.to_string()),
    ]);
    let assertion = authclient::sign_assertion(&reg, &*key, &give_url(), &fields)?;
    let body = BTreeMap::from([
        ("assertion".to_string(), json!(assertion)),
        ("kind".to_string(), json!(kind)),
        ("minutes".to_string(), json!(minutes)),
        ("session".to_string(), json!(session)),
    ]);
    let out: Given = azure_call(cancel, "POST", &give_url(), "", Some(&body))?;
    if out.status != "approved" || out.id.is_empty() {
        return fail(format!(
            "auth answered the give with status {}",
            gostrings::strconv::quote(&out.status)
        ));
    }
    Ok(out)
}

/// Go's GetClusterToken: the home cluster's break-glass token for the Claude session; auth
/// refuses unless that session holds an active grant that is full or scoped to "cluster"
/// (ATC-293). It is never cached, so a revoke stops the next kubectl call.
pub(crate) fn get_cluster_token(cancel: &Cancel, session: &str) -> Result<ClusterToken, Error> {
    if session.is_empty() {
        return fail(
            "the cluster token is for a Claude session: run it from one (CLAUDE_CODE_SESSION_ID) or pass --session ID",
        );
    }
    let out: ClusterToken = super::exchange_into(
        cancel,
        &BTreeMap::from([
            ("audience".to_string(), BREAK_GLASS_AUDIENCE.to_string()),
            ("session".to_string(), session.to_string()),
        ]),
    )?;
    if out.token.is_empty() || out.expires_at == 0 {
        return fail("auth returned an incomplete cluster token");
    }
    Ok(out)
}

/// Go's ExecCredential: the token as a kubeconfig exec plugin answers kubectl
/// (client.authentication.k8s.io/v1).
pub(crate) fn exec_credential(t: &ClusterToken) -> Result<Vec<u8>, Error> {
    let expiry = gotime::Time::unix(t.expires_at, 0)
        .utc()
        .format(gotime::RFC3339);
    Ok(gojson::marshal(&json!({
        "apiVersion": "client.authentication.k8s.io/v1",
        "kind": "ExecCredential",
        "status": BTreeMap::from([
            ("expirationTimestamp", expiry),
            ("token", t.token.clone()),
        ]),
    }))?)
}
