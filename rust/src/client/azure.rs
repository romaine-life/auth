//! Azure access on approval (AUT-9): a machine asks auth.romaine.life for Azure access, an
//! administrator approves it on auth.romaine.life, and while the grant lasts the machine's
//! device-token exchange with audience "azure" returns a federation token that
//! `az login --service-principal --federated-token` turns into Azure access as the
//! azure-access managed identity (infra-bootstrap tofu/azure-access.tf). The Go's azure.go.

use authclient::{AuthError, Cancel};
use std::collections::BTreeMap;

use crate::{Error, fail};

gojson::go_struct! {
    /// A request for Azure access and, once decided, its grant.
    pub struct AzureRequest as "client.AzureRequest" {
        pub id: String = "id" as "string",
        pub status: String = "status" as "string",
        pub device: String = "device" as "string",
        pub session: String = "session" as "string",
        pub reason: String = "reason" as "string",
        pub minutes: i64 = "minutes" as "int",
        pub approve_url: String = "approve_url" as "string",
        pub request_expires_at: i64 = "request_expires_at" as "int64",
        pub grant_expires_at: i64 = "grant_expires_at" as "int64",
        pub decided_by: String = "decided_by" as "string",
    }
}

gojson::go_struct! {
    /// A federation token for the azure-access identity and where it signs in.
    pub struct AzureToken as "client.AzureToken" {
        pub token: String = "token" as "string",
        pub expires_at: i64 = "expires_at" as "int64",
        pub client_id: String = "client_id" as "string",
        pub tenant_id: String = "tenant_id" as "string",
        pub grant_id: String = "grant_id" as "string",
        pub grant_expires_at: i64 = "grant_expires_at" as "int64",
    }
}

/// How long each status request asks auth to hold it open for a decision; auth answers the
/// moment the request is decided.
pub(crate) const AZURE_WAIT_SECONDS: i64 = 10;

/// Go's url.PathEscape.
pub(crate) fn path_escape(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'@' => {
                // PathEscape escapes '/' and ';' and ',' only in a path segment; Go's
                // shouldEscape for encodePathSegment keeps $&+:=@ and escapes / ; ,.
                if matches!(b, b'/' | b';' | b',') {
                    out.push_str(&format!("%{b:02X}"));
                } else {
                    out.push(b as char);
                }
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Go's RequestAzureAccess: a request filed with this machine's token. A session, when
/// given, is the Claude session the grant is for: owner-guard lets it run az and kubectl by
/// hand while the grant lasts (AHT-225).
pub(crate) fn request_azure_access(
    cancel: &Cancel,
    reason: &str,
    session: &str,
    minutes: i64,
) -> Result<AzureRequest, Error> {
    let token = authclient::read_machine_token(authclient::config_dir())?;
    let mut body = BTreeMap::from([
        ("minutes".to_string(), serde_json::json!(minutes)),
        ("reason".to_string(), serde_json::json!(reason)),
    ]);
    if !session.is_empty() {
        body.insert("session".to_string(), serde_json::json!(session));
    }
    azure_call(
        cancel,
        "POST",
        &format!("{}/api/azure-access/requests", authclient::BASE_URL),
        &token,
        Some(&body),
    )
}

/// Follows a request by its kind's address until it isn't pending, or `cancel` ends: Go's
/// WaitAzureAccess, WaitBreakGlass and WaitAgentDevice.
pub(crate) fn wait_until_decided<T: gojson::Decode + Default + Send>(
    cancel: &Cancel,
    base: &str,
    id: &str,
    status: impl Fn(&T) -> &str,
) -> Result<T, Error> {
    loop {
        let token = authclient::read_machine_token(authclient::config_dir())?;
        let u = format!("{base}/{}?wait={AZURE_WAIT_SECONDS}", path_escape(id));
        let out: T = azure_call(cancel, "GET", &u, &token, None::<&()>)?;
        if status(&out) != "pending" {
            return Ok(out);
        }
        if let Some(e) = cancel.ended() {
            return Err(e.to_string().into());
        }
    }
}

/// Go's WaitAzureAccess.
pub(crate) fn wait_azure_access(cancel: &Cancel, id: &str) -> Result<AzureRequest, Error> {
    wait_until_decided(
        cancel,
        &format!("{}/api/azure-access/requests", authclient::BASE_URL),
        id,
        |r: &AzureRequest| r.status.as_str(),
    )
}

/// Go's GetAzureToken: a federation token; auth refuses without an approved grant.
pub(crate) fn get_azure_token(cancel: &Cancel) -> Result<AzureToken, Error> {
    let out: AzureToken = super::exchange_into(
        cancel,
        &BTreeMap::from([("audience".to_string(), "azure".to_string())]),
    )?;
    if out.token.is_empty() || out.client_id.is_empty() || out.tenant_id.is_empty() {
        return fail("auth returned an incomplete Azure token");
    }
    Ok(out)
}

/// Go's AzureLogin: the Azure CLI signed in as the azure-access identity with the token,
/// its output on standard error.
pub(crate) fn azure_login(cancel: &Cancel, t: &AzureToken) -> Result<(), Error> {
    let args = [
        "login",
        "--service-principal",
        "--username",
        &t.client_id,
        "--tenant",
        &t.tenant_id,
        "--federated-token",
        &t.token,
        "--allow-no-subscriptions",
        "--output",
        "none",
    ];
    let program = crate::seams::program("COMPARE_AZ").unwrap_or_else(|| "az".to_string());
    let run = || -> Result<(), String> {
        let path = crate::exec::look_path(&program)?;
        let mut cmd = std::process::Command::new(path);
        cmd.args(args)
            .stdout(std::io::stderr())
            .stderr(std::io::stderr());
        crate::exec::run(cancel, &mut cmd)
    };
    run().map_err(|e| format!("az login: {e}").into())
}

gojson::go_struct! {
    /// A refusal's body (its decoding errors are ignored, as the Go ignored them).
    pub struct Refusal as "struct" {
        pub error: String = "error" as "string",
        pub reason: String = "reason" as "string",
    }
}

/// Go's azureCall: a JSON request with the bearer token (none when empty: a decision
/// carries its own device assertion), a 200 answer decoded into `T`, and a refusal in auth's
/// own words.
pub(crate) fn azure_call<T: gojson::Decode + Default + Send, B: serde::Serialize + ?Sized>(
    cancel: &Cancel,
    method: &str,
    url: &str,
    bearer: &str,
    body: Option<&B>,
) -> Result<T, Error> {
    let mut req = netclient::Request::new(method, url).cancel_on(cancel);
    if let Some(body) = body {
        req = req
            .body(gojson::marshal(body)?)
            .header("Content-Type", "application/json");
    }
    if !bearer.is_empty() {
        req = req.header("Authorization", &format!("Bearer {bearer}"));
    }
    let mut res = match super::request_client().send(req) {
        Ok(res) => res,
        Err(e) => {
            if let Some(ended) = cancel.ended() {
                return Err(ended.to_string().into());
            }
            return Err(Box::new(AuthError {
                kind: "unreachable".into(),
                detail: format!("cannot reach auth.romaine.life: {}", e.detail()),
                ..AuthError::default()
            }));
        }
    };
    if res.status() != 200 {
        let (data, _) = read_up_to(res.body(), 16384);
        let mut refusal = Refusal::default();
        let _ = gojson::decode_first_into(&data, None, &mut refusal);
        if refusal.error.is_empty() {
            refusal.error = res.status_line().to_string();
        }
        return fail(format!(
            "auth refused (HTTP {}, {}): {}",
            res.status(),
            refusal.reason,
            refusal.error
        ));
    }
    let (data, read_err) = read_up_to(res.body(), 1 << 20);
    Ok(gojson::decode_first(&data, read_err.as_deref())?)
}

/// Up to `n` bytes of a body, and how reading it failed, in Go's words, if it did.
pub(crate) fn read_up_to(body: &mut dyn std::io::Read, n: u64) -> (Vec<u8>, Option<String>) {
    let mut out = Vec::new();
    match std::io::Read::read_to_end(&mut std::io::Read::take(body, n), &mut out) {
        Ok(_) => (out, None),
        Err(e) => (out, Some(e.to_string())),
    }
}

/// Go's FormatUnix: a Unix time as the PC's clock time, for messages ("3:04 PM").
pub(crate) fn format_unix(t: i64) -> String {
    gotime::Time::unix(t, 0).local().format("3:04 PM")
}
