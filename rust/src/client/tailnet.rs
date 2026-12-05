//! Tailnet join with no browser and no stored key (AUT-10): the machine proves itself to
//! auth.romaine.life with its own key, auth answers with a federation token Tailscale's
//! trust credential accepts, Tailscale trades it for a short-lived API token, and that mints
//! a one-use, pre-approved auth key for the machine's own tags. A tagged node joined by key
//! has no key expiry, so the join lasts until the node is removed. The Go's tailnet.go.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::OnceLock;

use authclient::Cancel;
use serde_json::json;

use super::login::query_escape;
use crate::{Error, fail};

gojson::go_struct! {
    /// auth's federation token for the tailnet's trust credential. Its audience is
    /// api.tailscale.com/<trust credential client id>.
    pub struct TailscaleToken as "client.TailscaleToken" {
        pub token: String = "token" as "string",
        pub expires_at: i64 = "expires_at" as "int64",
        pub subject: String = "subject" as "string",
        pub audience: String = "audience" as "string",
    }
}

/// Go's GetTailscaleToken.
pub(crate) fn get_tailscale_token(cancel: &Cancel) -> Result<TailscaleToken, Error> {
    let out: TailscaleToken = super::exchange_into(
        cancel,
        &BTreeMap::from([("audience".to_string(), "tailscale".to_string())]),
    )?;
    if out.token.is_empty() || !out.audience.starts_with("api.tailscale.com/") {
        return fail("auth returned an incomplete Tailscale token");
    }
    Ok(out)
}

/// Tailscale's API (Go's TailscaleAPI, which its tests replaced).
pub(crate) fn tailscale_api() -> String {
    crate::seams::program("COMPARE_TAILSCALE_API")
        .unwrap_or_else(|| "https://api.tailscale.com/api/v2".to_string())
}

/// Go's tailscaleHTTP: follows redirects, as the default client it replaced did.
fn tailscale_http() -> &'static netclient::Client {
    static CLIENT: OnceLock<netclient::Client> = OnceLock::new();
    CLIENT.get_or_init(|| netclient::Client::new(netclient::Options::default()))
}

gojson::go_struct! {
    pub struct AccessToken as "struct { AccessToken string \"json:\\\"access_token\\\"\" }" {
        pub access_token: String = "access_token" as "string",
    }
}

gojson::go_struct! {
    pub struct MintedKey as "struct { Key string \"json:\\\"key\\\"\" }" {
        pub key: String = "key" as "string",
    }
}

/// Go's TailnetAuthKey: the federation token traded at Tailscale for a one-use,
/// pre-approved, non-ephemeral auth key carrying `tags`, valid five minutes.
pub(crate) fn tailnet_auth_key(
    cancel: &Cancel,
    t: &TailscaleToken,
    tags: &[String],
) -> Result<String, Error> {
    if tags.is_empty() {
        return fail("the machine advertises no tags; a key-joined node must carry one");
    }
    let client_id = t
        .audience
        .strip_prefix("api.tailscale.com/")
        .unwrap_or(&t.audience);
    let form = format!(
        "client_id={}&jwt={}",
        query_escape(client_id),
        query_escape(&t.token)
    );
    let tok: AccessToken = tailscale_call(
        cancel,
        "POST",
        "/oauth/token-exchange",
        "",
        "application/x-www-form-urlencoded",
        form.into_bytes(),
    )
    .map_err(|e| format!("Tailscale refused auth's token for {}: {e}", t.subject))?;
    let body = gojson::marshal(&json!({
        "capabilities": {"devices": {"create": {
            "reusable": false, "ephemeral": false, "preauthorized": true, "tags": tags,
        }}},
        "expirySeconds": 300,
        "description": format!("rejoin {}", t.subject.strip_prefix("machine:").unwrap_or(&t.subject)),
    }))?;
    let key: MintedKey = tailscale_call(
        cancel,
        "POST",
        "/tailnet/-/keys",
        &tok.access_token,
        "application/json",
        body,
    )
    .map_err(|e| {
        format!(
            "Tailscale wouldn't mint a key for {} with {}: {e}",
            t.subject,
            tags.join(",")
        )
    })?;
    if key.key.is_empty() {
        return fail("Tailscale returned no key");
    }
    Ok(key.key)
}

/// Go's tailscaleCall.
fn tailscale_call<T: gojson::Decode + Default + Send>(
    cancel: &Cancel,
    method: &str,
    path: &str,
    bearer: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<T, Error> {
    let mut req = netclient::Request::new(method, &format!("{}{path}", tailscale_api()))
        .cancel_on(cancel)
        .body(body)
        .header("Content-Type", content_type);
    if !bearer.is_empty() {
        req = req.header("Authorization", &format!("Bearer {bearer}"));
    }
    let mut resp = tailscale_http().send(req)?;
    if resp.status() / 100 != 2 {
        let (msg, _) = super::azure::read_up_to(resp.body(), 500);
        return fail(format!(
            "{method} {path}: {} {}",
            resp.status_line(),
            gostrings::strings::trim_space(&String::from_utf8_lossy(&msg))
        ));
    }
    let (data, read_err) = super::azure::read_up_to(resp.body(), u64::MAX);
    Ok(gojson::decode_first(&data, read_err.as_deref())?)
}

/// Go's TailscaleCommand: the tailscale CLI's combined output, and its failure.
fn tailscale_command(cancel: &Cancel, args: &[String]) -> (Vec<u8>, Result<(), String>) {
    let program =
        crate::seams::program("COMPARE_TAILSCALE").unwrap_or_else(|| "tailscale".to_string());
    let path = match crate::exec::look_path(&program) {
        Ok(p) => p,
        Err(e) => return (Vec::new(), Err(e)),
    };
    let mut cmd = std::process::Command::new(path);
    cmd.args(args);
    crate::exec::combined_output(cancel, &mut cmd)
}

gojson::go_struct! {
    pub struct Status as "struct { BackendState string }" {
        pub backend_state: String = "BackendState" as "string",
    }
}

gojson::go_struct! {
    pub struct Prefs as "struct { AdvertiseTags []string; RouteAll bool; ForceDaemon bool; Hostname string }" {
        pub advertise_tags: Option<Vec<String>> = "AdvertiseTags" as "[]string",
        pub route_all: bool = "RouteAll" as "bool",
        pub force_daemon: bool = "ForceDaemon" as "bool",
        pub hostname: String = "Hostname" as "string",
    }
}

/// What the join needs from the local node.
pub(crate) struct TailnetState {
    pub backend_state: String,
    /// What the node advertises.
    pub tags: Vec<String>,
    pub accept_routes: bool,
    pub unattended: bool,
    pub hostname: String,
}

fn trimmed(out: &[u8]) -> String {
    gostrings::strings::trim_space(&String::from_utf8_lossy(out)).to_string()
}

/// Go's ReadTailnetState: the node's state and the prefs `tailscale up` must restate.
pub(crate) fn read_tailnet_state(cancel: &Cancel) -> Result<TailnetState, Error> {
    let (out, err) = tailscale_command(cancel, &["status".into(), "--json".into()]);
    if let Err(e) = err {
        return fail(format!("tailscale status: {e}: {}", trimmed(&out)));
    }
    let status: Status = gojson::unmarshal(&out).map_err(|e| format!("tailscale status: {e}"))?;
    let (out, err) = tailscale_command(cancel, &["debug".into(), "prefs".into()]);
    if let Err(e) = err {
        return fail(format!("tailscale debug prefs: {e}: {}", trimmed(&out)));
    }
    let prefs: Prefs =
        gojson::unmarshal(&out).map_err(|e| format!("tailscale debug prefs: {e}"))?;
    Ok(TailnetState {
        backend_state: status.backend_state,
        tags: prefs.advertise_tags.unwrap_or_default(),
        accept_routes: prefs.route_all,
        unattended: prefs.force_daemon,
        hostname: prefs.hostname,
    })
}

/// Go's JoinTailnet: the node signed in with a fresh key unless it is already running. It
/// restates the node's own prefs, so the join changes nothing but the sign-in.
pub(crate) fn join_tailnet(cancel: &Cancel, force: bool) -> Result<String, Error> {
    let s = read_tailnet_state(cancel)?;
    if s.backend_state == "Running" && !force {
        return Ok("already on the tailnet".to_string());
    }
    let t = get_tailscale_token(cancel)?;
    let key = tailnet_auth_key(cancel, &t, &s.tags)?;
    // The key goes by file, so it never shows in a process list.
    let mut f = goos::create_temp("", "tailnet-key-*")?;
    let name = f.name().to_string();
    struct Remove(String);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = goos::remove(&self.0);
        }
    }
    let _remove = Remove(name.clone());
    let werr = f.write_all(key.as_bytes()).err();
    drop(f);
    if let Some(e) = werr {
        return Err(e.into());
    }
    let mut args = vec![
        "up".to_string(),
        format!("--auth-key=file:{name}"),
        format!("--advertise-tags={}", s.tags.join(",")),
        format!("--accept-routes={}", s.accept_routes),
        "--timeout=60s".to_string(),
    ];
    if force {
        args.push("--force-reauth".to_string());
    }
    if s.unattended {
        args.push("--unattended".to_string());
    }
    if !s.hostname.is_empty() {
        args.push(format!("--hostname={}", s.hostname));
    }
    let (out, err) = tailscale_command(cancel, &args);
    if let Err(e) = err {
        return fail(format!("tailscale up: {e}: {}", trimmed(&out)));
    }
    Ok(format!(
        "joined the tailnet as {} with {}",
        t.subject,
        s.tags.join(",")
    ))
}
