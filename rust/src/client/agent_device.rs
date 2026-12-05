//! Agent devices (SES-314): the Claude agents' own Windows account on a home PC
//! (ROMAINE\claude) is a device of its own, agent-<pc>, enrolled only on an administrator's
//! approval. Three steps, across the two accounts:
//!
//!  1. As the agents' account, agent_public_key creates (or opens) that account's own TPM key
//!     and gives its public half. The key never leaves the TPM.
//!  2. As the PC's own account (Nelson's), request_agent_device files that public half with
//!     the PC's machine token, and wait_agent_device follows it to the decision, made on the
//!     approval page in an administrator's browser session. Approved, it carries the
//!     registration.
//!  3. As the agents' account, adopt_agent_device proves the registration is for its own
//!     key, by exchanging a machine token with it, and saves it where every other call reads
//!     one.
//!
//! The Go's agent-device.go.

use std::collections::BTreeMap;

use authclient::{Cancel, Registration};

use super::azure::{azure_call, wait_until_decided};
use super::login::Creds;
use crate::{Error, fail};

/// Every agent device's name starts so.
pub(crate) const AGENT_DEVICE_PREFIX: &str = "agent-";

gojson::go_struct! {
    /// A registration inside an answer, as Go decodes one into authclient.Registration.
    pub struct Reg as "authclient.Registration" {
        pub device_id: String = "device_id" as "string",
        pub name: String = "name" as "string",
        pub token_url: String = "token_url" as "string",
        pub subject: String = "machine_subject" as "string",
    }
}

impl Reg {
    pub(crate) fn registration(&self) -> Registration {
        Registration {
            device_id: self.device_id.clone(),
            name: self.name.clone(),
            token_url: self.token_url.clone(),
            subject: self.subject.clone(),
        }
    }
}

gojson::go_struct! {
    /// A PC's request for its agent device and, approved, the registration the agents'
    /// account saves. Times are Unix seconds. Status is pending, approved, denied or expired.
    pub struct AgentDeviceRequest as "client.AgentDeviceRequest" {
        pub id: String = "id" as "string",
        pub status: String = "status" as "string",
        pub pc: String = "pc" as "string",
        pub name: String = "name" as "string",
        pub approve_url: String = "approve_url" as "string",
        pub request_expires_at: i64 = "request_expires_at" as "int64",
        pub decided_by: String = "decided_by" as "string",
        pub registration: Option<Reg> = "registration" as "*authclient.Registration",
    }
}

/// Go's AgentPublicKey: this Windows account's device key, made if it has none, and its
/// public half. It refuses an account enrolled as anything but an agent device, so a PC's
/// own key is never filed as its agent's.
pub(crate) fn agent_public_key() -> Result<BTreeMap<String, String>, Error> {
    if let Ok(reg) = super::machine_registration()
        && !reg.name.starts_with(AGENT_DEVICE_PREFIX)
    {
        return fail(format!(
            "this account is enrolled as {}; run this as the agents' account",
            reg.name
        ));
    }
    drop(super::machine_key(true)?);
    authclient::public_jwk()
}

/// Go's RequestAgentDevice: a request for this PC's agent device, filed with the PC's
/// machine token.
pub(crate) fn request_agent_device(
    cancel: &Cancel,
    public_key: &BTreeMap<String, String>,
) -> Result<AgentDeviceRequest, Error> {
    let get = |k: &str| public_key.get(k).map(String::as_str).unwrap_or("");
    if get("kty") != "EC"
        || get("crv") != "P-256"
        || get("x").is_empty()
        || get("y").is_empty()
        || !get("d").is_empty()
    {
        return fail("the agent's key must be an EC P-256 public key");
    }
    let token = authclient::read_machine_token(authclient::config_dir())?;
    azure_call(
        cancel,
        "POST",
        &format!("{}/api/agent-devices/requests", authclient::BASE_URL),
        &token,
        Some(&BTreeMap::from([("public_key_jwk", public_key)])),
    )
}

/// Go's WaitAgentDevice: the request once it is no longer pending, or `cancel` ends.
pub(crate) fn wait_agent_device(cancel: &Cancel, id: &str) -> Result<AgentDeviceRequest, Error> {
    wait_until_decided(
        cancel,
        &format!("{}/api/agent-devices/requests", authclient::BASE_URL),
        id,
        |r: &AgentDeviceRequest| r.status.as_str(),
    )
}

/// Go's checkAgentRegistration: only an agent device's registration for auth's token URL.
fn check_agent_registration(reg: &Registration) -> Result<(), Error> {
    if reg.device_id.is_empty()
        || reg.token_url != authclient::TOKEN_URL
        || !reg.name.starts_with(AGENT_DEVICE_PREFIX)
        || !reg.subject.starts_with("device:")
        || !reg.subject.ends_with(&format!("/{}", reg.name))
    {
        return fail("not an agent device's registration");
    }
    Ok(())
}

/// Go's AdoptAgentDevice: an approved agent device's registration saved as this account's,
/// once a machine token exchanged with this account's own key proves the registration is for
/// it. An account enrolled as another device keeps its registration.
pub(crate) fn adopt_agent_device(cancel: &Cancel, reg: &Registration) -> Result<(), Error> {
    check_agent_registration(reg)?;
    if let Ok(have) = super::machine_registration()
        && have.name != reg.name
    {
        return fail(format!(
            "this account is enrolled as {}, not {}",
            have.name, reg.name
        ));
    }
    let result: Creds = super::exchange_with(cancel, reg, &BTreeMap::new())
        .map_err(|e| format!("the registration isn't this account's key: {e}"))?;
    match authclient::parse_claims(&result.token) {
        Ok(c) if c.is_machine() && c.device == reg.name && c.sub == reg.subject => {}
        _ => return fail("auth returned a token for another device"),
    }
    authclient::save(authclient::registration_path(), reg)?;
    // A cached machine token from an earlier registration is another key's.
    let dir = authclient::config_dir().to_string_lossy().into_owned();
    let cached = gopath::join(&[dir.as_str(), authclient::MACHINE_TOKEN_FILE]);
    if let Err(e) = goos::remove(&cached)
        && !goos::is_not_exist(&e)
    {
        return Err(e.into());
    }
    Ok(())
}
