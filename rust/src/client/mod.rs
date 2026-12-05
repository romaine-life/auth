//! romaine-auth's own calls: the Go's internal/client package. They sign as the machine
//! through auth-client, which holds the machine key, its assertions and the calls to auth's
//! token endpoint.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use authclient::{AuthError, Cancel, Key, Registration};

use crate::gojs::decode_value;
use crate::{Error, fail};

pub(crate) mod admin;
pub(crate) mod agent_device;
pub(crate) mod approvals;
pub(crate) mod azure;
pub(crate) mod break_glass;
mod browser;
pub(crate) mod login;
pub(crate) mod pc_cert;
pub(crate) mod ssh;
pub(crate) mod ssh_host;
mod ssh_system;
pub(crate) mod ssh_user;
pub(crate) mod sshwire;
pub(crate) mod tailnet;

/// The machine's registration (Go's `machineRegistration`, which its tests replaced).
pub(crate) fn machine_registration() -> Result<Registration, Error> {
    authclient::read_registration()
}

/// The machine's key (Go's `machineKey`).
pub(crate) fn machine_key(create: bool) -> Result<Box<dyn Key>, Error> {
    authclient::open_key(create)
}

/// Go's requestClient: calls auth.romaine.life. Like every client here it has no total
/// timeout: netclient bounds connection setup, the wait for headers and body stalls, and
/// retries transient failures. It never follows a redirect: a credential goes only to the
/// URL it was meant for.
pub(crate) fn request_client() -> &'static netclient::Client {
    static CLIENT: OnceLock<netclient::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        netclient::Client::new(netclient::Options {
            redirects: netclient::Redirects::Never,
            ..Default::default()
        })
    })
}

/// Go's post: `body` to one of auth's endpoints as `bearer`, when it isn't empty, its
/// answer decoded into `T`.
pub(crate) fn post<T: gojson::Decode + Default + Send>(
    cancel: &Cancel,
    url: &str,
    body: &impl serde::Serialize,
    bearer: &str,
) -> Result<T, Error> {
    let v = authclient::post_ctx(cancel, url, body, bearer)?;
    decode_value(&v)
}

/// Go's exchangeInto: an assertion for the fields signed with this machine's key, and
/// auth's answer decoded into `T`.
pub(crate) fn exchange_into<T: gojson::Decode + Default + Send>(
    cancel: &Cancel,
    fields: &BTreeMap<String, String>,
) -> Result<T, Error> {
    let reg = machine_registration()?;
    exchange_with(cancel, &reg, fields)
}

/// Go's exchangeWith: the assertion signed with this account's key for the given
/// registration, saved or not yet (AdoptAgentDevice).
pub(crate) fn exchange_with<T: gojson::Decode + Default + Send>(
    cancel: &Cancel,
    reg: &Registration,
    fields: &BTreeMap<String, String>,
) -> Result<T, Error> {
    let Ok(key) = machine_key(false) else {
        return Err(Box::new(AuthError {
            kind: "key".into(),
            detail: "the machine key is unavailable or locked".into(),
            ..AuthError::default()
        }));
    };
    let v = authclient::exchange_with_ctx(cancel, reg, &*key, fields)?;
    decode_value(&v)
}

gojson::go_struct! {
    /// The answer to an enrollment: authclient.Registration as Go decodes it.
    pub struct Enrolled as "authclient.Registration" {
        pub device_id: String = "device_id" as "string",
        pub name: String = "name" as "string",
        pub token_url: String = "token_url" as "string",
        pub subject: String = "machine_subject" as "string",
    }
}

impl Enrolled {
    pub(crate) fn registration(&self) -> Registration {
        Registration {
            device_id: self.device_id.clone(),
            name: self.name.clone(),
            token_url: self.token_url.clone(),
            subject: self.subject.clone(),
        }
    }
}

/// Go's Enroll: makes the machine key, has the person signing in sponsor it, and saves the
/// machine's registration.
pub(crate) fn enroll(cancel: &Cancel, name: &str) -> Result<Registration, Error> {
    drop(authclient::open_key(true)?);
    let jwk = authclient::public_jwk()?;
    let human = login::human_login(cancel)?;
    #[derive(serde::Serialize)]
    struct Body<'a> {
        name: &'a str,
        public_key_jwk: &'a BTreeMap<String, String>,
    }
    let reg: Enrolled = post(
        cancel,
        &format!("{}/api/auth/device/enroll", authclient::BASE_URL),
        &Body {
            name,
            public_key_jwk: &jwk,
        },
        &human.token,
    )?;
    let reg = reg.registration();
    if reg.token_url != authclient::TOKEN_URL || reg.device_id.is_empty() {
        return fail("invalid enrollment response");
    }
    authclient::save(authclient::registration_path(), &reg)?;
    Ok(reg)
}
