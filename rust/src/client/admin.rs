//! `grant`: an administrator setting a machine's grants.

use authclient::Cancel;

use crate::{Error, fail};

/// The request's body, as Go's `map[string]any{"subject": s, "apps": json.RawMessage(apps)}`:
/// keys sorted, the grants as the file has them. gojson writes a raw message from its parsed
/// value, so an escape inside one of its strings (`A`) goes as Go escapes that character
/// (`A`), where Go's Marshal kept the escape as written; the value auth reads is the same.
#[derive(serde::Serialize)]
struct Body<'a> {
    apps: &'a gojson::RawMessage,
    subject: &'a str,
}

/// Go's SetMachineGrants.
pub(crate) fn set_machine_grants(cancel: &Cancel, subject: &str, apps: &[u8]) -> Result<(), Error> {
    let Ok(parsed) = gojson::Json::parse(apps) else {
        return fail("grants must be JSON");
    };
    let token = authclient::read_human_token(authclient::config_dir())?;
    let apps = gojson::RawMessage(Some(parsed));
    // Go decoded the answer into `any`: any JSON value is taken.
    authclient::post_ctx(
        cancel,
        &format!("{}/api/admin/machines/grants", authclient::BASE_URL),
        &Body {
            apps: &apps,
            subject,
        },
        &token,
    )?;
    Ok(())
}
