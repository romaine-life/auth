//! `romaine-auth agent-device`: the Claude agents' own account on a PC enrolled as a device
//! of its own, agent-<pc>, on an administrator's approval (SES-314). Nothing it writes is a
//! secret: a public key and a registration naming a device id. The Go's app agent-device.go.

use std::collections::BTreeMap;

use authclient::{Cancel, Registration};

use super::approvals::{Decided, Pending, print_json, run_wait, split_id};
use super::{flags, parse};
use crate::client::agent_device::{
    adopt_agent_device, agent_public_key, request_agent_device, wait_agent_device,
};
use crate::client::approvals::KIND_AGENT_DEVICE;
use crate::client::azure::format_unix;
use crate::{Error, eprint, fail, println};

const AGENT_DEVICE_USAGE: &str = "use agent-device key [--out FILE] (as the agents' account: its own TPM key's public half, as JSON), agent-device request --public-key FILE [--out FILE] [--no-wait] (as the PC's own account: ask for the PC's agent device and wait for the decision, then write the registration; --no-wait prints one JSON line {kind, id, approveUrl, requestExpiresAt, reason, minutes} and returns, for the window to present), agent-device wait ID [--json] (follow a request to its decision), agent-device registration ID [--out FILE] (an approved request's registration), or agent-device adopt --registration FILE (as the agents' account: check the registration is its key's and save it)";

/// Go's runAgentDevice.
pub(crate) fn run_agent_device(cancel: &Cancel, args: &[String]) -> Result<(), Error> {
    if args.is_empty() {
        return fail(AGENT_DEVICE_USAGE);
    }
    match args[0].as_str() {
        "key" => {
            let mut fs = flags("agent-device key");
            let out = fs.string(
                "out",
                "",
                "write the public key here instead of standard output",
            );
            parse(&mut fs, &args[1..])?;
            if fs.narg() != 0 {
                return fail(AGENT_DEVICE_USAGE);
            }
            let jwk = agent_public_key()?;
            write_json(&out.get(), &jwk)
        }
        "request" => {
            let mut fs = flags("agent-device request");
            let key_file = fs.string(
                "public-key",
                "",
                "the agents' account's public key, from agent-device key (required)",
            );
            let out = fs.string(
                "out",
                "",
                "write the registration here instead of standard output",
            );
            let no_wait = fs.bool(
                "no-wait",
                false,
                "file the request, print it as one JSON line and return (AGT-74)",
            );
            parse(&mut fs, &args[1..])?;
            if key_file.get().is_empty()
                || fs.narg() != 0
                || (no_wait.get() && !out.get().is_empty())
            {
                return fail(
                    "agent-device request requires --public-key FILE, and takes --out or --no-wait",
                );
            }
            let jwk: Option<BTreeMap<String, String>> = read_json_file(&key_file.get())?;
            let jwk = jwk.unwrap_or_default();
            let req = request_agent_device(cancel, &jwk)?;
            if no_wait.get() {
                return print_json(&Pending {
                    kind: KIND_AGENT_DEVICE.to_string(),
                    id: req.id,
                    approve_url: req.approve_url,
                    request_expires_at: req.request_expires_at,
                    reason: format!(
                        "enroll {}: the Claude agents' own account on {}, with its own key",
                        req.name, req.pc
                    ),
                    minutes: 0,
                    scope: String::new(),
                });
            }
            eprint(&format!(
                "Requested {} for {}. Approve it at {} (the request lapses at {}).\n",
                req.name,
                req.pc,
                req.approve_url,
                format_unix(req.request_expires_at)
            ));
            eprint("Waiting for the decision...\n");
            let decided = wait_agent_device(cancel, &req.id)?;
            let Some(reg) = decided
                .registration
                .as_ref()
                .filter(|_| decided.status == "approved")
            else {
                return fail(format!("the request was {}", decided.status));
            };
            eprint(&format!(
                "Approved by {}: {} is {}.\n",
                decided.decided_by, decided.name, reg.device_id
            ));
            write_json(&out.get(), &reg.registration())
        }
        "wait" => run_wait(cancel, KIND_AGENT_DEVICE, &args[1..], wait_agent),
        "registration" => {
            let mut fs = flags("agent-device registration");
            let out = fs.string(
                "out",
                "",
                "write the registration here instead of standard output",
            );
            let (mut id, rest) = split_id(&args[1..]);
            parse(&mut fs, rest)?;
            if id.is_empty() && fs.narg() == 1 {
                id = fs.arg(0).to_string();
            } else if fs.narg() != 0 || id.is_empty() {
                return fail("agent-device registration ID [--out FILE]");
            }
            let decided = wait_agent_device(cancel, &id)?;
            let Some(reg) = decided
                .registration
                .as_ref()
                .filter(|_| decided.status == "approved")
            else {
                return fail(format!("the request was {}", decided.status));
            };
            write_json(&out.get(), &reg.registration())
        }
        "adopt" => {
            let mut fs = flags("agent-device adopt");
            let reg_file = fs.string(
                "registration",
                "",
                "the registration agent-device request wrote (required)",
            );
            parse(&mut fs, &args[1..])?;
            if reg_file.get().is_empty() || fs.narg() != 0 {
                return fail("agent-device adopt requires --registration FILE");
            }
            let reg: crate::client::agent_device::Reg = read_json_file(&reg_file.get())?;
            let reg: Registration = reg.registration();
            adopt_agent_device(cancel, &reg)?;
            println(&format!("This account is {} ({}).", reg.name, reg.subject));
            Ok(())
        }
        _ => fail(AGENT_DEVICE_USAGE),
    }
}

/// Go's waitAgentDevice: the request's decision as a Decided line.
fn wait_agent(cancel: &Cancel, id: &str) -> Result<Decided, Error> {
    let r = wait_agent_device(cancel, id)?;
    Ok(Decided {
        kind: KIND_AGENT_DEVICE.to_string(),
        id: r.id,
        status: r.status,
        decided_by: r.decided_by,
        grant_expires_at: 0,
        request_expires_at: r.request_expires_at,
    })
}

/// Go's writeJSON: `value` as one JSON line on standard output, or written to `path`,
/// readable by the other account that reads it next.
fn write_json(path: &str, value: &impl serde::Serialize) -> Result<(), Error> {
    let mut b = gojson::marshal(value)?;
    if path.is_empty() {
        println(&String::from_utf8_lossy(&b));
        return Ok(());
    }
    b.push(b'\n');
    Ok(goos::write_file(path, &b, 0o644)?)
}

/// Go's readJSONFile.
fn read_json_file<T: gojson::Decode + Default + Send>(path: &str) -> Result<T, Error> {
    let b = goos::read_file(path)?;
    gojson::unmarshal(&b).map_err(|e| format!("{path} isn't JSON: {e}").into())
}
