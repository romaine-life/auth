//! JSON as the Go program read it, beyond what gojson's calls give directly.

use crate::Error;

/// auth's answer as auth-client hands it back (the first JSON value of the body), decoded
/// into `T` as Go's `Decoder.Decode(out)` decoded it: each key in order, in any case, the
/// first value of the wrong type the error. auth-client gives the answer as a
/// `serde_json::Value`, which keeps one of two keys spelled exactly alike: Go filled the field
/// from each in turn, so a later key's value of the wrong type after a good one was its error.
pub(crate) fn decode_value<T: gojson::Decode + Default + Send>(
    v: &serde_json::Value,
) -> Result<T, Error> {
    let text = gojson::marshal(v)?;
    Ok(gojson::unmarshal(&text)?)
}
