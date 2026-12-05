//! `pc-cert`: the PC sign-in certificate (AUT-13), a self-signed certificate over the PC's
//! TPM device key in the Windows user's personal certificate store, so a browser can present
//! it to pc.auth.romaine.life with no prompt. The Go's pc-cert.go, pc-cert_windows.go and
//! pc-cert_other.go. The certificate is written byte for byte as Go's
//! `x509.CreateCertificate` writes it from the Go's template.

// Only Windows installs the certificate; elsewhere its pieces are kept for their tests.
#![cfg_attr(not(windows), allow(dead_code))]

use base64::Engine;
use sha2::{Digest, Sha256};

use crate::{Error, fail};

/// The subject and issuer of every PC sign-in certificate. It is the same on every PC so
/// that auth can ask browsers for exactly this issuer and Chrome's certificate
/// auto-selection can filter on it; auth tells PCs apart by the public key, which is the
/// PC's enrolled device key (AUT-13).
pub(crate) const PC_CERT_NAME: &str = "romaine.life PC sign-in";

/// How long a PC sign-in certificate lasts (Go's 10 * 365 * 24 h). Nothing checks its
/// dates: auth trusts the key it carries, not the certificate, and revoking the device ends
/// it. It is long so that nothing has to renew it.
const PC_CERT_LIFE: i64 = 10 * 365 * 24 * 3600;

/// How close to its end a certificate is replaced.
const PC_CERT_RENEW_BEFORE: i64 = 365 * 24 * 3600;

/// A P-256 public key: its point's coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct P256 {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl P256 {
    fn point(&self) -> Vec<u8> {
        let mut p = vec![4u8];
        p.extend(self.x);
        p.extend(self.y);
        p
    }
}

/// Go's jwkPublicKey: the device key's JWK as a P-256 key.
pub(crate) fn jwk_public_key(
    jwk: &std::collections::BTreeMap<String, String>,
) -> Result<P256, Error> {
    let get = |k: &str| jwk.get(k).map(String::as_str).unwrap_or("");
    let dec = |s: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.replace(['\r', '\n'], ""))
    };
    match (dec(get("x")), dec(get("y"))) {
        (Ok(x), Ok(y)) if get("crv") == "P-256" => match (x.try_into(), y.try_into()) {
            (Ok(x), Ok(y)) => Ok(P256 { x, y }),
            _ => fail("unexpected device public key"),
        },
        _ => fail("unexpected device public key"),
    }
}

// DER, as Go's encoding/asn1 writes it.

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// A non-negative INTEGER from its big-endian magnitude.
fn uint(magnitude: &[u8]) -> Vec<u8> {
    let mut m: Vec<u8> = magnitude.iter().copied().skip_while(|&b| b == 0).collect();
    if m.is_empty() {
        m.push(0);
    } else if m[0] & 0x80 != 0 {
        m.insert(0, 0);
    }
    tlv(0x02, &m)
}

fn oid(der_body: &[u8]) -> Vec<u8> {
    tlv(0x06, der_body)
}

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// Go's asn1 time: UTCTime from 1950 to 2049, GeneralizedTime otherwise, in UTC, to the
/// second.
fn der_time(unix: i64) -> Vec<u8> {
    let t = gotime::Time::unix(unix, 0).utc();
    if (1950..2050).contains(&t.year()) {
        tlv(0x17, t.format("060102150405Z").as_bytes())
    } else {
        tlv(0x18, t.format("20060102150405Z").as_bytes())
    }
}

fn name() -> Vec<u8> {
    // One RDN holding the common name, a PrintableString as Go writes a printable string.
    seq(&[tlv(
        0x31,
        &seq(&[oid(OID_CN), tlv(0x13, PC_CERT_NAME.as_bytes())]),
    )])
}

fn extension(id: &[u8], critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut parts = vec![oid(id)];
    if critical {
        parts.push(tlv(0x01, &[0xff]));
    }
    parts.push(tlv(0x04, &value));
    seq(&parts)
}

/// The TBS certificate Go's CreateCertificate writes from the Go's template for `serial`
/// (big-endian), `pub_key` and `now` (Unix seconds).
pub(crate) fn tbs_certificate(serial: &[u8], pub_key: &P256, now: i64) -> Vec<u8> {
    let alg = seq(&[oid(OID_ECDSA_SHA256)]);
    let spki = seq(&[
        seq(&[oid(OID_EC_PUBLIC_KEY), oid(OID_P256)]),
        tlv(0x03, &[&[0u8][..], &pub_key.point()].concat()),
    ]);
    // KeyUsageDigitalSignature: one bit, the first.
    let key_usage = extension(OID_KEY_USAGE, true, tlv(0x03, &[0x07, 0x80]));
    let ext_key_usage = extension(OID_EXT_KEY_USAGE, false, seq(&[oid(OID_CLIENT_AUTH)]));
    // Not a CA, no path length: an empty SEQUENCE.
    let basic = extension(OID_BASIC_CONSTRAINTS, true, seq(&[]));
    seq(&[
        tlv(0xa0, &uint(&[2])),
        uint(serial),
        alg,
        name(),
        seq(&[der_time(now - 3600), der_time(now + PC_CERT_LIFE)]),
        name(),
        spki,
        tlv(0xa3, &seq(&[key_usage, ext_key_usage, basic])),
    ])
}

/// The whole certificate: the TBS signed by `sign` (an ES256 signature of a digest, r and s
/// 32 bytes each), as Go's tpmCryptoSigner turned it into ASN.1.
pub(crate) fn signed_certificate(
    tbs: Vec<u8>,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, Error>,
) -> Result<Vec<u8>, Error> {
    let digest = Sha256::digest(&tbs);
    let sig = sign(&digest)?;
    if sig.len() != 64 {
        return fail("invalid P-256 signature from the device key");
    }
    let asn1 = seq(&[uint(&sig[..32]), uint(&sig[32..])]);
    Ok(seq(&[
        tbs,
        seq(&[oid(OID_ECDSA_SHA256)]),
        tlv(0x03, &[&[0u8][..], &asn1].concat()),
    ]))
}

/// Go's serial: a random number below 2^127, big-endian.
fn random_serial() -> Result<[u8; 16], Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    b[0] &= 0x7f;
    Ok(b)
}

/// Go's newPCCert: the self-signed PC sign-in certificate over the device key.
pub(crate) fn new_pc_cert(
    key: &dyn authclient::Key,
    pub_key: &P256,
    now: i64,
) -> Result<Vec<u8>, Error> {
    let serial = random_serial()?;
    signed_certificate(tbs_certificate(&serial, pub_key, now), |d| {
        key.sign_digest(d)
    })
}

/// What a certificate in the store says, as far as pc_cert_current reads it.
pub(crate) struct Installed {
    pub common_name: String,
    pub key: Option<P256>,
    pub not_after: i64,
}

/// A certificate read as Go's ParseCertificate reads the parts the Go looked at, or `None`
/// where it couldn't be read.
pub(crate) fn read_certificate(der: &[u8]) -> Option<Installed> {
    use x509_cert::der::{Decode, Tagged};
    let cert = x509_cert::Certificate::from_der(der).ok()?;
    let tbs = &cert.tbs_certificate;
    let mut common_name = String::new();
    for rdn in tbs.subject.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid.as_bytes() == OID_CN {
                let v = &atv.value;
                let text = match v.tag().octet() {
                    0x0c | 0x13 | 0x16 => String::from_utf8_lossy(v.value()).into_owned(),
                    0x14 => v.value().iter().map(|&b| b as char).collect(),
                    0x1e => {
                        let units: Vec<u16> = v
                            .value()
                            .chunks(2)
                            .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                            .collect();
                        String::from_utf16_lossy(&units)
                    }
                    _ => continue,
                };
                common_name = text;
            }
        }
    }
    let spki = &tbs.subject_public_key_info;
    let key = (spki.algorithm.oid.as_bytes() == OID_EC_PUBLIC_KEY
        && spki
            .algorithm
            .parameters
            .as_ref()
            .map(|p| p.value() == OID_P256)
            .unwrap_or(false))
    .then(|| spki.subject_public_key.raw_bytes())
    .filter(|p| p.len() == 65 && p[0] == 4)
    .map(|p| P256 {
        x: p[1..33].try_into().unwrap(),
        y: p[33..].try_into().unwrap(),
    });
    let not_after = tbs.validity.not_after.to_unix_duration().as_secs() as i64;
    Some(Installed {
        common_name,
        key,
        not_after,
    })
}

/// Go's pcCertCurrent: whether an installed certificate can stay: a PC sign-in certificate
/// over this device key with more than a year left.
pub(crate) fn pc_cert_current(c: &Installed, pub_key: &P256, now: i64) -> bool {
    c.key.as_ref() == Some(pub_key)
        && c.common_name == PC_CERT_NAME
        && c.not_after > now + PC_CERT_RENEW_BEFORE
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// Go's InstallPCCert on Windows: the PC sign-in certificate in this Windows user's personal
/// certificate store, linked to the device key in the TPM. It replaces any older PC sign-in
/// certificate and leaves a current one alone, and says which it did.
#[cfg(windows)]
pub(crate) fn install_pc_cert() -> Result<String, Error> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_FRIENDLY_NAME_PROP_ID, CERT_KEY_PROV_INFO_PROP_ID,
        CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER,
        CRYPT_INTEGER_BLOB, CRYPT_KEY_PROV_INFO, CertAddCertificateContextToStore, CertCloseStore,
        CertCreateCertificateContext, CertDeleteCertificateFromStore,
        CertDuplicateCertificateContext, CertEnumCertificatesInStore, CertFreeCertificateContext,
        CertGetCertificateContextProperty, CertOpenStore, CertSetCertificateContextProperty,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    let last = || goos::os_text(&std::io::Error::last_os_error());
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();

    let jwk = authclient::public_jwk()?;
    let pub_key = jwk_public_key(&jwk)?;
    let store_name = wide("MY");
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_CURRENT_USER,
            store_name.as_ptr() as _,
        )
    };
    if store.is_null() {
        return fail(format!(
            "opening the personal certificate store: {}",
            last()
        ));
    }
    struct Store(*mut std::ffi::c_void);
    impl Drop for Store {
        fn drop(&mut self) {
            unsafe { CertCloseStore(self.0, 0) };
        }
    }
    let _store = Store(store);

    let has_key_prov_info = |c: *const CERT_CONTEXT| {
        let mut size = 0u32;
        let ok = unsafe {
            CertGetCertificateContextProperty(
                c,
                CERT_KEY_PROV_INFO_PROP_ID,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        ok != 0 && size > 0
    };

    let now = now();
    let mut stale = Vec::new();
    let mut current = false;
    let mut c: *const CERT_CONTEXT = std::ptr::null();
    loop {
        c = unsafe { CertEnumCertificatesInStore(store, c) };
        if c.is_null() {
            break;
        }
        let der =
            unsafe { std::slice::from_raw_parts((*c).pbCertEncoded, (*c).cbCertEncoded as usize) };
        let Some(cert) = read_certificate(der) else {
            continue;
        };
        if cert.common_name != PC_CERT_NAME {
            continue;
        }
        if !current && pc_cert_current(&cert, &pub_key, now) && has_key_prov_info(c) {
            current = true;
            continue;
        }
        stale.push(unsafe { CertDuplicateCertificateContext(c) });
    }
    for s in stale {
        if unsafe { CertDeleteCertificateFromStore(s) } == 0 {
            return fail(format!(
                "removing an old PC sign-in certificate: {}",
                last()
            ));
        }
    }
    if current {
        return Ok("current".to_string());
    }

    let key = authclient::open_key(false)?;
    let der = new_pc_cert(&*key, &pub_key, now);
    drop(key);
    let der = der.map_err(|e| format!("making the PC sign-in certificate: {e}"))?;
    let ctx = unsafe {
        CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        )
    };
    if ctx.is_null() {
        return fail(format!("reading the PC sign-in certificate: {}", last()));
    }
    struct Ctx(*const CERT_CONTEXT);
    impl Drop for Ctx {
        fn drop(&mut self) {
            unsafe { CertFreeCertificateContext(self.0) };
        }
    }
    let _ctx = Ctx(ctx);
    let mut container = wide(authclient::PLATFORM_KEY_NAME);
    let mut provider = wide(authclient::PLATFORM_CRYPTO_PROVIDER);
    let info = CRYPT_KEY_PROV_INFO {
        pwszContainerName: container.as_mut_ptr(),
        pwszProvName: provider.as_mut_ptr(),
        dwProvType: 0,
        dwFlags: 0,
        cProvParam: 0,
        rgProvParam: std::ptr::null_mut(),
        dwKeySpec: 0,
    };
    if unsafe {
        CertSetCertificateContextProperty(
            ctx,
            CERT_KEY_PROV_INFO_PROP_ID,
            0,
            &info as *const _ as _,
        )
    } == 0
    {
        return fail(format!(
            "linking the certificate to the TPM key: {}",
            last()
        ));
    }
    let mut friendly = wide(PC_CERT_NAME);
    let blob = CRYPT_INTEGER_BLOB {
        cbData: (friendly.len() * 2) as u32,
        pbData: friendly.as_mut_ptr() as *mut u8,
    };
    if unsafe {
        CertSetCertificateContextProperty(
            ctx,
            CERT_FRIENDLY_NAME_PROP_ID,
            0,
            &blob as *const _ as _,
        )
    } == 0
    {
        return fail(format!("naming the certificate: {}", last()));
    }
    if unsafe {
        CertAddCertificateContextToStore(
            store,
            ctx,
            CERT_STORE_ADD_REPLACE_EXISTING,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return fail(format!("adding the PC sign-in certificate: {}", last()));
    }
    Ok("installed".to_string())
}

/// PC sign-in is for the home PCs, which run Windows.
#[cfg(not(windows))]
pub(crate) fn install_pc_cert() -> Result<String, Error> {
    fail("pc-cert runs on Windows only")
}

#[cfg(test)]
mod tests;
