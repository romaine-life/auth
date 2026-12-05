//! The PC sign-in certificate against Go's: `compare/pc-cert-*.der` are certificates the Go's
//! newPCCert made (recorded by `compare/pccert_record_test.go`, copied into the Go's
//! internal/client and run with `go test -run TestRecordPCCert`) over the key below, at the
//! times in their names. The Rust rebuilds each from its serial and Go's own signature, and
//! must give the same bytes.

use x509_cert::der::{Decode, Encode};

use super::*;

/// The P-256 key the recordings were made over: its private scalar is 1..=32.
fn key() -> P256 {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let scalar: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let sk = p256::SecretKey::from_slice(&scalar).unwrap();
    let point = sk.public_key().to_encoded_point(false);
    P256 {
        x: point.x().unwrap().as_slice().try_into().unwrap(),
        y: point.y().unwrap().as_slice().try_into().unwrap(),
    }
}

fn check(name: &str, now: i64) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("compare")
        .join(name);
    let go = std::fs::read(&path).unwrap();
    let cert = x509_cert::Certificate::from_der(&go).unwrap();
    let serial = cert.tbs_certificate.serial_number.as_bytes().to_vec();
    let tbs = tbs_certificate(&serial, &key(), now);
    assert_eq!(tbs, cert.tbs_certificate.to_der().unwrap(), "{name}: TBS");
    // Go's signature, ASN.1, back to r and s.
    let sig = cert.signature.raw_bytes();
    let parsed =
        x509_cert::der::asn1::SequenceOf::<x509_cert::der::asn1::UintRef, 2>::from_der(sig)
            .unwrap();
    let mut rs = Vec::new();
    for n in parsed.iter() {
        let b = n.as_bytes();
        rs.extend(std::iter::repeat_n(0u8, 32 - b.len()));
        rs.extend(b);
    }
    let rebuilt = signed_certificate(tbs, |_| Ok(rs)).unwrap();
    assert_eq!(rebuilt, go, "{name}: certificate");
    let read = read_certificate(&go).unwrap();
    assert_eq!(read.common_name, PC_CERT_NAME);
    assert_eq!(read.key, Some(key()));
    assert_eq!(read.not_after, now + PC_CERT_LIFE);
    assert!(pc_cert_current(&read, &key(), now));
    assert!(!pc_cert_current(
        &read,
        &key(),
        now + PC_CERT_LIFE - PC_CERT_RENEW_BEFORE
    ));
    let mut other = key();
    other.x[0] ^= 1;
    assert!(!pc_cert_current(&read, &other, now));
}

#[test]
fn certificates_are_gos() {
    check("pc-cert-1764900000.der", 1764900000);
    // NotAfter past 2049: GeneralizedTime, as Go writes it.
    check("pc-cert-2366841600.der", 2366841600);
}

#[test]
fn jwk_is_read_as_go_reads_it() {
    let jwk = |crv: &str, x: &str, y: &str| {
        std::collections::BTreeMap::from([
            ("crv".to_string(), crv.to_string()),
            ("x".to_string(), x.to_string()),
            ("y".to_string(), y.to_string()),
        ])
    };
    let k = key();
    let b = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    assert_eq!(
        jwk_public_key(&jwk("P-256", &b(&k.x), &b(&k.y))).unwrap(),
        k
    );
    for bad in [
        jwk("P-384", &b(&k.x), &b(&k.y)),
        jwk("P-256", &b(&k.x[1..]), &b(&k.y)),
        jwk("P-256", "!!", &b(&k.y)),
        jwk("P-256", &format!("{}=", b(&k.x)), &b(&k.y)),
    ] {
        assert_eq!(
            jwk_public_key(&bad).unwrap_err().to_string(),
            "unexpected device public key"
        );
    }
}
