//! OpenSSH's key formats as golang.org/x/crypto/ssh reads and writes them, for what the Go
//! program did with them: `ParseAuthorizedKey` (auth's SSH CA key and the certificates it
//! issues), `ParsePublicKey`, `MarshalAuthorizedKey` and `MarshalPrivateKey` of an Ed25519
//! key. Ed25519 keys and certificates are read step for step as Go reads them; a key or
//! certificate of another algorithm only has to be told valid or not, which the ssh-key
//! crate decides.

use base64::Engine;

const ED25519: &str = "ssh-ed25519";

/// A key Go's ParsePublicKey accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PublicKey {
    /// An Ed25519 key: its 32 bytes.
    Ed25519([u8; 32]),
    /// A certificate for an Ed25519 key: the key's 32 bytes.
    Ed25519Cert([u8; 32]),
    /// A key of another algorithm, or a certificate (`cert`) for one.
    Other { cert: bool },
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (b, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*b))
    }
    fn u64(&mut self) -> Option<u64> {
        let (b, rest) = self.0.split_first_chunk::<8>()?;
        self.0 = rest;
        Some(u64::from_be_bytes(*b))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        if self.0.len() < n {
            return None;
        }
        let (s, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(s)
    }
}

/// Go's parseStringList: strings back to back, all of them whole.
fn string_list(mut b: &[u8]) -> Option<()> {
    while !b.is_empty() {
        let mut r = Reader(b);
        r.string()?;
        b = r.0;
    }
    Some(())
}

/// Go's parseTuples: names in strictly increasing order, each with an empty value or one
/// string and nothing after it.
fn tuples(mut b: &[u8]) -> Option<()> {
    let mut last: Option<&[u8]> = None;
    while !b.is_empty() {
        let mut r = Reader(b);
        let name = r.string()?;
        let data = r.string()?;
        if let Some(prev) = last
            && prev >= name
        {
            return None;
        }
        last = Some(name);
        if !data.is_empty() {
            let mut d = Reader(data);
            d.string()?;
            if !d.0.is_empty() {
                return None;
            }
        }
        b = r.0;
    }
    Some(())
}

/// Go's parseSignatureBody: a format, a blob, and for a security key's format its flags and
/// counter; nothing after.
fn signature_body(b: &[u8]) -> Option<()> {
    let mut r = Reader(b);
    let format = r.string()?;
    r.string()?;
    if format.starts_with(b"sk-") {
        let (flags, rest) = r.0.split_first()?;
        let _ = flags;
        r.0 = rest;
        r.u32()?;
    }
    r.0.is_empty().then_some(())
}

/// An Ed25519 key's body after its algorithm: its 32 bytes and what follows.
fn ed25519_body(b: &[u8]) -> Option<([u8; 32], &[u8])> {
    let mut r = Reader(b);
    let key = r.string()?;
    let key: [u8; 32] = key.try_into().ok()?;
    Some((key, r.0))
}

/// Go's parseCert for an Ed25519 key: the key's 32 bytes, or `None` where Go fails.
fn ed25519_cert(b: &[u8]) -> Option<[u8; 32]> {
    let mut r = Reader(b);
    r.string()?; // nonce
    let (key, rest) = ed25519_body(r.0)?;
    let mut r = Reader(rest);
    r.u64()?; // serial
    r.u32()?; // type
    r.string()?; // key id
    let principals = r.string()?;
    r.u64()?;
    r.u64()?;
    let critical = r.string()?;
    let extensions = r.string()?;
    r.string()?; // reserved
    let signature_key = r.string()?;
    let signature = r.string()?;
    if !r.0.is_empty() {
        return None;
    }
    string_list(principals)?;
    tuples(critical)?;
    tuples(extensions)?;
    parse_public_key(signature_key)?;
    signature_body(signature)?;
    Some(key)
}

/// Go's ParsePublicKey: the key, or `None` where Go fails.
pub(crate) fn parse_public_key(blob: &[u8]) -> Option<PublicKey> {
    let mut r = Reader(blob);
    let algo = r.string()?;
    match algo {
        b"ssh-ed25519" => {
            let (key, rest) = ed25519_body(r.0)?;
            rest.is_empty().then_some(PublicKey::Ed25519(key))
        }
        b"ssh-ed25519-cert-v01@openssh.com" => ed25519_cert(r.0).map(PublicKey::Ed25519Cert),
        b"ssh-rsa"
        | b"ssh-dss"
        | b"ecdsa-sha2-nistp256"
        | b"ecdsa-sha2-nistp384"
        | b"ecdsa-sha2-nistp521"
        | b"sk-ecdsa-sha2-nistp256@openssh.com"
        | b"sk-ssh-ed25519@openssh.com" => ssh_key::PublicKey::from_bytes(blob)
            .ok()
            .map(|_| PublicKey::Other { cert: false }),
        b"ssh-rsa-cert-v01@openssh.com"
        | b"ssh-dss-cert-v01@openssh.com"
        | b"ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | b"ecdsa-sha2-nistp384-cert-v01@openssh.com"
        | b"ecdsa-sha2-nistp521-cert-v01@openssh.com"
        | b"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | b"sk-ssh-ed25519-cert-v01@openssh.com" => ssh_key::Certificate::from_bytes(blob)
            .ok()
            .map(|_| PublicKey::Other { cert: true }),
        _ => None,
    }
}

/// Go's bytes.TrimSpace.
fn trim_space(b: &[u8]) -> &[u8] {
    gostrings::strings::trim_space_bytes(b)
}

/// Go's base64.StdEncoding: padding required, stray bits after the last character allowed.
fn std_decode(b: &[u8]) -> Option<Vec<u8>> {
    use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
    const STD: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    STD.decode(b).ok()
}

fn index_any_space(b: &[u8]) -> Option<usize> {
    b.iter().position(|&c| c == b' ' || c == b'\t')
}

/// Go's parseAuthorizedKey: base64 up to the next space, then the key.
fn authorized_key_body(b: &[u8]) -> Option<PublicKey> {
    let b = trim_space(b);
    let i = index_any_space(b).unwrap_or(b.len());
    // Go's StdEncoding skips line breaks; a line here has none.
    let key = std_decode(&b[..i])?;
    parse_public_key(&key)
}

/// Go's ParseAuthorizedKey: the first key in `text` and what follows its line, or `None`
/// where Go finds none.
pub(crate) fn parse_authorized_key(text: &[u8]) -> Option<(PublicKey, Vec<u8>)> {
    let mut input: &[u8] = text;
    while !input.is_empty() {
        let (mut line, rest) = match input.iter().position(|&c| c == b'\n') {
            Some(end) => (&input[..end], &input[end + 1..]),
            None => (input, &[][..]),
        };
        if let Some(end) = line.iter().position(|&c| c == b'\r') {
            line = &line[..end];
        }
        let line = trim_space(line);
        if line.is_empty() || line[0] == b'#' {
            input = rest;
            continue;
        }
        let Some(i) = index_any_space(line) else {
            input = rest;
            continue;
        };
        if let Some(k) = authorized_key_body(&line[i..]) {
            return Some((k, rest.to_vec()));
        }
        // No key type recognised: maybe options come first.
        let mut in_quote = false;
        let mut i = 0;
        while i < line.len() {
            let b = line[i];
            if !in_quote && (b == b' ' || b == b'\t') {
                break;
            }
            if b == b'"' && (i == 0 || line[i - 1] != b'\\') {
                in_quote = !in_quote;
            }
            i += 1;
        }
        while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
            i += 1;
        }
        if i == line.len() {
            input = rest;
            continue;
        }
        let line = &line[i..];
        let Some(i) = index_any_space(line) else {
            input = rest;
            continue;
        };
        if let Some(k) = authorized_key_body(&line[i..]) {
            return Some((k, rest.to_vec()));
        }
        input = rest;
    }
    None
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend(s);
}

/// An Ed25519 public key's wire form (Go's `PublicKey.Marshal`).
pub(crate) fn ed25519_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    put_string(&mut out, ED25519.as_bytes());
    put_string(&mut out, key);
    out
}

/// Go's MarshalAuthorizedKey of an Ed25519 key: `ssh-ed25519 <base64>` and a line break.
pub(crate) fn authorized_key_line(key: &[u8; 32]) -> String {
    format!(
        "{ED25519} {}\n",
        base64::engine::general_purpose::STANDARD.encode(ed25519_blob(key))
    )
}

/// Go's `pem.EncodeToMemory(ssh.MarshalPrivateKey(key, ""))` for an Ed25519 key given by
/// its seed: OpenSSH's own format, unencrypted, with no comment, in 64-column PEM.
pub(crate) fn private_key_pem(seed: &[u8; 32], public: &[u8; 32], check: u32) -> Vec<u8> {
    let mut private = Vec::new();
    private.extend(check.to_be_bytes());
    private.extend(check.to_be_bytes());
    put_string(&mut private, ED25519.as_bytes());
    put_string(&mut private, public);
    let mut both = seed.to_vec();
    both.extend(public);
    put_string(&mut private, &both);
    put_string(&mut private, b"");
    let mut i = 0u8;
    while private.len() % 8 != 0 {
        i += 1;
        private.push(i);
    }
    let mut body = b"openssh-key-v1\0".to_vec();
    put_string(&mut body, b"none");
    put_string(&mut body, b"none");
    put_string(&mut body, b"");
    body.extend(1u32.to_be_bytes());
    put_string(&mut body, &ed25519_blob(public));
    put_string(&mut body, &private);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&body);
    let mut pem = b"-----BEGIN OPENSSH PRIVATE KEY-----\n".to_vec();
    for chunk in b64.as_bytes().chunks(64) {
        pem.extend(chunk);
        pem.push(b'\n');
    }
    pem.extend(b"-----END OPENSSH PRIVATE KEY-----\n");
    pem
}
