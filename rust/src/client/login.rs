//! Personal sign-in: the Go's login.go. A browser signs the person in at auth.romaine.life,
//! which sends a one-time code to a callback on this machine's loopback; the code and its
//! verifier are traded for the person's token.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use authclient::{Cancel, Credentials};
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::{Error, fail};

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Go's randomText: 32 bytes from the system's generator, base64url.
pub(crate) fn random_text() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the system's random generator");
    b64(&b)
}

gojson::go_struct! {
    /// An answer decoded as Go decodes one into authclient.Credentials.
    pub struct Creds as "authclient.Credentials" {
        pub token: String = "token" as "string",
        pub expires_at: i64 = "expires_at" as "int64",
        pub subject: String = "subject" as "string",
        pub certificate: String = "certificate" as "string",
        pub principal: String = "principal" as "string",
    }
}

impl Creds {
    pub(crate) fn credentials(&self) -> Credentials {
        Credentials {
            token: self.token.clone(),
            expires_at: self.expires_at,
            subject: self.subject.clone(),
            certificate: self.certificate.clone(),
            principal: self.principal.clone(),
        }
    }
}

/// Go's url.QueryEscape.
pub(crate) fn query_escape(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Go's url.QueryUnescape, `None` where Go's fails.
fn query_unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = |c: u8| (c as char).to_digit(16);
                let (Some(h), Some(l)) = (
                    b.get(i + 1).and_then(|&c| hex(c)),
                    b.get(i + 2).and_then(|&c| hex(c)),
                ) else {
                    return None;
                };
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Go's `r.URL.Query().Get(key)`: the first value under the key; a pair with a semicolon or a
/// bad escape is dropped, as Go's ParseQuery drops it.
fn query_get(query: &str, key: &str) -> String {
    for pair in query.split('&') {
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(k), Some(v)) = (query_unescape(k), query_unescape(v)) else {
            continue;
        };
        if k == key {
            return v;
        }
    }
    String::new()
}

/// One answer as Go's server writes it: `http.Error`'s plain text, or the handler's.
fn respond(stream: &mut TcpStream, status: u16, reason: &str, body: &str, error: bool) {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    if error {
        head += "Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n";
    } else {
        head += "Content-Type: text/plain; charset=utf-8\r\n";
    }
    head += &format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

/// One request to the callback server, as Go's mux and handler answered it.
fn serve(mut stream: TcpStream, state: &str, codes: &Mutex<Option<mpsc::SyncSender<String>>>) {
    // Go's ReadHeaderTimeout.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    loop {
        let mut h = String::new();
        match reader.read_line(&mut h) {
            Ok(0) | Err(_) => return,
            Ok(_) if h == "\r\n" || h == "\n" => break,
            Ok(_) => {}
        }
    }
    let mut parts = line.trim_end().split(' ');
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    // An absolute target names its path after the host.
    let target = match target.find("://") {
        Some(i) => target[i + 3..]
            .find('/')
            .map(|j| &target[i + 3 + j..])
            .unwrap_or("/"),
        None => target,
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/callback" {
        respond(&mut stream, 404, "Not Found", "404 page not found\n", true);
        return;
    }
    let code = query_get(query, "code");
    if method != "GET" || query_get(query, "state") != state || code.is_empty() {
        respond(
            &mut stream,
            400,
            "Bad Request",
            "Invalid sign-in callback\n",
            true,
        );
        return;
    }
    let sent = codes
        .lock()
        .unwrap()
        .as_ref()
        .map(|tx| tx.try_send(code).is_ok())
        .unwrap_or(false);
    if sent {
        respond(
            &mut stream,
            200,
            "OK",
            "Signed in. You can return to the terminal.",
            false,
        );
    } else {
        respond(&mut stream, 409, "Conflict", "Already used\n", true);
    }
    let _ = reader.read(&mut [0u8; 0]);
}

/// The callback server, closed when dropped as Go's `defer server.Close()`.
struct Server {
    closed: Arc<AtomicBool>,
    addr: std::net::SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        // Wakes the accept so the listener is let go.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(1));
    }
}

/// Go's HumanLogin: the person's token, by the browser, within three minutes.
pub(crate) fn human_login(cancel: &Cancel) -> Result<Credentials, Error> {
    let ctx = cancel.child_with_timeout(Duration::from_secs(180));
    let (verifier, state) = (random_text(), random_text());
    let challenge = b64(&Sha256::digest(verifier.as_bytes()));
    let listener = (8723..8783).find_map(|port| TcpListener::bind(("127.0.0.1", port)).ok());
    let Some(listener) = listener else {
        return fail("cannot bind a personal sign-in callback");
    };
    let addr = listener.local_addr()?;
    let redirect = format!("http://{addr}/callback");
    let (tx, rx) = mpsc::sync_channel::<String>(1);
    let codes = Arc::new(Mutex::new(Some(tx)));
    let closed = Arc::new(AtomicBool::new(false));
    {
        let (closed, state, codes) = (closed.clone(), state.clone(), codes.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if closed.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let (state, codes) = (state.clone(), codes.clone());
                std::thread::spawn(move || serve(stream, &state, &codes));
            }
        });
    }
    let _server = Server { closed, addr };
    // url.Values.Encode: keys sorted.
    let query = [
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("redirect_uri", redirect.as_str()),
        ("state", state.as_str()),
    ]
    .iter()
    .map(|(k, v)| format!("{}={}", query_escape(k), query_escape(v)))
    .collect::<Vec<_>>()
    .join("&");
    let target = format!("{}/api/auth/cli/user-login?{query}", authclient::BASE_URL);
    if super::browser::open_browser(&target).is_err() {
        return fail("cannot open the personal sign-in browser");
    }
    let code = loop {
        if let Ok(code) = rx.try_recv() {
            break code;
        }
        if ctx.ended().is_some() {
            return fail("personal sign-in timed out");
        }
        if let Ok(code) = rx.recv_timeout(Duration::from_millis(50)) {
            break code;
        }
    };
    let body = std::collections::BTreeMap::from([
        ("code", code.as_str()),
        ("code_verifier", verifier.as_str()),
        ("grant_type", "authorization_code"),
        ("redirect_uri", redirect.as_str()),
    ]);
    let result: Creds = super::post(
        &ctx,
        &format!("{}/api/auth/cli/user-token", authclient::BASE_URL),
        &body,
        "",
    )?;
    let mut result = result.credentials();
    let claims = match authclient::parse_claims(&result.token) {
        Ok(c) if c.is_human() => c,
        _ => return fail("personal flow returned a non-human token"),
    };
    result.expires_at = claims.exp;
    Ok(result)
}

/// Go's UserLogin: the person's sign-in, saved where `whoami --human` reads it.
pub(crate) fn user_login(cancel: &Cancel, dir: &std::path::Path) -> Result<(), Error> {
    let token = human_login(cancel)?;
    let dir = dir.to_string_lossy();
    authclient::save(gopath::join(&[&*dir, authclient::HUMAN_TOKEN_FILE]), &token)
}
