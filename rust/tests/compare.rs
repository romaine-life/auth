//! romaine-auth's Rust side by side with the Go program it replaced (AUT-18), against
//! stand-ins: nothing here reaches auth, OpenBao, OpenProject, Tailscale or a real ssh, sshd,
//! az or browser.
//!
//! This one program plays every part. Copied as `ssh`, `sshd`, `az`, `tailscale`, `open`, `id`
//! and `systemctl` into a case's `bin` folder, it is that program: it writes what it was run
//! with to the case's log and answers from the case's script. Run by `cargo test`, it is the
//! driver: it serves auth's, OpenBao's, OpenProject's and Tailscale's APIs on 127.0.0.1:47390 (29390 on
//! Linux, below its ephemeral ports),
//! runs every case in `compare/cases.rs` in a sandbox of its own (its home, config folder,
//! temporary folder and sshd folder), and records the exit code, standard output and error,
//! every request each service got, every stand-in program run, and every file left behind.
//!
//! Both programs are built with the services' addresses at the stand-in (auth-client's
//! constants patched in a copy of its source at the tag each takes) and with the stand-in
//! programs the environment names (the Rust crate's `compare` feature; the Go's
//! `compare_seams.go`, added to its source). Nothing else of either is changed.
//!
//! `cargo test --test compare` compares the Rust with the Go's answers kept in
//! `compare/go-<os>.jsonl`. `AUTH_COMPARE_RECORD=1` records the Go again first: the driver
//! builds the Go program from the auth repository at `AUTH_COMPARE_GO_REF` (the last Go
//! commit), or runs `AUTH_COMPARE_GO` when it names a built one. `AUTH_COMPARE_BUILD_GO=<file>`
//! only builds the Go (for GOOS=linux on Windows, run in WSL with AUTH_COMPARE_GO).

#[path = "compare/cases.rs"]
mod cases;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::{Value, json};

pub use cases::{Case, Reply, Route};

/// The stand-in services' port: outside the system's range for outgoing connections' own
/// ports (Windows 49152 and up, Linux 32768 to 60999), so nothing else takes it.
pub const PORT: u16 = if cfg!(windows) { 47390 } else { 29390 };

/// The port a build for `goos` serves its stand-ins on (a Go build for Linux is made on
/// Windows).
fn port_for(goos: &str) -> u16 {
    if goos == "windows" { 47390 } else { 29390 }
}
const GO_REF_DEFAULT: &str = "e35752f";
const AUTH_CLIENT_TAG: &str = "v0.1.11";

/// The services' addresses in both builds.
fn patches(port: u16) -> [(&'static str, String); 3] {
    [
        (
            "https://auth.romaine.life",
            format!("http://127.0.0.1:{port}/auth"),
        ),
        (
            "https://bao.home.romaine.life",
            format!("http://127.0.0.1:{port}/bao"),
        ),
        (
            "https://openproject.home.romaine.life",
            format!("http://127.0.0.1:{port}/op"),
        ),
    ]
}

const STANDINS: [&str; 7] = ["ssh", "sshd", "az", "tailscale", "open", "id", "systemctl"];

fn main() {
    let exe = std::env::current_exe().unwrap();
    let stem = exe.file_stem().unwrap().to_string_lossy().to_string();
    if STANDINS.contains(&stem.as_str()) {
        std::process::exit(standin(&stem));
    }
    std::process::exit(driver());
}

fn os() -> &'static str {
    if cfg!(windows) { "windows" } else { "linux" }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn work() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/compare");
    std::fs::create_dir_all(&d).unwrap();
    d.canonicalize().map(strip_verbatim).unwrap()
}

/// A canonical Windows path without its `\\?\`, as the programs print paths.
fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => p,
    }
}

fn run_ok(cmd: &mut Command, what: &str) {
    let st = cmd.status().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(st.success(), "{what} failed: {st}");
}

// ------------------------------------------------------------------ building both programs

/// auth-client's source with the services' addresses patched: at `reference` (a tag or branch),
/// or at its default branch for None. The Go build takes the tag its Go was compared at; the Rust
/// build takes auth-client's main, which names its neighbours by repository alone as romaine-auth
/// does (kb world-components-no-version-pins), so the build holds one copy of each.
fn patched_auth_client(port: u16, reference: Option<&str>) -> PathBuf {
    let dir = work().join(format!(
        "auth-client-{}-{port}",
        reference.unwrap_or("main")
    ));
    if !dir.join(".patched").exists() {
        let _ = std::fs::remove_dir_all(&dir);
        let mut clone = Command::new("git");
        clone.args(["clone", "-q", "--depth", "1"]);
        if let Some(reference) = reference {
            clone.args(["--branch", reference]);
        }
        run_ok(
            clone
                .arg("https://forgejo.romaine.life/ordos/auth-client")
                .arg(&dir),
            "cloning auth-client",
        );
        patch_tree(&dir, &["go", "rs"], port);
        std::fs::write(dir.join(".patched"), "").unwrap();
    }
    dir
}

/// The patch file CI builds a pull request with when it has companions (pipeline-templates
/// suites/rust/companions.mjs, written under the runner's temp folder): the nested compare build
/// takes it too, so it builds with the same neighbours as the test that runs it.
fn companion_patch() -> Option<PathBuf> {
    let temp = std::env::var_os("RUNNER_TEMP")?;
    let file = Path::new(&temp).join("companions").join("patch-root.toml");
    file.exists().then_some(file)
}

/// Every source file under `dir` with the services' addresses at the stand-in.
fn patch_tree(dir: &Path, exts: &[&str], port: u16) {
    for entry in walk(dir) {
        let ext = entry
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default();
        if !exts.contains(&ext.as_str()) || entry.components().any(|c| c.as_os_str() == ".git") {
            continue;
        }
        let text = std::fs::read_to_string(&entry).unwrap_or_default();
        let mut patched = text.clone();
        for (from, to) in patches(port) {
            patched = patched.replace(from, &to);
        }
        if patched != text {
            std::fs::write(&entry, patched).unwrap();
        }
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn exe_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    }
}

/// The Rust program, built with the `compare` feature against the patched auth-client.
fn build_rust() -> PathBuf {
    if let Ok(p) = std::env::var("AUTH_COMPARE_RUST") {
        return PathBuf::from(p);
    }
    let client = patched_auth_client(PORT, None);
    let ws = work().join("rust-build");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .map(strip_verbatim)
        .unwrap();
    let toml = format!(
        r#"[package]
name = "romaine-auth-compare"
version = "0.0.0"
edition = "2024"
publish = false

[[bin]]
name = "romaine-auth"
path = "src/main.rs"

[dependencies]
romaine-auth = {{ path = {crate_dir:?}, features = ["compare"] }}

[workspace]
"#,
        crate_dir = crate_dir.to_string_lossy(),
    );
    // auth-client's patch is given last on the command line, so it wins over a companion patch of
    // auth-client in CI's file.
    let client_patch = format!(
        "patch.\"https://forgejo.romaine.life/ordos/auth-client\".auth-client.path='{}'",
        client.join("rust").to_string_lossy()
    );
    std::fs::write(ws.join("Cargo.toml"), toml).unwrap();
    std::fs::write(
        ws.join("src/main.rs"),
        "fn main() { std::process::exit(romaine_auth::run(std::env::args_os().skip(1).collect())) }\n",
    )
    .unwrap();
    let lock = repo_root().join("Cargo.lock");
    if lock.exists() && !ws.join("Cargo.lock").exists() {
        std::fs::copy(&lock, ws.join("Cargo.lock")).unwrap();
    }
    run_ok(
        Command::new(env!("CARGO"))
            .args(["build", "-q", "-j", "4"])
            .args(
                companion_patch()
                    .map(|file| vec!["--config".into(), file.into_os_string()])
                    .unwrap_or_default(),
            )
            .arg("--config")
            .arg(&client_patch)
            .arg("--manifest-path")
            .arg(ws.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(work().join("rust-target")),
        "building the Rust compare build",
    );
    work()
        .join("rust-target/debug")
        .join(exe_name("romaine-auth"))
}

/// The Go's seams: the programs and folders the environment names, as the Rust's
/// `compare` feature reads them.
const GO_SEAMS: &str = r#"package client

import (
	"context"
	"os"
	"os/exec"
)

func init() {
	if p := os.Getenv("COMPARE_OPEN"); p != "" {
		openBrowser = func(target string) error { return exec.Command(p, target).Run() }
	}
	if p := os.Getenv("COMPARE_TAILSCALE_API"); p != "" {
		TailscaleAPI = p
	}
	if p := os.Getenv("COMPARE_TAILSCALE"); p != "" {
		TailscaleCommand = func(ctx context.Context, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, p, args...).CombinedOutput()
		}
	}
	if p := os.Getenv("COMPARE_AZ"); p != "" {
		azCommand = func(ctx context.Context, args ...string) error {
			cmd := exec.CommandContext(ctx, p, args...)
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			return cmd.Run()
		}
	}
}

func compareID() string {
	if p := os.Getenv("COMPARE_ID"); p != "" {
		return p
	}
	return "/usr/bin/id"
}
"#;

fn edit(path: &Path, from: &str, to: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains(from), "{} lacks {from:?}", path.display());
    std::fs::write(path, text.replacen(from, to, 1)).unwrap();
}

/// The Go program at `AUTH_COMPARE_GO_REF`, with its seams, at `out`.
fn build_go(out: &Path) {
    let reference =
        std::env::var("AUTH_COMPARE_GO_REF").unwrap_or_else(|_| GO_REF_DEFAULT.to_string());
    let src = work().join("go-src");
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(&src).unwrap();
    let tar = work().join("go-src.tar");
    run_ok(
        Command::new("git")
            .arg("-C")
            .arg(repo_root())
            .args(["archive", "-o"])
            .arg(&tar)
            .args([&reference, "go.mod", "go.sum", "cmd", "app", "internal"]),
        "git archive",
    );
    run_ok(
        Command::new("tar").arg("-xf").arg(&tar).arg("-C").arg(&src),
        "tar",
    );
    let goos = std::env::var("GOOS").unwrap_or_else(|_| os().to_string());
    let port = port_for(&goos);
    patch_tree(&src, &["go"], port);
    let client = src.join("internal/client");
    std::fs::write(client.join("compare_seams.go"), GO_SEAMS).unwrap();
    edit(
        &client.join("ssh.go"),
        "\tcmd := exec.CommandContext(ctx, binary,",
        "\tif p := os.Getenv(\"COMPARE_SSH\"); p != \"\" {\n\t\tbinary = p\n\t}\n\tcmd := exec.CommandContext(ctx, binary,",
    );
    edit(
        &client.join("ssh-host.go"),
        "func hostPaths() (root, sshd string) {\n",
        "func hostPaths() (root, sshd string) {\n\tif r, s := os.Getenv(\"COMPARE_SSH_ROOT\"), os.Getenv(\"COMPARE_SSHD\"); r != \"\" && s != \"\" {\n\t\treturn r, s\n\t}\n",
    );
    edit(
        &client.join("ssh-user.go"),
        "\"/usr/bin/id\"",
        "compareID()",
    );
    let ac = patched_auth_client(port, Some(AUTH_CLIENT_TAG));
    run_ok(
        Command::new("go")
            .current_dir(&src)
            .arg("mod")
            .arg("edit")
            .arg(format!(
                "-replace=forgejo.romaine.life/ordos/auth-client={}",
                ac.to_string_lossy().replace('\\', "/")
            )),
        "go mod edit",
    );
    run_ok(
        Command::new("go")
            .current_dir(&src)
            .env("GOFLAGS", "-mod=mod")
            .env("CGO_ENABLED", "0")
            .args(["build", "-p", "4", "-o"])
            .arg(out)
            .arg("./cmd/romaine-auth"),
        "building the Go compare build",
    );
}

// ------------------------------------------------------------------ the stand-in services

#[derive(Default)]
struct Served {
    routes: Vec<(Route, bool)>,
    log: Vec<Value>,
}

/// The CA that signs the stand-in auth's SSH certificates, and the key a wrong certificate
/// is for.
fn ca_key() -> ssh_key::PrivateKey {
    ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]))
}

fn other_key() -> ssh_key::PublicKey {
    ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[9u8; 32]))
        .public_key()
        .clone()
}

/// An SSH certificate from the stand-in CA for `key`.
fn ssh_certificate(key: &ssh_key::public::KeyData) -> String {
    let mut b = ssh_key::certificate::Builder::new(
        vec![1u8; 32],
        key.clone(),
        1_700_000_000,
        4_102_444_800,
    )
    .unwrap();
    b.serial(42).unwrap();
    b.key_id("compare").unwrap();
    b.cert_type(ssh_key::certificate::CertType::User).unwrap();
    b.valid_principal("device:owner/testpc@nelsonpc/nelson")
        .unwrap();
    b.sign(&ca_key()).unwrap().to_openssh().unwrap()
}

/// A JWS's parts with the times and nonce that differ on every signing taken out, and
/// whether its signature has the ES256 length.
fn jws_summary(token: &str) -> Value {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return json!({"malformed": token});
    }
    let dec = |s: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or(Value::Null)
    };
    let mut payload = dec(parts[1]);
    if let Some(o) = payload.as_object_mut() {
        let iat = o.remove("iat").and_then(|v| v.as_i64()).unwrap_or(0);
        let exp = o.remove("exp").and_then(|v| v.as_i64()).unwrap_or(0);
        o.insert("exp-iat".into(), json!(exp - iat));
        let jti = o
            .remove("jti")
            .and_then(|v| v.as_str().map(|s| s.len()))
            .unwrap_or(0);
        o.insert("jti-len".into(), json!(jti));
    }
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[2])
        .map(|b| b.len())
        .unwrap_or(0);
    json!({"header": dec(parts[0]), "payload": payload, "sig-len": sig})
}

/// A request's body, its signed and random parts made comparable.
fn body_summary(body: &[u8], content_type: &str) -> Value {
    if body.is_empty() {
        return Value::Null;
    }
    let looks_json = matches!(body.first(), Some(b'{') | Some(b'['));
    if (content_type.contains("json") || looks_json)
        && let Ok(mut v) = serde_json::from_slice::<Value>(body)
    {
        if let Some(o) = v.as_object_mut() {
            // A request carrying a fresh SSH key: its assertion's request_hash covers the key,
            // so it is checked against the request's own fields here instead of compared.
            let hash_ok = o.contains_key("public_key").then(|| {
                let mut fields = o.clone();
                fields.remove("assertion");
                let sorted: BTreeMap<String, Value> = fields.into_iter().collect();
                let digest = sha2::Digest::finalize(sha2::Digest::chain_update(
                    sha2::Sha256::default(),
                    serde_json::to_vec(&sorted).unwrap(),
                ));
                digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            });
            for k in ["assertion", "jwt"] {
                if let Some(Value::String(s)) = o.get(k).cloned() {
                    let mut summary = jws_summary(&s);
                    if let Some(want) = &hash_ok {
                        let got = summary["payload"]["request_hash"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        summary["payload"]["request_hash"] = json!(if &got == want {
                            "<covers the request>"
                        } else {
                            "<does not cover the request>"
                        });
                    }
                    o.insert(k.into(), summary);
                }
            }
            if let Some(Value::String(s)) = o.get("public_key").cloned() {
                let ok =
                    s.starts_with("ssh-ed25519 ") && ssh_key::PublicKey::from_openssh(&s).is_ok();
                o.insert(
                    "public_key".into(),
                    json!(if ok {
                        "<an Ed25519 key>"
                    } else {
                        "<not a key>"
                    }),
                );
            }
            for k in ["code_verifier", "redirect_uri"] {
                if let Some(Value::String(s)) = o.get(k).cloned() {
                    o.insert(k.into(), json!(format!("<{} chars>", s.len())));
                }
            }
        }
        // The exact bytes, with the parts above in place of the random ones.
        return json!({"json": v, "bytes": body.len()});
    }
    json!(String::from_utf8_lossy(body))
}

/// A request's method, target, headers (names lower-cased) and body.
type Request = (String, String, BTreeMap<String, String>, Vec<u8>);

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.trim_end().split(' ');
    let (method, target) = (parts.next()?.to_string(), parts.next()?.to_string());
    let mut headers = BTreeMap::new();
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).ok()?;
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let mut body = Vec::new();
    if let Some(n) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        body.resize(n, 0);
        reader.read_exact(&mut body).ok()?;
    } else if headers
        .get("transfer-encoding")
        .map(|v| v.contains("chunked"))
        .unwrap_or(false)
    {
        loop {
            let mut size = String::new();
            reader.read_line(&mut size).ok()?;
            let n = usize::from_str_radix(size.trim(), 16).ok()?;
            let mut chunk = vec![0u8; n + 2];
            reader.read_exact(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            body.extend(&chunk[..n]);
        }
    }
    Some((method, target, headers, body))
}

fn serve(served: Arc<Mutex<Served>>) {
    let listener = TcpListener::bind(("127.0.0.1", PORT)).expect("the stand-in's port");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let served = served.clone();
            std::thread::spawn(move || {
                let Some((method, target, headers, body)) = read_request(&mut stream) else {
                    return;
                };
                let path = target.split('?').next().unwrap_or("").to_string();
                let content_type = headers.get("content-type").cloned().unwrap_or_default();
                let mut s = served.lock().unwrap();
                s.log.push(json!({
                    "method": method,
                    "target": target,
                    "content-type": content_type,
                    "authorization": headers.get("authorization"),
                    "x-vault-token": headers.get("x-vault-token"),
                    "body": body_summary(&body, &content_type),
                }));
                let found = s.routes.iter_mut().find(|(r, used)| {
                    !*used
                        && r.method == method
                        && (r.path == path
                            || (r.path.ends_with('*')
                                && path.starts_with(&r.path[..r.path.len() - 1])))
                });
                let (status, text) = match found {
                    Some((r, used)) => {
                        if !r.repeat {
                            *used = true;
                        }
                        let text = match &r.reply {
                            Reply::Text(t) => t.clone(),
                            Reply::SshCert(other) => {
                                let req: Value =
                                    serde_json::from_slice(&body).unwrap_or(Value::Null);
                                let key = req["public_key"]
                                    .as_str()
                                    .and_then(|k| ssh_key::PublicKey::from_openssh(k).ok());
                                let key = if *other { Some(other_key()) } else { key };
                                let cert = key
                                    .map(|k| ssh_certificate(k.key_data()))
                                    .unwrap_or_default();
                                json!({"token": "ssh-token", "expires_at": 4102444800i64, "certificate": cert}).to_string()
                            }
                        };
                        (r.status, text)
                    }
                    None => (404, "{\"error\":\"no stand-in route\"}".to_string()),
                };
                drop(s);
                let reason = match status {
                    200 => "OK",
                    204 => "No Content",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    409 => "Conflict",
                    500 => "Internal Server Error",
                    502 => "Bad Gateway",
                    _ => "Status",
                };
                let head = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    text.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(text.as_bytes());
                let _ = stream.flush();
            });
        }
    });
}

// ------------------------------------------------------------------ the stand-in programs

/// What a stand-in program does: it logs its arguments (and what it reads) to COMPARE_LOG and
/// answers from COMPARE_SCRIPT_<NAME>, a JSON object keyed by its first argument (or "*").
fn standin(name: &str) -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let script: Value = std::env::var(format!("COMPARE_SCRIPT_{}", name.to_uppercase()))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null);
    let first = args.first().cloned().unwrap_or_default();
    let answer = script
        .get(&first)
        .or_else(|| script.get("*"))
        .cloned()
        .unwrap_or(json!({}));
    let mut entry = json!({"program": name, "args": args});
    match name {
        "ssh" => {
            // -i <key> ... -o CertificateFile=<cert>
            let key = args
                .iter()
                .position(|a| a == "-i")
                .and_then(|i| args.get(i + 1))
                .cloned()
                .unwrap_or_default();
            let cert = args
                .iter()
                .find_map(|a| a.strip_prefix("CertificateFile="))
                .unwrap_or("")
                .to_string();
            let pem = std::fs::read_to_string(&key).unwrap_or_default();
            let cert_text = std::fs::read_to_string(&cert).unwrap_or_default();
            let private = ssh_key::PrivateKey::from_openssh(&pem).ok();
            let certificate = ssh_key::Certificate::from_openssh(cert_text.trim()).ok();
            let matches = match (&private, &certificate) {
                (Some(p), Some(c)) => p.public_key().key_data() == c.public_key(),
                _ => false,
            };
            entry["identity"] = json!({
                "pem-lines": pem.lines().map(|l| if l.starts_with("-----") { l.to_string() } else { l.len().to_string() }).collect::<Vec<_>>(),
                "comment": private.as_ref().map(|p| p.comment().to_string()),
                "encrypted": private.as_ref().map(|p| p.is_encrypted()),
                "cert-ends-with-newline": cert_text.ends_with('\n'),
                "cert-matches-key": matches,
            });
        }
        "sshd" => {
            if let Some(i) = args.iter().position(|a| a == "-f") {
                entry["config"] = json!(std::fs::read_to_string(&args[i + 1]).unwrap_or_default());
            }
        }
        "tailscale" => {
            if let Some(f) = args.iter().find_map(|a| a.strip_prefix("--auth-key=file:")) {
                entry["auth-key"] = json!(std::fs::read_to_string(f).unwrap_or_default());
            }
        }
        "open" => {
            // The browser: the sign-in page's callback, as the case says it is called.
            let target = args.first().cloned().unwrap_or_default();
            let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
            let get = |k: &str| {
                query
                    .split('&')
                    .find_map(|p| p.strip_prefix(&format!("{k}=")))
                    .map(unescape)
                    .unwrap_or_default()
            };
            let (redirect, state) = (get("redirect_uri"), get("state"));
            let path = target.split('?').next().unwrap_or("").to_string();
            entry["args"] = json!([format!(
                "{path}?code_challenge=<{}>&code_challenge_method={}&redirect_uri={}&state=<{}>",
                get("code_challenge").len(),
                get("code_challenge_method"),
                redirect,
                state.len()
            )]);
            entry["target-keys"] = json!(
                query
                    .split('&')
                    .map(|p| p.split('=').next().unwrap_or(""))
                    .collect::<Vec<_>>()
            );
            entry["challenge-method"] = json!(get("code_challenge_method"));
            entry["challenge-len"] = json!(get("code_challenge").len());
            entry["state-len"] = json!(state.len());
            let mut calls = Vec::new();
            for call in answer
                .get("calls")
                .and_then(|c| c.as_array())
                .cloned()
                .unwrap_or_default()
            {
                let method = call["method"].as_str().unwrap_or("GET");
                let st = if call["state"] == "bad" {
                    "wrong".to_string()
                } else {
                    state.clone()
                };
                let code = call["code"].as_str().unwrap_or("c1");
                let path = call["path"].as_str().unwrap_or("/callback");
                let addr = redirect
                    .trim_start_matches("http://")
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .to_string();
                let (status, body) =
                    http_get(&addr, method, &format!("{path}?state={st}&code={code}"));
                calls.push(json!({"status": status, "body": body}));
            }
            entry["calls"] = json!(calls);
        }
        _ => {}
    }
    if let Ok(log) = std::env::var("COMPARE_LOG")
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
    {
        let _ = writeln!(f, "{entry}");
    }
    if let Some(s) = answer["stdout"].as_str() {
        print!("{s}");
    }
    if let Some(s) = answer["stderr"].as_str() {
        eprint!("{s}");
    }
    answer["exit"].as_i64().unwrap_or(0) as i32
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn http_get(addr: &str, method: &str, target: &str) -> (u16, String) {
    let Ok(mut s) = TcpStream::connect(addr) else {
        return (0, "refused".into());
    };
    let _ = write!(
        s,
        "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let mut text = String::new();
    let _ = s.read_to_string(&mut text);
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

// ------------------------------------------------------------------ running a case

/// The case's sandbox, its placeholders filled.
struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
    fn fill(&self, s: &str) -> String {
        s.replace("{S}", &self.root.to_string_lossy())
            .replace("{SEP}", std::path::MAIN_SEPARATOR_STR)
            .replace("{HOST}", &hostname())
    }
}

pub fn hostname() -> String {
    let out = Command::new("hostname")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_lowercase())
        .unwrap_or_default();
    out.split('.').next().unwrap_or("").to_string()
}

/// Text with the sandbox's path and the random parts of temporary names made the same.
fn normalize(text: &str, root: &Path) -> String {
    let r = root.to_string_lossy().to_string();
    let mut t = text
        .replace(&r, "{S}")
        .replace(&r.replace('\\', "/"), "{S}")
        .replace(&r.replace('\\', "\\\\"), "{S}");
    // The host's own name (in ssh-host's principals), which differs from runner to runner.
    if cfg!(unix) {
        let host = hostname();
        if !host.is_empty() {
            t = t.replace(&host, "{HOST}");
        }
    }
    for prefix in [
        "romaine-ssh-",
        "tailnet-key-",
        ".ssh-trust-",
        "sshd-check-",
        ".romaine-trust-",
    ] {
        let mut out = String::new();
        let mut rest = t.as_str();
        while let Some(i) = rest.find(prefix) {
            out.push_str(&rest[..i + prefix.len()]);
            rest = &rest[i + prefix.len()..];
            let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits > 0 {
                out.push('N');
            }
            rest = &rest[digits..];
        }
        out.push_str(rest);
        t = out;
    }
    t
}

fn run_case(
    program: &Path,
    case: &Case,
    index: usize,
    served: &Arc<Mutex<Served>>,
    me: &Path,
) -> Value {
    let root = work().join("run").join(format!("{index}"));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["home", "cfg", "tmp", "bin", "in", "sshroot"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let sb = Sandbox { root: root.clone() };
    for s in STANDINS {
        std::fs::copy(me, root.join("bin").join(exe_name(s))).unwrap();
    }
    if case.registered {
        std::fs::write(
            sb.path("home/.romaine-device.json"),
            format!(r#"{{"device_id":"dev_test","name":"testpc","token_url":"http://127.0.0.1:{PORT}/auth/api/auth/device/token","machine_subject":"device:owner/testpc"}}"#),
        )
        .unwrap();
    }
    if case.machine_token {
        std::fs::write(
            sb.path("cfg/machine-token.json"),
            format!(
                r#"{{"token":"{}","expires_at":4102444800}}"#,
                cases::machine_jwt()
            ),
        )
        .unwrap();
    }
    for (rel, data) in &case.files {
        let p = sb.path(&sb.fill(rel));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, sb.fill(&String::from_utf8_lossy(data)).as_bytes()).unwrap();
    }
    {
        let mut s = served.lock().unwrap();
        s.routes = case.routes.iter().cloned().map(|r| (r, false)).collect();
        s.log.clear();
    }
    let log = root.join("standins.log");
    let bin = root.join("bin");
    let mut cmd = Command::new(program);
    cmd.args(case.args.iter().map(|a| sb.fill(a)));
    cmd.env_clear();
    for k in [
        "SystemRoot",
        "SYSTEMROOT",
        "windir",
        "ComSpec",
        "PATHEXT",
        "LANG",
    ] {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }
    let path = std::env::join_paths(std::iter::once(bin.clone()).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    cmd.env("PATH", path)
        .env("USERPROFILE", root.join("home"))
        .env("HOME", root.join("home"))
        .env("FZT_CONFIG_DIR", root.join("cfg"))
        .env("TEMP", root.join("tmp"))
        .env("TMP", root.join("tmp"))
        .env("TMPDIR", root.join("tmp"))
        .env("TZ", "UTC")
        .env("COMPARE_LOG", &log)
        .env("COMPARE_OPEN", bin.join(exe_name("open")))
        .env("COMPARE_SSH", bin.join(exe_name("ssh")))
        .env("COMPARE_AZ", bin.join(exe_name("az")))
        .env("COMPARE_TAILSCALE", bin.join(exe_name("tailscale")))
        .env("COMPARE_ID", bin.join(exe_name("id")))
        .env("COMPARE_SSHD", bin.join(exe_name("sshd")))
        .env("COMPARE_SSH_ROOT", root.join("sshroot"))
        .env(
            "COMPARE_TAILSCALE_API",
            format!("http://127.0.0.1:{PORT}/ts/api/v2"),
        );
    for (k, v) in &case.env {
        cmd.env(k, sb.fill(v));
    }
    for (name, script) in &case.scripts {
        cmd.env(format!("COMPARE_SCRIPT_{}", name.to_uppercase()), script);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let data = case.stdin.clone();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&data);
        });
    }
    let out = child.wait_with_output().unwrap();
    let requests = std::mem::take(&mut served.lock().unwrap().log);
    let standins: Vec<Value> = std::fs::read_to_string(&log)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let mut files = BTreeMap::new();
    for f in walk(&root) {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("bin/") || rel == "standins.log" || rel.starts_with("in/") {
            continue;
        }
        let mut text = String::from_utf8_lossy(&std::fs::read(&f).unwrap_or_default()).into_owned();
        // A credential's end counted from now (a home token's TTL, OpenProject's expires_in)
        // differs by the run's second.
        if let Ok(mut v) = serde_json::from_str::<Value>(&text)
            && let Some(n) = v.get("expires_at").and_then(|n| n.as_i64())
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            if (n - now).abs() < 100_000 {
                v["expires_at"] = json!(format!("<now{:+}m>", (n - now + 30).div_euclid(600) * 10));
                text = serde_json::to_string(&v).unwrap();
            }
        }
        files.insert(rel, normalize(&text, &root));
    }
    let record = json!({
        "case": case.name,
        "exit": out.status.code(),
        "stdout": normalize(&String::from_utf8_lossy(&out.stdout), &root),
        "stderr": normalize(&String::from_utf8_lossy(&out.stderr), &root),
        "requests": requests,
        "standins": standins,
        "files": files,
    });
    serde_json::from_str(&normalize(&record.to_string(), &root)).unwrap()
}

// ------------------------------------------------------------------ the driver

/// Whether this runs as an elevated administrator on Windows (CI runners do), where the
/// cases written for a plain user's refusal take the administrator's path instead.
fn is_elevated() -> bool {
    cfg!(windows)
        && Command::new(
            Path::new(&std::env::var("SystemRoot").unwrap_or_default())
                .join(r"System32\whoami.exe"),
        )
        .arg("/groups")
        .output()
        .map(|o| {
            let t = String::from_utf8_lossy(&o.stdout);
            t.contains("S-1-16-12288") || t.contains("S-1-16-16384")
        })
        .unwrap_or(false)
}

fn is_root() -> bool {
    !cfg!(unix)
        || Command::new("id")
            .arg("-u")
            .output()
            .map(|o| o.stdout.starts_with(b"0"))
            .unwrap_or(false)
}

fn driver() -> i32 {
    if let Ok(out) = std::env::var("AUTH_COMPARE_BUILD_GO") {
        build_go(Path::new(&out));
        return 0;
    }
    let me = std::env::current_exe().unwrap();
    let answers = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("compare/go-{}.jsonl", os()));
    let record = std::env::var("AUTH_COMPARE_RECORD").is_ok();
    let served = Arc::new(Mutex::new(Served::default()));
    serve(served.clone());
    let cases = cases::all();
    if record {
        let go = match std::env::var("AUTH_COMPARE_GO") {
            Ok(p) => PathBuf::from(p),
            Err(_) => {
                let p = work().join(exe_name("romaine-auth-go"));
                build_go(&p);
                p
            }
        };
        let mut out = String::new();
        for (i, case) in cases.iter().enumerate() {
            let r = run_case(&go, case, i, &served, &me);
            println!("go {}: exit {}", case.name, r["exit"]);
            out.push_str(&r.to_string());
            out.push('\n');
        }
        std::fs::write(&answers, out).unwrap();
    }
    let go: BTreeMap<String, Value> = std::fs::read_to_string(&answers)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|v| (v["case"].as_str().unwrap_or("").to_string(), v))
        .collect();
    let rust = build_rust();
    let (mut same, mut known, mut differ, mut missing, mut skipped) = (0, 0, 0, 0, 0);
    // A CI runner has no enrolled machine key, and runs tests as a plain user.
    let has_key = std::env::var("CI").is_err() || std::env::var("AUTH_COMPARE_FULL").is_ok();
    let only = std::env::var("AUTH_COMPARE_ONLY").ok();
    for (i, case) in cases.iter().enumerate() {
        if only.as_deref().is_some_and(|o| !case.name.contains(o)) {
            continue;
        }
        if (case.needs_key() && !has_key)
            || (case.needs_root() && !is_root())
            || (case.needs_plain_user() && is_elevated())
        {
            skipped += 1;
            continue;
        }
        let Some(want) = go.get(&case.name) else {
            println!("MISSING {}", case.name);
            missing += 1;
            continue;
        };
        let got = run_case(&rust, case, i, &served, &me);
        if &got == want {
            same += 1;
        } else if let Some(why) = case.known.as_ref() {
            known += 1;
            println!("KNOWN {}: {why}", case.name);
        } else {
            differ += 1;
            println!("DIFFER {}", case.name);
            for k in ["exit", "stdout", "stderr", "requests", "standins", "files"] {
                if got[k] != want[k] {
                    println!("  {k}\n    go:   {}\n    rust: {}", want[k], got[k]);
                }
            }
        }
    }
    println!(
        "{} cases on {}: {same} identical, {known} known differences, {differ} different, {missing} not recorded, {skipped} left out (they sign with this machine's key, need root, or need a user who isn't elevated)",
        cases.len(),
        os()
    );
    if differ > 0 || missing > 0 { 1 } else { 0 }
}
