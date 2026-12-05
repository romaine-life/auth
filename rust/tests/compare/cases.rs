//! The comparison's cases (tests/compare.rs): each a command line, what the stand-in
//! services answer (in order, each answer once unless it repeats), the files its sandbox
//! starts with, the stand-in programs' scripts and its environment. `{S}` is the sandbox's
//! folder, `{HOST}` this machine's name.

use base64::Engine;
use serde_json::json;

#[derive(Clone, Debug)]
pub enum Reply {
    Text(String),
    /// An SSH certificate for the request's public key, or (true) for another key.
    SshCert(bool),
}

#[derive(Clone, Debug)]
pub struct Route {
    pub method: String,
    pub path: String,
    pub status: u16,
    pub reply: Reply,
    pub repeat: bool,
}

#[derive(Clone, Debug)]
pub struct Case {
    pub name: String,
    pub args: Vec<String>,
    pub routes: Vec<Route>,
    pub files: Vec<(String, Vec<u8>)>,
    pub env: Vec<(String, String)>,
    pub stdin: Vec<u8>,
    pub scripts: Vec<(String, String)>,
    /// The sandbox has the machine's registration (testpc).
    pub registered: bool,
    /// The sandbox has a cached machine token with time left.
    pub machine_token: bool,
    /// Why the Rust's answer is allowed to differ from the Go's, when it is.
    pub known: Option<String>,
    /// The systems the case runs on.
    pub on: &'static [&'static str],
}

const BOTH: &[&str] = &["windows", "linux"];
const WINDOWS: &[&str] = &["windows"];
const LINUX: &[&str] = &["linux"];

fn c(name: &str, args: &[&str]) -> Case {
    Case {
        name: name.to_string(),
        args: args.iter().map(|s| s.to_string()).collect(),
        routes: vec![],
        files: vec![],
        env: vec![],
        stdin: vec![],
        scripts: vec![],
        registered: true,
        machine_token: true,
        known: None,
        on: BOTH,
    }
}

impl Case {
    /// Whether the case signs with this machine's key (an exchange with auth, an OpenBao
    /// login, a decision or a give) or prints its public half: the Go's answers were recorded
    /// on nelsonpc with its TPM key, which no CI runner has.
    pub fn needs_key(&self) -> bool {
        let key_routes = [
            "/auth/api/auth/device/token",
            "/bao/v1/auth/device-testpc/login",
            "/auth/api/approvals/decide",
            "/auth/api/approvals/give",
        ];
        self.routes
            .iter()
            .any(|r| key_routes.contains(&r.path.as_str()))
            || (self.args.first().map(String::as_str) == Some("enroll") && !self.routes.is_empty())
            || (self.args.len() >= 2
                && self.args[0] == "agent-device"
                && self.args[1] == "key"
                && self.args.len() > 2)
    }

    /// Whether the case is a Windows user's refusal for want of elevation.
    pub fn needs_plain_user(&self) -> bool {
        self.name.ends_with("needs admin")
    }

    /// Whether the case runs ssh-host's root paths (the Linux cases), which need root.
    pub fn needs_root(&self) -> bool {
        self.on == LINUX
    }

    fn r(mut self, method: &str, path: &str, status: u16, body: &str) -> Case {
        self.routes.push(Route {
            method: method.into(),
            path: path.into(),
            status,
            reply: Reply::Text(body.into()),
            repeat: false,
        });
        self
    }
    fn ssh_cert(mut self, other: bool) -> Case {
        self.routes.push(Route {
            method: "POST".into(),
            path: "/auth/api/auth/device/token".into(),
            status: 200,
            reply: Reply::SshCert(other),
            repeat: false,
        });
        self
    }
    fn file(mut self, rel: &str, data: &str) -> Case {
        self.files.push((rel.into(), data.as_bytes().to_vec()));
        self
    }
    fn env(mut self, k: &str, v: &str) -> Case {
        self.env.push((k.into(), v.into()));
        self
    }
    fn stdin(mut self, data: &str) -> Case {
        self.stdin = data.as_bytes().to_vec();
        self
    }
    fn script(mut self, program: &str, script: serde_json::Value) -> Case {
        self.scripts.push((program.into(), script.to_string()));
        self
    }
    fn unregistered(mut self) -> Case {
        self.registered = false;
        self.machine_token = false;
        self
    }
    fn no_token(mut self) -> Case {
        self.machine_token = false;
        self
    }
    fn known(mut self, why: &str) -> Case {
        self.known = Some(why.into());
        self
    }
    fn on(mut self, on: &'static [&'static str]) -> Case {
        self.on = on;
        self
    }
}

fn jwt(claims: serde_json::Value) -> String {
    format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

/// A machine token for testpc, good until 2100.
pub fn machine_jwt() -> String {
    machine_jwt_for("testpc")
}

fn machine_jwt_for(device: &str) -> String {
    jwt(
        json!({"sub": format!("device:owner/{device}"), "email": "machine@service.machine.romaine.life", "name": format!("Machine: {device}"), "role": "service", "purpose": "machine", "device": device, "exp": 4102444800i64}),
    )
}

fn human_jwt() -> String {
    jwt(
        json!({"sub": "user:nelson", "email": "nelson@romaine.life", "name": "Nelson", "role": "admin", "exp": 4102444800i64}),
    )
}

const TOKEN: &str = "/auth/api/auth/device/token";
const TOKEN_URL: &str = "http://127.0.0.1:47390/auth/api/auth/device/token";
const GRANT_END: i64 = 1767225600;
const LAPSE: i64 = 1767222000;

fn machine_answer() -> String {
    json!({"token": machine_jwt(), "expires_at": 4102444800i64}).to_string()
}

/// auth's SSH CA, as its stand-in serves it.
fn ca_line() -> String {
    let k = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]));
    format!("{} auth-ca\n", k.public_key().to_openssh().unwrap())
}

fn usage_cases() -> Vec<Case> {
    let lines: &[&[&str]] = &[
        &[],
        &["nope"],
        &["version"],
        &["version", "x"],
        &["enroll"],
        &["enroll", "a", "b"],
        &["pc-cert", "x"],
        &["whoami", "x"],
        &["whoami", "--human", "x"],
        &["whoami", "--nope"],
        &["token"],
        &["token", "--out"],
        &["token", "-h"],
        &["token", "--help"],
        &["token", "--out", "f", "extra"],
        &["token", "--nope"],
        &["token", "--out="],
        &["token", "-out", "f", "-audience"],
        &["home-token"],
        &["home-token", "--role", "r"],
        &["home-token", "--out", "f"],
        &["home-token", "--role", "r", "--out", "f", "x"],
        &["home-token", "-h"],
        &["tailnet"],
        &["tailnet", "x"],
        &["tailnet", "join", "--nope"],
        &["tailnet", "join", "-h"],
        &["tailnet", "join", "--force=maybe"],
        &["azure"],
        &["azure", "x"],
        &["azure", "request"],
        &["azure", "request", "--reason", " "],
        &["azure", "request", "--reason", "r", "x"],
        &["azure", "request", "--minutes", "x", "--reason", "r"],
        &[
            "azure",
            "request",
            "--minutes",
            "99999999999999999999",
            "--reason",
            "r",
        ],
        &["azure", "request", "-h"],
        &["azure", "login", "x"],
        &["azure", "wait"],
        &["azure", "wait", "a", "b"],
        &["azure", "wait", "--json"],
        &["azure", "wait", "-x", "a"],
        &["azure", "wait", "-h"],
        &["break-glass"],
        &["break-glass", "x"],
        &["break-glass", "request"],
        &["break-glass", "request", "--reason", "r"],
        &["break-glass", "request", "--session", "s"],
        &["break-glass", "request", "--reason", "r", "--session", " "],
        &["break-glass", "request", "-h"],
        &["break-glass", "wait"],
        &["break-glass", "wait", "--json", "a", "b"],
        &["break-glass", "status"],
        &["break-glass", "status", "--session", " "],
        &["break-glass", "status", "--session", "s", "x"],
        &["break-glass", "status", "-h"],
        &["give"],
        &[
            "give",
            "--kind",
            "azure-access",
            "--session",
            "s",
            "--minutes",
            "30",
        ],
        &[
            "give",
            "--kind",
            "break-glass",
            "--session",
            " ",
            "--minutes",
            "30",
        ],
        &["give", "--kind", "break-glass", "--session", "s"],
        &[
            "give",
            "--kind",
            "break-glass",
            "--session",
            "s",
            "--minutes",
            "30",
            "x",
        ],
        &["give", "--minutes", "x"],
        &["give", "-h"],
        &["agent-device"],
        &["agent-device", "x"],
        &["agent-device", "key", "x"],
        &["agent-device", "key", "-h"],
        &["agent-device", "request"],
        &[
            "agent-device",
            "request",
            "--public-key",
            "f",
            "--out",
            "o",
            "--no-wait",
        ],
        &["agent-device", "request", "--public-key", "f", "x"],
        &["agent-device", "wait"],
        &["agent-device", "registration"],
        &["agent-device", "registration", "a", "b"],
        &["agent-device", "registration", "--out"],
        &["agent-device", "adopt"],
        &["agent-device", "adopt", "--registration", "f", "x"],
        &["agent-device", "adopt", "--registration", "{S}/in/missing"],
        &["cluster"],
        &["cluster", "x"],
        &["cluster", "token", "x"],
        &["cluster", "token", "-h"],
        &["cluster", "token", "--session"],
        &["approve"],
        &["deny"],
        &["approve", "--kind", "x", "id"],
        &["approve", "id"],
        &["approve", "--kind", "break-glass"],
        &["approve", "--kind", "break-glass", "a", "b"],
        &["deny", "-h"],
        &["approve", "id", "--kind", "azure-access", "extra"],
        &["ssh"],
        &["ssh", "host"],
        &["ssh", "--user", "u"],
        &["ssh", "-t"],
        &["ssh", "-h"],
        &["ssh", "--user", "u", "-host"],
        &["ssh", "--user", "u", "--", "-x"],
        &["ssh", "--user", "", "h"],
        &["op"],
        &["op", "get"],
        &["op", "delete", "/api/v3/x"],
        &["op", "get", "x"],
        &["op", "get", "C:/Program Files/Git/x"],
        &["op", "get", "C:/a\n/api/v3/x"],
        &["op", "get", "/api/v3/x", "{S}/in/missing"],
        &["op", "get", "/api/v3/x", "{S}/in/../in/./missing"],
        &["bao"],
        &["bao", "get"],
        &["bao", "nope", "p"],
        &["bao", "get", "p", "a", "b"],
        &["bao", "get", "p", "{S}/in/missing"],
        &["ssh-host"],
        &["ssh-host", "--installed", "--user", "u"],
        &["ssh-host", "--remove"],
        &["ssh-host", "--remove", "--user", "u", "--check"],
        &["ssh-host", "--user", "u"],
        &[
            "ssh-host",
            "--user",
            "u",
            "--principals",
            "f",
            "--check",
            "--user-scope",
        ],
        &[
            "ssh-host",
            "--user",
            "u",
            "--principals",
            "f",
            "--host",
            "h",
            "--user-scope",
        ],
        &["ssh-host", "-h"],
        &["ssh-host", "--user", "u", "--principals", "{S}/in/missing"],
        &["ssh-host", "--installed"],
        &["grant"],
        &["grant", "a"],
        &["grant", "a", "{S}/in/missing"],
    ];
    lines
        .iter()
        .map(|args| c(&format!("usage [{}]", args.join(" | ")), args))
        .collect()
}

fn token_cases() -> Vec<Case> {
    let refused =
        r#"{"error":"this device has no grant for azure: ask for one","reason":"no_grant"}"#;
    vec![
        c("whoami cached", &["whoami"]),
        c("whoami renewed", &["whoami"]).no_token().r("POST", TOKEN, 200, &machine_answer()),
        c("whoami renewal refused", &["whoami"]).no_token().r("POST", TOKEN, 403, r#"{"error":"revoked","reason":"device_revoked"}"#),
        c("whoami renewal answers a person", &["whoami"]).no_token().r("POST", TOKEN, 200, &json!({"token": human_jwt(), "expires_at": 1}).to_string()),
        c("whoami unregistered", &["whoami"]).unregistered(),
        c("whoami human none", &["whoami", "--human"]),
        c("whoami human", &["whoami", "--human"]).file("cfg/user-token.json", &json!({"token": human_jwt(), "expires_at": 4102444800i64}).to_string()),
        c("token machine", &["token", "--out", "{S}/out/t.json"]).r("POST", TOKEN, 200, &machine_answer()),
        c("token audience", &["token", "--out", "{S}/out/t.json", "--audience", "azure"]).r("POST", TOKEN, 200, r#"{"token":"az","expires_at":4102444800,"subject":"s","certificate":"","principal":"p"}"#),
        c("token empty", &["token", "--out", "{S}/out/t.json"]).r("POST", TOKEN, 200, r#"{"token":""}"#),
        c("token refused", &["token", "--out", "{S}/out/t.json", "--audience", "azure"]).r("POST", TOKEN, 403, refused),
        c("token refused no body", &["token", "--out", "{S}/out/t.json"]).r("POST", TOKEN, 401, ""),
        c("token server error", &["token", "--out", "{S}/out/t.json"]).r("POST", TOKEN, 500, r#"{"error":"down"}"#),
        c("token not json", &["token", "--out", "{S}/out/t.json"]).r("POST", TOKEN, 200, "not json"),
        c("token wrong type", &["token", "--out", "{S}/out/t.json"]).r("POST", TOKEN, 200, r#"{"token":5}"#),
        c("token openproject", &["token", "--out", "{S}/out/t.json", "--audience", "openproject"])
            .r("POST", "/bao/v1/auth/device-testpc/login", 200, r#"{"auth":{"client_token":"bt"}}"#)
            .r("GET", "/bao/v1/secret/data/devices/testpc/openproject", 200, r#"{"data":{"data":{"client_id":"ci","client_secret":"cs"}}}"#)
            .r("POST", "/op/oauth/token", 200, r#"{"access_token":"opt","token_type":"Bearer","expires_in":7200}"#),
        c("token openproject cached", &["token", "--out", "{S}/out/t.json", "--audience", "openproject"])
            .file("cfg/openproject-token.json", r#"{"token":"opc","expires_at":4102444800,"subject":"testpc"}"#),
        c("home-token", &["home-token", "--role", "shows", "--out", "{S}/out/h.json"])
            .r("POST", "/bao/v1/auth/device-testpc/login", 200, r#"{"auth":{"client_token":"bt"}}"#)
            .r("GET", "/bao/v1/identity/oidc/token/shows", 200, r#"{"data":{"token":"ht","ttl":300}}"#),
        c("home-token refused", &["home-token", "--role", "shows", "--out", "{S}/out/h.json"])
            .r("POST", "/bao/v1/auth/device-testpc/login", 403, r#"{"errors":["permission denied"]}"#),
        c("home-token bad role", &["home-token", "--role", "Bad Role!", "--out", "{S}/out/h.json"]),
        c("bao get", &["bao", "get", "secret/data/home/ntfy"])
            .r("POST", "/bao/v1/auth/device-testpc/login", 200, r#"{"auth":{"client_token":"bt"}}"#)
            .r("GET", "/bao/v1/secret/data/home/ntfy", 200, r#"{"data":{"data":{"k":"v"}}}"#),
        c("bao list", &["bao", "list", "secret/metadata/home"])
            .r("POST", "/bao/v1/auth/device-testpc/login", 200, r#"{"auth":{"client_token":"bt"}}"#)
            .r("LIST", "/bao/v1/secret/metadata/home", 200, r#"{"data":{"keys":["a"]}}"#),
        c("bao patch stdin", &["bao", "patch", "secret/data/x", "--body-stdin"])
            .stdin(r#"{"data":{"k":null}}"#)
            .r("POST", "/bao/v1/auth/device-testpc/login", 200, r#"{"auth":{"client_token":"bt"}}"#)
            .r("PATCH", "/bao/v1/secret/data/x", 200, "{}"),
        c("bao post file", &["bao", "post", "secret/data/x", "{S}/in/body.json"])
            .file("in/body.json", r#"{"data":{"k":"v"}}"#)
            .r("POST", "/bao/v1/auth/device-testpc/login", 200, r#"{"auth":{"client_token":"bt"}}"#)
            .r("POST", "/bao/v1/secret/data/x", 204, ""),
        c("bao delete refused", &["bao", "delete", "secret/data/x"])
            .r("POST", "/bao/v1/auth/device-testpc/login", 200, r#"{"auth":{"client_token":"bt"}}"#)
            .r("DELETE", "/bao/v1/secret/data/x", 403, r#"{"errors":["permission denied","2"]}"#),
        c("bao bad path", &["bao", "get", "/v1/secret"]),
        c("op get", &["op", "get", "/api/v3/users/me"])
            .file("cfg/openproject-token.json", r#"{"token":"opc","expires_at":4102444800,"subject":"testpc"}"#)
            .r("GET", "/op/api/v3/users/me", 200, r#"{"id":1}"#),
        c("op git bash path", &["op", "get", "C:/Program Files/Git/api/v3/projects?pageSize=3"])
            .file("cfg/openproject-token.json", r#"{"token":"opc","expires_at":4102444800,"subject":"testpc"}"#)
            .r("GET", "/op/api/v3/projects", 200, r#"{"total":0}"#),
        c("op post file", &["op", "post", "/api/v3/work_packages/1/activities", "{S}/in/c.json"])
            .file("in/c.json", r#"{"comment":{"raw":"x"}}"#)
            .file("cfg/openproject-token.json", r#"{"token":"opc","expires_at":4102444800,"subject":"testpc"}"#)
            .r("POST", "/op/api/v3/work_packages/1/activities", 201, r#"{"id":2}"#),
        c("op patch stdin", &["op", "patch", "/api/v3/work_packages/1", "--body-stdin"])
            .stdin(r#"{"lockVersion":1}"#)
            .file("cfg/openproject-token.json", r#"{"token":"opc","expires_at":4102444800,"subject":"testpc"}"#)
            .r("PATCH", "/op/api/v3/work_packages/1", 200, r#"{"id":1}"#),
        c("op not found", &["op", "get", "/api/v3/work_packages/9"])
            .file("cfg/openproject-token.json", r#"{"token":"opc","expires_at":4102444800,"subject":"testpc"}"#)
            .r("GET", "/op/api/v3/work_packages/9", 404, r#"{"_type":"Error","errorIdentifier":"urn:openproject-org:api:v3:errors:NotFound","message":"The requested resource could not be found."}"#),
        c("grant", &["grant", "device:owner/testpc", "{S}/in/apps.json"])
            .file("in/apps.json", " {\"fzt\": {\"owner_sub\": \"user:nelson\"}, \"ssh\": [{\"target\":\"a<b\",\"user\":\"u\"}], \"n\": 1.50} \n")
            .file("cfg/user-token.json", &json!({"token": human_jwt(), "expires_at": 4102444800i64}).to_string())
            .r("POST", "/auth/api/admin/machines/grants", 200, r#"{"ok":true}"#),
        c("grant escape", &["grant", "device:owner/testpc", "{S}/in/apps.json"])
            .file("in/apps.json", r#"{"a":"\u0041\/"}"#)
            .file("cfg/user-token.json", &json!({"token": human_jwt(), "expires_at": 4102444800i64}).to_string())
            .r("POST", "/auth/api/admin/machines/grants", 200, r#"{"ok":true}"#)
            .known("a grants file's string escapes go as Go escapes the characters (\\u0041 as A, \\/ as /), where Go's Marshal kept them as written; auth reads the same value"),
        c("grant not json", &["grant", "s", "{S}/in/apps.json"]).file("in/apps.json", "{nope"),
        c("grant no person", &["grant", "s", "{S}/in/apps.json"]).file("in/apps.json", "{}"),
        c("grant refused", &["grant", "s", "{S}/in/apps.json"])
            .file("in/apps.json", "{}")
            .file("cfg/user-token.json", &json!({"token": human_jwt(), "expires_at": 4102444800i64}).to_string())
            .r("POST", "/auth/api/admin/machines/grants", 403, r#"{"error":"administrators only","reason":"forbidden"}"#),
    ]
}

fn sign_in_cases() -> Vec<Case> {
    let ok_calls = json!({"*": {"calls": [{"state": "ok", "code": "c1"}]}});
    let user_token = json!({"token": human_jwt(), "expires_at": 1}).to_string();
    let enrolled = json!({"device_id": "dev_new", "name": "newpc", "token_url": TOKEN_URL, "machine_subject": "device:owner/newpc"}).to_string();
    vec![
        c("user-login", &["user-login"]).script("open", ok_calls.clone()).r("POST", "/auth/api/auth/cli/user-token", 200, &user_token),
        c("user-login callbacks", &["user-login"])
            .script("open", json!({"*": {"calls": [{"state": "bad"}, {"code": ""}, {"method": "POST"}, {"path": "/other"}, {"code": "c2"}, {"code": "c3"}]}}))
            .r("POST", "/auth/api/auth/cli/user-token", 200, &user_token),
        c("user-login machine token", &["user-login"]).script("open", ok_calls.clone())
            .r("POST", "/auth/api/auth/cli/user-token", 200, &machine_answer()),
        c("user-login refused", &["user-login"]).script("open", ok_calls.clone())
            .r("POST", "/auth/api/auth/cli/user-token", 400, r#"{"error":"bad code","reason":"invalid_grant"}"#),
        c("user-login browser fails", &["user-login"]).script("open", json!({"*": {"exit": 1}})),
        c("enroll", &["enroll", "newpc"]).unregistered().script("open", ok_calls.clone())
            .r("POST", "/auth/api/auth/cli/user-token", 200, &user_token)
            .r("POST", "/auth/api/auth/device/enroll", 200, &enrolled)
            .on(WINDOWS),
        c("enroll wrong token url", &["enroll", "newpc"]).unregistered().script("open", ok_calls.clone())
            .r("POST", "/auth/api/auth/cli/user-token", 200, &user_token)
            .r("POST", "/auth/api/auth/device/enroll", 200, r#"{"device_id":"d","name":"n","token_url":"https://elsewhere"}"#)
            .on(WINDOWS),
        c("enroll refused", &["enroll", "newpc"]).unregistered().script("open", ok_calls)
            .r("POST", "/auth/api/auth/cli/user-token", 200, &user_token)
            .r("POST", "/auth/api/auth/device/enroll", 409, r#"{"error":"exists","reason":"conflict"}"#)
            .on(WINDOWS),
    ]
}

fn grant_cases() -> Vec<Case> {
    let pending_az = json!({"id": "az1", "status": "pending", "device": "testpc", "session": "s1", "reason": "fix it", "minutes": 30, "approve_url": "https://auth/approve/az1", "request_expires_at": LAPSE}).to_string();
    let approved_az = json!({"id": "az1", "status": "approved", "decided_by": "nelson@romaine.life", "grant_expires_at": GRANT_END, "request_expires_at": LAPSE}).to_string();
    let az_token = json!({"token": "fed", "expires_at": 4102444800i64, "client_id": "cid", "tenant_id": "tid", "grant_id": "g", "grant_expires_at": GRANT_END}).to_string();
    let bg = |status: &str, scope: &str| {
        json!({"id": "bg1", "status": status, "device": "testpc", "session": "s1", "reason": "", "minutes": 45, "scope": scope, "approveUrl": "https://auth/approve/bg1", "requestExpiresAt": LAPSE, "grantExpiresAt": GRANT_END, "decidedBy": "nelson@romaine.life"}).to_string()
    };
    let grants = r#"[{"id":"g1","kind":"break-glass","session":"s1","grantExpiresAt":1767225600},{"id":"g2","kind":"azure","session":"s1","grantExpiresAt":1767229200},{"id":"g3","session":"s1","grantExpiresAt":1767232800},{"id":"g4","kind":"scoped","session":"s1","grantExpiresAt":1767225600,"scope":"ssh upstairspc"},{"id":"g5","kind":"weird","session":"s1","grantExpiresAt":1},{"id":"g6","kind":"break-glass","session":"other","grantExpiresAt":9}]"#;
    let mut v = vec![
        c("azure request no-wait", &["azure", "request", "--reason", "  fix   it ", "--session", " s1 ", "--minutes", "30", "--no-wait"])
            .r("POST", "/auth/api/azure-access/requests", 200, &pending_az),
        c("azure request no-wait no echo", &["azure", "request", "--reason", "  fix \t it ", "--no-wait"])
            .r("POST", "/auth/api/azure-access/requests", 200, r#"{"id":"az2","status":"pending","minutes":60,"approve_url":"u","request_expires_at":1767222000}"#),
        c("azure request waits and signs in", &["azure", "request", "--reason", "r"])
            .r("POST", "/auth/api/azure-access/requests", 200, &pending_az)
            .r("GET", "/auth/api/azure-access/requests/az1", 200, &pending_az)
            .r("GET", "/auth/api/azure-access/requests/az1", 200, &approved_az)
            .r("POST", TOKEN, 200, &az_token)
            .on(WINDOWS),
        c("azure request denied", &["azure", "request", "--reason", "r"])
            .r("POST", "/auth/api/azure-access/requests", 200, &pending_az)
            .r("GET", "/auth/api/azure-access/requests/az1", 200, r#"{"id":"az1","status":"denied","decided_by":"nelson"}"#),
        c("azure request refused", &["azure", "request", "--reason", "r"])
            .r("POST", "/auth/api/azure-access/requests", 400, r#"{"error":"minutes must be 15 to 480","reason":"bad_minutes"}"#),
        c("azure request refused plain", &["azure", "request", "--reason", "r"]).r("POST", "/auth/api/azure-access/requests", 502, "<html>"),
        c("azure login", &["azure", "login"]).r("POST", TOKEN, 200, &az_token).on(WINDOWS),
        c("azure login az fails", &["azure", "login"]).r("POST", TOKEN, 200, &az_token).script("az", json!({"*": {"exit": 3, "stderr": "boom\n"}})).on(WINDOWS),
        c("azure login incomplete", &["azure", "login"]).r("POST", TOKEN, 200, r#"{"token":"fed"}"#).on(WINDOWS),
        c("azure login refused", &["azure", "login"]).r("POST", TOKEN, 403, r#"{"error":"no approved Azure grant","reason":"no_grant"}"#).on(WINDOWS),
        c("azure wait json", &["azure", "wait", "az1", "--json"]).r("GET", "/auth/api/azure-access/requests/az1", 200, &approved_az),
        c("azure wait id escaped", &["azure", "wait", "a b/c?d"]).r("GET", "/auth/api/azure-access/requests/a%20b%2Fc%3Fd", 200, r#"{"id":"a b/c?d","status":"expired"}"#),
        c("azure wait approved", &["azure", "wait", "--json=false", "az1"]).r("GET", "/auth/api/azure-access/requests/az1", 200, &approved_az),
        c("azure wait approved no end", &["azure", "wait", "az1"]).r("GET", "/auth/api/azure-access/requests/az1", 200, r#"{"id":"az1","status":"approved","decided_by":"n"}"#),
        c("azure wait revoked", &["azure", "wait", "az1"]).r("GET", "/auth/api/azure-access/requests/az1", 200, r#"{"id":"az1","status":"revoked","decided_by":"n"}"#),
        c("azure wait wrong type", &["azure", "wait", "az1"]).r("GET", "/auth/api/azure-access/requests/az1", 200, r#"{"id":"az1","status":"approved","minutes":"x","grant_expires_at":1.5}"#),
        c("azure wait unreachable", &["azure", "wait", "az1"]).r("GET", "/nothing", 200, "{}"),
        c("break-glass request no-wait", &["break-glass", "request", "--reason", "deploy", "--session", "s1", "--scope", " ssh upstairspc ", "--minutes", "45", "--no-wait"])
            .r("POST", "/auth/api/break-glass/requests", 200, &bg("pending", "ssh upstairspc")),
        c("break-glass request no-wait full", &["break-glass", "request", "--reason", "deploy", "--session", "s1", "--no-wait"])
            .r("POST", "/auth/api/break-glass/requests", 200, &bg("pending", "")),
        c("break-glass request waits", &["break-glass", "request", "--reason", "deploy", "--session", "s1", "--scope", "cluster"])
            .r("POST", "/auth/api/break-glass/requests", 200, &bg("pending", "cluster"))
            .r("GET", "/auth/api/break-glass/requests/bg1", 200, &bg("approved", "cluster")),
        c("break-glass request denied", &["break-glass", "request", "--reason", "deploy", "--session", "s1"])
            .r("POST", "/auth/api/break-glass/requests", 200, &bg("pending", ""))
            .r("GET", "/auth/api/break-glass/requests/bg1", 200, &bg("denied", "")),
        c("break-glass wait json", &["break-glass", "wait", "--json", "bg1"]).r("GET", "/auth/api/break-glass/requests/bg1", 200, &bg("approved", "")),
        c("break-glass wait denied", &["break-glass", "wait", "bg1"]).r("GET", "/auth/api/break-glass/requests/bg1", 200, &bg("denied", "")),
        c("break-glass status", &["break-glass", "status", "--session", "s1"]).r("GET", "/auth/api/break-glass/active", 200, grants),
        c("break-glass status azure", &["break-glass", "status", "--session", " s1 ", "--azure", "--json"]).r("GET", "/auth/api/break-glass/active", 200, r#"[{"id":"g2","kind":"azure","session":"s1","grantExpiresAt":1767229200}]"#),
        c("break-glass status none", &["break-glass", "status", "--session", "nobody"]).r("GET", "/auth/api/break-glass/active", 200, grants),
        c("break-glass status null", &["break-glass", "status", "--session", "s1", "--all"]).r("GET", "/auth/api/break-glass/active", 200, "null"),
        c("break-glass status all", &["break-glass", "status", "--session", "s1", "--all"]).r("GET", "/auth/api/break-glass/active", 200, grants),
        c("break-glass status all json", &["break-glass", "status", "--session", "s1", "--all", "--json", "--azure"]).r("GET", "/auth/api/break-glass/active", 200, grants),
        c("break-glass status refused", &["break-glass", "status", "--session", "s1"]).r("GET", "/auth/api/break-glass/active", 401, r#"{"error":"expired token"}"#),
        c("break-glass status not a list", &["break-glass", "status", "--session", "s1"]).r("GET", "/auth/api/break-glass/active", 200, r#"{"id":"g1"}"#),
        c("cluster token", &["cluster", "token", "--session", "s1"]).r("POST", TOKEN, 200, r#"{"token":"kt","expires_at":1767225600,"device":"testpc","grant_id":"g1","session":"s1","grant_expires_at":1767229200}"#).on(WINDOWS),
        c("cluster token from env", &["cluster", "token"]).env("CLAUDE_CODE_SESSION_ID", " s9 ").r("POST", TOKEN, 200, r#"{"token":"kt","expires_at":1767225600}"#).on(WINDOWS),
        c("cluster token no session", &["cluster", "token"]),
        c("cluster token incomplete", &["cluster", "token", "--session", "s1"]).r("POST", TOKEN, 200, r#"{"token":"kt"}"#).on(WINDOWS),
        c("cluster token refused", &["cluster", "token", "--session", "s1"]).r("POST", TOKEN, 403, r#"{"error":"this session has no approved grant for the home cluster: ask for one","reason":"no_grant"}"#).on(WINDOWS),
    ];
    // Decisions and gives, signed with the device key.
    for (kind, status, end) in [
        ("break-glass", "approved", GRANT_END),
        ("azure-access", "approved", 0),
        ("agent-device", "denied", 0),
        ("break-glass", "expired", 0),
    ] {
        let answer = json!({"kind": kind, "id": "r1", "status": status, "decidedBy": "nelson@romaine.life", "grantExpiresAt": end}).to_string();
        v.push(
            c(
                &format!("approve {kind} {status}"),
                &["approve", "--kind", kind, "r1"],
            )
            .r("POST", "/auth/api/approvals/decide", 200, &answer)
            .on(WINDOWS),
        );
        v.push(
            c(
                &format!("deny {kind} {status}"),
                &["deny", "r1", "--kind", kind],
            )
            .r("POST", "/auth/api/approvals/decide", 200, &answer)
            .on(WINDOWS),
        );
    }
    v.push(
        c(
            "approve refused",
            &["approve", "--kind", "break-glass", "r1"],
        )
        .r(
            "POST",
            "/auth/api/approvals/decide",
            403,
            r#"{"error":"not an approver device","reason":"not_approver"}"#,
        )
        .on(WINDOWS),
    );
    v.push(
        c(
            "approve unregistered",
            &["approve", "--kind", "break-glass", "r1"],
        )
        .unregistered(),
    );
    v.push(c("give", &["give", "--kind", "break-glass", "--session", " s1 ", "--minutes", "30"]).r("POST", "/auth/api/approvals/give", 200, r#"{"kind":"break-glass","id":"g9","status":"approved","session":"s1","grantExpiresAt":1767225600}"#).on(WINDOWS));
    v.push(
        c(
            "give not approved",
            &[
                "give",
                "--kind",
                "break-glass",
                "--session",
                "s1",
                "--minutes",
                "-5",
            ],
        )
        .r(
            "POST",
            "/auth/api/approvals/give",
            200,
            r#"{"status":"pen\"ding"}"#,
        )
        .on(WINDOWS),
    );
    v
}

fn agent_cases() -> Vec<Case> {
    let jwk = r#"{"kty":"EC","crv":"P-256","x":"xx","y":"yy"}"#;
    let reg = json!({"device_id": "dev_agent", "name": "agent-testpc", "token_url": TOKEN_URL, "machine_subject": "device:owner/agent-testpc"});
    let pending = json!({"id": "ad1", "status": "pending", "pc": "testpc", "name": "agent-testpc", "approve_url": "https://auth/approve/ad1", "request_expires_at": LAPSE}).to_string();
    let approved = json!({"id": "ad1", "status": "approved", "pc": "testpc", "name": "agent-testpc", "decided_by": "nelson", "request_expires_at": LAPSE, "registration": reg}).to_string();
    let agent_token =
        json!({"token": machine_jwt_for("agent-testpc"), "expires_at": 4102444800i64}).to_string();
    vec![
        c("agent-device key enrolled as the PC", &["agent-device", "key"]),
        c("agent-device key", &["agent-device", "key", "--out", "{S}/out/k.json"]).unregistered().on(WINDOWS),
        c("agent-device request no-wait", &["agent-device", "request", "--public-key", "{S}/in/k.json", "--no-wait"]).file("in/k.json", jwk)
            .r("POST", "/auth/api/agent-devices/requests", 200, &pending),
        c("agent-device request bad key", &["agent-device", "request", "--public-key", "{S}/in/k.json"]).file("in/k.json", r#"{"kty":"EC","crv":"P-256","x":"x","y":"y","d":"secret"}"#),
        c("agent-device request null key", &["agent-device", "request", "--public-key", "{S}/in/k.json"]).file("in/k.json", "null"),
        c("agent-device request not json", &["agent-device", "request", "--public-key", "{S}/in/k.json"]).file("in/k.json", r#"{"kty":5}"#),
        c("agent-device request waits", &["agent-device", "request", "--public-key", "{S}/in/k.json", "--out", "{S}/out/reg.json"]).file("in/k.json", jwk)
            .r("POST", "/auth/api/agent-devices/requests", 200, &pending)
            .r("GET", "/auth/api/agent-devices/requests/ad1", 200, &pending)
            .r("GET", "/auth/api/agent-devices/requests/ad1", 200, &approved),
        c("agent-device request denied", &["agent-device", "request", "--public-key", "{S}/in/k.json"]).file("in/k.json", jwk)
            .r("POST", "/auth/api/agent-devices/requests", 200, &pending)
            .r("GET", "/auth/api/agent-devices/requests/ad1", 200, r#"{"id":"ad1","status":"denied"}"#),
        c("agent-device registration", &["agent-device", "registration", "ad1"]).r("GET", "/auth/api/agent-devices/requests/ad1", 200, &approved),
        c("agent-device registration approved without one", &["agent-device", "registration", "--out", "o", "ad1"]).r("GET", "/auth/api/agent-devices/requests/ad1", 200, r#"{"id":"ad1","status":"approved"}"#),
        c("agent-device wait", &["agent-device", "wait", "ad1"]).r("GET", "/auth/api/agent-devices/requests/ad1", 200, &approved),
        c("agent-device wait json", &["agent-device", "wait", "ad1", "--json"]).r("GET", "/auth/api/agent-devices/requests/ad1", 200, &approved),
        c("agent-device adopt", &["agent-device", "adopt", "--registration", "{S}/in/reg.json"]).unregistered()
            .file("in/reg.json", &reg.to_string())
            .file("cfg/machine-token.json", "{\"token\":\"old\",\"expires_at\":1}")
            .r("POST", TOKEN, 200, &agent_token)
            .on(WINDOWS),
        c("agent-device adopt another device's token", &["agent-device", "adopt", "--registration", "{S}/in/reg.json"]).unregistered()
            .file("in/reg.json", &reg.to_string())
            .r("POST", TOKEN, 200, &machine_answer())
            .on(WINDOWS),
        c("agent-device adopt refused", &["agent-device", "adopt", "--registration", "{S}/in/reg.json"]).unregistered()
            .file("in/reg.json", &reg.to_string())
            .r("POST", TOKEN, 403, r#"{"error":"unknown key","reason":"device_not_registered"}"#)
            .on(WINDOWS),
        c("agent-device adopt enrolled as another", &["agent-device", "adopt", "--registration", "{S}/in/reg.json"]).file("in/reg.json", &reg.to_string()),
        c("agent-device adopt not an agent", &["agent-device", "adopt", "--registration", "{S}/in/reg.json"])
            .file("in/reg.json", &json!({"device_id": "d", "name": "testpc", "token_url": TOKEN_URL, "machine_subject": "device:owner/testpc"}).to_string()),
        c("agent-device adopt not json", &["agent-device", "adopt", "--registration", "{S}/in/reg.json"]).file("in/reg.json", "[1,"),
    ]
}

fn tailnet_cases() -> Vec<Case> {
    let status = |s: &str| json!({"status": {"stdout": format!("{{\"BackendState\":\"{s}\"}}")}, "debug": {"stdout": "{\"AdvertiseTags\":[\"tag:home\",\"tag:pc\"],\"RouteAll\":true,\"ForceDaemon\":true,\"Hostname\":\"nelsonpc\"}"}, "up": {"stdout": "Success.\n"}});
    let ts_token = r#"{"token":"fed","expires_at":4102444800,"subject":"machine:testpc","audience":"api.tailscale.com/client123"}"#;
    vec![
        c("tailnet running", &["tailnet", "join"]).script("tailscale", status("Running")),
        c("tailnet join", &["tailnet", "join"]).script("tailscale", status("NeedsLogin"))
            .r("POST", TOKEN, 200, ts_token)
            .r("POST", "/ts/api/v2/oauth/token-exchange", 200, r#"{"access_token":"at"}"#)
            .r("POST", "/ts/api/v2/tailnet/-/keys", 200, r#"{"key":"tskey-auth-1"}"#)
            .on(WINDOWS),
        c("tailnet join force extra", &["tailnet", "join", "--force", "x"]).script("tailscale", status("Running"))
            .r("POST", TOKEN, 200, ts_token)
            .r("POST", "/ts/api/v2/oauth/token-exchange", 200, r#"{"access_token":"at"}"#)
            .r("POST", "/ts/api/v2/tailnet/-/keys", 200, r#"{"key":"tskey-auth-1"}"#)
            .on(WINDOWS),
        c("tailnet no tags", &["tailnet", "join"]).script("tailscale", json!({"status": {"stdout": "{\"BackendState\":\"Stopped\"}"}, "debug": {"stdout": "{\"AdvertiseTags\":null}"}}))
            .r("POST", TOKEN, 200, ts_token).on(WINDOWS),
        c("tailnet refused", &["tailnet", "join"]).script("tailscale", status("NeedsLogin"))
            .r("POST", TOKEN, 200, ts_token)
            .r("POST", "/ts/api/v2/oauth/token-exchange", 401, "  {\"message\":\"invalid jwt\"}  ")
            .on(WINDOWS),
        c("tailnet no key", &["tailnet", "join"]).script("tailscale", status("NeedsLogin"))
            .r("POST", TOKEN, 200, ts_token)
            .r("POST", "/ts/api/v2/oauth/token-exchange", 200, r#"{"access_token":"at"}"#)
            .r("POST", "/ts/api/v2/tailnet/-/keys", 200, r#"{}"#)
            .on(WINDOWS),
        c("tailnet incomplete token", &["tailnet", "join"]).script("tailscale", status("NeedsLogin"))
            .r("POST", TOKEN, 200, r#"{"token":"fed","audience":"elsewhere"}"#).on(WINDOWS),
        c("tailnet status fails", &["tailnet", "join"]).script("tailscale", json!({"status": {"stdout": "out\n", "stderr": " not running \n", "exit": 1}})),
        c("tailnet status not json", &["tailnet", "join"]).script("tailscale", json!({"status": {"stdout": "nope"}})),
        c("tailnet prefs fail", &["tailnet", "join"]).script("tailscale", json!({"status": {"stdout": "{}"}, "debug": {"exit": 2}})),
        c("tailnet up fails", &["tailnet", "join"]).script("tailscale", json!({"status": {"stdout": "{}"}, "debug": {"stdout": "{\"AdvertiseTags\":[\"tag:a\"],\"Hostname\":\"\"}"}, "up": {"stderr": "backend error\n", "exit": 1}}))
            .r("POST", TOKEN, 200, ts_token)
            .r("POST", "/ts/api/v2/oauth/token-exchange", 200, r#"{"access_token":"at"}"#)
            .r("POST", "/ts/api/v2/tailnet/-/keys", 200, r#"{"key":"k"}"#)
            .on(WINDOWS),
    ]
}

fn ssh_cases() -> Vec<Case> {
    vec![
        c(
            "ssh",
            &[
                "ssh",
                "-t",
                "--user",
                "nelson",
                "nelsonpc",
                "ordos",
                "-L",
                "at",
                "session attach",
            ],
        )
        .ssh_cert(false)
        .on(WINDOWS),
        c("ssh no command", &["ssh", "--user", "nelson", "upstairspc"])
            .ssh_cert(false)
            .on(WINDOWS),
        c(
            "ssh fails",
            &["ssh", "--user", "nelson", "upstairspc", "hostname"],
        )
        .ssh_cert(false)
        .script(
            "ssh",
            json!({"*": {"exit": 255, "stderr": "Permission denied\n"}}),
        )
        .on(WINDOWS),
        c(
            "ssh certificate for another key",
            &["ssh", "--user", "nelson", "h"],
        )
        .ssh_cert(true)
        .on(WINDOWS),
        c("ssh certificate garbage", &["ssh", "--user", "nelson", "h"])
            .r(
                "POST",
                TOKEN,
                200,
                r#"{"token":"t","certificate":"ssh-ed25519-cert-v01@openssh.com AAAA"}"#,
            )
            .on(WINDOWS),
        c("ssh plain key", &["ssh", "--user", "nelson", "h"])
            .r(
                "POST",
                TOKEN,
                200,
                &json!({"token": "t", "certificate": ca_line()}).to_string(),
            )
            .on(WINDOWS),
        c("ssh no certificate", &["ssh", "--user", "nelson", "h"])
            .r("POST", TOKEN, 200, r#"{"token":"t"}"#)
            .on(WINDOWS),
        c("ssh refused", &["ssh", "--user", "root", "h"])
            .r(
                "POST",
                TOKEN,
                403,
                r#"{"error":"no ssh grant for root@h","reason":"no_grant"}"#,
            )
            .on(WINDOWS),
    ]
}

/// ssh-host: on Windows only what a user who isn't elevated sees; on Linux, as root in a
/// sandbox, every path.
fn ssh_host_cases() -> Vec<Case> {
    let host = "{HOST}";
    let principals =
        format!("device:owner/laptop@{host}/nelson device:owner/phone@{host}.local/nelson\n");
    let release = r#"command="\"C:\\Program Files\\at-home\\at-update\\current\\at-update.exe\" --task-run",restrict forgejo-release:at-update"#;
    let ca = |c: Case| c.r("GET", "/auth/api/ssh/ca", 200, &ca_line());
    let base = "Port 22\n# keep\nPasswordAuthentication no\n";
    let mut v = vec![
        c("ssh-host installed none", &["ssh-host", "--installed"]),
        c(
            "ssh-host installed needs admin",
            &["ssh-host", "--installed"],
        )
        .file("sshroot/romaine-principals/nelson", "x")
        .on(WINDOWS),
        c(
            "ssh-host check needs admin",
            &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"],
        )
        .file("in/p", &principals)
        .on(WINDOWS),
        c(
            "ssh-host remove needs admin",
            &["ssh-host", "--remove", "--user", "nelson"],
        )
        .on(WINDOWS),
        c(
            "ssh-host user-scope",
            &[
                "ssh-host",
                "--user",
                "nelson",
                "--principals",
                "{S}/in/p",
                "--user-scope",
            ],
        )
        .file("in/p", &principals)
        .on(WINDOWS),
    ];
    let linux = vec![
        ca(c("ssh-host check fresh", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p", "--check"]))
            .file("in/p", &principals).file("sshroot/sshd_config", base),
        ca(c("ssh-host install", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"]))
            .file("in/p", &format!("{principals}{release}\n")).file("sshroot/sshd_config", "Port 22\r\n# auth.romaine.life is the sole SSH CA issuer (glimmung remote-host execution)\r\nTrustedUserCAKeys \"{S}/sshroot/auth-ca.pub\"\r\nAuthorizedPrincipalsFile {S}/SSHROOT/auth_principals/%u\r\n")
            .file("sshroot/auth-ca.pub", "old").file("sshroot/auth_principals/nelson", "old"),
        ca(c("ssh-host install domain login", &["ssh-host", "--user", "romaine\\claude", "--principals", "{S}/in/p", "--host", "UpstairsPC"]))
            .file("in/p", "device:owner/laptop@upstairspc/romaine\\claude\n").file("sshroot/sshd_config", base),
        ca(c("ssh-host install current", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"]))
            .file("in/p", &principals)
            .file("sshroot/sshd_config", &format!("# BEGIN auth.romaine.life machine trust\nTrustedUserCAKeys \"{{S}}/sshroot/romaine-ca.pub\"\nAuthorizedPrincipalsFile \"{{S}}/sshroot/romaine-principals/%u\"\n# END auth.romaine.life machine trust\n{base}")),
        ca(c("ssh-host check current", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p", "--check"]))
            .file("in/p", &principals)
            .file("sshroot/romaine-ca.pub", &ca_line().replace(" auth-ca", ""))
            .file("sshroot/romaine-principals/nelson", "device:owner/laptop@{HOST}/nelson\ndevice:owner/phone@{HOST}.local/nelson\n")
            .file("sshroot/sshd_config", &format!("# BEGIN auth.romaine.life machine trust\nTrustedUserCAKeys \"{{S}}/sshroot/romaine-ca.pub\"\nAuthorizedPrincipalsFile \"{{S}}/sshroot/romaine-principals/%u\"\n# END auth.romaine.life machine trust\n{base}")),
        ca(c("ssh-host sshd refuses", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"]))
            .file("in/p", &principals).file("sshroot/sshd_config", base)
            .script("sshd", json!({"*": {"stderr": "  line 2: Bad configuration option  \n", "exit": 255}})),
        ca(c("ssh-host reload fails", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"]))
            .file("in/p", &principals).file("sshroot/sshd_config", base)
            .script("systemctl", json!({"*": {"exit": 1}})),
        c("ssh-host existing CA", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"])
            .file("in/p", &principals).file("sshroot/sshd_config", "trustedusercakeys /etc/other.pub\n"),
        c("ssh-host incomplete block", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"])
            .file("in/p", &principals).file("sshroot/sshd_config", "# BEGIN auth.romaine.life machine trust\nPort 22\n"),
        c("ssh-host another host", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"])
            .file("in/p", "device:owner/laptop@elsewhere/nelson\n").file("sshroot/sshd_config", base),
        c("ssh-host another login", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"])
            .file("in/p", &format!("device:owner/laptop@{host}/root\n")).file("sshroot/sshd_config", base),
        c("ssh-host bad host name", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p", "--host", "bad_name"])
            .file("in/p", &principals).file("sshroot/sshd_config", base),
        c("ssh-host bare release", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"])
            .file("in/p", &format!("{principals}forgejo-release:at-update\n")).file("sshroot/sshd_config", base),
        c("ssh-host release twice", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"])
            .file("in/p", &format!("{principals}{release}\n{release}\n")).file("sshroot/sshd_config", base),
        c("ssh-host release reordered", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p", "--check"])
            .file("in/p", &format!("{principals}restrict,command=\"\\\"C:\\\\Program Files\\\\at-home\\\\at-update\\\\current\\\\at-update.exe\\\" --task-run\" forgejo-release:at-update\n"))
            .file("sshroot/sshd_config", base)
            .r("GET", "/auth/api/ssh/ca", 200, &ca_line()),
        c("ssh-host no principals", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"]).file("in/p", "\n \n").file("sshroot/sshd_config", base),
        c("ssh-host bad login", &["ssh-host", "--user", "-x", "--principals", "{S}/in/p"]).file("in/p", &principals).file("sshroot/sshd_config", base),
        c("ssh-host CA missing", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"]).file("in/p", &principals).file("sshroot/sshd_config", base)
            .r("GET", "/auth/api/ssh/ca", 404, "{}"),
        c("ssh-host CA not ed25519", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"]).file("in/p", &principals).file("sshroot/sshd_config", base)
            .r("GET", "/auth/api/ssh/ca", 200, &format!("{}extra line\n", ca_line())),
        c("ssh-host no sshd_config", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p"]).file("in/p", &principals),
        c("ssh-host installed list", &["ssh-host", "--installed"])
            .file("sshroot/romaine-principals/nelson", "x").file("sshroot/romaine-principals/.hidden", "x")
            .file("sshroot/romaine-principals/romaine/claude", "x").file("sshroot/romaine-principals/romaine/bad name", "x"),
        c("ssh-host remove last", &["ssh-host", "--remove", "--user", "nelson"])
            .file("sshroot/romaine-principals/nelson", "x").file("sshroot/romaine-ca.pub", "ca")
            .file("sshroot/sshd_config", &format!("{base}# BEGIN auth.romaine.life machine trust\nx\n# END auth.romaine.life machine trust\n\n\nTail\n")),
        c("ssh-host remove one of two", &["ssh-host", "--remove", "--user", "nelson"])
            .file("sshroot/romaine-principals/nelson", "x").file("sshroot/romaine-principals/other", "x").file("sshroot/sshd_config", base),
        c("ssh-host remove domain", &["ssh-host", "--remove", "--user", "romaine\\claude"])
            .file("sshroot/romaine-principals/romaine\\claude", "x").file("sshroot/sshd_config", base),
        c("ssh-host user-scope linux", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p", "--user-scope"])
            .file("in/p", &principals).file("home/.ssh/authorized_keys", "ssh-ed25519 AAAA mine\n# BEGIN auth.romaine.life account trust\nold\n# END auth.romaine.life account trust\n")
            .script("id", json!({"*": {"stdout": "nelson\n"}}))
            .r("GET", "/auth/api/ssh/ca", 200, &ca_line()),
        c("ssh-host user-scope another login", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p", "--user-scope"])
            .file("in/p", &principals).script("id", json!({"*": {"stdout": "root\n"}})),
        c("ssh-host user-scope id fails", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p", "--user-scope"])
            .file("in/p", &principals).script("id", json!({"*": {"exit": 1}})),
        c("ssh-host user-scope duplicate block", &["ssh-host", "--user", "nelson", "--principals", "{S}/in/p", "--user-scope"])
            .file("in/p", &principals).file("home/.ssh/authorized_keys", "# BEGIN auth.romaine.life account trust\n# END auth.romaine.life account trust\n# BEGIN auth.romaine.life account trust\n")
            .script("id", json!({"*": {"stdout": "nelson\n"}}))
            .r("GET", "/auth/api/ssh/ca", 200, &ca_line()),
    ];
    v.extend(linux.into_iter().map(|c| c.on(LINUX)));
    v
}

pub fn all() -> Vec<Case> {
    let os = if cfg!(windows) { "windows" } else { "linux" };
    let mut v = usage_cases();
    v.extend(token_cases());
    v.extend(sign_in_cases());
    v.extend(grant_cases());
    v.extend(agent_cases());
    v.extend(tailnet_cases());
    v.extend(ssh_cases());
    v.extend(ssh_host_cases());
    v.retain(|c| c.on.contains(&os));
    v
}
