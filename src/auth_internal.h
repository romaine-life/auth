// romaine-auth's pieces, shared by its files (the Rust's crate modules).
#ifndef AUTH_INTERNAL_H
#define AUTH_INTERNAL_H

#include <authclient.h>
#include <decl.h>
#include <house.h>
#include <logline.h>
#include <language.h>
#include <netclient.h>
#include <auth_doors.h>
#include <platform.h>
#include <serve.h>
#include <stdint.h>

#include "auth.h"
#include "auth_token.h"

struct yyjson_alc;
struct yyjson_val;

// --- Output and errors (lib.rs) ----------------------------------------------------------------

// Go's fmt.Println to standard output; a failed write is ignored, as Go ignores it.
void auth_println(str text);
// Go's fmt.Fprint(os.Stderr, ...).
void auth_eprint(str text);
// The same, formatted.
[[gnu::format(printf, 1, 2)]] void auth_printlnf(const char *format, ...);
[[gnu::format(printf, 1, 2)]] void auth_eprintf(const char *format, ...);
// An auth-client failure's text as this program's error.
STATUS enum status auth_from_client(const struct authclient_error *e, struct error *err);
// text as this program's error.
STATUS enum status auth_fail(struct error *err, str text);

// --- The command's context (signal.rs) ---------------------------------------------------------

// The command's cancel, ended by Ctrl+C, Ctrl+Break or the console closing (SIGINT or SIGTERM
// elsewhere), so a wait or a call in progress fails with "context canceled".
struct netclient_cancel *auth_cancel(void);
// A request out through the door its URL is at (doors.h), or to a test's stand-in on loopback: any other URL is
// refused (azure.c).
STATUS enum status auth_out_send(struct netclient_client *c, const struct netclient_request *req,
                                 struct netclient_response **out, struct netclient_error *err);
// Go's ctx.Err() text when c has ended, into err; false while it hasn't.
bool auth_ended(struct netclient_cancel *c, struct error *err);

// --- Go's text (gostrings, gotime, net/url) ----------------------------------------------------

// Go's utf8.DecodeRuneInString at s[at]: U+FFFD of width 1 where it isn't UTF-8.
uint32_t auth_decode_rune(str s, size_t at, size_t *width);
// Rust's String::from_utf8_lossy, appended to out.
void auth_lossy_utf8(str s, struct buf *out);
str auth_trim_space(str s);
// Go's strings.Fields, each appended to list (its strings point into s).
void auth_fields(str s, struct decl_strs *list, struct allocator *a);
// Go's strings.Join, appended to out.
void auth_join(struct buf *out, const str *items, size_t count, str sep);
// Go's strings.EqualFold for ASCII, and ToLower, appended to out.
bool auth_equal_fold_ascii(str a, str b);
void auth_to_lower(struct buf *out, str s);
// Go's url.QueryEscape and url.PathEscape, appended to out.
void auth_query_escape(struct buf *out, str s);
void auth_path_escape(struct buf *out, str s);
// Go's url.QueryUnescape; false where Go's fails.
bool auth_query_unescape(str s, struct buf *out);
// Go's %q of a string, appended to out.
void auth_go_quote(struct buf *out, str s);
// A Unix time as the PC's clock shows it, Go's "3:04 PM", appended to out.
void auth_format_unix(struct buf *out, int64_t t);
// A Unix time in UTC as Go's RFC 3339 ("2006-01-02T15:04:05Z"), appended to out.
void auth_rfc3339(struct buf *out, int64_t t);
// The civil date and time of a Unix time in UTC.
void auth_civil(int64_t t, int64_t *year, int *month, int *day, int *hour, int *minute, int *second);

// --- base64 -----------------------------------------------------------------------------------

void auth_base64(struct buf *out, const uint8_t *data, size_t len, bool url);
// bytes, as auth_base64 writes them.
void auth_base64_put(struct buf *out, str bytes, bool url);
// Go's base64.StdEncoding (url false: padding required) or RawURLEncoding (url true: none); stray
// bits after the last character are allowed. False where it isn't base64.
bool auth_base64_decode(str s, bool url, struct buf *out);

// --- JSON as Go's encoding/json writes it ------------------------------------------------------

// One object, its keys in the order written (a struct's field order, or a map's sorted keys).
struct auth_json {
    struct buf *out;
    bool first;
};

void auth_json_begin(struct auth_json *j, struct buf *out);
void auth_json_end(struct auth_json *j);
void auth_json_str(struct auth_json *j, const char *key, str value);
void auth_json_i64(struct auth_json *j, const char *key, int64_t value);
void auth_json_bool(struct auth_json *j, const char *key, bool value);
// JSON text written as it is (a nested value written by hand).
void auth_json_raw(struct auth_json *j, const char *key, str json);
// A string as Go's Marshal writes it: <, > and & escaped, invalid UTF-8 as U+FFFD.
void auth_json_string(struct buf *out, str s);
// A list of strings as a JSON array.
void auth_json_strings(struct buf *out, const str *items, size_t count);
// An answer read into a record as Go decodes it: missing keys stay empty, null leaves a field
// as it was. value must own nothing yet.
STATUS enum status auth_json_read(const struct decl_type *type, str text, void *value, struct error *err);
// A JSON value written back as Go writes a json.RawMessage; false where it isn't JSON.
bool auth_json_canonical(str text, struct buf *out);
// A parsed JSON value written as auth_json_canonical writes one, appended to out.
void auth_json_write_value(struct buf *out, struct yyjson_val *v);
// A JSON object's members, those named in drop left out, written as auth_json_canonical writes them
// after a '{' left open for the caller's own members and its '}'; *members is how many were written.
STATUS enum status auth_json_object_open(str text, const str *drop, size_t drop_count, struct buf *out,
                                         size_t *members, struct error *err);
// A JSON object of strings (Go's map[string]string) set in fields; null is none.
STATUS enum status auth_json_string_map(str text, struct authclient_fields *fields, struct error *err);
// The system's random bytes.
STATUS enum status auth_random(void *bytes, size_t len, struct error *err);

// --- Flags (goflag) ----------------------------------------------------------------------------

// Go's flags.Parse(args) on a ContinueOnError FlagSet: a mistake prints Go's message and usage on
// stderr and is the command's error, "flag: help requested" for -h. *rest is where the arguments
// after the flags start.
STATUS enum status auth_flags(const struct decl_command *command, const str *args, size_t count, void *values,
                              size_t *rest, struct error *err);
// The macros' parameters aren't named for the fields they set, so .help stays a designator.
#define AUTH_FLAG_STR(flag, text, record, field)                                                                       \
    {.long_name = (flag), .help = (text), .offset = offsetof(record, field), .kind = decl_arg_str}
#define AUTH_FLAG_BOOL(flag, text, record, field)                                                                      \
    {.long_name = (flag), .help = (text), .offset = offsetof(record, field), .kind = decl_arg_switch}
#define AUTH_FLAG_INT(flag, dflt, text, record, field)                                                                 \
    {.long_name = (flag), .help = (text), .offset = offsetof(record, field), .default_value = (dflt),               \
     .kind = decl_arg_i64}
#define AUTH_COMMAND(cmd_name, list)                                                                                   \
    {.name = (cmd_name), .args = (list), .arg_count = sizeof(list) / sizeof((list)[0]), .style = decl_style_go}

// --- Records auth answers with -----------------------------------------------------------------

#define AUTH_REGISTRATION(X)                                                                                           \
    X(string, device_id, "device_id")                                                                                  \
    X(string, name, "name")                                                                                            \
    X(string, token_url, "token_url")                                                                                  \
    X(string, subject, "machine_subject")
DECL_RECORD(auth_registration, AUTH_REGISTRATION);

#define AUTH_CREDS(X)                                                                                                  \
    X(string, token, "token")                                                                                          \
    X(i64, expires_at, "expires_at")                                                                                   \
    X(string, subject, "subject")                                                                                      \
    X(string, certificate, "certificate")                                                                              \
    X(string, principal, "principal")
DECL_RECORD(auth_creds, AUTH_CREDS);

#define AUTH_REFUSAL(X)                                                                                                \
    X(string, error, "error")                                                                                          \
    X(string, reason, "reason")
DECL_RECORD(auth_refusal, AUTH_REFUSAL);

#define AUTH_AZURE_REQUEST(X)                                                                                          \
    X(string, id, "id")                                                                                                \
    X(string, status, "status")                                                                                        \
    X(string, device, "device")                                                                                        \
    X(string, session, "session")                                                                                      \
    X(string, reason, "reason")                                                                                        \
    X(i64, minutes, "minutes")                                                                                         \
    X(string, approve_url, "approve_url")                                                                              \
    X(i64, request_expires_at, "request_expires_at")                                                                   \
    X(i64, grant_expires_at, "grant_expires_at")                                                                       \
    X(string, decided_by, "decided_by")
DECL_RECORD(auth_azure_request, AUTH_AZURE_REQUEST);

#define AUTH_AZURE_TOKEN(X)                                                                                            \
    X(string, token, "token")                                                                                          \
    X(i64, expires_at, "expires_at")                                                                                   \
    X(string, client_id, "client_id")                                                                                  \
    X(string, tenant_id, "tenant_id")                                                                                  \
    X(string, grant_id, "grant_id")                                                                                    \
    X(i64, grant_expires_at, "grant_expires_at")
DECL_RECORD(auth_azure_token, AUTH_AZURE_TOKEN);

#define AUTH_BG_REQUEST(X)                                                                                             \
    X(string, id, "id")                                                                                                \
    X(string, status, "status")                                                                                        \
    X(string, device, "device")                                                                                        \
    X(string, session, "session")                                                                                      \
    X(string, reason, "reason")                                                                                        \
    X(i64, minutes, "minutes")                                                                                         \
    X(string, scope, "scope")                                                                                          \
    X(string, approve_url, "approveUrl")                                                                               \
    X(i64, request_expires_at, "requestExpiresAt")                                                                     \
    X(i64, grant_expires_at, "grantExpiresAt")                                                                         \
    X(string, decided_by, "decidedBy")
DECL_RECORD(auth_bg_request, AUTH_BG_REQUEST);

#define AUTH_GRANT(X)                                                                                                  \
    X(string, id, "id")                                                                                                \
    X(string, kind, "kind")                                                                                            \
    X(string, session, "session")                                                                                      \
    X(i64, grant_expires_at, "grantExpiresAt")                                                                         \
    X(string, scope, "scope")
DECL_RECORD(auth_grant, AUTH_GRANT);

#define AUTH_CLUSTER_TOKEN(X)                                                                                          \
    X(string, token, "token")                                                                                          \
    X(i64, expires_at, "expires_at")                                                                                   \
    X(string, device, "device")                                                                                        \
    X(string, grant_id, "grant_id")                                                                                    \
    X(string, session, "session")                                                                                      \
    X(i64, grant_expires_at, "grant_expires_at")
DECL_RECORD(auth_cluster_token, AUTH_CLUSTER_TOKEN);

#define AUTH_AGENT_REQUEST(X)                                                                                          \
    X(string, id, "id")                                                                                                \
    X(string, status, "status")                                                                                        \
    X(string, pc, "pc")                                                                                                \
    X(string, name, "name")                                                                                            \
    X(string, approve_url, "approve_url")                                                                              \
    X(i64, request_expires_at, "request_expires_at")                                                                   \
    X(string, decided_by, "decided_by")                                                                                \
    X(opt(record(auth_registration)), registration, "registration")
DECL_RECORD(auth_agent_request, AUTH_AGENT_REQUEST);

#define AUTH_TS_TOKEN(X)                                                                                               \
    X(string, token, "token")                                                                                          \
    X(i64, expires_at, "expires_at")                                                                                   \
    X(string, subject, "subject")                                                                                      \
    X(string, audience, "audience")
DECL_RECORD(auth_ts_token, AUTH_TS_TOKEN);

#define AUTH_TS_ANSWER(X)                                                                                              \
    X(string, access_token, "access_token")                                                                            \
    X(string, key, "key")                                                                                              \
    X(string, backend_state, "BackendState")                                                                           \
    X(opt(list(string)), advertise_tags, "AdvertiseTags")                                                              \
    X(bool, route_all, "RouteAll")                                                                                     \
    X(bool, force_daemon, "ForceDaemon")                                                                               \
    X(string, hostname, "Hostname")                                                                                    \
    X(bool, have_node_key, "HaveNodeKey")                                                                              \
    X(string, error, "Error")
DECL_RECORD(auth_ts_answer, AUTH_TS_ANSWER);

// --- The client (client/mod.rs) ----------------------------------------------------------------

// auth's client: no redirects, as every call to auth is made (requestClient).
struct netclient_client *auth_request_client(void);
// The machine's registration in auth-client's form, and back.
void auth_registration_to_client(const struct auth_registration *r, struct authclient_registration *out);
// Go's post: body (JSON) to url as bearer when it isn't empty, the answer read into value.
STATUS enum status auth_post(str url, str body, str bearer, const struct decl_type *type, void *value,
                             struct error *err);
// Go's exchangeInto: an assertion for the fields signed with this machine's key, the answer read
// into value.
STATUS enum status auth_exchange_into(const struct authclient_fields *fields, const struct decl_type *type,
                                      void *value, struct error *err);
// Go's exchangeWith: the same for a registration, saved or not yet.
STATUS enum status auth_exchange_with(const struct authclient_registration *reg,
                                      const struct authclient_fields *fields, const struct decl_type *type,
                                      void *value, struct error *err);
// Go's Enroll.
STATUS enum status auth_enroll(str name, struct authclient_registration *reg, struct error *err);
// Go's SetMachineGrants.
STATUS enum status auth_set_machine_grants(str subject, str apps, struct error *err);
// Go's HumanLogin and UserLogin.
STATUS enum status auth_human_login(struct authclient_credentials *c, struct error *err);
STATUS enum status auth_user_login(struct error *err);
// One request to the sign-in callback as Go's mux and handler answered it (login.go), by its method,
// path and undecoded query as ix/serve read them: the status and body, and whether the code
// (appended to code) was taken.
uint16_t auth_callback_answer(str method, str path, str query, str state, bool code_free, struct buf *code,
                              str *body);

// The first n bytes of an answer's body, appended to out; a failed read in netclient's words.
STATUS enum status auth_read_up_to(struct netclient_response *res, size_t n, struct buf *out, struct error *err);
// This machine's token for auth's own calls, appended to token.
STATUS enum status auth_machine_token(struct buf *token, struct error *err);

// --- Grants: Azure, break-glass, approvals, agent devices ----------------------------------------


// Go's azureCall: a JSON request with the bearer (none when empty), a 200 answer read into value
// (a list of type's records when list), a refusal in auth's own words.
STATUS enum status auth_call(str method, str url, str bearer, const str *body, const struct decl_type *type, bool list,
                             void *value, struct error *err);
// Follows a request by its kind's address until it isn't pending (WaitAzureAccess and the rest).
// status_at is where the record's status string is.
STATUS enum status auth_wait_decided(str base, str id, const struct decl_type *type, void *value, size_t status_at,
                                     struct error *err);
// The line `wait ID --json` prints once a request isn't pending.
struct auth_decided {
    struct buf id;
    struct buf status;
    struct buf decided_by;
    int64_t grant_expires_at;
    int64_t request_expires_at;
};
typedef enum status auth_wait_fn(str id, struct auth_decided *d, struct error *err);
// Go's runWait: `<kind> wait ID [--json]`.
STATUS enum status auth_run_wait(str kind, const str *args, size_t count, auth_wait_fn *wait, struct error *err);
// The line `request --no-wait` prints; scope is left out when empty.
void auth_print_pending(str kind, str id, str approve_url, int64_t request_expires_at, str reason, int64_t minutes,
                        str scope);
STATUS enum status auth_cmd_azure(const str *args, size_t count, struct error *err);
STATUS enum status auth_cmd_break_glass(const str *args, size_t count, struct error *err);
STATUS enum status auth_cmd_give(const str *args, size_t count, struct error *err);
STATUS enum status auth_cmd_cluster(const str *args, size_t count, struct error *err);
STATUS enum status auth_cmd_decide(str decision, const str *args, size_t count, struct error *err);
STATUS enum status auth_cmd_agent_device(const str *args, size_t count, struct error *err);
// Go's clusterSession: --session, else the Claude session this runs in.
void auth_cluster_session(str flagged, str from_env, struct buf *out);
// Go's ExecCredential, appended to out.
void auth_exec_credential(const struct auth_cluster_token *t, struct buf *out);
// Go's requestReason.
void auth_request_reason(str echoed, str sent, struct buf *out);

// --- SSH ---------------------------------------------------------------------------------------

// OpenSSH's key formats as golang.org/x/crypto/ssh reads and writes them (sshwire.rs).
enum auth_key_kind : uint8_t {
    auth_key_none, // not a key Go's ParsePublicKey takes
    auth_key_ed25519,
    auth_key_ed25519_cert,
    auth_key_other,
    auth_key_other_cert,
};
enum auth_key_kind auth_parse_public_key(str blob, uint8_t key[32]);
// Go's ParseAuthorizedKey: the first key and where the rest after its line starts (*rest).
enum auth_key_kind auth_parse_authorized_key(str text, uint8_t key[32], str *rest);
// Go's MarshalAuthorizedKey of an Ed25519 key: "ssh-ed25519 <base64>\n" (ix/ssh-world's line).
void auth_authorized_key_line(struct buf *out, const uint8_t key[32]);
// Go's sshArgv.
// Whether romaine-auth ssh hands the remote command its stdin, of kind: a terminal or a file, or a
// pipe when asked (-stdin). Otherwise ssh gets -n.
bool auth_ssh_forwards_stdin(enum platform_std_kind kind, bool asked);
void auth_ssh_argv(str key_path, str cert_path, str user, str target, bool tty, bool stdin_given, const str *args,
                   size_t count, struct buf *storage, struct decl_strs *argv, struct allocator *a);
// A temporary folder named prefix and a random number, made; its path in out.
STATUS enum status auth_mkdir_temp(str prefix, struct buf *out, struct error *err);
STATUS enum status auth_cmd_ssh(const str *args, size_t count, struct error *err);

// git's credential helper for source at https://ix.romaine.life (git_credential.c, ORD-1173).
STATUS enum status auth_cmd_git_credential(const str *args, size_t count, struct error *err);
// Whether git's request (its key=value lines) is for https://ix.romaine.life.
bool auth_git_credential_for_world(str input);
// The helper's answer to git for token.
void auth_git_credential_answer(str token, struct buf *out);
// original, a git config, with romaine-auth's section for source in place of any it had: where the
// first was, or added at the end.
void auth_git_config_with_helper(str original, struct buf *out);
// That section written into this account's .gitconfig, unless it is there already.
STATUS enum status auth_git_credential_register(struct error *err);

// --- Tailnet -----------------------------------------------------------------------------------

STATUS enum status auth_join_tailnet(str tag, bool force, struct buf *message, struct error *err);
// Whether a node advertising have may join as tag, the world's one: one with none takes it, one
// advertising just it keeps it, and any other is refused with both named, never changed (ORD-1179).
STATUS enum status auth_tailnet_tags(str tag, const str *have, size_t count, struct error *err);

// tailscaled's LocalAPI (tailscaled.c), on the daemon's socket, where the tailscale CLI finds it:
// a Unix socket, or on Windows its named pipe (netclient reaches it through platform's
// local-socket door; ORD-510).
#define AUTH_TAILSCALED_SOCKET "/var/run/tailscale/tailscaled.sock"
#define AUTH_TAILSCALED_PIPE "\\\\.\\pipe\\ProtectedPrefix\\Administrators\\Tailscale\\tailscaled"
// Each call ends with cancel (auth_cancel() for the command's own).
// `tailscale status --json`'s BackendState and HaveNodeKey, and `tailscale debug prefs`' prefs, in
// state; the prefs as the daemon wrote them appended to prefs. err is "tailscale status: ..." or
// "tailscale debug prefs: ...", as the CLI's runs were worded.
STATUS enum status auth_tailscaled_state(str socket, struct netclient_cancel *cancel, struct auth_ts_answer *state,
                                         struct buf *prefs, struct error *err);
// `tailscale up` with key and the node's own prefs (the JSON auth_tailscaled_state gave), restated
// to advertise tag alone: Start, then the IPN bus read until the node is Running, within 60
// seconds. force re-authenticates. err is "tailscale up: ...".
STATUS enum status auth_tailscaled_up(str socket, struct netclient_cancel *cancel, str prefs, str key, str tag,
                                      bool force, bool have_node_key, struct error *err);

// --- The command line (cmd.c) -------------------------------------------------------------------

// Go's opPath: Git Bash's C:/Program Files/Git/api/v3/x back to /api/v3/x, appended to out.
void auth_op_path(str arg, struct buf *out);

// --- The OS's own calls (os.c) -----------------------------------------------------------------

bool auth_os_windows(void);
// Go's exec.LookPath, failing in Go's words; the path in out.
STATUS enum status auth_os_look_path(str name, struct buf *out, struct error *err);

// --- The outside programs (kb c-world-outside-doors) --------------------------------------------

// Where an outsider's output goes: kept, or on this program's stderr or stdout; attached also hands
// it this program's stdin.
enum auth_output : uint8_t {
    auth_output_captured,
    auth_output_stderr,
    auth_output_stdout,
    auth_output_attached,
};
// Runs the spawn a site built under cancel, killed once that ends; its failure in Go's words
// ("exit status 1", "signal: killed"). Captured output is appended to captured.
STATUS enum status auth_outsider_run(const struct platform_spawn *spawn, struct netclient_cancel *cancel,
                                     enum auth_output where, struct buf *captured, struct error *err);
// As auth_outsider_run, and the program's exit code into *code when it exited with one (-1 when it
// didn't start, or ended by a signal or the cancel).
STATUS enum status auth_outsider_run_code(const struct platform_spawn *spawn, struct netclient_cancel *cancel,
                                          enum auth_output where, struct buf *captured, int *code,
                                          struct error *err);
// The exit code romaine-auth ends with when a command ran a program attached (ssh) and it failed with
// one: its code, not 1. 0 when none; set by the command, read by auth_run_with.
extern int auth_attached_exit_code;
// romaine-auth ssh's key folders in dir (romaine-ssh-*) whose certificates expired before now
// (Unix seconds), removed: what killed or crashed runs left.
void auth_ssh_sweep(str dir, int64_t now);

// --- The server (server.c, ORD-1174) -----------------------------------------------------------

// `serve --config FILE`'s config, JSON: the issuer (its tokens' iss: an identifier, never fetched or
// resolved), its public URL (where browsers and clients reach it, served at the root: every address
// it gives them; "" for the issuer, as in the cloud), the address and port to listen at ("" for
// loopback, "0.0.0.0" behind a gateway; port 0 for one the OS picks), the signer's PEM key file (made when it isn't there
// yet), and a log file ("" for standard output, a pod's log).
// A key auth signed with before, published beside its own until the tokens it signed have
// expired: an RSA public key as a JWK, its kid as the JWKS named it.
#define AUTH_PUBLIC_JWK(X)                                                                                             \
    X(string, kty, "kty")                                                                                              \
    X(string, kid, "kid")                                                                                              \
    X(string, n, "n")                                                                                                  \
    X(string, e, "e")
DECL_RECORD(auth_public_jwk, AUTH_PUBLIC_JWK);

// A release job's SSH certificate (forgejo.c): whose job tokens are taken (Forgejo Actions'
// issuer, and the audience a job asks Forgejo for), and which jobs get one. A job is let in when
// one rule takes its token's repository, ref, event_name and workflow; with none that does, it is
// refused, and no rules refuse every job. A rule's repositories are whole owner/name values; its
// owners take any repository of theirs whose name is one or more of [A-Za-z0-9._-]. refs, events
// and workflows are exact values, and a pull request's event is never one.
#define AUTH_FORGEJO_RULE(X)                                                                                           \
    X(opt(list(string)), owners, "owners")                                                                             \
    X(opt(list(string)), repositories, "repositories")                                                                 \
    X(list(string), refs, "refs")                                                                                      \
    X(list(string), events, "events")                                                                                  \
    X(list(string), workflows, "workflows")
DECL_RECORD(auth_forgejo_rule, AUTH_FORGEJO_RULE);

#define AUTH_FORGEJO_CONFIG(X)                                                                                         \
    X(string, issuer, "issuer")                                                                                        \
    X(string, audience, "audience")                                                                                    \
    X(list(record(auth_forgejo_rule)), rules, "rules")
DECL_RECORD(auth_forgejo_config, AUTH_FORGEJO_CONFIG);

// A sign-in provider (signin.c): the client auth is at it, and the file that holds its secret (a
// Key Vault secret, mounted), read once at start.
#define AUTH_PROVIDER_CONFIG(X)                                                                                        \
    X(string, client_id, "client_id")                                                                                  \
    X(string, client_secret_file, "client_secret_file")
DECL_RECORD(auth_provider_config, AUTH_PROVIDER_CONFIG);

// PC sign-in's port (pc_sign_in.c): the one the gateway's PC listener reaches, serving the code alone.
#define AUTH_PC_CONFIG(X) X(i64, port, "port")
DECL_RECORD(auth_pc_config, AUTH_PC_CONFIG);

// The home cluster gateway's port (doors.h's gateway): over TLS that only the client named gets through, with a
// certificate from client_ca (kb ix-takes-no-anonymous-calls), as ix/source's gateway port is. It serves the home
// tokens' keys and discovery document alone, which is what ix.home.romaine.life routes here. key is the file of auth's
// key and its certificate for name, which the gateway pins, made when it isn't there; the certificate alone is beside
// it as .crt, for the gateway's side (home-cluster k8s/gateway). client_ca is "" until the gateway's CA is known: the
// key is made, and the port stays shut.
#define AUTH_GATEWAY_CONFIG(X)                                                                                         \
    X(i64, port, "port")                                                                                               \
    X(string, key, "key")                                                                                              \
    X(string, name, "name")                                                                                            \
    X(string, client, "client")                                                                                        \
    X(string, client_ca, "client_ca")
DECL_RECORD(auth_gateway_config, AUTH_GATEWAY_CONFIG);

#define AUTH_SERVER_CONFIG(X)                                                                                          \
    X(string, issuer, "issuer")                                                                                        \
    X(string, public_url, "public_url")                                                                                \
    X(string, bind, "bind")                                                                                            \
    X(i64, port, "port")                                                                                               \
    X(string, signer_key, "signer_key")                                                                                \
    X(bool, signer_key_generate, "signer_key_generate")                                                                \
    X(list(record(auth_public_jwk)), previous_keys, "previous_keys")                                                   \
    X(string, store, "store")                                                                                          \
    X(string, log, "log")                                                                                              \
    X(string, tailscale_audience, "tailscale_audience")                                                                \
    X(string, ssh_ca_key, "ssh_ca_key")                                                                                \
    X(string, home_token_key, "home_token_key")                                                                        \
    X(string, home_token_issuer, "home_token_issuer")                                                                  \
    X(string, trust, "trust")                                                                                          \
    X(opt(record(auth_forgejo_config)), forgejo_actions, "forgejo_actions")                                           \
    X(list(string), trusted_origins, "trusted_origins")                                                                \
    X(string, cookie_domain, "cookie_domain")                                                                          \
    X(opt(record(auth_provider_config)), microsoft, "microsoft")                                                       \
    X(opt(record(auth_provider_config)), google, "google")                                                             \
    X(opt(record(auth_pc_config)), pc_sign_in, "pc_sign_in")                                                          \
    X(opt(record(auth_gateway_config)), gateway, "gateway")
DECL_RECORD(auth_server_config, AUTH_SERVER_CONFIG);
// trusted_origins: the origins ("https://homepage.romaine.life", "http://localhost:5173") a browser
// page may sign in from, take a token from and sign out from, each matched exactly; the issuer's own
// origin and the store's managed origins are trusted beside them. cookie_domain: the domain a
// session's cookie is set on ("romaine.life", for every app under it), or "" for the issuer's host
// alone. trust: the trust file (auth_peers, below), or "" for trusting no other instance.

// json read into out (owning nothing yet), and checked. On failure out owns nothing.
STATUS enum status auth_server_config_read(str json, struct auth_server_config *out, struct error *err);
void auth_server_config_drop(struct auth_server_config *c);

struct auth_server;

// A server over config, which it takes (config owns nothing after). Its signer's key is read; a
// missing one is made only when the config's signer_key_generate says to (tests, a home dev setup),
// and otherwise stops it. Nothing listens until auth_server_start.
STATUS enum status auth_server_new(struct auth_server_config *config, struct auth_server **out, struct error *err);
// Stops it, when it was started, and gives back what it holds.
void auth_server_free(struct auth_server *s);

// --- auth as a part of the world (part.c) ---------------------------------------------------------

enum auth_port : uint8_t { auth_port_main, auth_port_pc, auth_port_gateway };
#define AUTH_PORTS 3U
// Its save, and who runs it. nullptr for `auth serve`, which has neither; each call below then does
// nothing.
struct auth_part;
// Opens and reads host's save.
STATUS enum status auth_part_open(const struct auth_role_host *host, struct auth_part **out, struct error *err);
void auth_part_close(struct auth_part *p);
// The socket a move handed across for the port and address asked for, into out: false when there is none.
bool auth_part_take(struct auth_part *p, enum auth_port which, uint16_t port, str bind, struct decl_door_open *out);
// auth serves, at each of servers (nullptr: not that one) as the config's ports and address ask: the sockets kept
// for a move, the save written, and the host told.
STATUS enum status auth_part_serving(struct auth_part *p, struct serve_server *const servers[static AUTH_PORTS],
                                     const uint16_t ports[static AUTH_PORTS], str bind, struct error *err);
void auth_part_ended(struct auth_part *p);

// --- The other instance (access.c, ORD-1174) -----------------------------------------------------
//
// auth runs twice, at home and in the cloud, each a full authority with its own key and issuer. The
// config's trust file names the other's issuer and exactly what its tokens may vouch for here: an
// access file (auth_token.h) whose grants' targets are under "vouches", with no public targets.
//
// The other's public keys are in the file itself, a key set (the other's /api/auth/jwks, as it was
// when the file was written), never fetched: neither instance needs the other up, and the cloud
// never reaches into the house. Rotating a key is a change to the trust file on both sides (AUT-21).
//
//   {"issuers": [{"iss": "https://ix.romaine.life/auth", "audience": "https://auth.romaine.life",
//                 "keys": {"keys": [{"kty": "RSA", "kid": "...", "n": "...", "e": "AQAB"}]}}],
//    "grants": [{"name": "home-pcs", "iss": "https://ix.romaine.life/auth", "claims": {"purpose": "machine"},
//                "vouches": ["azure-federation"], "access": "read"}]}
struct auth_peers;

// The home instance's trust file as this release declares it (release/trust.json, built in): what
// `trust --write FILE` writes whole, each release, for the house program's auth role (AUT-21).
str auth_trust_declared(void);

// The trust file at path; an issuer whose keys are a URL in place of a key set is refused.
STATUS enum status auth_peers_load(str path, struct auth_peers **out, struct error *err);
void auth_peers_free(struct auth_peers *p);
void auth_peers_set_clock(struct auth_peers *p, auth_clock_fn *now, void *ctx);
// jwt, checked as one of the other instance's tokens, into out when a grant lets it vouch for target.
// p may be nullptr (no trust file): then no token is.
STATUS enum status auth_peers_vouch(struct auth_peers *p, str jwt, str target, struct auth_token *out,
                                    struct error *err);

// --- The store (store.c, ORD-1174) ---------------------------------------------------------------
//
// auth's records on the house's records layer, run by a house_host of one member over a folder: in
// the cloud a volume's, and the house's one log at home after birth. Each record type's message is
// in gen/auth/records.proto (auth_rec_*). The signing key isn't a record: it stays in signer_key.

enum auth_record : uint8_t {
    auth_record_user,
    auth_record_account,
    auth_record_device,
    auth_record_oauth_client,
    auth_record_managed_origin,
    auth_record_cli_grant,
    auth_record_azure_grant,
    auth_record_break_glass_grant,
    auth_record_agent_device_request,
    auth_record_session,
    auth_record_sign_in,
    auth_record_pc_code,
    auth_record_user_login,
    auth_record_oauth_code,
    auth_record_oauth_access,
    auth_record_oauth_refresh,
    // The cloud's vouch for a device owner (AUT-21 Ruling 7; device.c).
    auth_record_owner_vouch,
};
#define AUTH_RECORD_COUNT 17U

// A record type's name on the log ("auth.user"), and its message's descriptor.
str auth_record_type(enum auth_record r);
const struct lang_desc *auth_record_desc(enum auth_record r);

struct auth_store;

// Starts the member on dir (made when missing), from what its files hold, and declares every
// record type. Fails on a folder or file it can't use, or a type the house refuses.
STATUS enum status auth_store_open(struct allocator *a, str dir, struct auth_store **out, struct error *err);
// Stops the member: what a change was told done is on disk already.
void auth_store_close(struct auth_store *s);
// For a move: the member stopped and its files let go of, with s kept for auth_store_resume, which
// starts it again from what they hold then. No other call on s comes between.
void auth_store_pause(struct auth_store *s);
STATUS enum status auth_store_resume(struct auth_store *s, struct error *err);
bool auth_store_paused(const struct auth_store *s);
// One record, into msg (its type's auth_rec_* message, cleared first; lang_clear frees what it holds
// after): *found false and *version 0 when there is none.
STATUS enum status auth_store_get(struct auth_store *s, enum auth_record r, str key, void *msg, uint64_t *version,
                                  bool *found, struct error *err);
// Every record of a type with a key after `after` ("" for all), in key order: each(ctx, key,
// version, msg) until it returns false. msg and key last only through the call.
STATUS enum status auth_store_each(struct auth_store *s, enum auth_record r, str after,
                                   bool (*each)(void *ctx, str key, uint64_t version, const void *msg), void *ctx,
                                   struct error *err);

// One record in a change: put msg at key, or remove it (msg nullptr). version is the one read: the
// record's, or 0 for none.
struct auth_store_put {
    enum auth_record record;
    str key;
    uint64_t version;
    const void *msg;
};

// A change, done whole or not at all, waited for until decided: *result HOUSE_DONE, HOUSE_STALE
// (a record changed since it was read: read again and try again) or HOUSE_REFUSED, with why saying
// which record or rule for the last two. Fails when the store has stopped.
STATUS enum status auth_store_change(struct auth_store *s, const struct auth_store_put *puts, uint32_t count,
                                     enum house_result *result, struct buf *why, struct error *err);
STATUS enum status auth_server_start(struct auth_server *s, struct error *err);
// Where it listens ("http://127.0.0.1:<port>"), appended.
void auth_server_url(const struct auth_server *s, struct buf *out);
// Where PC sign-in's port listens, appended; nothing when it doesn't.
void auth_server_pc_url(const struct auth_server *s, struct buf *out);

// An answer: its status, content type and body (which the caller initializes and drops), and on a
// 405 the methods the path takes.
struct auth_server_answer {
    uint16_t status;
    str content_type;
    struct buf body;
    str allow;
    str www_authenticate; // the WWW-Authenticate header (RFC 6750), "" for none
    // More headers, each "Name: value\n" (Set-Cookie, Location, CORS), added with auth_answer_field;
    // made on first use, dropped by whoever drops body.
    struct buf fields;
};

// Adds a header to an answer. A value holding a CR, LF or NUL faults: every value here is the
// server's own or one checked before.
void auth_answer_field(struct auth_server_answer *out, str name, str value);
// Drops what an answer holds: its body, and its headers when it has any.
void auth_server_answer_drop(struct auth_server_answer *a);

// A request, as far as an answer reads it: path is the target before any '?', and query what is
// after it (undecoded); each header's value is "" when it wasn't sent.
struct auth_server_request {
    str method;
    str path;
    str query;
    str authorization;
    str cookie;
    str origin;
    str referer;
    str content_type;
    str body;
    // X-Forwarded-Client-Cert, read only on the PC port (pc_sign_in.c), "" anywhere else.
    str client_cert;
};

// What the server answers: the probes, the metrics, the issuer's discovery document and its keys
// (GET or HEAD); a device's enroll and tokens (POST, device.c); 404 for anything else, 405 for
// another method.
void auth_server_answer(struct auth_server *s, const struct auth_server_request *req, struct auth_server_answer *out);
// What the PC port answers: GET (and its preflight) on AUTH_PC_CODE_PATH (pc_sign_in.c), with
// req's client_cert; 404 for anything else.
void auth_server_answer_pc(struct auth_server *s, const struct auth_server_request *req,
                           struct auth_server_answer *out);
// What the gateway's port answers: GET (or HEAD) of the home tokens' keys and discovery document under the home
// issuer's path; 404 for anything else.
void auth_server_answer_gateway(struct auth_server *s, const struct auth_server_request *req,
                                struct auth_server_answer *out);
// Its own clock in place of the system's, for a test: its signer's, its checks', its devices'.
void auth_server_set_clock(struct auth_server *s, auth_clock_fn *now, void *ctx);

// --- Devices (device.c, ORD-1174 piece 4) -------------------------------------------------------
//
// A home machine's credential: enrolled once by a signed-in person, then trading assertions signed
// by its own key for tokens. Each call is answered with { error, reason } when it's refused.

// --- The SSH certificate authority (sshca.c) ----------------------------------------------------

struct auth_sshca;
// The CA's key from pem: an ed25519 private key in PKCS#8, as Key Vault holds it.
STATUS enum status auth_sshca_read(str pem, struct auth_sshca **out, struct error *err);
// Wipes the key and gives back the memory.
void auth_sshca_free(struct auth_sshca *ca);
// What a host trusts, appended: "ssh-ed25519 <base64> <name>-ssh-ca", its name issuer's without
// the scheme, each / a - (auth.romaine.life-ssh-ca; ix.romaine.life-auth-ssh-ca).
void auth_sshca_public_line(const struct auth_sshca *ca, str issuer, struct buf *out);

struct auth_sshca_request {
    const uint8_t *user_key; // the 32 bytes of the ed25519 key the certificate is for
    str key_id;
    str principal;
    int64_t valid_after; // seconds since the epoch
    int64_t valid_before;
    bool permit_pty;   // its extensions: permit-pty,
    bool permit_port_forwarding; // and permit-port-forwarding (the cluster's, as OpenBao's role gave it)
    str force_command; // its one possible critical option: "" for none, else one line
};
// A user certificate for r, appended to out as a -cert.pub line holds it:
// "ssh-ed25519-cert-v01@openssh.com <base64>". Nothing else is ever in it: no X11, no agent forwarding,
// no user rc, and port forwarding only when r says.
STATUS enum status auth_sshca_sign(const struct auth_sshca *ca, const struct auth_sshca_request *r, struct buf *out,
                                   struct error *err);

// --- The home services' tokens ix signs (hometoken.c; ix/auth-client's "Who signs") -------------

struct auth_hometoken;
// A signer for issuer over pem, a P-256 key in SEC1 (-----BEGIN EC PRIVATE KEY-----, its secret and curve alone, as
// converge makes it). Never made here: a new key is a new trust anchor in every service.
STATUS enum status auth_hometoken_read(str issuer, str pem, struct auth_hometoken **out, struct error *err);
void auth_hometoken_free(struct auth_hometoken *h);
str auth_hometoken_issuer(const struct auth_hometoken *h);
// Its key as a JWKS (what <issuer>/.well-known/keys answers), and its discovery document, each appended to out.
void auth_hometoken_jwks(const struct auth_hometoken *h, struct buf *out);
void auth_hometoken_discovery(const struct auth_hometoken *h, struct buf *out);
// An ES256 token for sub, addressed to aud, from now for ttl_s, appended to out: iss, sub, aud, iat, nbf, exp, a random
// jti, then claims (strings) and json (JSON values written as they are). *exp is the exp it stamped.
STATUS enum status auth_hometoken_sign(const struct auth_hometoken *h, str sub, str aud, int64_t now, int64_t ttl_s,
                                       const struct auth_pair *claims, size_t count, const struct auth_pair *json,
                                       size_t json_count, struct buf *out, int64_t *exp, struct error *err);

typedef void auth_devices_log_fn(void *ctx, enum logline_level level, str msg, const struct logline_field *fields,
                                 size_t count);

// --- A release job's SSH certificate (forgejo.c, ORD-1174 piece 4) -----------------------------

// Why c can't be used, in words after "the config's", or nullptr when it can.
const char *auth_forgejo_config_problem(const struct auth_forgejo_config *c);

// The claims of a job token the rules read ("" for one it hasn't).
struct auth_forgejo_claims {
    str repository;
    str ref;
    str workflow;
    str workflow_ref;
    str event_name;
    str run_id;
};
// Why c's rules refuse a job with claims, in words for the caller, or nullptr when one takes it.
const char *auth_forgejo_refusal(const struct auth_forgejo_config *c, const struct auth_forgejo_claims *claims);

struct auth_forgejo_options {
    const struct auth_forgejo_config *config; // nullptr when the config has none; outlives it
    const struct auth_sshca *ssh_ca;          // nullptr when the config names no CA key
    auth_fetch_fn *fetch;                     // an HTTPS GET: the issuer's discovery document and keys
    void *fetch_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

struct auth_forgejo;
struct auth_forgejo *auth_forgejo_new(const struct auth_forgejo_options *o);
void auth_forgejo_free(struct auth_forgejo *f);
void auth_forgejo_set_clock(struct auth_forgejo *f, auth_clock_fn *now, void *ctx);
// POST /api/auth/exchange/ssh-cert/forgejo: { public_key, purpose } with the job's token as the
// bearer, answered { certificate, valid_before, key_id, principals, force_command }, or
// { error, reason } when refused.
void auth_forgejo_answer(struct auth_forgejo *f, const struct auth_server_request *req, struct auth_server_answer *out);

struct auth_devices_options {
    struct auth_store *store;
    const struct auth_signer *signer; // its issuer is the machine token's aud
    str public_url;                   // where devices and browsers reach it: assertions' URLs ("": issuer)
    struct auth_trust *users;         // the server's own tokens, for enroll's bearer and a machine's
    struct auth_peers *peers;         // the other instance, by the trust file: adopt's vouch (nullptr: none)
    struct auth_sessions *sessions;   // a browser's, for the approval pages
    const struct auth_sshca *ssh_ca;  // nullptr when the config names no CA key
    const struct auth_hometoken *home; // the home services' tokens' signer: nullptr when the config names none
    str tailscale_audience;           // "" when Tailscale's federation isn't set up
    // The devices whose assertion may decide an approval request or give break-glass, each by id
    // under its own name (auth_approver_devices for the live service); none when count is 0.
    const struct auth_approver *approvers;
    size_t approver_count;
    auth_devices_log_fn *log;
    void *log_ctx;
};

enum auth_device_route : uint8_t {
    auth_device_enroll, // POST /api/auth/device/enroll
    auth_device_token,  // POST /api/auth/device/token
    auth_device_grants, // POST /api/admin/machines/grants
    auth_device_adopt,  // POST /api/auth/device/adopt (AUT-21 10c; removed with the cloud cutover)
    auth_device_user_adopt, // POST /api/auth/user/adopt (AUT-21 10d; removed with the cloud cutover)
    auth_device_grants_mirror, // POST /api/auth/device/grants (AUT-21 10e; removed with the cloud cutover)
    // The approvals (approvals.c, piece 7): a machine's requests and their status, held open with
    // ?wait=N, the id after the path's last slash; its active grants; an approver device's decision
    // and Nelson's give.
    auth_device_azure_request,       // POST /api/azure-access/requests
    auth_device_azure_status,        // GET /api/azure-access/requests/<id>
    auth_device_break_glass_request, // POST /api/break-glass/requests
    auth_device_break_glass_status,  // GET /api/break-glass/requests/<id>
    auth_device_break_glass_active,  // GET /api/break-glass/active
    auth_device_agent_request,       // POST /api/agent-devices/requests
    auth_device_agent_status,        // GET /api/agent-devices/requests/<id>
    auth_device_decide,              // POST /api/approvals/decide
    auth_device_give,                // POST /api/approvals/give
    // The approval pages (piece 8d), GET and POST, the id after the path's last slash.
    auth_device_azure_page,       // /azure-access/<id>
    auth_device_break_glass_page, // /break-glass/<id>
    auth_device_agent_page,       // /agent-device/<id>
};

struct auth_approver {
    const char *id;
    const char *name;
};
// The live service's approver devices (auth-service src/device-helpers.ts, APPROVER_DEVICES).
extern const struct auth_approver auth_approver_devices[];
extern const size_t auth_approver_device_count;

struct auth_devices;
// The devices' routes over o's store and signer, which outlive it; o's strings are copied.
struct auth_devices *auth_devices_new(const struct auth_devices_options *o);
void auth_devices_free(struct auth_devices *d);
void auth_devices_set_clock(struct auth_devices *d, auth_clock_fn *now, void *ctx);
void auth_devices_answer(struct auth_devices *d, enum auth_device_route route, const struct auth_server_request *req,
                         struct auth_server_answer *out);

// --- A browser's sign-in (session.c, ORD-1174 piece 5) --------------------------------------------
//
// The session cookie every app under cookie_domain shares, kept as auth.session records keyed by the
// token's SHA-256, and the routes the apps call with it.

// Why origin can't be a trusted origin (scheme://host[:port], http or https, a lowercase host), in
// words after "the config's trusted_origins holds one that", or nullptr when it can.
const char *auth_sessions_origin_problem(str origin);
// Why domain can't be the cookie's (lowercase labels), or nullptr when it can ("" is the issuer's
// host alone).
const char *auth_sessions_domain_problem(str domain);

struct auth_sessions_options {
    struct auth_store *store;
    const struct auth_signer *signer; // its issuer: a token's iss and aud
    str public_url;                   // where browsers reach it: Secure, own origin ("": issuer)
    const struct buf *trusted;        // the config's trusted_origins
    size_t trusted_count;
    str cookie_domain;
    auth_devices_log_fn *log;
    void *log_ctx;
};

enum auth_session_route : uint8_t {
    auth_session_get,           // GET /api/auth/get-session
    auth_session_token,         // GET /api/auth/token
    auth_session_sign_out,      // POST /api/auth/sign-out
    auth_session_sign_out_form, // POST /sign-out
};

struct auth_sessions;
// Over o's store and signer, which outlive it; o's strings are copied.
struct auth_sessions *auth_sessions_new(const struct auth_sessions_options *o);
void auth_sessions_free(struct auth_sessions *s);
void auth_sessions_set_clock(struct auth_sessions *s, auth_clock_fn *now, void *ctx);
// A new session for user (an account that isn't a service's), its cookie set on out.
STATUS enum status auth_sessions_start(struct auth_sessions *s, str user, struct auth_server_answer *out,
                                       struct error *err);
// Whether a browser page at origin may sign in from, take a token from and sign out from here.
bool auth_sessions_origin_trusted(struct auth_sessions *s, str origin);
// The CORS headers of an /api/auth/* answer to req, its preflight's (OPTIONS) included: the
// request's Origin echoed, with credentials, only when it is trusted; Vary: Origin always.
void auth_sessions_cors(struct auth_sessions *s, const struct auth_server_request *req, struct auth_server_answer *out);
void auth_sessions_answer(struct auth_sessions *s, enum auth_session_route route, const struct auth_server_request *req,
                          struct auth_server_answer *out);
// Whether url is a page a browser may be sent to after signing in or out: a path here ("/x", never
// "//" or a backslash), or an absolute URL of a trusted origin; neither with a space, a control
// character or userinfo.
bool auth_sessions_callback_ok(struct auth_sessions *s, str url);
// The user of req's live session and their role, appended to user and role; *found is false when
// it has none. As get-session does, it renews the session, or clears a dead cookie, on out.
STATUS enum status auth_sessions_user(struct auth_sessions *s, const struct auth_server_request *req,
                                      struct auth_server_answer *out, struct buf *user, struct buf *role, bool *found,
                                      struct error *err);
// req's live session as auth_sessions_user finds it (renewed, or its dead cookie cleared, on out):
// its user by id and its record's key, appended to the caller's bufs, and when it began and ends.
struct auth_signed_in {
    struct buf user;
    struct buf session;
    int64_t created_ms;
    int64_t expires_ms;
};
STATUS enum status auth_sessions_signed_in(struct auth_sessions *s, const struct auth_server_request *req,
                                           struct auth_server_answer *out, struct auth_signed_in *in, bool *found,
                                           struct error *err);
// Whether the session whose record's key is key is there and unexpired.
STATUS enum status auth_sessions_live(struct auth_sessions *s, str key, bool *live, struct error *err);
// A user's apps as a token's claim: their JSON object, or {} for anything else, appended to out.
void auth_user_apps(str apps, struct buf *out);
struct auth_rec_user;
// A person's token, as the jwt plugin's definePayload made it: sub (id), email, name, role and
// apps (their JSON object, or {}), good for ttl_s seconds, appended to token; its exp into *exp.
STATUS enum status auth_user_token(const struct auth_signer *signer, str id, const struct auth_rec_user *u,
                                   int64_t ttl_s, struct buf *token, int64_t *exp, struct error *err);
// Deletes every expired session, *removed saying how many.
STATUS enum status auth_sessions_sweep(struct auth_sessions *s, uint32_t *removed, struct error *err);

// The value of the first cookie named name in a Cookie header, false when there's none.
bool auth_cookie_value(str header, str name, str *value);
// The origin of an absolute http(s) URL: everything before the first '/', '?' or '#' after its "://";
// "" when it isn't one, or its authority holds userinfo.
str auth_origin_of(str url);
// A secret's record key, and a PKCE challenge: its SHA-256 as base64url, appended to key.
STATUS enum status auth_hash_key(str secret, struct buf *key, struct error *err);
// Deletes every record of r whose expires_ms(msg) is at or before now_ms, *removed saying how many;
// one changed since it was listed stays.
STATUS enum status auth_store_sweep(struct auth_store *store, enum auth_record r, int64_t now_ms,
                                    int64_t (*expires_ms)(const void *msg), uint32_t *removed, struct error *err);
// Whether email is in a service account's domain (service.*.romaine.life), which no person signs in
// with.
bool auth_sessions_service_email(str email);

// --- Signing in with Microsoft or Google (signin.c, ORD-1174 piece 5) ----------------------------

enum : size_t { AUTH_SIGNIN_PROVIDERS = 2 };

// POSTs form (application/x-www-form-urlencoded) to url, the answer's status and body into *status
// and body, following no redirect: the host's HTTP client.
typedef enum status auth_post_fn(void *ctx, str url, str form, uint16_t *status, struct buf *body, struct error *err);

struct auth_signin_provider {
    str name;          // microsoft or google: its routes' and its accounts' name
    str client_id;     // the client auth is at it, and its id_tokens' aud
    str client_secret; // never logged
    str authorize_url;
    str token_url;
    str scope;
    str prompt; // its default, which a start's ?prompt= replaces
    str extra;  // more of the authorize URL's query, already escaped ("" for none)
    bool microsoft; // the email_verified it gives, and its issuer, are Microsoft's
};

struct auth_signin_options {
    struct auth_store *store;
    struct auth_sessions *sessions; // the session a sign-in ends in, and the pages it may land on
    struct auth_trust *trust;       // the providers' issuers, each with its client id as audience
    str public_url;                 // where browsers reach auth: its redirect_uri and error page
    const struct auth_signin_provider *providers;
    size_t provider_count;
    auth_post_fn *post;
    void *post_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

enum auth_signin_route : uint8_t {
    auth_signin_start,    // GET or POST /sign-in/<provider>
    auth_signin_callback, // GET /api/auth/callback/<provider>
    auth_signin_error,    // GET /api/auth/error
};

struct auth_signin;

struct auth_signin *auth_signin_new(const struct auth_signin_options *o);
void auth_signin_free(struct auth_signin *s);
void auth_signin_set_clock(struct auth_signin *s, auth_clock_fn *now, void *ctx);
void auth_signin_answer(struct auth_signin *s, enum auth_signin_route route, str provider,
                        const struct auth_server_request *req, struct auth_server_answer *out);
// Deletes every sign-in that has expired, *removed saying how many.
STATUS enum status auth_signin_sweep(struct auth_signin *s, uint32_t *removed, struct error *err);

// --- PC sign-in (pc_sign_in.c, ORD-1174 piece 5) -----------------------------------------------------

struct auth_pc_options {
    struct auth_store *store;
    struct auth_sessions *sessions; // the session a redeemed code starts, and the pages it may land on
    str public_url;                 // its origin is the one page origin that takes and redeems codes
    auth_devices_log_fn *log;
    void *log_ctx;
};

enum auth_pc_route : uint8_t {
    auth_pc_code,   // GET (and OPTIONS) /api/auth/pc/code, on the PC port alone
    auth_pc_redeem, // POST /api/auth/pc/redeem, on the main port
};

#define AUTH_PC_CODE_PATH "/api/auth/pc/code"

struct auth_pc;

struct auth_pc *auth_pc_new(const struct auth_pc_options *o);
void auth_pc_free(struct auth_pc *p);
void auth_pc_set_clock(struct auth_pc *p, auth_clock_fn *now, void *ctx);
void auth_pc_answer(struct auth_pc *p, enum auth_pc_route route, const struct auth_server_request *req,
                    struct auth_server_answer *out);
// Deletes every code that has expired, *removed saying how many.
STATUS enum status auth_pc_sweep(struct auth_pc *p, uint32_t *removed, struct error *err);

// ---- the CLI's personal sign-in (user_login.c)

struct auth_user_login_options {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_signer *signer;
    str public_url; // where browsers reach auth: the way back from signing in
    auth_devices_log_fn *log;
    void *log_ctx;
};

enum auth_user_login_route : uint8_t {
    auth_user_login_start, // GET /api/auth/cli/user-login, in the browser
    auth_user_login_token, // POST /api/auth/cli/user-token, from the app
};

struct auth_user_login;

struct auth_user_login *auth_user_login_new(const struct auth_user_login_options *o);
void auth_user_login_free(struct auth_user_login *u);
void auth_user_login_set_clock(struct auth_user_login *u, auth_clock_fn *now, void *ctx);
void auth_user_login_answer(struct auth_user_login *u, enum auth_user_login_route route,
                            const struct auth_server_request *req, struct auth_server_answer *out);
// Deletes the codes that have expired, counting them into *removed.
STATUS enum status auth_user_login_sweep(struct auth_user_login *u, uint32_t *removed, struct error *err);
// Why redirect_uri isn't a loopback callback a code may go to, or nullptr when it is one.
const char *auth_user_login_redirect_problem(str redirect_uri);
// An S256 code_challenge (verifier false) or a code_verifier: RFC 7636's characters, 43 to 128.
bool auth_pkce_text(str s, bool verifier);
// Whether verifier has a verifier's form and its S256 challenge (RFC 7636 4.6) is challenge.
STATUS enum status auth_pkce_ok(str verifier, str challenge, bool *ok, struct error *err);

// ---- the CLI's bot-token device flow (cli_device.c)

struct auth_cli_device_options {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_signer *signer;
    struct auth_trust *users; // the server's own tokens: an approver's admin token
    str public_url; // where browsers reach auth: <public_url>/cli for the approver
    auth_devices_log_fn *log;
    void *log_ctx;
};

enum auth_cli_device_route : uint8_t {
    auth_cli_guidance, // GET /api/cli/requester-guidance
    auth_cli_request,  // POST /api/cli/device
    auth_cli_review,   // GET /cli, the page an admin reviews a request on
    auth_cli_approve,  // POST /cli/approve, an admin's decision
    auth_cli_token,    // POST /api/cli/token
};

struct auth_cli_device;

struct auth_cli_device *auth_cli_device_new(const struct auth_cli_device_options *o);
void auth_cli_device_free(struct auth_cli_device *d);
void auth_cli_device_set_clock(struct auth_cli_device *d, auth_clock_fn *now, void *ctx);
void auth_cli_device_answer(struct auth_cli_device *d, enum auth_cli_device_route route,
                            const struct auth_server_request *req, struct auth_server_answer *out);

// ---- the admin's actions (admin.c)

// How long an admin's bot or service token lasts: a day.
#define AUTH_ADMIN_TOKEN_TTL_S ((int64_t)24 * 60 * 60)

// requireAdmin: a signed-in admin (by session) or an admin's token from this issuer (by Bearer; by
// session only when users is nullptr, as requireAdminBrowserSession).
// 0 with the admin's id appended to user and their email to email; 302 when there's neither (the
// routes answer it 401), 403 for anyone else, 500 when it couldn't tell, saying why in err.
uint16_t auth_admin_gate(struct auth_store *store, struct auth_sessions *sessions, struct auth_trust *users,
                         const struct auth_server_request *req, struct auth_server_answer *out, struct buf *user,
                         struct buf *email, struct error *err);
// An admin's day-long token for user id u (mintAdminBotToken) with purpose: role admin and their apps;
// or, when service, role service with actor_email their own email and no apps (/admin/service-tokens).
STATUS enum status auth_admin_token(const struct auth_signer *signer, str id, const struct auth_rec_user *u,
                                    bool service, str purpose, struct buf *token, int64_t *exp, struct error *err);
// A new record id as Better Auth made them: 32 of [A-Za-z0-9], appended to out.
STATUS enum status auth_record_id(struct buf *out, struct error *err);
// How much of s JavaScript's String.prototype.slice(0, max) keeps: max UTF-16 units, never half a pair.
size_t auth_js_cut(str s, size_t max);

typedef enum status auth_tank_post_fn(void *ctx, str url, str bearer, str json, uint16_t *status,
                                      struct buf *content_type, struct buf *body, struct error *err);

struct auth_admin_options {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_signer *signer;
    struct auth_trust *users;
    // Tank's grant: a JSON POST to url with bearer as its Bearer token, the answer's status, its
    // Content-Type and its body into the out-parameters. Fails when it got no answer.
    auth_tank_post_fn *tank;
    void *tank_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

// A Tank test-slot model grant's request (parseTestSlotModelApprovalGrantRequest): its fields
// point into the parsed JSON they came from.
struct auth_admin_grant {
    str session_id, scope, mode, provider, model, effort, low_model, low_effort, reason, event;
    int64_t ttl;
};
// The request in root (an object, its camelCase names taken too), into g: why not, or nullptr.
const char *auth_admin_grant_read(struct yyjson_val *root, struct auth_admin_grant *g);

enum auth_admin_route : uint8_t {
    auth_admin_bot_tokens,     // POST /admin/bot-tokens
    auth_admin_service_tokens, // POST /admin/service-tokens
    auth_admin_enroll,         // POST /admin/users
    auth_admin_user,           // POST /admin/users/<id>
    auth_admin_revoke,         // POST /admin/devices/<id>/revoke
    auth_admin_tank_grant,     // POST /admin/test-slot-model-approvals/grants, through Tank
};

struct auth_admin;

struct auth_admin *auth_admin_new(const struct auth_admin_options *o);
void auth_admin_free(struct auth_admin *a);
void auth_admin_set_clock(struct auth_admin *a, auth_clock_fn *now, void *ctx);
// What route answers; id is the user's or device's from the path, "" for the others.
void auth_admin_answer(struct auth_admin *a, enum auth_admin_route route, str id,
                       const struct auth_server_request *req, struct auth_server_answer *out);

// ---- the OIDC provider (oidc.c)

struct auth_oidc_options {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_signer *signer;
    str issuer;     // the tokens' iss, discovery's issuer and a redirect's iss
    str public_url; // where browsers and clients reach it: its endpoints, its error page ("": the issuer)
    auth_devices_log_fn *log;
    void *log_ctx;
};

enum auth_oidc_route : uint8_t {
    auth_oidc_authorize, // GET /api/auth/oauth2/authorize, in the browser
    auth_oidc_token,     // POST /api/auth/oauth2/token, from the client
    auth_oidc_userinfo,  // GET /api/auth/oauth2/userinfo, from the client
    auth_oidc_revoke,    // POST /api/auth/oauth2/revoke, from the client
};

struct auth_oidc;

struct auth_oidc *auth_oidc_new(const struct auth_oidc_options *o);
void auth_oidc_free(struct auth_oidc *o);
void auth_oidc_set_clock(struct auth_oidc *o, auth_clock_fn *now, void *ctx);
void auth_oidc_answer(struct auth_oidc *o, enum auth_oidc_route route, const struct auth_server_request *req,
                      struct auth_server_answer *out);
// The issuer's discovery document (/.well-known/openid-configuration), appended to out.
void auth_oidc_discovery(const struct auth_oidc *o, struct buf *out);
// Deletes the codes, access tokens and refresh tokens that have expired, counting them into *removed.
STATUS enum status auth_oidc_sweep(struct auth_oidc *o, uint32_t *removed, struct error *err);
// The client certificate's PEM in an X-Forwarded-Client-Cert header, appended to pem; false unless
// it is exactly one element with exactly one Cert.
bool auth_pc_xfcc_certificate(str header, struct buf *pem);

// serve --config FILE: serves until SIGINT or SIGTERM.
STATUS enum status auth_cmd_serve(const str *args, size_t count, struct error *err);

// --- make-key (keyvault.c, ORD-1174) --------------------------------------------------------------

// Where make-key signs in and writes: Entra ID's authority (https://login.microsoftonline.com), the
// tenant and the workload identity's client id, the file holding the pod's projected token, and
// the vault's URL (https://NAME.vault.azure.net) and the secret's name.
struct auth_make_key_options {
    str authority, tenant, client, token_file;
    str vault, secret;
};
// A new signing key, written to the vault as a PEM secret unless the secret is already there; the
// key's kid appended to kid. Nothing of the key leaves this call but in the vault's request.
STATUS enum status auth_make_key(const struct auth_make_key_options *o, struct buf *kid, struct error *err);
STATUS enum status auth_cmd_make_key(const str *args, size_t count, struct error *err);

// --self-test (selftest.c): the image check's run, in memory: a key made, a token signed and
// checked, a forged one refused, the JWKS and a config. Prints "self-test: ok".
STATUS enum status auth_cmd_self_test(struct error *err);

// import (import.c): the TypeScript service's Postgres, as pg_dump's plain format writes it, into
// an empty store, once (ORD-1174, cutover). What it carries and drops is in import.c's head.
#define AUTH_IMPORT_TABLES 16U
struct auth_import_counts {
    uint32_t carried[AUTH_RECORD_COUNT];
    uint32_t previous_keys;
    // Rows left behind, by the import's table (sessions, tokens, consents...).
    uint32_t dropped[AUTH_IMPORT_TABLES];
};
// dump into store, which must hold no records; previous_keys gets the TypeScript service's public
// keys as the config's previous_keys array. Stops at the first row it can't carry, saying which;
// what it put before then stays, so a failed import is run again into a new store.
STATUS enum status auth_import(struct auth_store *store, str dump, struct buf *previous_keys,
                               struct auth_import_counts *counts, struct error *err);
// One line: each record type's count, the keys, and each dropped table's rows.
void auth_import_summary(const struct auth_import_counts *c, struct buf *out);
STATUS enum status auth_cmd_import(const str *args, size_t count, struct error *err);

// --- Tokens: what token.c and signer.c share (include/auth_token.h) ----------------------------

// in decoded into out as base64url without padding (RFC 7515's), in its one text only: false for
// anything else, stray bits after the last character included, so a token has one spelling.
bool auth_base64url_strict(str in, struct buf *out);
// yyjson's allocator over the heap.
void auth_yyjson_alc(struct yyjson_alc *alc);
// An RSA public key (PKCS#1 RSAPublicKey, DER) from its modulus and exponent (big-endian), and its
// modulus and exponent from one (without their leading zeros). The parse is false for anything
// but one SEQUENCE of two positive INTEGERs.
void auth_rsa_public_der(str n, str e, struct buf *out);
bool auth_rsa_public_parse(str der, str *n, str *e);
// The signer's RSAPublicKey DER (signer.c), for the trust that holds it.
str auth_signer_public_der(const struct auth_signer *s);


// ---- the pages (pages.c, ORD-1174 piece 8)

// The cookie a sign-out sets, for the browser's session, so that PC sign-in isn't tried at once.
#define AUTH_PC_PAUSED_COOKIE "pc-sign-in-paused"

struct auth_pages_options {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_trust *users;
    str issuer;     // the claims' iss
    str public_url; // where browsers reach it ("": the issuer); PC sign-in's host is pc.<its host>
    bool pc;    // whether PC sign-in's port is served
    auth_devices_log_fn *log;
    void *log_ctx;
};

enum auth_page_route : uint8_t {
    auth_page_landing,    // GET /
    auth_page_pc_sign_in, // GET /pc-sign-in
    auth_page_admin,      // GET /admin
};

struct auth_pages;

struct auth_pages *auth_pages_new(const struct auth_pages_options *o);
void auth_pages_free(struct auth_pages *p);
void auth_pages_answer(struct auth_pages *p, enum auth_page_route route, const struct auth_server_request *req,
                       struct auth_server_answer *out);

// text, HTML-escaped (& < > " '), appended to out.
void auth_pages_escape(struct buf *out, str text);
// A decision page (the approval pages, approvals.c): its card in the shell. grid and actions are
// HTML; the rest is text.
struct auth_page_decision {
    str title, heading, subtitle, message, grid, actions;
};
void auth_pages_decision(struct auth_server_answer *out, uint16_t status, const struct auth_page_decision *d);

#endif
