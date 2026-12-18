// auth's server (ORD-1174, piece 2 of the plan): `romaine-auth serve --config FILE`. One program
// at both of auth's places: at home in the world, and in the cloud as the same component built
// alone. It answers the probes, the metrics, and the issuer's discovery document and keys (the
// token library's signer), and a home machine's enroll and tokens (device.c). Each answered
// request is one logline `request` line: on standard output (a pod's log) or in the file the
// config names.
#include <stdatomic.h>
#include <string.h>

#include <logline.h>
#include <platform.h>
#include <serve.h>

#include "auth_internal.h"

DECL_DESCRIBE(auth_public_jwk, AUTH_PUBLIC_JWK);
DECL_DESCRIBE(auth_forgejo_rule, AUTH_FORGEJO_RULE, .deny_unknown = true);
DECL_DESCRIBE(auth_forgejo_config, AUTH_FORGEJO_CONFIG, .deny_unknown = true);
DECL_DESCRIBE(auth_provider_config, AUTH_PROVIDER_CONFIG, .deny_unknown = true);
DECL_DESCRIBE(auth_pc_config, AUTH_PC_CONFIG, .deny_unknown = true);
DECL_DESCRIBE(auth_gateway_config, AUTH_GATEWAY_CONFIG, .deny_unknown = true);
DECL_DESCRIBE(auth_server_config, AUTH_SERVER_CONFIG, .deny_unknown = true, .defaulted = true);

// A signer's key made when the config's file isn't there yet and it says to make one
// (signer_key_generate), so the issuer's key stays the same across restarts.
enum : size_t { SERVER_KEY_BITS = 2048 };

// The answers counted for /metrics, by status class (1xx..5xx).
enum : size_t { SERVER_CLASSES = 5 };

// The headers an answer may carry beyond serve's own.
enum : size_t { SERVER_HEADERS = 24 };

// How often expired sessions are swept.
enum : uint64_t { SERVER_SWEEP_MS = 60 * 60 * 1000 };

// How long a pause gives the requests in hand: within what a move gives the apps (MOVE_HOLD_MS, 10 s).
enum : uint64_t { SERVER_PAUSE_MS = 8'000 };

struct auth_server {
    struct auth_server_config config;
    struct auth_signer *signer;
    struct auth_store *store;
    struct auth_trust *users;     // its own tokens: what a signed-in person presents
    struct auth_peers *peers;     // the other instance, by the trust file (nullptr: none)
    struct auth_devices *devices; // the device routes (device.c)
    struct auth_sshca *ssh_ca;    // the SSH CA, when the config names its key
    struct auth_hometoken *home;  // the home services' tokens' key, when the config names it
    struct buf home_path;         // the path of its issuer, under which its keys are served ("": none)
    struct auth_forgejo *forgejo; // a release job's SSH certificate (forgejo.c)
    struct auth_sessions *sessions; // a browser's session (session.c)
    struct auth_trust *providers;   // Microsoft's and Google's id_tokens
    struct auth_signin *signin;     // signing in with them (signin.c), when the config names one
    struct auth_pc *pc;             // PC sign-in (pc_sign_in.c)
    struct auth_user_login *user_login; // the CLI's personal sign-in (user_login.c)
    struct auth_cli_device *cli;        // the CLI's bot-token device flow (cli_device.c)
    struct auth_pages *pages;           // the pages (pages.c)
    struct auth_admin *admin;           // an admin's actions (admin.c)
    struct auth_oidc *oidc;             // the OIDC provider (oidc.c)
    struct netclient_client *client; // what server_fetch reads issuers' documents with
    struct netclient_client *poster; // what server_post redeems a provider's code with
    struct netclient_client *tank;   // what server_tank_post asks a test slot's Tank with
    struct buf jwks; // the signer's key and the config's previous_keys, made once
    struct serve_server http;
    bool serving;
    struct serve_server pc_http; // PC sign-in's port, when the config names it
    bool pc_serving;
    struct serve_server gateway_http; // the home cluster gateway's port, when the config names it and its CA
    bool gateway_serving;
    struct buf gateway_identity; // what that port shows: auth's key, then its certificate, PEM
    struct logline_logger log; // the config's log file, when it names one
    // What ends server_wait: auth_cancel() for `auth serve` (SIGINT, SIGTERM, the service's stop),
    // or the role's own, which no signal reaches (auth_role_stop).
    struct netclient_cancel *stop;
    // In the house program's one process (auth_role_start): each line goes to platform_log_fields,
    // which the root writes to its log, never to the config's file or standard output.
    bool platform_log;
    atomic_uint_fast64_t answered[SERVER_CLASSES];
    struct auth_part *part; // its save and its host in the world; nullptr for `auth serve`
    // A pause for a move (auth_role_pause) and the sweep, the one other user of the store, meet here.
    struct platform_mutex pause_lock;
    struct platform_cond swept;
    bool sweeping; // under pause_lock
    bool paused;   // under pause_lock: the store is closed, or about to be
    bool broken;   // under pause_lock: the store didn't open again
};

// What is wrong with the config's gateway, or nullptr. It serves the home tokens' keys alone, so it needs them.
static const char *server_gateway_problem(const struct auth_gateway_config *g, bool home) {
    if (g->port < 1 || g->port > 65535) {
        return "gateway's port isn't 1 to 65535";
    }
    if (g->key.len == 0 || g->name.len == 0 || g->client.len == 0) {
        return "gateway needs its key, its name and its client";
    }
    if (!home) {
        return "gateway serves the home tokens' keys alone, and it names no home_token_key";
    }
    return nullptr;
}

STATUS enum status auth_server_config_read(str json, struct auth_server_config *out, struct error *err) {
    *out = (struct auth_server_config){};
    if (auth_json_read(&auth_server_config_decl, json, out, err) != status_ok) {
        return status_failed;
    }
    str issuer = buf_str(&out->issuer);
    const char *why = nullptr;
    if (!str_starts_with(issuer, STR("https://")) && !str_starts_with(issuer, STR("http://"))) {
        why = "issuer isn't an http(s) URL";
    } else if (out->public_url.len > 0 && auth_origin_of(buf_str(&out->public_url)).len != out->public_url.len) {
        why = "public_url isn't scheme://host[:port], http or https: auth is served at its listener's root";
    } else if (out->port < 0 || out->port > 65535) {
        why = "port isn't 0 to 65535";
    } else if (out->pc_sign_in.some && (out->pc_sign_in.value.port < 0 || out->pc_sign_in.value.port > 65535)) {
        why = "pc_sign_in's port isn't 0 to 65535";
    } else if (out->signer_key.len == 0) {
        why = "signer_key names no file";
    } else if (out->tailscale_audience.len > 0 &&
               (!str_starts_with(buf_str(&out->tailscale_audience), STR("api.tailscale.com/")) ||
                str_find(buf_str(&out->tailscale_audience), STR("*")) < out->tailscale_audience.len)) {
        why = "tailscale_audience isn't one exact api.tailscale.com/ audience";
    } else if (out->store.len == 0) {
        why = "store names no folder";
    } else if (out->forgejo_actions.some) {
        why = auth_forgejo_config_problem(&out->forgejo_actions.value);
    } else if (auth_sessions_domain_problem(buf_str(&out->cookie_domain)) != nullptr) {
        why = "cookie_domain isn't lowercase labels";
    } else if ((out->home_token_key.len > 0) != (out->home_token_issuer.len > 0)) {
        why = "home_token_key and home_token_issuer go together";
    } else if (out->home_token_issuer.len > 0 &&
               (!str_starts_with(buf_str(&out->home_token_issuer), STR("https://")) ||
                auth_origin_of(buf_str(&out->home_token_issuer)).len + 1 >= out->home_token_issuer.len)) {
        why = "home_token_issuer isn't https://host/path: its keys are served under its path";
    } else if (out->gateway.some) {
        why = server_gateway_problem(&out->gateway.value, out->home_token_key.len > 0);
    }
    for (size_t i = 0; why == nullptr && i < out->trusted_origins.len; i++) {
        if (auth_sessions_origin_problem(buf_str(&out->trusted_origins.items[i])) != nullptr) {
            why = "trusted_origins holds one that isn't scheme://host[:port], http or https, with a lowercase host";
        }
    }
    for (size_t i = 0; why == nullptr && i < out->previous_keys.len; i++) {
        const struct auth_public_jwk *k = &out->previous_keys.items[i];
        if (!str_eq(buf_str(&k->kty), STR("RSA"))) {
            why = "previous_keys holds a key that isn't RSA";
        } else if (k->kid.len == 0 || k->n.len == 0 || k->e.len == 0) {
            why = "previous_keys holds a key without its kid, n or e";
        }
    }
    if (why != nullptr) {
        error_set(err, "the config's %s", why);
        decl_drop(&auth_server_config_decl, out);
        return status_failed;
    }
    return status_ok;
}

void auth_server_config_drop(struct auth_server_config *c) {
    decl_drop(&auth_server_config_decl, c);
}

// The signer over the key at path, made there first when the file isn't there and generate says
// to. In the cloud the file is Key Vault's, mounted: missing, it's a mount gone wrong, and a new key
// would leave every app holding tokens it can no longer check, so it stops the server instead.
STATUS static enum status server_signer(str issuer, str path, bool generate, struct auth_signer **out,
                                        struct error *err) {
    struct buf pem;
    buf_init(&pem, alloc_heap());
    *out = nullptr;
    enum status st = status_ok;
    if (platform_file_read(path, &pem, err) == status_ok) {
        st = auth_signer_load(issuer, buf_str(&pem), out, err);
    } else if (!platform_file_exists(path) && !generate) {
        error_set(err, "isn't there, and the config's signer_key_generate isn't set");
        st = status_failed;
    } else if (!platform_file_exists(path)) {
        st = auth_signer_generate(issuer, SERVER_KEY_BITS, out, err);
        buf_clear(&pem);
        if (st == status_ok) {
            st = auth_signer_pem(*out, &pem, err);
        }
        if (st == status_ok) {
            st = platform_file_write(path, buf_str(&pem), err);
        }
        if (st != status_ok) {
            auth_signer_free(*out);
            *out = nullptr;
        }
    } else {
        st = status_failed;
    }
    if (st != status_ok) {
        struct buf why;
        buf_init(&why, alloc_heap());
        buf_put(&why, str_from(err->text));
        error_set(err, "the signer's key %.*s: %.*s", (int)path.len, path.ptr, (int)why.len, why.ptr);
        buf_drop(&why);
    }
    // The key's text doesn't outlive its use here.
    if (pem.cap > 0) {
        memset(pem.ptr, 0, pem.cap);
    }
    buf_drop(&pem);
    return st;
}

// The keys the server publishes: its signer's, then each of the config's previous_keys, so a token
// signed with one of those still checks until it expires. One with the signer's own kid is refused.
STATUS static enum status server_jwks(struct auth_server *s, struct error *err) {
    str kid = auth_signer_kid(s->signer);
    buf_put(&s->jwks, STR("{\"keys\":["));
    auth_signer_jwk(s->signer, &s->jwks);
    for (size_t i = 0; i < s->config.previous_keys.len; i++) {
        const struct auth_public_jwk *k = &s->config.previous_keys.items[i];
        if (str_eq(buf_str(&k->kid), kid)) {
            error_set(err, "the config's previous_keys holds the signer's own key (kid %.*s)", (int)kid.len, kid.ptr);
            return status_failed;
        }
        buf_put(&s->jwks, STR(",{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":"));
        auth_json_string(&s->jwks, buf_str(&k->kid));
        buf_put(&s->jwks, STR(",\"n\":"));
        auth_json_string(&s->jwks, buf_str(&k->n));
        buf_put(&s->jwks, STR(",\"e\":"));
        auth_json_string(&s->jwks, buf_str(&k->e));
        buf_put(&s->jwks, STR("}"));
    }
    buf_put(&s->jwks, STR("]}"));
    return status_ok;
}

static void server_log_for(void *ctx, enum logline_level level, str msg, const struct logline_field *fields,
                           size_t count);

// The home services' tokens' key from the file the config names, for its issuer; none when it names none. A key named
// that isn't there stops the server: it is never made here (a new one is a new trust anchor in every service).
STATUS static enum status server_home(struct auth_server *s, struct error *err) {
    str path = buf_str(&s->config.home_token_key);
    if (path.len == 0) {
        return status_ok;
    }
    str issuer = buf_str(&s->config.home_token_issuer);
    buf_put(&s->home_path, str_slice(issuer, auth_origin_of(issuer).len, SIZE_MAX));
    while (s->home_path.len > 0 && s->home_path.ptr[s->home_path.len - 1] == '/') {
        s->home_path.len--;
    }
    struct buf pem;
    buf_init(&pem, alloc_heap());
    enum status st = platform_file_read(path, &pem, err);
    if (st == status_ok) {
        st = auth_hometoken_read(issuer, buf_str(&pem), &s->home, err);
    }
    if (st != status_ok) {
        struct buf why;
        buf_init(&why, alloc_heap());
        buf_put(&why, str_from(err->text));
        error_set(err, "the home token key %.*s: %.*s", (int)path.len, path.ptr, (int)why.len, why.ptr);
        buf_drop(&why);
    }
    if (pem.cap > 0) {
        memset(pem.ptr, 0, pem.cap);
    }
    buf_drop(&pem);
    return st;
}

// What the gateway is shown (the config's gateway), from its key file: auth's key and its certificate for its name, made
// and written there when there's none, as ix/source's gateway key is. The certificate, which is public, is kept beside
// it as .crt, for the gateway's side to pin. Made even while the port stays shut for want of a CA, so the gateway's side
// can be readied first.
STATUS static enum status server_gateway_identity(struct auth_server *s, struct error *err) {
    if (!s->config.gateway.some) {
        return status_ok;
    }
    str path = buf_str(&s->config.gateway.value.key);
    struct buf *out = &s->gateway_identity;
    struct buf cert;
    buf_init(&cert, alloc_heap());
    enum status st = status_ok;
    if (platform_file_exists(path)) {
        st = platform_file_read(path, out, err);
    } else {
        st = netclient_tls_identity_new(buf_str(&s->config.gateway.value.name), &cert, out, err);
        buf_put(out, buf_str(&cert));
        if (st == status_ok) {
            st = platform_file_write(path, buf_str(out), err);
        }
    }
    size_t at = str_find(buf_str(out), STR("-----BEGIN CERTIFICATE-----"));
    if (st == status_ok && at == out->len) {
        error_set(err, "it holds no certificate");
        st = status_failed;
    }
    struct buf beside, there;
    buf_init(&beside, alloc_heap());
    buf_init(&there, alloc_heap());
    buf_put(&beside, str_ends_with(path, STR(".pem")) ? str_slice(path, 0, path.len - 4) : path);
    buf_put(&beside, STR(".crt"));
    if (st == status_ok && platform_file_exists(buf_str(&beside))) {
        st = platform_file_read(buf_str(&beside), &there, err);
    }
    if (st == status_ok && !str_eq(buf_str(&there), str_slice(buf_str(out), at, SIZE_MAX))) {
        st = platform_file_write(buf_str(&beside), str_slice(buf_str(out), at, SIZE_MAX), err);
    }
    buf_drop(&there);
    buf_drop(&beside);
    buf_drop(&cert);
    if (st != status_ok) {
        struct buf why;
        buf_init(&why, alloc_heap());
        buf_put(&why, str_from(err->text));
        error_set(err, "the gateway's key %.*s: %.*s", (int)path.len, path.ptr, (int)why.len, why.ptr);
        buf_drop(&why);
    }
    return st;
}

// The SSH CA from the file path names; none when path is empty. A named file that isn't there, or
// isn't an ed25519 key, stops the server: the CA is never made here (a new one is a new trust
// anchor on every host).
STATUS static enum status server_ssh_ca(str path, struct auth_sshca **out, struct error *err) {
    *out = nullptr;
    if (path.len == 0) {
        return status_ok;
    }
    struct buf pem;
    buf_init(&pem, alloc_heap());
    enum status st = platform_file_read(path, &pem, err);
    if (st == status_ok) {
        st = auth_sshca_read(buf_str(&pem), out, err);
    }
    if (st != status_ok) {
        struct buf why;
        buf_init(&why, alloc_heap());
        buf_put(&why, str_from(err->text));
        error_set(err, "the SSH CA's key %.*s: %.*s", (int)path.len, path.ptr, (int)why.len, why.ptr);
        buf_drop(&why);
    }
    // The key's text doesn't outlive its use here.
    if (pem.cap > 0) {
        memset(pem.ptr, 0, pem.cap);
    }
    buf_drop(&pem);
    return st;
}

// The issuers' documents the server reads (Forgejo Actions' discovery and keys): an HTTPS GET,
// each phase bounded, retried as netclient retries a GET. Anything but 200 is a failure.
STATUS static enum status server_fetch(void *ctx, str url, struct buf *out, struct error *err) {
    struct auth_server *s = ctx;
    struct netclient_response *r = nullptr;
    struct netclient_error nerr;
    if (auth_out_send(s->client, &(struct netclient_request){.method = STR("GET"), .url = url}, &r, &nerr) !=
        status_ok) {
        str why = netclient_error_text(&nerr);
        error_set(err, "%.*s", (int)why.len, why.ptr);
        return status_failed;
    }
    enum status st = status_ok;
    uint16_t code = netclient_response_status(r);
    if (code != 200) {
        error_set(err, "%.*s answered HTTP %u", (int)url.len, url.ptr, (unsigned)code);
        st = status_failed;
    } else if (netclient_response_read_all(r, out, &nerr) != status_ok) {
        str why = netclient_error_text(&nerr);
        error_set(err, "%.*s: %.*s", (int)url.len, url.ptr, (int)why.len, why.ptr);
        st = status_failed;
    }
    netclient_response_free(r);
    return st;
}

// A provider's token endpoint: a form POST, never retried and never redirected, so the code and the
// client secret go only to the URL named.
STATUS static enum status server_post(void *ctx, str url, str form, uint16_t *status, struct buf *body,
                                      struct error *err) {
    struct auth_server *s = ctx;
    const struct netclient_header headers[] = {{STR("Content-Type"), STR("application/x-www-form-urlencoded")},
                                               {STR("Accept"), STR("application/json")}};
    struct netclient_response *r = nullptr;
    struct netclient_error nerr;
    if (auth_out_send(s->poster,
                       &(struct netclient_request){.method = STR("POST"),
                                                   .url = url,
                                                   .headers = headers,
                                                   .header_count = sizeof headers / sizeof headers[0],
                                                   .has_body = true,
                                                   .body = form,
                                                   .replay = netclient_replay_never},
                       &r, &nerr) != status_ok) {
        str why = netclient_error_text(&nerr);
        error_set(err, "%.*s: %.*s", (int)url.len, url.ptr, (int)why.len, why.ptr);
        return status_failed;
    }
    *status = netclient_response_status(r);
    enum status st = status_ok;
    if (netclient_response_read_all(r, body, &nerr) != status_ok) {
        str why = netclient_error_text(&nerr);
        error_set(err, "%.*s: %.*s", (int)url.len, url.ptr, (int)why.len, why.ptr);
        st = status_failed;
    }
    netclient_response_free(r);
    return st;
}

// Tank's test-slot model grant (admin.c): a JSON POST with the admin's service token, never retried
// and never redirected, so the token goes only to the slot's tank-operator.
STATUS static enum status server_tank_post(void *ctx, str url, str bearer, str json, uint16_t *status,
                                           struct buf *content_type, struct buf *body, struct error *err) {
    struct auth_server *s = ctx;
    struct buf authorization;
    buf_init(&authorization, alloc_heap());
    buf_put(&authorization, STR("Bearer "));
    buf_put(&authorization, bearer);
    const struct netclient_header headers[] = {{STR("Authorization"), buf_str(&authorization)},
                                               {STR("Content-Type"), STR("application/json")}};
    struct netclient_response *r = nullptr;
    struct netclient_error nerr;
    enum status st = auth_out_send(s->tank,
                                    &(struct netclient_request){.method = STR("POST"),
                                                                .url = url,
                                                                .headers = headers,
                                                                .header_count = sizeof headers / sizeof headers[0],
                                                                .has_body = true,
                                                                .body = json,
                                                                .replay = netclient_replay_never},
                                    &r, &nerr);
    if (authorization.cap > 0) {
        memset(authorization.ptr, 0, authorization.cap);
    }
    buf_drop(&authorization);
    if (st != status_ok) {
        str why = netclient_error_text(&nerr);
        error_set(err, "%.*s: %.*s", (int)url.len, url.ptr, (int)why.len, why.ptr);
        return status_failed;
    }
    *status = netclient_response_status(r);
    str type = {};
    if (netclient_response_header(r, STR("Content-Type"), &type)) {
        buf_put(content_type, type);
    }
    if (netclient_response_read_all(r, body, &nerr) != status_ok) {
        str why = netclient_error_text(&nerr);
        error_set(err, "%.*s: %.*s", (int)url.len, url.ptr, (int)why.len, why.ptr);
        st = status_failed;
    }
    netclient_response_free(r);
    return st;
}

// Where browsers and clients reach this instance, at its listener's root: the config's public_url,
// or its issuer when it names none (the cloud, where they are the same). The issuer is the tokens'
// iss alone; every address this instance gives out starts here (AUT-21).
static str server_public(const struct auth_server *s) {
    return s->config.public_url.len > 0 ? buf_str(&s->config.public_url) : buf_str(&s->config.issuer);
}

// The providers the config names, their secrets read from their files, trusted in s->providers and
// signed in with through s->signin.
STATUS static enum status server_signin(struct auth_server *s, struct error *err) {
    const struct {
        const struct auth_provider_config *config;
        struct auth_signin_provider provider;
    } named[] = {
        {s->config.microsoft.some ? &s->config.microsoft.value : nullptr,
         {.name = STR("microsoft"),
          .authorize_url = STR("https://login.microsoftonline.com/common/oauth2/v2.0/authorize"),
          .token_url = STR("https://login.microsoftonline.com/common/oauth2/v2.0/token"),
          .scope = STR("openid profile email User.Read offline_access"),
          .prompt = STR("select_account"),
          .microsoft = true}},
        {s->config.google.some ? &s->config.google.value : nullptr,
         {.name = STR("google"),
          .authorize_url = STR("https://accounts.google.com/o/oauth2/v2/auth"),
          .token_url = STR("https://oauth2.googleapis.com/token"),
          .scope = STR("email profile openid"),
          .extra = STR("include_granted_scopes=true")}},
    };
    struct auth_signin_provider providers[AUTH_SIGNIN_PROVIDERS];
    struct buf secrets[AUTH_SIGNIN_PROVIDERS];
    size_t count = 0;
    enum status st = status_ok;
    s->providers = auth_trust_new(server_fetch, s);
    for (size_t i = 0; i < sizeof named / sizeof named[0] && st == status_ok; i++) {
        const struct auth_provider_config *c = named[i].config;
        if (c == nullptr) {
            continue;
        }
        buf_init(&secrets[count], alloc_heap());
        str path = buf_str(&c->client_secret_file);
        if (platform_file_read(path, &secrets[count], err) != status_ok) {
            st = status_failed;
        } else if (buf_str(&c->client_id).len == 0 || auth_trim_space(buf_str(&secrets[count])).len == 0) {
            error_set(err, "the config's %.*s has no client_id or its client secret file is empty",
                      (int)named[i].provider.name.len, named[i].provider.name.ptr);
            st = status_failed;
        }
        providers[count] = named[i].provider;
        providers[count].client_id = buf_str(&c->client_id);
        providers[count].client_secret = auth_trim_space(buf_str(&secrets[count]));
        count++;
        if (st != status_ok) {
            break;
        }
        str client_id = buf_str(&c->client_id);
        if (named[i].provider.microsoft) {
            // Every tenant's keys at one URL, each tenant its own issuer: a personal account's is
            // the consumers tenant's.
            auth_trust_tenant_issuer(s->providers, STR("https://login.microsoftonline.com/{tid}/v2.0"), client_id,
                                     STR("https://login.microsoftonline.com/common/discovery/v2.0/keys"));
        } else {
            auth_trust_issuer(s->providers, STR("https://accounts.google.com"), client_id,
                              STR("https://www.googleapis.com/oauth2/v3/certs"));
            auth_trust_issuer(s->providers, STR("accounts.google.com"), client_id,
                              STR("https://www.googleapis.com/oauth2/v3/certs"));
        }
    }
    if (st == status_ok && count > 0) {
        s->poster = netclient_client_new(&(struct netclient_options){.dial_ms = 5'000,
                                                                     .headers_ms = 10'000,
                                                                     .idle_ms = 5'000,
                                                                     .give_up_ms = 15'000,
                                                                     .no_retry = true,
                                                                     .redirects = netclient_redirects_never});
        s->signin = auth_signin_new(&(struct auth_signin_options){.store = s->store,
                                                                  .sessions = s->sessions,
                                                                  .trust = s->providers,
                                                                  .public_url = server_public(s),
                                                                  .providers = providers,
                                                                  .provider_count = count,
                                                                  .post = server_post,
                                                                  .post_ctx = s,
                                                                  .log = server_log_for,
                                                                  .log_ctx = s});
    }
    // auth_signin_new keeps its own copies; these are wiped.
    for (size_t i = 0; i < count; i++) {
        if (secrets[i].cap > 0) {
            memset(secrets[i].ptr, 0, secrets[i].cap);
        }
        buf_drop(&secrets[i]);
    }
    return st;
}

STATUS enum status auth_server_new(struct auth_server_config *config, struct auth_server **out, struct error *err) {
    *out = nullptr;
    struct auth_server *s = ALLOC(alloc_heap(), struct auth_server, 1);
    *s = (struct auth_server){.config = *config};
    *config = (struct auth_server_config){};
    logline_logger_open(&s->log, buf_str(&s->config.log));
    platform_mutex_init(&s->pause_lock);
    platform_cond_init(&s->swept);
    buf_init(&s->jwks, alloc_heap());
    buf_init(&s->home_path, alloc_heap());
    buf_init(&s->gateway_identity, alloc_heap());
    if (server_signer(buf_str(&s->config.issuer), buf_str(&s->config.signer_key), s->config.signer_key_generate,
                      &s->signer, err) != status_ok ||
        server_jwks(s, err) != status_ok ||
        auth_store_open(alloc_heap(), buf_str(&s->config.store), &s->store, err) != status_ok ||
        server_ssh_ca(buf_str(&s->config.ssh_ca_key), &s->ssh_ca, err) != status_ok ||
        server_home(s, err) != status_ok || server_gateway_identity(s, err) != status_ok ||
        (s->config.trust.len > 0 && auth_peers_load(buf_str(&s->config.trust), &s->peers, err) != status_ok)) {
        auth_server_free(s);
        return status_failed;
    }
    // A person's token is one this server signed for itself: aud is the issuer, as every
    // auth.romaine.life token's is.
    s->users = auth_trust_new(nullptr, nullptr);
    auth_trust_signer(s->users, s->signer, buf_str(&s->config.issuer));
    // TypeScript checked these with jose's jwtVerify and no clockTolerance (enroll, machine grants).
    auth_trust_set_jose_time(s->users, 0);
    s->sessions = auth_sessions_new(&(struct auth_sessions_options){.store = s->store,
                                                                    .signer = s->signer,
                                                                    .public_url = server_public(s),
                                                                    .trusted = s->config.trusted_origins.items,
                                                                    .trusted_count = s->config.trusted_origins.len,
                                                                    .cookie_domain = buf_str(&s->config.cookie_domain),
                                                                    .log = server_log_for,
                                                                    .log_ctx = s});
    s->devices = auth_devices_new(&(struct auth_devices_options){.store = s->store,
                                                                 .signer = s->signer,
                                                                 .public_url = server_public(s),
                                                                 .users = s->users,
                                                                 .peers = s->peers,
                                                                 .sessions = s->sessions,
                                                                 .ssh_ca = s->ssh_ca,
                                                                 .home = s->home,
                                                                 .tailscale_audience =
                                                                     buf_str(&s->config.tailscale_audience),
                                                                 .approvers = auth_approver_devices,
                                                                 .approver_count = auth_approver_device_count,
                                                                 .log = server_log_for,
                                                                 .log_ctx = s});
    // Forgejo is read only when a job's token names a key not read yet: a few seconds a phase, so a
    // job waiting on a Forgejo that's down hears so in about as long as TypeScript's 5 s.
    if (s->config.forgejo_actions.some || s->config.microsoft.some || s->config.google.some) {
        s->client = netclient_client_new(&(struct netclient_options){
            .dial_ms = 5'000, .headers_ms = 5'000, .idle_ms = 5'000, .give_up_ms = 10'000});
    }
    s->pc = auth_pc_new(&(struct auth_pc_options){.store = s->store,
                                                  .sessions = s->sessions,
                                                  .public_url = server_public(s),
                                                  .log = server_log_for,
                                                  .log_ctx = s});
    s->user_login = auth_user_login_new(&(struct auth_user_login_options){.store = s->store,
                                                                          .sessions = s->sessions,
                                                                          .signer = s->signer,
                                                                          .public_url = server_public(s),
                                                                          .log = server_log_for,
                                                                          .log_ctx = s});
    s->cli = auth_cli_device_new(&(struct auth_cli_device_options){.store = s->store,
                                                                  .sessions = s->sessions,
                                                                  .signer = s->signer,
                                                                  .users = s->users,
                                                                  .public_url = server_public(s),
                                                                  .log = server_log_for,
                                                                  .log_ctx = s});
    s->tank = netclient_client_new(&(struct netclient_options){.dial_ms = 5'000,
                                                             .headers_ms = 10'000,
                                                             .idle_ms = 5'000,
                                                             .give_up_ms = 15'000,
                                                             .no_retry = true,
                                                             .redirects = netclient_redirects_never});
    s->pages = auth_pages_new(&(struct auth_pages_options){.store = s->store,
                                                           .users = s->users,
                                                           .sessions = s->sessions,
                                                           .issuer = buf_str(&s->config.issuer),
                                                           .public_url = server_public(s),
                                                           .pc = s->config.pc_sign_in.some,
                                                           .log = server_log_for,
                                                           .log_ctx = s});
    s->admin = auth_admin_new(&(struct auth_admin_options){.store = s->store,
                                                           .sessions = s->sessions,
                                                           .signer = s->signer,
                                                           .users = s->users,
                                                           .tank = server_tank_post,
                                                           .tank_ctx = s,
                                                           .log = server_log_for,
                                                           .log_ctx = s});
    s->oidc = auth_oidc_new(&(struct auth_oidc_options){.store = s->store,
                                                        .sessions = s->sessions,
                                                        .signer = s->signer,
                                                        .issuer = buf_str(&s->config.issuer),
                                                        .public_url = server_public(s),
                                                        .log = server_log_for,
                                                        .log_ctx = s});
    if (server_signin(s, err) != status_ok) {
        auth_server_free(s);
        return status_failed;
    }
    s->forgejo = auth_forgejo_new(&(struct auth_forgejo_options){
        .config = s->config.forgejo_actions.some ? &s->config.forgejo_actions.value : nullptr,
        .ssh_ca = s->ssh_ca,
        .fetch = server_fetch,
        .fetch_ctx = s,
        .log = server_log_for,
        .log_ctx = s});
    *out = s;
    return status_ok;
}

void auth_server_set_clock(struct auth_server *s, auth_clock_fn *now, void *ctx) {
    auth_signer_set_clock(s->signer, now, ctx);
    auth_trust_set_clock(s->users, now, ctx);
    auth_peers_set_clock(s->peers, now, ctx);
    auth_devices_set_clock(s->devices, now, ctx);
    auth_forgejo_set_clock(s->forgejo, now, ctx);
    auth_sessions_set_clock(s->sessions, now, ctx);
    auth_trust_set_clock(s->providers, now, ctx);
    auth_pc_set_clock(s->pc, now, ctx);
    auth_user_login_set_clock(s->user_login, now, ctx);
    auth_cli_device_set_clock(s->cli, now, ctx);
    auth_admin_set_clock(s->admin, now, ctx);
    auth_oidc_set_clock(s->oidc, now, ctx);
    if (s->signin != nullptr) {
        auth_signin_set_clock(s->signin, now, ctx);
    }
}

void auth_server_free(struct auth_server *s) {
    if (s == nullptr) {
        return;
    }
    if (s->serving) {
        serve_stop(&s->http);
    }
    if (s->pc_serving) {
        serve_stop(&s->pc_http);
    }
    if (s->gateway_serving) {
        serve_stop(&s->gateway_http);
    }
    if (s->gateway_identity.cap > 0) {
        memset(s->gateway_identity.ptr, 0, s->gateway_identity.cap);
    }
    buf_drop(&s->gateway_identity);
    auth_pc_free(s->pc);
    auth_user_login_free(s->user_login);
    auth_cli_device_free(s->cli);
    auth_pages_free(s->pages);
    auth_admin_free(s->admin);
    auth_oidc_free(s->oidc);
    auth_forgejo_free(s->forgejo);
    auth_signin_free(s->signin);
    auth_trust_free(s->providers);
    auth_sessions_free(s->sessions);
    if (s->client != nullptr) {
        netclient_client_free(s->client);
    }
    if (s->tank != nullptr) {
        netclient_client_free(s->tank);
    }
    if (s->poster != nullptr) {
        netclient_client_free(s->poster);
    }
    auth_devices_free(s->devices);
    auth_trust_free(s->users);
    auth_peers_free(s->peers);
    auth_sshca_free(s->ssh_ca);
    auth_hometoken_free(s->home);
    buf_drop(&s->home_path);
    logline_close(&s->log);
    auth_store_close(s->store);
    platform_cond_finish(&s->swept);
    platform_mutex_finish(&s->pause_lock);
    auth_signer_free(s->signer);
    buf_drop(&s->jwks);
    decl_drop(&auth_server_config_decl, &s->config);
    ALLOC_DROP(alloc_heap(), s, 1);
}

// One logline line: to the config's file, or standard output.
static void server_log(struct auth_server *s, enum logline_level level, str msg, const struct logline_field *fields,
                       size_t count) {
    if (s->platform_log) {
        struct platform_log_field few[16];
        struct platform_log_field *pf = count <= 16 ? few : ALLOC(alloc_heap(), struct platform_log_field, count);
        for (size_t i = 0; i < count; i++) {
            pf[i] = (struct platform_log_field){.key = fields[i].key, .value = fields[i].value, .present = true};
        }
        platform_log_fields(level, msg, pf, count);
        if (pf != few) {
            ALLOC_DROP(alloc_heap(), pf, count);
        }
        return;
    }
    if (logline_path(&s->log).len > 0) {
        logline_log(&s->log, level, msg, fields, count);
        return;
    }
    struct buf line;
    buf_init(&line, alloc_heap());
    logline_format(&line, logline_now(), platform_process_id(), level, msg, fields, count);
    auth_println(buf_str(&line));
    buf_drop(&line);
}

static void server_log_for(void *ctx, enum logline_level level, str msg, const struct logline_field *fields,
                           size_t count) {
    server_log(ctx, level, msg, fields, count);
}

static void server_metrics(struct auth_server *s, struct buf *out) {
    buf_put(out, STR("# HELP auth_http_responses_total Requests answered, by status class.\n"
                     "# TYPE auth_http_responses_total counter\n"));
    for (size_t i = 0; i < SERVER_CLASSES; i++) {
        buf_format(out, "auth_http_responses_total{code=\"%zuxx\"} %llu\n", i + 1,
                   (unsigned long long)atomic_load(&s->answered[i]));
    }
}

static void server_route(struct auth_server *s, const struct auth_server_request *req, struct auth_server_answer *out);

void auth_server_answer_pc(struct auth_server *s, const struct auth_server_request *req,
                           struct auth_server_answer *out) {
    out->status = 200;
    out->content_type = STR("application/json");
    out->allow = STR("");
    out->www_authenticate = (str){};
    buf_clear(&out->body);
    buf_clear(&out->fields);
    bool get = str_eq(req->method, STR("GET")) || str_eq(req->method, STR("HEAD"));
    if (str_eq(req->path, STR(AUTH_PC_CODE_PATH)) && (get || str_eq(req->method, STR("OPTIONS")))) {
        auth_pc_answer(s->pc, auth_pc_code, req, out);
        return;
    }
    out->status = 404;
    out->content_type = STR("text/plain; charset=utf-8");
    buf_put(&out->body, STR("not found\n"));
}

// What the gateway's port answers: GET (or HEAD) of the home tokens' keys and their discovery document, under the home
// issuer's path, as ix.home.romaine.life routes them here; nothing else, whoever asks (doors.h's gateway).
void auth_server_answer_gateway(struct auth_server *s, const struct auth_server_request *req,
                                struct auth_server_answer *out) {
    out->status = 200;
    out->content_type = STR("application/json");
    out->allow = STR("");
    out->www_authenticate = (str){};
    buf_clear(&out->body);
    buf_clear(&out->fields);
    bool get = str_eq(req->method, STR("GET")) || str_eq(req->method, STR("HEAD"));
    str home = buf_str(&s->home_path);
    str rest = str_starts_with(req->path, home) ? str_slice(req->path, home.len, SIZE_MAX) : (str){};
    if (get && s->home != nullptr && str_eq(rest, STR("/.well-known/keys"))) {
        auth_hometoken_jwks(s->home, &out->body);
        return;
    }
    if (get && s->home != nullptr && str_eq(rest, STR("/.well-known/openid-configuration"))) {
        auth_hometoken_discovery(s->home, &out->body);
        return;
    }
    out->status = 404;
    out->content_type = STR("text/plain; charset=utf-8");
    buf_put(&out->body, STR("not found\n"));
}

// Which admin action path is (admin.c), with the user's or device's id it names into *id; false when
// it isn't one. An id is one path segment, not empty.
static bool server_admin_route(str path, enum auth_admin_route *route, str *id) {
    *id = (str){};
    if (str_eq(path, STR("/admin/test-slot-model-approvals/grants"))) {
        *route = auth_admin_tank_grant;
        return true;
    }
    if (str_eq(path, STR("/admin/bot-tokens")) || str_eq(path, STR("/admin/service-tokens")) ||
        str_eq(path, STR("/admin/users"))) {
        *route = str_eq(path, STR("/admin/bot-tokens"))       ? auth_admin_bot_tokens
                 : str_eq(path, STR("/admin/service-tokens")) ? auth_admin_service_tokens
                                                              : auth_admin_enroll;
        return true;
    }
    const str users = STR("/admin/users/");
    const str devices = STR("/admin/devices/");
    const str revoke = STR("/revoke");
    if (str_starts_with(path, users)) {
        *id = str_slice(path, users.len, path.len - users.len);
        *route = auth_admin_user;
    } else if (str_starts_with(path, devices) && str_ends_with(path, revoke) &&
               path.len > devices.len + revoke.len) {
        *id = str_slice(path, devices.len, path.len - devices.len - revoke.len);
        *route = auth_admin_revoke;
    }
    return id->len > 0 && str_find(*id, STR("/")) == id->len;
}

void auth_server_answer(struct auth_server *s, const struct auth_server_request *req, struct auth_server_answer *out) {
    out->status = 200;
    out->content_type = STR("application/json");
    out->allow = STR("GET, HEAD");
    out->www_authenticate = (str){};
    buf_clear(&out->body);
    buf_clear(&out->fields);
    server_route(s, req, out);
    // Every /api/auth/* answer carries CORS's headers, as TypeScript's cors() on /api/auth/* gave.
    if (str_starts_with(req->path, STR("/api/auth/"))) {
        auth_sessions_cors(s->sessions, req, out);
    }
}

void auth_answer_field(struct auth_server_answer *out, str name, str value) {
    for (size_t i = 0; i < value.len; i++) {
        if (value.ptr[i] == '\r' || value.ptr[i] == '\n' || value.ptr[i] == '\0') {
            fault("auth: a %.*s header's value holds a CR, LF or NUL", (int)name.len, name.ptr);
        }
    }
    if (out->fields.a == nullptr) {
        buf_init(&out->fields, alloc_heap());
    }
    buf_put(&out->fields, name);
    buf_put(&out->fields, STR(": "));
    buf_put(&out->fields, value);
    buf_put_byte(&out->fields, '\n');
}

// Whether ix's auth has anything at path. In ix nobody signs in with a browser: no provider is set up, and
// its callers are the PCs, which sign in with their device keys. So it has the calls that prove their caller
// (a machine's signed assertion, or a token auth signed), and nothing for a stranger, not even /health; the
// pages, the metrics, discovery and the keys are the cloud's alone, whose visitors are strangers until
// they have signed in (kb ix-takes-no-anonymous-calls). Source and the PCs have ix's public keys in their
// own builds.
static bool server_in_ix(str path) {
    static const char *const calls[] = {
        "/api/auth/device/enroll", // each device route by the token or assertion it carries (device.c)
        "/api/auth/device/token",
        "/api/auth/device/adopt",
        "/api/auth/user/adopt",
        "/api/auth/device/grants",
        "/api/admin/machines/grants",
        "/api/break-glass/active", // and each approval by the machine's token or the person's (approvals.c)
        "/api/approvals/decide",
        "/api/approvals/give",
    };
    static const char *const requests[] = {"/api/azure-access/requests", "/api/break-glass/requests",
                                           "/api/agent-devices/requests"};
    for (size_t i = 0; i < sizeof calls / sizeof calls[0]; i++) {
        if (str_eq(path, str_from(calls[i]))) {
            return true;
        }
    }
    for (size_t i = 0; i < sizeof requests / sizeof requests[0]; i++) {
        str base = str_from(requests[i]);
        if (str_starts_with(path, base) && (path.len == base.len || path.ptr[base.len] == '/')) {
            return true;
        }
    }
    return false;
}

static void server_route(struct auth_server *s, const struct auth_server_request *req, struct auth_server_answer *out) {
    static const str text = STR("text/plain; charset=utf-8");
    str method = req->method;
    str path = req->path;
    bool get = str_eq(method, STR("GET")) || str_eq(method, STR("HEAD"));
    bool known = true;
    enum auth_admin_route admin_route = auth_admin_bot_tokens;
    str admin_id = {};
    // The device routes, and the grants route that sets what a machine may log in as.
    static const struct {
        const char *path;
        enum auth_device_route route;
    } device_routes[] = {{"/api/auth/device/enroll", auth_device_enroll},
                         {"/api/auth/device/token", auth_device_token},
                         {"/api/auth/device/adopt", auth_device_adopt},
                         {"/api/auth/user/adopt", auth_device_user_adopt},
                         {"/api/auth/device/grants", auth_device_grants_mirror},
                         {"/api/admin/machines/grants", auth_device_grants}};
    size_t device_route = sizeof device_routes / sizeof device_routes[0];
    for (size_t i = 0; i < sizeof device_routes / sizeof device_routes[0]; i++) {
        if (str_eq(path, str_from(device_routes[i].path))) {
            device_route = i;
        }
    }
    // The approvals (approvals.c): a request's status is its path and the request's id after one
    // more slash, as Hono's /:id matched one segment.
    static const struct {
        const char *path;
        enum auth_device_route route;
        bool post;
        bool id;
    } approval_routes[] = {
        {"/api/azure-access/requests", auth_device_azure_request, true, false},
        {"/api/azure-access/requests", auth_device_azure_status, false, true},
        {"/api/break-glass/requests", auth_device_break_glass_request, true, false},
        {"/api/break-glass/requests", auth_device_break_glass_status, false, true},
        {"/api/break-glass/active", auth_device_break_glass_active, false, false},
        {"/api/agent-devices/requests", auth_device_agent_request, true, false},
        {"/api/agent-devices/requests", auth_device_agent_status, false, true},
        {"/api/approvals/decide", auth_device_decide, true, false},
        {"/api/approvals/give", auth_device_give, true, false},
        // The approval pages: GET, and POST from their forms.
        {"/azure-access", auth_device_azure_page, false, true},
        {"/break-glass", auth_device_break_glass_page, false, true},
        {"/agent-device", auth_device_agent_page, false, true},
    };
    size_t approval_route = sizeof approval_routes / sizeof approval_routes[0];
    for (size_t i = 0; i < sizeof approval_routes / sizeof approval_routes[0]; i++) {
        str base = str_from(approval_routes[i].path);
        str id = path.len > base.len + 1 ? str_slice(path, base.len + 1, SIZE_MAX) : (str){};
        bool match = approval_routes[i].id ? id.len > 0 && str_starts_with(path, base) && path.ptr[base.len] == '/' &&
                                                 str_find(id, STR("/")) == id.len
                                           : str_eq(path, base);
        if (match) {
            approval_route = i;
        }
    }
    // A browser's session: get-session and token by GET, the sign-outs by POST.
    static const struct {
        const char *path;
        enum auth_session_route route;
        bool post;
    } session_routes[] = {{"/api/auth/get-session", auth_session_get, false},
                          {"/api/auth/token", auth_session_token, false},
                          {"/api/auth/sign-out", auth_session_sign_out, true},
                          {"/sign-out", auth_session_sign_out_form, true}};
    size_t session_route = sizeof session_routes / sizeof session_routes[0];
    for (size_t i = 0; i < sizeof session_routes / sizeof session_routes[0]; i++) {
        if (str_eq(path, str_from(session_routes[i].path))) {
            session_route = i;
        }
    }
    // The OIDC provider: authorize in the browser by GET, the client's token by POST and userinfo by
    // GET.
    static const struct {
        const char *path;
        enum auth_oidc_route route;
        bool post;
    } oidc_routes[] = {{"/api/auth/oauth2/authorize", auth_oidc_authorize, false},
                       {"/api/auth/oauth2/token", auth_oidc_token, true},
                       {"/api/auth/oauth2/userinfo", auth_oidc_userinfo, false},
                       {"/api/auth/oauth2/revoke", auth_oidc_revoke, true}};
    size_t oidc_route = sizeof oidc_routes / sizeof oidc_routes[0];
    for (size_t i = 0; i < sizeof oidc_routes / sizeof oidc_routes[0]; i++) {
        if (str_eq(path, str_from(oidc_routes[i].path))) {
            oidc_route = i;
        }
    }
    if (s->part != nullptr && !server_in_ix(path)) {
        out->status = 404;
        out->content_type = text;
        buf_put(&out->body, STR("not found\n"));
        return;
    }
    if (str_eq(path, STR(AUTH_PC_CODE_PATH))) {
        // Never here, whatever the Host: a request on this port can come from anything that
        // reaches the Service, which can write any header it likes (the PC port serves it).
        out->status = 404;
        out->content_type = text;
        buf_put(&out->body, STR("not found\n"));
        return;
    }
    if (str_eq(path, STR("/api/auth/pc/redeem")) && !str_eq(method, STR("OPTIONS"))) {
        out->allow = STR("POST");
        if (str_eq(method, STR("POST"))) {
            auth_pc_answer(s->pc, auth_pc_redeem, req, out);
        } else {
            out->status = 405;
            out->content_type = text;
            buf_put(&out->body, STR("method not allowed\n"));
        }
        return;
    }
    if (str_eq(method, STR("OPTIONS")) && str_starts_with(path, STR("/api/auth/"))) {
        // A preflight, answered for any /api/auth/* path as cors() answered it; its headers are
        // auth_sessions_cors's.
        out->status = 204;
        out->content_type = STR("");
        return;
    }
    if (session_route < sizeof session_routes / sizeof session_routes[0]) {
        bool post = session_routes[session_route].post;
        out->allow = post ? STR("POST") : STR("GET, HEAD");
        if (post ? str_eq(method, STR("POST")) : get) {
            auth_sessions_answer(s->sessions, session_routes[session_route].route, req, out);
            return;
        }
        get = false;
    } else if (str_eq(path, STR("/api/auth/cli/user-login")) || str_eq(path, STR("/api/auth/cli/user-token"))) {
        // The CLI's personal sign-in: the browser's start by GET, the app's exchange by POST.
        bool token = str_eq(path, STR("/api/auth/cli/user-token"));
        out->allow = token ? STR("POST") : STR("GET, HEAD");
        if (token ? str_eq(method, STR("POST")) : get) {
            auth_user_login_answer(s->user_login, token ? auth_user_login_token : auth_user_login_start, req, out);
            return;
        }
        get = false;
    } else if (str_eq(path, STR("/api/cli/requester-guidance"))) {
        // The CLI's bot-token device flow (cli_device.c): what a requester says about itself.
        out->allow = STR("GET, HEAD");
        if (get) {
            auth_cli_device_answer(s->cli, auth_cli_guidance, req, out);
            return;
        }
    } else if (str_eq(path, STR("/cli"))) {
        // The page an admin reviews a bot-token request on (cli_device.c).
        out->allow = STR("GET, HEAD");
        if (get) {
            auth_cli_device_answer(s->cli, auth_cli_review, req, out);
            return;
        }
    } else if (str_eq(path, STR("/api/cli/device")) || str_eq(path, STR("/api/cli/token")) ||
               str_eq(path, STR("/cli/approve"))) {
        out->allow = STR("POST");
        if (str_eq(method, STR("POST"))) {
            enum auth_cli_device_route route = str_eq(path, STR("/api/cli/device"))  ? auth_cli_request
                                               : str_eq(path, STR("/api/cli/token")) ? auth_cli_token
                                                                                     : auth_cli_approve;
            auth_cli_device_answer(s->cli, route, req, out);
            return;
        }
        get = false;
    } else if (str_eq(path, STR("/")) || str_eq(path, STR("/pc-sign-in")) || str_eq(path, STR("/admin"))) {
        // The pages (pages.c): the sign-in chooser or the dashboard, the page that tries PC sign-in
        // first, and the admin console.
        out->allow = STR("GET, HEAD");
        if (get) {
            auth_pages_answer(s->pages,
                              str_eq(path, STR("/"))             ? auth_page_landing
                              : str_eq(path, STR("/pc-sign-in")) ? auth_page_pc_sign_in
                                                                 : auth_page_admin,
                              req, out);
            return;
        }
    } else if (server_admin_route(path, &admin_route, &admin_id)) {
        // An admin's actions (admin.c); the /admin page is pages.c's.
        out->allow = STR("POST");
        if (str_eq(method, STR("POST"))) {
            auth_admin_answer(s->admin, admin_route, admin_id, req, out);
            return;
        }
        get = false;
    } else if (oidc_route < sizeof oidc_routes / sizeof oidc_routes[0]) {
        bool post = oidc_routes[oidc_route].post;
        out->allow = post ? STR("POST") : STR("GET, HEAD");
        if (post ? str_eq(method, STR("POST")) : get) {
            auth_oidc_answer(s->oidc, oidc_routes[oidc_route].route, req, out);
            return;
        }
        get = false;
    } else if (str_starts_with(path, STR("/sign-in/")) || str_starts_with(path, STR("/api/auth/callback/")) ||
               str_eq(path, STR("/api/auth/error"))) {
        // Signing in with a provider: the start by GET (a link) or POST (the sign-in page's
        // buttons), the provider's answer and the error page by GET.
        bool start = str_starts_with(path, STR("/sign-in/"));
        bool error_page = str_eq(path, STR("/api/auth/error"));
        str provider = error_page ? STR("")
                                  : str_slice(path, start ? sizeof "/sign-in/" - 1 : sizeof "/api/auth/callback/" - 1,
                                              path.len);
        out->allow = start ? STR("GET, HEAD, POST") : STR("GET, HEAD");
        if (get || (start && str_eq(method, STR("POST")))) {
            if (s->signin == nullptr && !error_page) {
                out->status = 503;
                out->content_type = text;
                buf_put(&out->body, STR("sign-in with a provider isn't set up here\n"));
                return;
            }
            auth_signin_answer(s->signin,
                               start        ? auth_signin_start
                               : error_page ? auth_signin_error
                                            : auth_signin_callback,
                               provider, req, out);
            return;
        }
        get = false;
    } else if (str_eq(path, STR("/api/auth/exchange/ssh-cert/forgejo"))) {
        out->allow = STR("POST");
        if (str_eq(method, STR("POST"))) {
            auth_forgejo_answer(s->forgejo, req, out);
            return;
        }
        get = false;
    } else if (device_route < sizeof device_routes / sizeof device_routes[0]) {
        out->allow = STR("POST");
        if (str_eq(method, STR("POST"))) {
            auth_devices_answer(s->devices, device_routes[device_route].route, req, out);
            return;
        }
        get = false;
    } else if (approval_route < sizeof approval_routes / sizeof approval_routes[0]) {
        enum auth_device_route route = approval_routes[approval_route].route;
        bool page = route == auth_device_azure_page || route == auth_device_break_glass_page ||
                    route == auth_device_agent_page;
        bool post = approval_routes[approval_route].post;
        out->allow = page ? STR("GET, HEAD, POST") : post ? STR("POST") : STR("GET, HEAD");
        if (page ? get || str_eq(method, STR("POST")) : post ? str_eq(method, STR("POST")) : get) {
            auth_devices_answer(s->devices, route, req, out);
            return;
        }
        get = false;
    } else if (str_eq(path, STR("/health")) || str_eq(path, STR("/ready"))) {
        out->content_type = text;
        buf_put(&out->body, STR("ok"));
    } else if (str_eq(path, STR("/metrics"))) {
        out->content_type = STR("text/plain; version=0.0.4; charset=utf-8");
        server_metrics(s, &out->body);
    } else if (str_eq(path, STR("/.well-known/openid-configuration")) ||
               str_eq(path, STR("/api/auth/.well-known/openid-configuration"))) {
        auth_oidc_discovery(s->oidc, &out->body);
    } else if (str_eq(path, STR("/.well-known/jwks.json")) || str_eq(path, STR("/api/auth/jwks"))) {
        buf_put(&out->body, buf_str(&s->jwks));
    } else if (s->home != nullptr && str_starts_with(path, buf_str(&s->home_path)) &&
               str_eq(str_slice(path, s->home_path.len, SIZE_MAX), STR("/.well-known/keys"))) {
        // The home services' tokens' keys, where a service that checks OpenBao's looks: <issuer>/.well-known/keys.
        auth_hometoken_jwks(s->home, &out->body);
    } else if (s->home != nullptr && str_starts_with(path, buf_str(&s->home_path)) &&
               str_eq(str_slice(path, s->home_path.len, SIZE_MAX), STR("/.well-known/openid-configuration"))) {
        auth_hometoken_discovery(s->home, &out->body);
    } else if (str_eq(path, STR("/api/ssh/ca"))) {
        // What a host's TrustedUserCAKeys holds, for `curl …/api/ssh/ca >> trusted-ca.pub`; 404
        // with no CA, so a deploy missing its key is loud rather than an empty trust anchor.
        out->content_type = text;
        if (s->ssh_ca == nullptr) {
            out->status = 404;
            buf_put(&out->body, STR("SSH CA not configured"));
        } else {
            auth_sshca_public_line(s->ssh_ca, buf_str(&s->config.issuer), &out->body);
            buf_put_byte(&out->body, '\n');
        }
    } else {
        known = false;
    }
    if (!known || !get) {
        out->status = known ? 405 : 404;
        out->content_type = text;
        buf_clear(&out->body);
        buf_put(&out->body, known ? STR("method not allowed") : STR("not found"));
    }
}

// A request on which port: the main one, PC sign-in's, the only one whose X-Forwarded-Client-Cert is read, or the
// gateway's.
static void server_serve(struct auth_server *s, struct serve_request *req, enum auth_port which) {
    bool pc = which == auth_port_pc;
    int64_t started = platform_unix_ms();
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct auth_server_request r = {.method = req->method, .path = req->path, .query = req->query, .body = req->body};
    (void)serve_header(req, STR("Authorization"), &r.authorization);
    (void)serve_header(req, STR("Cookie"), &r.cookie);
    (void)serve_header(req, STR("Origin"), &r.origin);
    (void)serve_header(req, STR("Referer"), &r.referer);
    (void)serve_header(req, STR("Content-Type"), &r.content_type);
    if (pc) {
        (void)serve_header(req, STR("X-Forwarded-Client-Cert"), &r.client_cert);
        auth_server_answer_pc(s, &r, &a);
    } else if (which == auth_port_gateway) {
        auth_server_answer_gateway(s, &r, &a);
    } else {
        auth_server_answer(s, &r, &a);
    }
    // Counted and logged before it is sent, so whoever has the answer finds both already there;
    // ms is the time the answer took to make.
    size_t class = a.status / 100;
    if (class >= 1 && class <= SERVER_CLASSES) {
        atomic_fetch_add(&s->answered[class - 1], 1);
    }
    struct buf status;
    buf_init(&status, alloc_heap());
    buf_format(&status, "%u", (unsigned)a.status);
    struct buf ms;
    buf_init(&ms, alloc_heap());
    buf_format(&ms, "%lld", (long long)(platform_unix_ms() - started));
    // The path alone: a query can carry a code or a token.
    const struct logline_field fields[] = {
        {STR("method"), req->method}, {STR("path"), req->path}, {STR("status"), buf_str(&status)},
        {STR("ms"), buf_str(&ms)}, {STR("port"), pc ? STR("pc") : STR("gateway")}};
    server_log(s, logline_level_info, STR("request"), fields,
               sizeof fields / sizeof fields[0] - (which == auth_port_main ? 1 : 0));
    buf_drop(&ms);
    buf_drop(&status);
    struct serve_field headers[SERVER_HEADERS];
    size_t header_count = 0;
    if (a.status == 405) {
        headers[header_count++] = (struct serve_field){STR("Allow"), a.allow};
    }
    if (a.www_authenticate.len > 0) {
        headers[header_count++] = (struct serve_field){STR("WWW-Authenticate"), a.www_authenticate};
    }
    // The answer's own, each "Name: value\n" (auth_answer_field).
    str rest = buf_str(&a.fields);
    while (rest.len > 0) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        rest = nl < rest.len ? str_slice(rest, nl + 1, rest.len) : (str){};
        size_t colon = str_find(line, STR(": "));
        if (header_count == SERVER_HEADERS) {
            fault("auth: an answer of more than %zu headers", (size_t)SERVER_HEADERS);
        }
        headers[header_count++] =
            (struct serve_field){str_slice(line, 0, colon), str_slice(line, colon + 2, line.len)};
    }
    bool head = str_eq(req->method, STR("HEAD"));
    serve_reply(req, a.status, a.content_type, head ? STR("") : buf_str(&a.body), header_count > 0 ? headers : nullptr,
                header_count);
    auth_server_answer_drop(&a);
}

static void server_handle(void *ctx, struct serve_request *req) {
    server_serve(ctx, req, auth_port_main);
}

static void server_handle_pc(void *ctx, struct serve_request *req) {
    server_serve(ctx, req, auth_port_pc);
}

static void server_handle_gateway(void *ctx, struct serve_request *req) {
    server_serve(ctx, req, auth_port_gateway);
}

void auth_server_answer_drop(struct auth_server_answer *a) {
    if (a->fields.a != nullptr) {
        buf_drop(&a->fields);
    }
    buf_drop(&a->body);
}

// The door for which (doors.h), or the socket a move handed across for it. The config's port and address are the
// door's own on the house (9420, and the gateway's 9444, on every address); any other is a test's or a test world's, on
// loopback at its port.
STATUS static enum status server_door(struct auth_server *s, enum auth_port which, uint16_t port,
                                      struct decl_door_open *out, struct error *err) {
    str bind = buf_str(&s->config.bind);
    if (auth_part_take(s->part, which, port, bind, out)) {
        return status_ok;
    }
    if (which == auth_port_pc) {
        return auth_door_pc_sign_in(&(struct decl_door_test){.port = port}, out, err);
    }
    if (which == auth_port_gateway) {
        bool declared = port == auth_door_gateway_port && str_eq(bind, STR("0.0.0.0"));
        return auth_door_gateway(declared ? nullptr : &(struct decl_door_test){.port = port}, out, err);
    }
    bool house = port == auth_door_home_port && str_eq(bind, STR("0.0.0.0"));
    return auth_door_home(house ? nullptr : &(struct decl_door_test){.port = port}, out, err);
}

STATUS enum status auth_server_start(struct auth_server *s, struct error *err) {
    struct serve_options o = {
        .head_ms = 30'000,
        .write_ms = 30'000,
        .max_body = 1 << 20,
        .thread = "auth-serve",
    };
    struct decl_door_open door;
    if (server_door(s, auth_port_main, (uint16_t)s->config.port, &door, err) != status_ok ||
        serve_start(&s->http, &door, &o, server_handle, s, err) != status_ok) {
        return status_failed;
    }
    s->serving = true;
    if (s->config.pc_sign_in.some) {
        struct serve_options po = o;
        po.thread = "auth-pc";
        if (server_door(s, auth_port_pc, (uint16_t)s->config.pc_sign_in.value.port, &door, err) != status_ok ||
            serve_start(&s->pc_http, &door, &po, server_handle_pc, s, err) != status_ok) {
            return status_failed;
        }
        s->pc_serving = true;
    }
    if (s->config.gateway.some && s->config.gateway.value.client_ca.len == 0) {
        server_log(s, logline_level_warn,
                   STR("the gateway's port stays shut: the config names no CA for the home cluster's gateway yet"),
                   nullptr, 0);
    } else if (s->config.gateway.some) {
        const struct auth_gateway_config *g = &s->config.gateway.value;
        // One file holds the key and the certificate, and each is read from it.
        struct serve_tls_options tls = {.cert = buf_str(&s->gateway_identity),
                                        .key = buf_str(&s->gateway_identity),
                                        .client_ca = buf_str(&g->client_ca),
                                        .client_name = buf_str(&g->client)};
        struct serve_options go = o;
        go.thread = "auth-gateway";
        go.tls = &tls;
        if (server_door(s, auth_port_gateway, (uint16_t)g->port, &door, err) != status_ok ||
            serve_start(&s->gateway_http, &door, &go, server_handle_gateway, s, err) != status_ok) {
            return status_failed;
        }
        s->gateway_serving = true;
    }
    struct serve_server *const servers[AUTH_PORTS] = {&s->http, s->pc_serving ? &s->pc_http : nullptr,
                                                      s->gateway_serving ? &s->gateway_http : nullptr};
    const uint16_t ports[AUTH_PORTS] = {(uint16_t)s->config.port,
                                        s->pc_serving ? (uint16_t)s->config.pc_sign_in.value.port : 0,
                                        s->gateway_serving ? (uint16_t)s->config.gateway.value.port : 0};
    if (auth_part_serving(s->part, servers, ports, buf_str(&s->config.bind), err) != status_ok) {
        return status_failed;
    }
    struct buf url;
    buf_init(&url, alloc_heap());
    serve_url(&s->http, &url);
    // url is where it listens (the bind address); public_url where clients are told to reach it
    // (its config's public_url, or the issuer), the one a check after a release compares.
    const struct logline_field fields[] = {{STR("issuer"), auth_signer_issuer(s->signer)},
                                           {STR("url"), buf_str(&url)},
                                           {STR("public_url"), server_public(s)},
                                           {STR("kid"), auth_signer_kid(s->signer)}};
    server_log(s, logline_level_info, STR("serving"), fields, sizeof fields / sizeof fields[0]);
    buf_drop(&url);
    return status_ok;
}

void auth_server_pc_url(const struct auth_server *s, struct buf *out) {
    if (s->pc_serving) {
        serve_url(&s->pc_http, out);
    }
}

void auth_server_url(const struct auth_server *s, struct buf *out) {
    serve_url(&s->http, out);
}

// Deletes one kind of expired record, saying how many when there were any; a store that fails is
// logged and tried again at the next sweep.
static void server_sweep_one(struct auth_server *s, const char *what, enum status st, uint32_t removed,
                             const struct error *err) {
    struct buf msg;
    buf_init(&msg, alloc_heap());
    if (st != status_ok) {
        buf_format(&msg, "%s sweep failed", what);
        const struct logline_field fields[] = {{STR("error"), str_from(err->text)}};
        server_log(s, logline_level_error, buf_str(&msg), fields, 1);
    } else if (removed > 0) {
        buf_format(&msg, "expired %ss removed", what);
        struct buf n;
        buf_init(&n, alloc_heap());
        buf_format(&n, "%u", removed);
        const struct logline_field fields[] = {{STR("removed"), buf_str(&n)}};
        server_log(s, logline_level_info, buf_str(&msg), fields, 1);
        buf_drop(&n);
    }
    buf_drop(&msg);
}

// Whether the sweep has the store to itself and a move's pause waits for it; not while one holds it
// (the next sweep does the work).
static bool server_sweep_begin(struct auth_server *s) {
    platform_mutex_lock(&s->pause_lock);
    s->sweeping = !s->paused;
    bool go = s->sweeping;
    platform_mutex_unlock(&s->pause_lock);
    return go;
}

static void server_sweep_end(struct auth_server *s) {
    platform_mutex_lock(&s->pause_lock);
    s->sweeping = false;
    platform_cond_broadcast(&s->swept);
    platform_mutex_unlock(&s->pause_lock);
}

// Deletes the expired sessions and sign-ins.
static void server_sweep(struct auth_server *s) {
    if (!server_sweep_begin(s)) {
        return;
    }
    uint32_t removed = 0;
    struct error err;
    enum status st = auth_sessions_sweep(s->sessions, &removed, &err);
    server_sweep_one(s, "session", st, removed, &err);
    if (s->signin != nullptr) {
        removed = 0;
        st = auth_signin_sweep(s->signin, &removed, &err);
        server_sweep_one(s, "sign-in", st, removed, &err);
    }
    removed = 0;
    st = auth_pc_sweep(s->pc, &removed, &err);
    server_sweep_one(s, "PC sign-in code", st, removed, &err);
    removed = 0;
    st = auth_user_login_sweep(s->user_login, &removed, &err);
    server_sweep_one(s, "user sign-in code", st, removed, &err);
    removed = 0;
    st = auth_oidc_sweep(s->oidc, &removed, &err);
    server_sweep_one(s, "OAuth code and token", st, removed, &err);
    server_sweep_end(s);
}

// The server's work: expired sessions swept, now and hourly, until s->stop ends; then the open
// requests are finished (auth_server_free).
static int server_wait(struct auth_server *s) {
    do {
        server_sweep(s);
    } while (netclient_cancel_sleep(s->stop, SERVER_SWEEP_MS) == netclient_ended_not);
    server_log(s, logline_level_info, STR("stopping"), nullptr, 0);
    return 0;
}

static int server_service_main(void *ctx) {
    return server_wait(ctx);
}

// The service's stop: ends server_wait, as SIGTERM does.
static void server_service_stop(void *ctx) {
    struct auth_server *s = ctx;
    netclient_cancel_cancel(s->stop);
}

// `serve`'s args (--config FILE) read, the server made and serving, ending when stop does; in the
// one process (platform_log), its lines go to platform_log_fields. On failure nothing is left.
STATUS static enum status server_open(const str *args, size_t count, struct netclient_cancel *stop, bool platform_log,
                                      struct auth_part *part, struct auth_server **out, struct error *err) {
    *out = nullptr;
    if (count != 2 || !str_eq(args[0], STR("--config"))) {
        error_set(err, "serve --config FILE");
        return status_failed;
    }
    struct buf json;
    buf_init(&json, alloc_heap());
    struct auth_server_config config;
    enum status st = platform_file_read(args[1], &json, err);
    if (st == status_ok) {
        st = auth_server_config_read(buf_str(&json), &config, err);
    }
    buf_drop(&json);
    if (st != status_ok) {
        return status_failed;
    }
    // In the one process every line goes to the host's log (platform_log_fields). A log file in
    // the config would be opened and never written, so it's refused rather than left empty (the
    // home instance's log, AUT-21).
    if (platform_log && config.log.len > 0) {
        auth_server_config_drop(&config);
        error_set(err, "the config names a log, but in the house program auth's lines go to the program's log: "
                       "leave \"log\" out");
        return status_failed;
    }
    struct auth_server *s = nullptr;
    if (auth_server_new(&config, &s, err) != status_ok) {
        return status_failed;
    }
    s->stop = stop;
    s->platform_log = platform_log;
    s->part = part;
    if (auth_server_start(s, err) != status_ok) {
        auth_server_free(s);
        return status_failed;
    }
    *out = s;
    return status_ok;
}

STATUS enum status auth_cmd_serve(const str *args, size_t count, struct error *err) {
    struct auth_server *s = nullptr;
    if (server_open(args, count, auth_cancel(), false, nullptr, &s, err) != status_ok) {
        return status_failed;
    }
    // As the Windows service "auth" when the Service Control Manager started it (at home, on
    // upstairspc), until its stop; otherwise until SIGINT or SIGTERM (a pod's stop, Ctrl+C).
    int code = 0;
    if (!platform_service_run(STR("auth"), server_service_main, server_service_stop, s, &code)) {
        server_wait(s);
    }
    auth_server_free(s);
    return status_ok;
}

// --- The house program's auth role (include/auth.h) ---------------------------------------------

struct auth_role {
    struct auth_server *server;
    // Its own: no signal handler, no service; only auth_role_stop ends it.
    struct netclient_cancel *stop;
    struct auth_part *part; // nullptr: auth_role_start's, with no save
};

STATUS static enum status role_start(const str *args, size_t count, const struct auth_role_host *host,
                                     struct auth_role **out, struct error *err) {
    *out = nullptr;
    struct auth_part *part = nullptr;
    if (host != nullptr && auth_part_open(host, &part, err) != status_ok) {
        return status_failed;
    }
    struct auth_role *r = ALLOC(alloc_heap(), struct auth_role, 1);
    *r = (struct auth_role){.stop = netclient_cancel_new(), .part = part};
    if (server_open(args, count, r->stop, true, part, &r->server, err) != status_ok) {
        auth_part_close(part);
        netclient_cancel_unref(r->stop);
        ALLOC_DROP(alloc_heap(), r, 1);
        return status_failed;
    }
    *out = r;
    return status_ok;
}

STATUS enum status auth_role_start(const str *args, size_t count, struct auth_role **out, struct error *err) {
    return role_start(args, count, nullptr, out, err);
}

STATUS enum status auth_role_start_in(const str *args, size_t count, const struct auth_role_host *host,
                                      struct auth_role **out, struct error *err) {
    return role_start(args, count, host, out, err);
}

bool auth_role_pause(struct auth_role *r, struct buf *why) {
    struct auth_server *s = r->server;
    uint64_t deadline = platform_timer_ms() + SERVER_PAUSE_MS;
    struct error err;
    struct serve_server *servers[AUTH_PORTS] = {&s->http, s->pc_serving ? &s->pc_http : nullptr,
                                                s->gateway_serving ? &s->gateway_http : nullptr};
    for (size_t i = 0; i < AUTH_PORTS; i++) {
        uint64_t now = platform_timer_ms();
        if (servers[i] != nullptr && serve_pause(servers[i], now < deadline ? deadline - now : 0, &err) != status_ok) {
            buf_put(why, error_text(&err));
            return false;
        }
    }
    platform_mutex_lock(&s->pause_lock);
    s->paused = true;
    while (s->sweeping && platform_timer_ms() < deadline) {
        (void)platform_cond_wait_ms(&s->swept, &s->pause_lock, deadline - platform_timer_ms());
    }
    bool sweeping = s->sweeping;
    platform_mutex_unlock(&s->pause_lock);
    if (sweeping) {
        buf_put(why, STR("still removing expired records"));
        return false;
    }
    auth_store_pause(s->store);
    return true;
}

void auth_role_resume(struct auth_role *r) {
    struct auth_server *s = r->server;
    struct error err;
    if (auth_store_paused(s->store) && auth_store_resume(s->store, &err) != status_ok) {
        // It can't answer without its store: it ends, saying why.
        const struct logline_field fields[] = {{STR("error"), error_text(&err)}};
        server_log(s, logline_level_error, STR("the store didn't open again after a pause"), fields, 1);
        platform_mutex_lock(&s->pause_lock);
        s->broken = true;
        platform_mutex_unlock(&s->pause_lock);
        netclient_cancel_cancel(r->stop);
        auth_part_ended(r->part);
        return;
    }
    platform_mutex_lock(&s->pause_lock);
    s->paused = false;
    platform_mutex_unlock(&s->pause_lock);
    serve_resume(&s->http);
    if (s->pc_serving) {
        serve_resume(&s->pc_http);
    }
    if (s->gateway_serving) {
        serve_resume(&s->gateway_http);
    }
}

int auth_role_wait(struct auth_role *r) {
    int code = server_wait(r->server);
    platform_mutex_lock(&r->server->pause_lock);
    bool broken = r->server->broken;
    platform_mutex_unlock(&r->server->pause_lock);
    return broken ? 1 : code;
}

void auth_role_stop(struct auth_role *r) {
    netclient_cancel_cancel(r->stop);
}

void auth_role_free(struct auth_role *r) {
    if (r == nullptr) {
        return;
    }
    auth_server_free(r->server);
    auth_part_close(r->part);
    netclient_cancel_unref(r->stop);
    ALLOC_DROP(alloc_heap(), r, 1);
}
