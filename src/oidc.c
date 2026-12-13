// The OIDC provider (ORD-1174 piece 6; auth-service's Better Auth oauth-provider plugin): the
// romaine.life apps (Grafana, Argo CD, Forgejo, OpenBao, Chess Tactics and the rest) sign people in
// through auth with OAuth 2.0's authorization code (RFC 6749 4.1), PKCE (RFC 7636) and OpenID
// Connect Core.
//
//   1. The app sends the browser to GET /api/auth/oauth2/authorize with its client_id, a registered
//      redirect_uri, the scopes, a state, a nonce and an S256 code_challenge. A browser not signed
//      in signs in (the sign-in page, or PC sign-in for a client that signs in with Microsoft alone)
//      and comes back to the same request. One signed in gets a one-time code, sent to the
//      redirect_uri with the state and this issuer (RFC 9207).
//   2. The app POSTs the code, its code_verifier and the same redirect_uri to
//      /api/auth/oauth2/token, authenticating as the client (its secret, by HTTP Basic or in the
//      form, or none for a public client), and gets an access token and, with openid, an id_token.
//   3. It may read GET /api/auth/oauth2/userinfo with the access token.
//
// The clients are the auth.oauth-client records the importer carried (their secrets as the
// TypeScript service stored them, a SHA-256 in hex). A code is an auth.oauth-code record, an access
// token an auth.oauth-access record, each keyed by the SHA-256 of the secret, so the log holds
// nothing that redeems either; a code is taken (deleted) at its first presenting, valid or not, and
// expired ones of both are swept with the sessions.
#include <string.h>

#include <netclient.h>
#include <psa/crypto.h>

#include "auth/records.h"
#include "auth_internal.h"

enum : int64_t {
    OIDC_CODE_LIFE_S = 10 * 60,          // the plugin's codeExpiresIn
    OIDC_ACCESS_LIFE_S = 60 * 60,        // accessTokenExpiresIn
    OIDC_ID_TOKEN_LIFE_S = 10 * 60 * 60, // idTokenExpiresIn
};
enum : size_t {
    OIDC_SECRET_BYTES = 32,
};

#define OIDC_AUTHORIZE_PATH "/api/auth/oauth2/authorize"

// The scopes a client may ask for when its record names none.
static const char *const oidc_scopes[] = {"openid", "email", "profile", "offline_access"};

// Clients whose people sign in with Microsoft alone: a browser not signed in tries PC sign-in, whose
// sponsor is a Microsoft account, and then Microsoft (oidc-login-provider.ts's
// SINGLE_PROVIDER_OIDC_CLIENTS).
static const char *const oidc_microsoft_only[] = {"chess-tactics"};

struct auth_oidc {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_signer *signer;
    struct buf issuer;
    auth_clock_fn *now;
    void *now_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

static int64_t oidc_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

struct auth_oidc *auth_oidc_new(const struct auth_oidc_options *o) {
    struct auth_oidc *p = ALLOC(alloc_heap(), struct auth_oidc, 1);
    *p = (struct auth_oidc){.store = o->store,
                            .sessions = o->sessions,
                            .signer = o->signer,
                            .now = oidc_system_now,
                            .log = o->log,
                            .log_ctx = o->log_ctx};
    buf_init(&p->issuer, alloc_heap());
    str issuer = o->issuer;
    while (issuer.len > 0 && issuer.ptr[issuer.len - 1] == '/') {
        issuer.len--;
    }
    buf_put(&p->issuer, issuer);
    return p;
}

void auth_oidc_free(struct auth_oidc *p) {
    if (p == nullptr) {
        return;
    }
    buf_drop(&p->issuer);
    ALLOC_DROP(alloc_heap(), p, 1);
}

void auth_oidc_set_clock(struct auth_oidc *p, auth_clock_fn *now, void *ctx) {
    p->now = now;
    p->now_ctx = ctx;
}

static void oidc_log(struct auth_oidc *p, enum logline_level level, const char *msg, const char *name, str value,
                     const char *name2, str value2) {
    if (p->log == nullptr) {
        return;
    }
    const struct logline_field fields[] = {{str_from(name), value}, {str_from(name2 == nullptr ? "" : name2), value2}};
    p->log(p->log_ctx, level, str_from(msg), fields, name2 == nullptr ? 1 : 2);
}

// ---- discovery

static void oidc_endpoint(struct buf *out, const struct auth_oidc *p, const char *key, const char *path) {
    buf_put(out, STR(",\""));
    buf_put(out, str_from(key));
    buf_put(out, STR("\":\""));
    buf_put(out, buf_str(&p->issuer));
    buf_put(out, str_from(path));
    buf_put_byte(out, '"');
}

void auth_oidc_discovery(const struct auth_oidc *p, struct buf *out) {
    buf_put(out, STR("{\"issuer\":"));
    auth_json_string(out, buf_str(&p->issuer));
    oidc_endpoint(out, p, "jwks_uri", "/api/auth/jwks");
    oidc_endpoint(out, p, "authorization_endpoint", OIDC_AUTHORIZE_PATH);
    oidc_endpoint(out, p, "token_endpoint", "/api/auth/oauth2/token");
    oidc_endpoint(out, p, "userinfo_endpoint", "/api/auth/oauth2/userinfo");
    buf_put(out, STR(",\"id_token_signing_alg_values_supported\":[\"RS256\"],\"subject_types_supported\":[\"public\"],"
                     "\"response_types_supported\":[\"code\"],\"response_modes_supported\":[\"query\"],"
                     "\"grant_types_supported\":[\"authorization_code\"],"
                     "\"code_challenge_methods_supported\":[\"S256\"],"
                     "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\","
                     "\"none\"],"
                     "\"scopes_supported\":[\"openid\",\"profile\",\"email\",\"offline_access\"],"
                     "\"prompt_values_supported\":[\"none\",\"login\",\"create\"],"
                     "\"authorization_response_iss_parameter_supported\":true}"));
}

// ---- parameters

// A parameter of a query or a form, read by oidc_params. A value sent empty is one left out (RFC
// 6749 3.1).
struct oidc_param {
    const char *name;
    struct buf value;
    bool seen;
};

static void oidc_params_init(struct oidc_param *params, size_t count) {
    for (size_t i = 0; i < count; i++) {
        buf_init(&params[i].value, alloc_heap());
        params[i].seen = false;
    }
}

static void oidc_params_drop(struct oidc_param *params, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (params[i].value.cap > 0) {
            memset(params[i].value.ptr, 0, params[i].value.cap);
        }
        buf_drop(&params[i].value);
    }
}

// Each of params' values in text (name=value pairs joined by '&', form-escaped). false when one is
// escaped wrongly or comes twice (RFC 6749 3.1, 3.2: none may be sent more than once).
static bool oidc_params(str text, struct oidc_param *params, size_t count) {
    struct buf name, value;
    buf_init(&name, alloc_heap());
    buf_init(&value, alloc_heap());
    bool ok = true;
    while (ok && text.len > 0) {
        size_t amp = str_find(text, STR("&"));
        str pair = str_slice(text, 0, amp);
        text = amp < text.len ? str_slice(text, amp + 1, text.len) : (str){};
        if (pair.len == 0) {
            continue;
        }
        size_t eq = str_find(pair, STR("="));
        buf_clear(&name);
        buf_clear(&value);
        ok = auth_query_unescape(str_slice(pair, 0, eq), &name) &&
             auth_query_unescape(eq < pair.len ? str_slice(pair, eq + 1, pair.len) : STR(""), &value);
        for (size_t i = 0; ok && i < count; i++) {
            if (value.len > 0 && str_eq(buf_str(&name), str_from(params[i].name))) {
                ok = !params[i].seen;
                params[i].seen = true;
                buf_put(&params[i].value, buf_str(&value));
            }
        }
    }
    if (value.cap > 0) {
        memset(value.ptr, 0, value.cap);
    }
    buf_drop(&value);
    buf_drop(&name);
    return ok;
}

// Whether s is printable ASCII without a space: what a URL sent in a Location header may hold.
static bool oidc_printable(str s) {
    for (size_t i = 0; i < s.len; i++) {
        if (s.ptr[i] <= 0x20 || s.ptr[i] >= 0x7f) {
            return false;
        }
    }
    return s.len > 0;
}

static bool oidc_has(const struct lang_strs *list, str s) {
    for (size_t i = 0; i < list->len; i++) {
        if (str_eq(list->items[i], s)) {
            return true;
        }
    }
    return false;
}

// The scopes in a scope parameter, each once, in order (their strings point into scope).
static void oidc_scope_list(str scope, struct lang_strs *out) {
    while (scope.len > 0) {
        size_t sp = str_find(scope, STR(" "));
        str one = str_slice(scope, 0, sp);
        scope = sp < scope.len ? str_slice(scope, sp + 1, scope.len) : (str){};
        if (one.len > 0 && !oidc_has(out, one)) {
            lang_strs_push(alloc_heap(), out, one);
        }
    }
}

// Whether a client may be given scope: one its record names, or, when it names none, one of the
// provider's.
static bool oidc_scope_allowed(const struct auth_rec_oauth_client *c, str scope) {
    if (c->scopes.len > 0) {
        return oidc_has(&c->scopes, scope);
    }
    for (size_t i = 0; i < sizeof oidc_scopes / sizeof oidc_scopes[0]; i++) {
        if (str_eq(scope, str_from(oidc_scopes[i]))) {
            return true;
        }
    }
    return false;
}

static void oidc_scope_join(struct buf *out, const struct lang_strs *scopes) {
    for (size_t i = 0; i < scopes->len; i++) {
        if (i > 0) {
            buf_put_byte(out, ' ');
        }
        buf_put(out, scopes->items[i]);
    }
}

// The client whose client_id is id into *c; *found false when there's none.
STATUS static enum status oidc_client(struct auth_oidc *p, str id, struct auth_rec_oauth_client *c, bool *found,
                                      struct error *err) {
    uint64_t version = 0;
    return auth_store_get(p->store, auth_record_oauth_client, id, c, &version, found, err);
}

// Whether uri is one of the client's redirect_uris, exactly as registered.
static bool oidc_redirect_registered(const struct auth_rec_oauth_client *c, str uri) {
    return oidc_printable(uri) && oidc_has(&c->redirect_uris, uri);
}

// ---- the authorize request, in the browser

enum : uint8_t {
    AZ_CLIENT_ID,
    AZ_RESPONSE_TYPE,
    AZ_REDIRECT_URI,
    AZ_SCOPE,
    AZ_STATE,
    AZ_NONCE,
    AZ_CHALLENGE,
    AZ_METHOD,
    AZ_PROMPT,
    AZ_LOGIN_AFTER,
    AZ_REQUEST,
    AZ_REQUEST_URI,
    AZ_COUNT,
};

static str az(const struct oidc_param *params, size_t i) {
    return buf_str(&params[i].value);
}

static void oidc_redirect(struct auth_server_answer *out, str location) {
    out->status = 302;
    out->content_type = STR("");
    buf_clear(&out->body);
    auth_answer_field(out, STR("Location"), location);
    auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
}

static void oidc_text(struct auth_server_answer *out, uint16_t status, str text) {
    out->status = status;
    out->content_type = STR("text/plain; charset=utf-8");
    buf_clear(&out->body);
    buf_put(&out->body, text);
}

// An error before the redirect_uri is known good: to auth's error page, never to the client.
static void oidc_error_page(struct auth_oidc *p, struct auth_server_answer *out, const char *error,
                            const char *description) {
    struct buf location;
    buf_init(&location, alloc_heap());
    buf_put(&location, buf_str(&p->issuer));
    buf_put(&location, STR("/api/auth/error?error="));
    auth_query_escape(&location, str_from(error));
    buf_put(&location, STR("&error_description="));
    auth_query_escape(&location, str_from(description));
    oidc_redirect(out, buf_str(&location));
    buf_drop(&location);
}

// redirect_uri with params added to its query.
static void oidc_redirect_uri(struct buf *location, str redirect_uri) {
    buf_put(location, redirect_uri);
    buf_put_byte(location, str_find(redirect_uri, STR("?")) < redirect_uri.len ? '&' : '?');
}

static void oidc_issuer_and_state(struct auth_oidc *p, struct buf *location, str state) {
    if (state.len > 0) {
        buf_put(location, STR("&state="));
        auth_query_escape(location, state);
    }
    buf_put(location, STR("&iss="));
    auth_query_escape(location, buf_str(&p->issuer));
}

// An error once the redirect_uri is known good: to the client (RFC 6749 4.1.2.1), with the state
// and this issuer.
static void oidc_error_redirect(struct auth_oidc *p, struct auth_server_answer *out, str redirect_uri, str state,
                                const char *error, const char *description) {
    struct buf location;
    buf_init(&location, alloc_heap());
    oidc_redirect_uri(&location, redirect_uri);
    buf_put(&location, STR("error="));
    auth_query_escape(&location, str_from(error));
    buf_put(&location, STR("&error_description="));
    auth_query_escape(&location, str_from(description));
    oidc_issuer_and_state(p, &location, state);
    oidc_redirect(out, buf_str(&location));
    buf_drop(&location);
}

// The prompt values asked for (OIDC Core 3.1.2.1); others are ignored, as the plugin's parsePrompt
// ignored them.
struct oidc_prompt {
    bool none, login, consent, select_account;
    size_t count;
};

static struct oidc_prompt oidc_prompt_read(str prompt) {
    struct oidc_prompt pr = {};
    while (prompt.len > 0) {
        size_t sp = str_find(prompt, STR(" "));
        str one = str_slice(prompt, 0, sp);
        prompt = sp < prompt.len ? str_slice(prompt, sp + 1, prompt.len) : (str){};
        bool known = true;
        if (str_eq(one, STR("none"))) {
            pr.none = true;
        } else if (str_eq(one, STR("login")) || str_eq(one, STR("create"))) {
            // create asks for a new account; signing in with Microsoft or Google makes one.
            pr.login = true;
        } else if (str_eq(one, STR("consent"))) {
            pr.consent = true;
        } else if (str_eq(one, STR("select_account"))) {
            pr.select_account = true;
        } else {
            known = false;
        }
        pr.count += known && one.len > 0 ? 1 : 0;
    }
    return pr;
}

static bool oidc_digits(str s) {
    for (size_t i = 0; i < s.len; i++) {
        if (s.ptr[i] < '0' || s.ptr[i] > '9') {
            return false;
        }
    }
    return s.len > 0 && s.len <= 15;
}

static int64_t oidc_number(str s) {
    int64_t n = 0;
    for (size_t i = 0; i < s.len; i++) {
        n = n * 10 + (s.ptr[i] - '0');
    }
    return n;
}

// Where a browser that must sign in goes: the sign-in page, or PC sign-in for a client whose people
// sign in with Microsoft alone, and then back to this same request. With prompt=login it carries
// login_after, the time now, so that the request is answered only by a session begun since.
static void oidc_sign_in_first(struct auth_oidc *p, const struct oidc_param *params, bool login,
                               struct auth_server_answer *out) {
    static const uint8_t carried[] = {AZ_CLIENT_ID, AZ_RESPONSE_TYPE, AZ_REDIRECT_URI, AZ_SCOPE, AZ_STATE,
                                      AZ_NONCE,     AZ_CHALLENGE,     AZ_METHOD,       AZ_PROMPT};
    struct buf self, location;
    buf_init(&self, alloc_heap());
    buf_init(&location, alloc_heap());
    buf_put(&self, STR(OIDC_AUTHORIZE_PATH));
    char sep = '?';
    for (size_t i = 0; i < sizeof carried / sizeof carried[0]; i++) {
        if (params[carried[i]].seen) {
            buf_put_byte(&self, sep);
            buf_put(&self, str_from(params[carried[i]].name));
            buf_put_byte(&self, '=');
            auth_query_escape(&self, az(params, carried[i]));
            sep = '&';
        }
    }
    if (login) {
        buf_format(&self, "&login_after=%lld", (long long)p->now(p->now_ctx));
    }
    bool microsoft_only = false;
    for (size_t i = 0; i < sizeof oidc_microsoft_only / sizeof oidc_microsoft_only[0]; i++) {
        microsoft_only = microsoft_only || str_eq(az(params, AZ_CLIENT_ID), str_from(oidc_microsoft_only[i]));
    }
    buf_put(&location, microsoft_only ? STR("/pc-sign-in?callbackURL=") : STR("/?callbackURL="));
    auth_query_escape(&location, buf_str(&self));
    oidc_redirect(out, buf_str(&location));
    buf_drop(&location);
    buf_drop(&self);
}

// A new secret (a code or a token) into secret, and the key its record is kept under into key.
STATUS static enum status oidc_secret(struct buf *secret, struct buf *key, struct error *err) {
    uint8_t bytes[OIDC_SECRET_BYTES];
    enum status st = auth_random(bytes, sizeof bytes, err);
    if (st == status_ok) {
        auth_base64(secret, bytes, sizeof bytes, true);
        memset(bytes, 0, sizeof bytes);
        st = auth_hash_key(buf_str(secret), key, err);
    }
    return st;
}

STATUS static enum status oidc_put(struct auth_oidc *p, enum auth_record record, str key, const void *msg,
                                   struct error *err) {
    const struct auth_store_put put = {.record = record, .key = key, .msg = msg};
    enum house_result result = HOUSE_DONE;
    struct buf why;
    buf_init(&why, alloc_heap());
    enum status st = auth_store_change(p->store, &put, 1, &result, &why, err);
    if (st == status_ok && result != HOUSE_DONE) {
        error_set(err, "a new record wasn't kept: %.*s", (int)why.len, why.ptr);
        st = status_failed;
    }
    buf_drop(&why);
    return st;
}

static void oidc_wipe(struct buf *b) {
    if (b->cap > 0) {
        memset(b->ptr, 0, b->cap);
    }
}

// The code, given: kept, and the browser sent to the redirect_uri with it.
static void oidc_give_code(struct auth_oidc *p, const struct oidc_param *params, const struct lang_strs *scopes,
                           const struct auth_signed_in *in, struct auth_server_answer *out) {
    struct buf code, key;
    buf_init(&code, alloc_heap());
    buf_init(&key, alloc_heap());
    struct error err;
    int64_t now = p->now(p->now_ctx);
    enum status st = oidc_secret(&code, &key, &err);
    if (st == status_ok) {
        const struct auth_rec_oauth_code rec = {.client = az(params, AZ_CLIENT_ID),
                                                .redirect_uri = az(params, AZ_REDIRECT_URI),
                                                .scopes = *scopes,
                                                .nonce = az(params, AZ_NONCE),
                                                .code_challenge = az(params, AZ_CHALLENGE),
                                                .user = buf_str(&in->user),
                                                .session = buf_str(&in->session),
                                                .auth_time_ms = in->created_ms,
                                                .created_ms = now * 1000,
                                                .expires_ms = (now + OIDC_CODE_LIFE_S) * 1000};
        st = oidc_put(p, auth_record_oauth_code, buf_str(&key), &rec, &err);
    }
    if (st != status_ok) {
        oidc_log(p, logline_level_error, "authorization failed", "error", str_from(err.text), nullptr, STR(""));
        oidc_text(out, 500, STR("authorization failed"));
    } else {
        oidc_log(p, logline_level_info, "authorization code given", "client", az(params, AZ_CLIENT_ID), "user",
                 buf_str(&in->user));
        struct buf location;
        buf_init(&location, alloc_heap());
        oidc_redirect_uri(&location, az(params, AZ_REDIRECT_URI));
        buf_put(&location, STR("code="));
        auth_query_escape(&location, buf_str(&code));
        oidc_issuer_and_state(p, &location, az(params, AZ_STATE));
        oidc_redirect(out, buf_str(&location));
        oidc_wipe(&location);
        buf_drop(&location);
    }
    oidc_wipe(&code);
    buf_drop(&code);
    buf_drop(&key);
}

// What's wrong with a request whose client and redirect_uri are good, as the error sent back to the
// client, or nullptr when nothing is. scopes gets the scopes granted.
static const char *oidc_request_problem(const struct auth_rec_oauth_client *c, const struct oidc_param *params,
                                        struct oidc_prompt pr, struct lang_strs *scopes, const char **description) {
    if (pr.none && pr.count > 1) {
        *description = "prompt=none can't be asked with another prompt";
        return "invalid_request";
    }
    oidc_scope_list(az(params, AZ_SCOPE), scopes);
    for (size_t i = 0; i < scopes->len; i++) {
        if (!oidc_scope_allowed(c, scopes->items[i])) {
            *description = "a scope asked for isn't one this client may have";
            return "invalid_scope";
        }
    }
    if (!params[AZ_SCOPE].seen) {
        // None asked for: every one the client may have, as the plugin gave them.
        if (c->scopes.len > 0) {
            for (size_t i = 0; i < c->scopes.len; i++) {
                lang_strs_push(alloc_heap(), scopes, c->scopes.items[i]);
            }
        } else {
            for (size_t i = 0; i < sizeof oidc_scopes / sizeof oidc_scopes[0]; i++) {
                lang_strs_push(alloc_heap(), scopes, str_from(oidc_scopes[i]));
            }
        }
    }
    // PKCE for every client, as each was registered with requirePKCE.
    if (!params[AZ_CHALLENGE].seen || !params[AZ_METHOD].seen) {
        if (c->public) {
            *description = "pkce is required for public clients";
        } else if (oidc_has(scopes, STR("offline_access"))) {
            *description = "pkce is required when requesting offline_access scope";
        } else {
            *description = "pkce is required for this client";
        }
        return "invalid_request";
    }
    if (!str_eq(az(params, AZ_METHOD), STR("S256"))) {
        *description = "invalid code_challenge method, only S256 is supported";
        return "invalid_request";
    }
    if (!auth_pkce_text(az(params, AZ_CHALLENGE), false)) {
        *description = "code_challenge must be base64url text, 43-128 characters";
        return "invalid_request";
    }
    if (params[AZ_LOGIN_AFTER].seen && !oidc_digits(az(params, AZ_LOGIN_AFTER))) {
        *description = "login_after must be a Unix time";
        return "invalid_request";
    }
    return nullptr;
}

static void oidc_authorize(struct auth_oidc *p, const struct auth_server_request *req,
                           struct auth_server_answer *out) {
    struct oidc_param params[AZ_COUNT] = {
        [AZ_CLIENT_ID] = {.name = "client_id"},
        [AZ_RESPONSE_TYPE] = {.name = "response_type"},
        [AZ_REDIRECT_URI] = {.name = "redirect_uri"},
        [AZ_SCOPE] = {.name = "scope"},
        [AZ_STATE] = {.name = "state"},
        [AZ_NONCE] = {.name = "nonce"},
        [AZ_CHALLENGE] = {.name = "code_challenge"},
        [AZ_METHOD] = {.name = "code_challenge_method"},
        [AZ_PROMPT] = {.name = "prompt"},
        [AZ_LOGIN_AFTER] = {.name = "login_after"},
        [AZ_REQUEST] = {.name = "request"},
        [AZ_REQUEST_URI] = {.name = "request_uri"},
    };
    oidc_params_init(params, AZ_COUNT);
    struct auth_rec_oauth_client client = {};
    struct lang_strs scopes = {};
    struct auth_signed_in in = {};
    buf_init(&in.user, alloc_heap());
    buf_init(&in.session, alloc_heap());
    bool parsed = oidc_params(req->query, params, AZ_COUNT);
    struct oidc_prompt pr = oidc_prompt_read(az(params, AZ_PROMPT));
    str redirect_uri = az(params, AZ_REDIRECT_URI);
    str state = az(params, AZ_STATE);
    bool found = false;
    struct error err;
    const char *description = nullptr;
    const char *problem = nullptr;
    if (!parsed) {
        oidc_error_page(p, out, "invalid_request", "a parameter is malformed or sent more than once");
    } else if (params[AZ_REQUEST_URI].seen) {
        oidc_error_page(p, out, "invalid_request_uri", "request_uri not supported");
    } else if (params[AZ_REQUEST].seen) {
        oidc_error_page(p, out, "request_not_supported", "request not supported");
    } else if (!params[AZ_CLIENT_ID].seen) {
        oidc_error_page(p, out, "invalid_client", "client_id is required");
    } else if (!params[AZ_RESPONSE_TYPE].seen) {
        oidc_error_page(p, out, "invalid_request", "response_type is required");
    } else if (pr.select_account) {
        oidc_error_page(p, out, "unsupported_prompt_select_account", "unsupported prompt type");
    } else if (!str_eq(az(params, AZ_RESPONSE_TYPE), STR("code"))) {
        oidc_error_page(p, out, "unsupported_response_type", "unsupported response type");
    } else if (oidc_client(p, az(params, AZ_CLIENT_ID), &client, &found, &err) != status_ok) {
        oidc_log(p, logline_level_error, "authorization failed", "error", str_from(err.text), nullptr, STR(""));
        oidc_text(out, 500, STR("authorization failed"));
    } else if (!found) {
        oidc_error_page(p, out, "invalid_client", "unknown client_id");
    } else if (client.disabled) {
        oidc_error_page(p, out, "client_disabled", "client is disabled");
    } else if (client.grant_types.len > 0 && !oidc_has(&client.grant_types, STR("authorization_code"))) {
        oidc_error_page(p, out, "unauthorized_client",
                        "client is not authorized to use the authorization_code grant");
    } else if (!oidc_redirect_registered(&client, redirect_uri)) {
        oidc_error_page(p, out, "invalid_redirect", "invalid redirect uri");
    } else if ((problem = oidc_request_problem(&client, params, pr, &scopes, &description)) != nullptr) {
        oidc_error_redirect(p, out, redirect_uri, state, problem, description);
    } else if (auth_sessions_signed_in(p->sessions, req, out, &in, &found, &err) != status_ok) {
        oidc_log(p, logline_level_error, "authorization failed", "error", str_from(err.text), nullptr, STR(""));
        oidc_text(out, 500, STR("authorization failed"));
    } else if (!found || (pr.login && !(params[AZ_LOGIN_AFTER].seen &&
                                        in.created_ms >= oidc_number(az(params, AZ_LOGIN_AFTER)) * 1000))) {
        if (pr.none) {
            oidc_error_redirect(p, out, redirect_uri, state, "login_required", "authentication required");
        } else {
            oidc_sign_in_first(p, params, pr.login, out);
        }
    } else if (pr.consent || !client.skip_consent) {
        // No client asks a person's consent: each was registered as the platform's own.
        oidc_error_redirect(p, out, redirect_uri, state, "consent_required", "End-User consent is required");
    } else {
        oidc_give_code(p, params, &scopes, &in, out);
    }
    buf_drop(&in.session);
    buf_drop(&in.user);
    lang_strs_drop(alloc_heap(), &scopes);
    lang_clear(alloc_heap(), &auth_rec_oauth_client_desc, &client);
    oidc_params_drop(params, AZ_COUNT);
}

// ---- the token request, from the client

enum : uint8_t {
    TK_GRANT_TYPE,
    TK_CODE,
    TK_REDIRECT_URI,
    TK_VERIFIER,
    TK_CLIENT_ID,
    TK_CLIENT_SECRET,
    TK_COUNT,
};

// An OAuth error answer (RFC 6749 5.2), with its description when there is one.
static void oidc_oauth_error(struct auth_server_answer *out, uint16_t status, const char *error,
                             const char *description) {
    out->status = status;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
    auth_answer_field(out, STR("Pragma"), STR("no-cache"));
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "error", str_from(error));
    if (description != nullptr) {
        auth_json_str(&j, "error_description", str_from(description));
    }
    auth_json_end(&j);
}

// The client's credentials (RFC 6749 2.3.1): HTTP Basic's, each form-escaped in it, or the form's.
// false, with the error answered, when they are malformed or given both ways.
static bool oidc_credentials(const struct auth_server_request *req, struct oidc_param *params, bool *basic,
                             struct auth_server_answer *out) {
    *basic = false;
    str auth = req->authorization;
    if (auth.len < 6 || !auth_equal_fold_ascii(str_slice(auth, 0, 6), STR("Basic "))) {
        return true;
    }
    *basic = true;
    struct buf decoded, id, secret;
    buf_init(&decoded, alloc_heap());
    buf_init(&id, alloc_heap());
    buf_init(&secret, alloc_heap());
    bool ok = auth_base64_decode(auth_trim_space(str_slice(auth, 6, auth.len)), false, &decoded);
    size_t colon = ok ? str_find(buf_str(&decoded), STR(":")) : 0;
    ok = ok && colon < decoded.len && auth_query_unescape(str_slice(buf_str(&decoded), 0, colon), &id) &&
         auth_query_unescape(str_slice(buf_str(&decoded), colon + 1, decoded.len), &secret) && id.len > 0 &&
         secret.len > 0;
    if (!ok) {
        oidc_oauth_error(out, 401, "invalid_client", "invalid authorization header format");
        out->www_authenticate = STR("Basic realm=\"auth\"");
    } else if (params[TK_CLIENT_SECRET].seen) {
        ok = false;
        oidc_oauth_error(out, 400, "invalid_request", "client credentials were sent two ways");
    } else if (params[TK_CLIENT_ID].seen && !str_eq(az(params, TK_CLIENT_ID), buf_str(&id))) {
        ok = false;
        oidc_oauth_error(out, 400, "invalid_request", "client_id isn't the Authorization header's");
    } else {
        buf_clear(&params[TK_CLIENT_ID].value);
        buf_put(&params[TK_CLIENT_ID].value, buf_str(&id));
        params[TK_CLIENT_ID].seen = true;
        buf_put(&params[TK_CLIENT_SECRET].value, buf_str(&secret));
        params[TK_CLIENT_SECRET].seen = true;
    }
    oidc_wipe(&decoded);
    oidc_wipe(&secret);
    buf_drop(&decoded);
    buf_drop(&id);
    buf_drop(&secret);
    return ok;
}

// Whether secret's SHA-256, in lowercase hex, is stored: how the TypeScript service's
// hashClientSecret kept a client's secret. Compared in constant time.
STATUS static enum status oidc_secret_ok(str secret, str stored, bool *ok, struct error *err) {
    *ok = false;
    uint8_t digest[32];
    size_t len = 0;
    if (netclient_crypto_start(err) != status_ok ||
        psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)secret.ptr, secret.len, digest, sizeof digest, &len) !=
            PSA_SUCCESS) {
        error_set(err, "a client secret couldn't be hashed");
        return status_failed;
    }
    static const char hex[] = "0123456789abcdef";
    if (stored.len == 2 * sizeof digest) {
        uint8_t diff = 0;
        for (size_t i = 0; i < sizeof digest; i++) {
            diff |= (uint8_t)((uint8_t)stored.ptr[2 * i] ^ (uint8_t)hex[digest[i] >> 4]);
            diff |= (uint8_t)((uint8_t)stored.ptr[2 * i + 1] ^ (uint8_t)hex[digest[i] & 15]);
        }
        *ok = diff == 0;
    }
    memset(digest, 0, sizeof digest);
    return status_ok;
}

// The client, authenticated (the plugin's validateClientCredentials): nullptr when it is, else the
// error's description, answered as invalid_client. *failed when the store failed.
static const char *oidc_client_auth(struct auth_oidc *p, str id, const struct oidc_param *params,
                                    struct auth_rec_oauth_client *c, bool *failed, struct error *err) {
    *failed = false;
    bool found = false;
    bool ok = false;
    str secret = az(params, TK_CLIENT_SECRET);
    if (oidc_client(p, id, c, &found, err) != status_ok) {
        *failed = true;
        return "";
    }
    if (!found) {
        return "missing client";
    }
    if (c->disabled) {
        return "client is disabled";
    }
    if (!c->public && secret.len == 0) {
        return "client secret must be provided";
    }
    if (secret.len > 0 && c->client_secret.len == 0) {
        return "public client, client secret should not be received";
    }
    if (secret.len > 0) {
        if (oidc_secret_ok(secret, c->client_secret, &ok, err) != status_ok) {
            *failed = true;
            return "";
        }
        if (!ok) {
            return "invalid client_secret";
        }
    }
    return nullptr;
}

// The code's grant, taken: its record read and deleted, whatever comes of it. *found is false when
// there's none or another exchange took it first; *expired, when it had expired.
STATUS static enum status oidc_take_code(struct auth_oidc *p, str code, struct auth_rec_oauth_code *rec, bool *found,
                                         bool *expired, struct error *err) {
    *found = false;
    *expired = false;
    struct buf key;
    buf_init(&key, alloc_heap());
    uint64_t version = 0;
    enum status st = auth_hash_key(code, &key, err);
    if (st == status_ok) {
        st = auth_store_get(p->store, auth_record_oauth_code, buf_str(&key), rec, &version, found, err);
    }
    if (st == status_ok && *found) {
        const struct auth_store_put put = {.record = auth_record_oauth_code, .key = buf_str(&key), .version = version};
        enum house_result result = HOUSE_DONE;
        struct buf why;
        buf_init(&why, alloc_heap());
        st = auth_store_change(p->store, &put, 1, &result, &why, err);
        buf_drop(&why);
        *found = st == status_ok && result == HOUSE_DONE;
        *expired = rec->expires_ms <= p->now(p->now_ctx) * 1000;
    }
    buf_drop(&key);
    return st;
}

// The person's claims for the scopes (the plugin's userNormalClaims, then platformClaims): written
// into j for userinfo, or as name and JSON pairs for an id_token.
struct oidc_claims {
    struct auth_pair pairs[6];
    size_t pair_count;
    struct auth_pair json[4];
    size_t json_count;
    struct buf given, groups, apps;
};

static void oidc_claims_make(struct oidc_claims *cl, const struct auth_rec_user *u, const struct lang_strs *scopes) {
    *cl = (struct oidc_claims){};
    buf_init(&cl->given, alloc_heap());
    buf_init(&cl->groups, alloc_heap());
    buf_init(&cl->apps, alloc_heap());
    if (oidc_has(scopes, STR("profile"))) {
        cl->pairs[cl->pair_count++] = (struct auth_pair){STR("name"), u->name};
        if (u->image.len > 0) {
            cl->pairs[cl->pair_count++] = (struct auth_pair){STR("picture"), u->image};
        }
        // given_name and family_name only for a name of two words or more: the last is the family's.
        size_t n = 0;
        str rest = u->name;
        while (rest.len > 0) {
            size_t sp = str_find(rest, STR(" "));
            str one = str_slice(rest, 0, sp);
            rest = sp < rest.len ? str_slice(rest, sp + 1, rest.len) : (str){};
            n += one.len > 0 ? 1 : 0;
        }
        if (n > 1) {
            rest = u->name;
            str last = {};
            size_t seen = 0;
            while (rest.len > 0) {
                size_t sp = str_find(rest, STR(" "));
                str one = str_slice(rest, 0, sp);
                rest = sp < rest.len ? str_slice(rest, sp + 1, rest.len) : (str){};
                if (one.len == 0) {
                    continue;
                }
                seen++;
                if (seen < n) {
                    if (cl->given.len > 0) {
                        buf_put_byte(&cl->given, ' ');
                    }
                    buf_put(&cl->given, one);
                } else {
                    last = one;
                }
            }
            cl->pairs[cl->pair_count++] = (struct auth_pair){STR("given_name"), buf_str(&cl->given)};
            cl->pairs[cl->pair_count++] = (struct auth_pair){STR("family_name"), last};
        }
    }
    if (oidc_has(scopes, STR("email"))) {
        cl->pairs[cl->pair_count++] = (struct auth_pair){STR("email"), u->email};
        cl->json[cl->json_count++] =
            (struct auth_pair){STR("email_verified"), u->email_verified ? STR("true") : STR("false")};
    }
    cl->pairs[cl->pair_count++] = (struct auth_pair){STR("role"), u->role};
    buf_put_byte(&cl->groups, '[');
    auth_json_string(&cl->groups, u->role);
    buf_put_byte(&cl->groups, ']');
    cl->json[cl->json_count++] = (struct auth_pair){STR("groups"), buf_str(&cl->groups)};
    auth_user_apps(u->apps, &cl->apps);
    cl->json[cl->json_count++] = (struct auth_pair){STR("apps"), buf_str(&cl->apps)};
}

static void oidc_claims_drop(struct oidc_claims *cl) {
    buf_drop(&cl->given);
    buf_drop(&cl->groups);
    buf_drop(&cl->apps);
}

// The id_token (OIDC Core 2): the person's claims, auth_time, acr and the nonce, for the client.
STATUS static enum status oidc_id_token(struct auth_oidc *p, const struct auth_rec_oauth_code *code,
                                        const struct auth_rec_user *u, struct buf *out, struct error *err) {
    struct oidc_claims cl;
    oidc_claims_make(&cl, u, &code->scopes);
    struct buf auth_time;
    buf_init(&auth_time, alloc_heap());
    buf_format(&auth_time, "%lld", (long long)(code->auth_time_ms / 1000));
    struct auth_pair pairs[8];
    size_t n = 0;
    for (size_t i = 0; i < cl.pair_count; i++) {
        pairs[n++] = cl.pairs[i];
    }
    pairs[n++] = (struct auth_pair){STR("acr"), STR("urn:mace:incommon:iap:bronze")};
    if (code->nonce.len > 0) {
        pairs[n++] = (struct auth_pair){STR("nonce"), code->nonce};
    }
    struct auth_pair json[5];
    size_t m = 0;
    for (size_t i = 0; i < cl.json_count; i++) {
        json[m++] = cl.json[i];
    }
    json[m++] = (struct auth_pair){STR("auth_time"), buf_str(&auth_time)};
    int64_t exp = 0;
    enum status st =
        auth_signer_sign_json(p->signer, code->user, code->client, OIDC_ID_TOKEN_LIFE_S, pairs, n, json, m, out, &exp,
                              err);
    buf_drop(&auth_time);
    oidc_claims_drop(&cl);
    return st;
}

static void oidc_code_grant(struct auth_oidc *p, struct oidc_param *params, struct auth_server_answer *out) {
    struct auth_rec_oauth_code code = {};
    struct auth_rec_oauth_client client = {};
    struct auth_rec_user person = {};
    struct buf access, key, id_token;
    buf_init(&access, alloc_heap());
    buf_init(&key, alloc_heap());
    buf_init(&id_token, alloc_heap());
    bool found = false, expired = false, pkce = false, failed = false, live = false;
    uint64_t version = 0;
    struct error err;
    const char *refused = nullptr;
    str client_id = az(params, TK_CLIENT_ID);
    if (!params[TK_CLIENT_ID].seen) {
        oidc_oauth_error(out, 400, "invalid_request", "client_id is required");
    } else if (!params[TK_CODE].seen) {
        oidc_oauth_error(out, 400, "invalid_request", "code is required");
    } else if (!params[TK_REDIRECT_URI].seen) {
        oidc_oauth_error(out, 400, "invalid_request", "redirect_uri is required");
    } else if (!params[TK_VERIFIER].seen) {
        oidc_oauth_error(out, 400, "invalid_request", "code_verifier is required");
    } else if (oidc_take_code(p, az(params, TK_CODE), &code, &found, &expired, &err) != status_ok) {
        failed = true;
    } else if (!found) {
        oidc_oauth_error(out, 400, "invalid_grant", "invalid code");
    } else if (expired) {
        oidc_oauth_error(out, 400, "invalid_grant", "code expired");
    } else if (!str_eq(code.client, client_id)) {
        oidc_oauth_error(out, 400, "invalid_grant", "code was issued to another client");
    } else if (!str_eq(code.redirect_uri, az(params, TK_REDIRECT_URI))) {
        oidc_oauth_error(out, 400, "invalid_grant", "redirect_uri mismatch");
    } else if ((refused = oidc_client_auth(p, client_id, params, &client, &failed, &err)) != nullptr) {
        if (!failed) {
            oidc_oauth_error(out, 401, "invalid_client", refused);
        }
    } else if (client.grant_types.len > 0 && !oidc_has(&client.grant_types, STR("authorization_code"))) {
        oidc_oauth_error(out, 400, "unauthorized_client",
                         "client is not authorized to use grant type authorization_code");
    } else if (auth_pkce_ok(az(params, TK_VERIFIER), code.code_challenge, &pkce, &err) != status_ok) {
        failed = true;
    } else if (!pkce) {
        oidc_oauth_error(out, 400, "invalid_grant", "PKCE verification failed");
    } else if (auth_store_get(p->store, auth_record_user, code.user, &person, &version, &found, &err) != status_ok) {
        failed = true;
    } else if (!found) {
        oidc_oauth_error(out, 400, "invalid_grant", "user no longer exists");
    } else if (auth_sessions_live(p->sessions, code.session, &live, &err) != status_ok) {
        failed = true;
    } else if (!live) {
        oidc_oauth_error(out, 400, "invalid_grant", "session no longer exists");
    } else if (oidc_has(&code.scopes, STR("openid")) &&
               oidc_id_token(p, &code, &person, &id_token, &err) != status_ok) {
        failed = true;
    } else if (oidc_secret(&access, &key, &err) != status_ok) {
        failed = true;
    } else {
        int64_t now = p->now(p->now_ctx);
        const struct auth_rec_oauth_access rec = {.client = client_id,
                                                  .user = code.user,
                                                  .scopes = code.scopes,
                                                  .session = code.session,
                                                  .created_ms = now * 1000,
                                                  .expires_ms = (now + OIDC_ACCESS_LIFE_S) * 1000};
        if (oidc_put(p, auth_record_oauth_access, buf_str(&key), &rec, &err) != status_ok) {
            failed = true;
        } else {
            oidc_log(p, logline_level_info, "oauth tokens given", "client", client_id, "user", code.user);
            struct buf scope;
            buf_init(&scope, alloc_heap());
            oidc_scope_join(&scope, &code.scopes);
            out->status = 200;
            out->content_type = STR("application/json");
            buf_clear(&out->body);
            auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
            auth_answer_field(out, STR("Pragma"), STR("no-cache"));
            struct auth_json j;
            auth_json_begin(&j, &out->body);
            auth_json_str(&j, "access_token", buf_str(&access));
            auth_json_str(&j, "token_type", STR("Bearer"));
            auth_json_i64(&j, "expires_in", OIDC_ACCESS_LIFE_S);
            auth_json_i64(&j, "expires_at", now + OIDC_ACCESS_LIFE_S);
            auth_json_str(&j, "scope", buf_str(&scope));
            if (id_token.len > 0) {
                auth_json_str(&j, "id_token", buf_str(&id_token));
            }
            auth_json_end(&j);
            buf_drop(&scope);
        }
    }
    if (failed) {
        oidc_log(p, logline_level_error, "oauth token failed", "error", str_from(err.text), nullptr, STR(""));
        oidc_oauth_error(out, 500, "server_error", "failed to issue tokens");
    }
    oidc_wipe(&access);
    buf_drop(&access);
    buf_drop(&key);
    buf_drop(&id_token);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &person);
    lang_clear(alloc_heap(), &auth_rec_oauth_client_desc, &client);
    lang_clear(alloc_heap(), &auth_rec_oauth_code_desc, &code);
}

static bool oidc_form(str content_type) {
    str form = STR("application/x-www-form-urlencoded");
    if (content_type.len < form.len || !auth_equal_fold_ascii(str_slice(content_type, 0, form.len), form)) {
        return false;
    }
    return content_type.len == form.len || content_type.ptr[form.len] == ';' || content_type.ptr[form.len] == ' ';
}

static void oidc_token(struct auth_oidc *p, const struct auth_server_request *req, struct auth_server_answer *out) {
    struct oidc_param params[TK_COUNT] = {
        [TK_GRANT_TYPE] = {.name = "grant_type"},       [TK_CODE] = {.name = "code"},
        [TK_REDIRECT_URI] = {.name = "redirect_uri"},   [TK_VERIFIER] = {.name = "code_verifier"},
        [TK_CLIENT_ID] = {.name = "client_id"},         [TK_CLIENT_SECRET] = {.name = "client_secret"},
    };
    oidc_params_init(params, TK_COUNT);
    bool basic = false;
    if (!oidc_form(req->content_type)) {
        oidc_oauth_error(out, 400, "invalid_request", "the body must be application/x-www-form-urlencoded");
    } else if (!oidc_params(req->body, params, TK_COUNT)) {
        oidc_oauth_error(out, 400, "invalid_request", "a parameter is malformed or sent more than once");
    } else if (!oidc_credentials(req, params, &basic, out)) {
        // answered
    } else if (!params[TK_GRANT_TYPE].seen) {
        oidc_oauth_error(out, 400, "unsupported_grant_type", "missing required grant_type");
    } else if (!str_eq(az(params, TK_GRANT_TYPE), STR("authorization_code"))) {
        oidc_oauth_error(out, 400, "unsupported_grant_type", "unsupported grant_type");
    } else {
        oidc_code_grant(p, params, out);
    }
    if (out->status == 401 && basic) {
        out->www_authenticate = STR("Basic realm=\"auth\"");
    }
    oidc_params_drop(params, TK_COUNT);
}

// ---- userinfo, from the client

static void oidc_bearer_refused(struct auth_server_answer *out, const char *error, const char *description) {
    out->status = 401;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
    if (error == nullptr) {
        // No token at all: no error code (RFC 6750 3.1).
        out->www_authenticate = STR("Bearer");
        buf_put(&out->body, STR("{\"error\":\"invalid_request\",\"error_description\":\"authorization header not "
                                "found\"}"));
        return;
    }
    out->www_authenticate = STR("Bearer error=\"invalid_token\"");
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "error", str_from(error));
    auth_json_str(&j, "error_description", str_from(description));
    auth_json_end(&j);
}

static void oidc_userinfo(struct auth_oidc *p, const struct auth_server_request *req, struct auth_server_answer *out) {
    str auth = req->authorization;
    str token = auth.len > 7 && auth_equal_fold_ascii(str_slice(auth, 0, 7), STR("Bearer "))
                    ? auth_trim_space(str_slice(auth, 7, auth.len))
                    : STR("");
    struct auth_rec_oauth_access access = {};
    struct auth_rec_oauth_client client = {};
    struct auth_rec_user person = {};
    struct buf key;
    buf_init(&key, alloc_heap());
    bool found = false, client_found = false;
    uint64_t version = 0;
    struct error err;
    enum status st = status_ok;
    if (token.len == 0) {
        oidc_bearer_refused(out, nullptr, nullptr);
    } else if ((st = auth_hash_key(token, &key, &err)) != status_ok ||
               (st = auth_store_get(p->store, auth_record_oauth_access, buf_str(&key), &access, &version, &found,
                                    &err)) != status_ok) {
    } else if (!found || access.expires_ms <= p->now(p->now_ctx) * 1000) {
        oidc_bearer_refused(out, "invalid_token", "the access token isn't one, or has expired");
    } else if ((st = oidc_client(p, access.client, &client, &client_found, &err)) != status_ok) {
    } else if (!client_found || client.disabled) {
        oidc_bearer_refused(out, "invalid_token", "the access token's client is gone or disabled");
    } else if (!oidc_has(&access.scopes, STR("openid"))) {
        out->status = 403;
        out->content_type = STR("application/json");
        out->www_authenticate = STR("Bearer error=\"insufficient_scope\", scope=\"openid\"");
        buf_put(&out->body, STR("{\"error\":\"insufficient_scope\",\"error_description\":\"Missing required scope\"}"));
    } else if ((st = auth_store_get(p->store, auth_record_user, access.user, &person, &version, &found, &err)) !=
               status_ok) {
    } else if (!found) {
        oidc_bearer_refused(out, "invalid_token", "user not found");
    } else {
        struct oidc_claims cl;
        oidc_claims_make(&cl, &person, &access.scopes);
        out->status = 200;
        out->content_type = STR("application/json");
        buf_clear(&out->body);
        auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
        struct auth_json j;
        auth_json_begin(&j, &out->body);
        auth_json_str(&j, "sub", access.user);
        // Each name is a literal, so its pointer is a C string.
        for (size_t i = 0; i < cl.pair_count; i++) {
            auth_json_str(&j, cl.pairs[i].name.ptr, cl.pairs[i].value);
        }
        for (size_t i = 0; i < cl.json_count; i++) {
            auth_json_raw(&j, cl.json[i].name.ptr, cl.json[i].value);
        }
        auth_json_end(&j);
        oidc_claims_drop(&cl);
    }
    if (st != status_ok) {
        oidc_log(p, logline_level_error, "userinfo failed", "error", str_from(err.text), nullptr, STR(""));
        out->status = 500;
        out->content_type = STR("application/json");
        buf_clear(&out->body);
        buf_put(&out->body, STR("{\"error\":\"server_error\"}"));
    }
    buf_drop(&key);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &person);
    lang_clear(alloc_heap(), &auth_rec_oauth_client_desc, &client);
    lang_clear(alloc_heap(), &auth_rec_oauth_access_desc, &access);
}

void auth_oidc_answer(struct auth_oidc *p, enum auth_oidc_route route, const struct auth_server_request *req,
                      struct auth_server_answer *out) {
    switch (route) {
    case auth_oidc_authorize:
        oidc_authorize(p, req, out);
        return;
    case auth_oidc_token:
        oidc_token(p, req, out);
        return;
    case auth_oidc_userinfo:
        oidc_userinfo(p, req, out);
        return;
    }
}

static int64_t oidc_code_expires_ms(const void *msg) {
    return ((const struct auth_rec_oauth_code *)msg)->expires_ms;
}

static int64_t oidc_access_expires_ms(const void *msg) {
    return ((const struct auth_rec_oauth_access *)msg)->expires_ms;
}

STATUS enum status auth_oidc_sweep(struct auth_oidc *p, uint32_t *removed, struct error *err) {
    int64_t now_ms = p->now(p->now_ctx) * 1000;
    uint32_t codes = 0, tokens = 0;
    enum status st = auth_store_sweep(p->store, auth_record_oauth_code, now_ms, oidc_code_expires_ms, &codes, err);
    if (st == status_ok) {
        st = auth_store_sweep(p->store, auth_record_oauth_access, now_ms, oidc_access_expires_ms, &tokens, err);
    }
    *removed = codes + tokens;
    return st;
}
