// The CLI's personal sign-in (ORD-1174 piece 5; auth-service's /api/auth/cli/user-login and
// user-token): a native app on a person's machine gets that person's own token, as RFC 8252 has a
// native app sign in, with PKCE (RFC 7636). Its callers are `romaine-auth user-login` (client.c)
// and shell-config-profile-2's homepage-bookmarks.
//
//   1. The app listens on a loopback port and opens the browser at GET /api/auth/cli/user-login
//      with its redirect_uri there, a state, and an S256 code_challenge.
//   2. A browser not signed in goes to PC sign-in (/pc-sign-in, which falls back to Microsoft) and
//      comes back here. One signed in, as an approved person, gets a one-time code, sent to the
//      redirect_uri with the state.
//   3. The app POSTs the code, its code_verifier and the same redirect_uri to
//      /api/auth/cli/user-token and gets the person's token, good for a day, in the answer: it never
//      travels through the browser.
//
// A code is an auth.user-login record keyed by the code's SHA-256, taken (deleted) at its first
// presenting, valid or not; expired ones are swept with the sessions.
#include <serve.h>
#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"
#include "base/ascii.h"

enum : int64_t {
    USER_LOGIN_CODE_LIFE_S = 5 * 60,
    USER_LOGIN_TOKEN_TTL_S = 24 * 60 * 60,
};
enum : size_t {
    USER_LOGIN_CODE_BYTES = 32,
    USER_LOGIN_STATE_MAX = 500,
};

#define USER_LOGIN_PATH "/api/auth/cli/user-login"

struct auth_user_login {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_signer *signer;
    struct buf public_url; // where user-login is, for the way back from signing in
    auth_clock_fn *now;
    void *now_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

static int64_t user_login_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

struct auth_user_login *auth_user_login_new(const struct auth_user_login_options *o) {
    struct auth_user_login *u = ALLOC(alloc_heap(), struct auth_user_login, 1);
    *u = (struct auth_user_login){.store = o->store,
                                  .sessions = o->sessions,
                                  .signer = o->signer,
                                  .now = user_login_system_now,
                                  .log = o->log,
                                  .log_ctx = o->log_ctx};
    buf_init(&u->public_url, alloc_heap());
    str public_url = o->public_url;
    while (public_url.len > 0 && public_url.ptr[public_url.len - 1] == '/') {
        public_url.len--;
    }
    buf_put(&u->public_url, public_url);
    return u;
}

void auth_user_login_free(struct auth_user_login *u) {
    if (u == nullptr) {
        return;
    }
    buf_drop(&u->public_url);
    ALLOC_DROP(alloc_heap(), u, 1);
}

void auth_user_login_set_clock(struct auth_user_login *u, auth_clock_fn *now, void *ctx) {
    u->now = now;
    u->now_ctx = ctx;
}

static void user_login_log(struct auth_user_login *u, enum logline_level level, const char *msg, const char *name,
                           str value, const char *name2, str value2) {
    if (u->log == nullptr) {
        return;
    }
    const struct logline_field fields[] = {{str_from(name), value}, {str_from(name2 == nullptr ? "" : name2), value2}};
    u->log(u->log_ctx, level, str_from(msg), fields, name2 == nullptr ? 1 : 2);
}

static bool user_login_approved(str role) {
    return str_eq(role, STR("admin")) || str_eq(role, STR("user"));
}

static bool user_login_digits(str s) {
    for (size_t i = 0; i < s.len; i++) {
        if (s.ptr[i] < '0' || s.ptr[i] > '9') {
            return false;
        }
    }
    return s.len > 0;
}

// A loopback callback (RFC 8252 7.3) as TypeScript's validateLoopbackRedirectUri took it, its
// messages kept: http, no userinfo, an explicit port, and localhost, 127.0.0.1 or [::1]. Stricter in
// three ways, since the code is sent there in a Location header and the app gets it back exactly:
// printable ASCII alone, no fragment (RFC 6749 3.1.2), and no query, so the code and state are the
// query's only parameters. The host is taken only as written (not 127.1, say), and the port as a
// number from 1 to 65535 other than 80, which a URL parser drops as http's default.
const char *auth_user_login_redirect_problem(str uri) {
    if (uri.len == 0) {
        return "redirect_uri is required";
    }
    for (size_t i = 0; i < uri.len; i++) {
        if (uri.ptr[i] <= 0x20 || uri.ptr[i] >= 0x7f) {
            return "redirect_uri must be printable ASCII";
        }
    }
    size_t sep = str_find(uri, STR("://"));
    if (sep == uri.len || sep == 0) {
        return "redirect_uri must be an absolute URL";
    }
    if (!ascii_same_fold(str_slice(uri, 0, sep), STR("http"))) {
        return "redirect_uri must use http";
    }
    if (str_find(uri, STR("#")) < uri.len) {
        return "redirect_uri must not have a fragment";
    }
    str rest = str_slice(uri, sep + 3, uri.len);
    size_t end = 0;
    while (end < rest.len && rest.ptr[end] != '/' && rest.ptr[end] != '?') {
        end++;
    }
    str authority = str_slice(rest, 0, end);
    if (str_find(authority, STR("@")) < authority.len) {
        return "redirect_uri must not contain credentials";
    }
    if (str_find(rest, STR("?")) < rest.len) {
        return "redirect_uri must not have a query";
    }
    size_t colon = authority.len;
    if (authority.len > 0 && authority.ptr[0] == '[') {
        size_t close = str_find(authority, STR("]"));
        colon = close == authority.len ? authority.len : close + 1;
        if (colon < authority.len && authority.ptr[colon] != ':') {
            return "redirect_uri must be an absolute URL";
        }
    } else {
        for (size_t i = 0; i < authority.len; i++) {
            if (authority.ptr[i] == ':') {
                colon = i;
            }
        }
    }
    str host = str_slice(authority, 0, colon);
    str port = colon < authority.len ? str_slice(authority, colon + 1, authority.len) : STR("");
    if (host.len == 0) {
        return "redirect_uri must be an absolute URL";
    }
    int64_t number = 0;
    if (user_login_digits(port) && port.len <= 5) {
        for (size_t i = 0; i < port.len; i++) {
            number = number * 10 + (port.ptr[i] - '0');
        }
    }
    if (number < 1 || number > 65535 || number == 80) {
        return "redirect_uri must include an explicit port";
    }
    if (!ascii_same_fold(host, STR("localhost")) && !str_eq(host, STR("127.0.0.1")) &&
        !str_eq(host, STR("[::1]"))) {
        return "redirect_uri must target localhost, 127.0.0.1, or ::1";
    }
    return nullptr;
}

// An S256 code_challenge or a code_verifier: base64url (with '.' and '~' too for a verifier) of 43 to
// 128 characters (RFC 7636 4.1, 4.2).
bool auth_pkce_text(str s, bool verifier) {
    if (s.len < 43 || s.len > 128) {
        return false;
    }
    for (size_t i = 0; i < s.len; i++) {
        char ch = s.ptr[i];
        bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' ||
                  ch == '_' || (verifier && (ch == '.' || ch == '~'));
        if (!ok) {
            return false;
        }
    }
    return true;
}

static void user_login_text(struct auth_server_answer *out, uint16_t status, str text) {
    out->status = status;
    out->content_type = STR("text/plain; charset=utf-8");
    buf_clear(&out->body);
    buf_put(&out->body, text);
}

static void user_login_redirect(struct auth_server_answer *out, str location) {
    out->status = 302;
    out->content_type = STR("");
    buf_clear(&out->body);
    auth_answer_field(out, STR("Location"), location);
    auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
}

// ---- in the browser: a code

// Where a browser not signed in goes: PC sign-in, then back here with the same request.
static void user_login_sign_in_first(struct auth_user_login *u, str redirect_uri, str challenge, str state,
                                     struct auth_server_answer *out) {
    struct buf self, location;
    buf_init(&self, alloc_heap());
    buf_init(&location, alloc_heap());
    buf_put(&self, buf_str(&u->public_url));
    buf_put(&self, STR(USER_LOGIN_PATH "?redirect_uri="));
    auth_query_escape(&self, redirect_uri);
    buf_put(&self, STR("&code_challenge="));
    auth_query_escape(&self, challenge);
    buf_put(&self, STR("&code_challenge_method=S256"));
    if (state.len > 0) {
        buf_put(&self, STR("&state="));
        auth_query_escape(&self, state);
    }
    buf_put(&location, STR("/pc-sign-in?callbackURL="));
    auth_query_escape(&location, buf_str(&self));
    user_login_redirect(out, buf_str(&location));
    buf_drop(&location);
    buf_drop(&self);
}

static void user_login_start(struct auth_user_login *u, const struct auth_server_request *req,
                             struct auth_server_answer *out) {
    struct buf redirect_uri, challenge, method, state, user, role, code, key, location;
    struct buf *bufs[] = {&redirect_uri, &challenge, &method, &state, &user, &role, &code, &key, &location};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    (void)serve_query_get(req->query, STR("redirect_uri"), &redirect_uri);
    (void)serve_query_get(req->query, STR("code_challenge"), &challenge);
    (void)serve_query_get(req->query, STR("code_challenge_method"), &method);
    (void)serve_query_get(req->query, STR("state"), &state);
    const char *problem = auth_user_login_redirect_problem(buf_str(&redirect_uri));
    if (problem == nullptr && challenge.len == 0) {
        problem = "code_challenge is required when redirect_uri is set";
    } else if (problem == nullptr && !auth_pkce_text(buf_str(&challenge), false)) {
        problem = "code_challenge must be base64url text, 43-128 characters";
    } else if (problem == nullptr && method.len > 0 && !str_eq(buf_str(&method), STR("S256"))) {
        problem = "only code_challenge_method=S256 is supported";
    } else if (problem == nullptr && state.len > USER_LOGIN_STATE_MAX) {
        problem = "state must be 500 characters or fewer";
    }
    bool found = false;
    struct error err;
    if (problem != nullptr) {
        user_login_text(out, 400, str_from(problem));
    } else if (auth_sessions_user(u->sessions, req, out, &user, &role, &found, &err) != status_ok) {
        user_login_log(u, logline_level_error, "user sign-in failed", "error", str_from(err.text), nullptr, STR(""));
        user_login_text(out, 500, STR("sign-in failed"));
    } else if (!found) {
        user_login_sign_in_first(u, buf_str(&redirect_uri), buf_str(&challenge), buf_str(&state), out);
    } else if (!user_login_approved(buf_str(&role))) {
        // Apps refuse a pending person's token anyway: it would only fail at their first call.
        user_login_text(out, 403,
                        STR("Your romaine.life account is pending admin approval. Try again after an admin promotes "
                            "you."));
    } else {
        uint8_t bytes[USER_LOGIN_CODE_BYTES];
        int64_t now = u->now(u->now_ctx);
        enum status st = auth_random(bytes, sizeof bytes, &err);
        if (st == status_ok) {
            base64_encode(&code, base64_url_raw, (str){(const char *)bytes, sizeof bytes});
            for (size_t i = 0; i < sizeof bytes; i++) {
                bytes[i] = 0;
            }
            st = auth_hash_key(buf_str(&code), &key, &err);
        }
        if (st == status_ok) {
            const struct auth_rec_user_login rec = {.user = buf_str(&user),
                                                    .redirect_uri = buf_str(&redirect_uri),
                                                    .code_challenge = buf_str(&challenge),
                                                    .created_ms = now * 1000,
                                                    .expires_ms = (now + USER_LOGIN_CODE_LIFE_S) * 1000};
            const struct auth_store_put put = {.record = auth_record_user_login, .key = buf_str(&key), .msg = &rec};
            enum house_result result = HOUSE_DONE;
            struct buf why;
            buf_init(&why, alloc_heap());
            st = auth_store_change(u->store, &put, 1, &result, &why, &err);
            if (st == status_ok && result != HOUSE_DONE) {
                error_set(&err, "a user sign-in code wasn't kept: %.*s", (int)why.len, why.ptr);
                st = status_failed;
            }
            buf_drop(&why);
        }
        if (st != status_ok) {
            user_login_log(u, logline_level_error, "user sign-in failed", "error", str_from(err.text), nullptr,
                           STR(""));
            user_login_text(out, 500, STR("sign-in failed"));
        } else {
            user_login_log(u, logline_level_info, "user sign-in code given", "user", buf_str(&user), nullptr, STR(""));
            buf_put(&location, buf_str(&redirect_uri));
            buf_put(&location, STR("?code="));
            auth_query_escape(&location, buf_str(&code));
            if (state.len > 0) {
                buf_put(&location, STR("&state="));
                auth_query_escape(&location, buf_str(&state));
            }
            user_login_redirect(out, buf_str(&location));
        }
    }
    for (size_t j = 0; j < code.cap; j++) {
        code.ptr[j] = 0;
    }
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
}

// ---- from the app: the token

// An OAuth error answer (RFC 6749 5.2), with its description when there is one.
static void user_login_oauth_error(struct auth_server_answer *out, uint16_t status, const char *error,
                                   const char *description) {
    out->status = status;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "error", str_from(error));
    if (description != nullptr) {
        auth_json_str(&j, "error_description", str_from(description));
    }
    auth_json_end(&j);
}

// The code's grant, taken: its record read and deleted, whatever comes of it. *found is false when
// there's none or another exchange took it first; *expired, when it had expired.
STATUS static enum status user_login_take(struct auth_user_login *u, str code, struct auth_rec_user_login *rec,
                                          bool *found, bool *expired, struct error *err) {
    *found = false;
    *expired = false;
    struct buf key;
    buf_init(&key, alloc_heap());
    uint64_t version = 0;
    enum status st = auth_hash_key(code, &key, err);
    if (st == status_ok) {
        st = auth_store_get(u->store, auth_record_user_login, buf_str(&key), rec, &version, found, err);
    }
    if (st == status_ok && *found) {
        const struct auth_store_put put = {.record = auth_record_user_login, .key = buf_str(&key), .version = version};
        enum house_result result = HOUSE_DONE;
        struct buf why;
        buf_init(&why, alloc_heap());
        st = auth_store_change(u->store, &put, 1, &result, &why, err);
        buf_drop(&why);
        *found = st == status_ok && result == HOUSE_DONE;
        *expired = rec->expires_ms <= u->now(u->now_ctx) * 1000;
    }
    buf_drop(&key);
    return st;
}

// Whether verifier's S256 challenge (RFC 7636 4.6) is challenge.
STATUS enum status auth_pkce_ok(str verifier, str challenge, bool *ok, struct error *err) {
    *ok = false;
    if (!auth_pkce_text(verifier, true)) {
        return status_ok;
    }
    struct buf computed;
    buf_init(&computed, alloc_heap());
    enum status st = auth_hash_key(verifier, &computed, err);
    if (st == status_ok && computed.len == challenge.len) {
        uint8_t diff = 0;
        for (size_t i = 0; i < challenge.len; i++) {
            diff |= (uint8_t)(computed.ptr[i] ^ (uint8_t)challenge.ptr[i]);
        }
        *ok = diff == 0;
    }
    buf_drop(&computed);
    return st;
}

static str user_login_field(yyjson_val *root, const char *name) {
    yyjson_val *v = yyjson_obj_get(root, name);
    return yyjson_is_str(v) ? (str){yyjson_get_str(v), yyjson_get_len(v)} : STR("");
}

static void user_login_token(struct auth_user_login *u, const struct auth_server_request *req,
                             struct auth_server_answer *out) {
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = nullptr;
    str body = auth_trim_space(req->body);
    if (body.len > 0) {
        doc = yyjson_read_opts((char *)req->body.ptr, req->body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
        if (doc == nullptr) {
            user_login_oauth_error(out, 400, "invalid_request", "invalid JSON body");
            return;
        }
        if (!yyjson_is_obj(yyjson_doc_get_root(doc))) {
            yyjson_doc_free(doc);
            user_login_oauth_error(out, 400, "invalid_request", "JSON body must be an object");
            return;
        }
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    str grant_type = user_login_field(root, "grant_type");
    str code = user_login_field(root, "code");
    str verifier = user_login_field(root, "code_verifier");
    str redirect_uri = user_login_field(root, "redirect_uri");
    struct auth_rec_user_login grant = {};
    struct auth_rec_user person = {};
    struct buf token;
    buf_init(&token, alloc_heap());
    bool found = false, expired = false, pkce = false;
    uint64_t version = 0;
    int64_t exp = 0;
    struct error err;
    if (!str_eq(grant_type, STR("authorization_code"))) {
        user_login_oauth_error(out, 400, "unsupported_grant_type", nullptr);
    } else if (code.len == 0) {
        user_login_oauth_error(out, 400, "invalid_request", "code is required");
    } else if (verifier.len == 0) {
        user_login_oauth_error(out, 400, "invalid_request", "code_verifier is required");
    } else if (redirect_uri.len == 0) {
        user_login_oauth_error(out, 400, "invalid_request", "redirect_uri is required");
    } else if (user_login_take(u, code, &grant, &found, &expired, &err) != status_ok) {
        user_login_log(u, logline_level_error, "user token mint failed", "error", str_from(err.text), nullptr, STR(""));
        user_login_oauth_error(out, 500, "server_error", "failed to mint token");
    } else if (!found) {
        user_login_oauth_error(out, 400, "invalid_grant", nullptr);
    } else if (expired) {
        user_login_oauth_error(out, 400, "invalid_grant", "code expired");
    } else if (!str_eq(redirect_uri, grant.redirect_uri)) {
        user_login_oauth_error(out, 400, "invalid_grant", "redirect_uri mismatch");
    } else if (auth_pkce_ok(verifier, grant.code_challenge, &pkce, &err) != status_ok) {
        user_login_log(u, logline_level_error, "user token mint failed", "error", str_from(err.text), nullptr, STR(""));
        user_login_oauth_error(out, 500, "server_error", "failed to mint token");
    } else if (!pkce) {
        user_login_oauth_error(out, 400, "invalid_grant", "PKCE verification failed");
    } else if (auth_store_get(u->store, auth_record_user, grant.user, &person, &version, &found, &err) != status_ok) {
        user_login_log(u, logline_level_error, "user token mint failed", "error", str_from(err.text), nullptr, STR(""));
        user_login_oauth_error(out, 500, "server_error", "failed to mint token");
    } else if (!found) {
        user_login_oauth_error(out, 400, "invalid_grant", "user no longer exists");
    } else if (!user_login_approved(person.role)) {
        // Read again at the exchange: a person demoted since the code gets nothing.
        user_login_oauth_error(out, 403, "access_denied", "account is not approved");
    } else if (auth_user_token(u->signer, grant.user, &person, USER_LOGIN_TOKEN_TTL_S, &token, &exp, &err) !=
               status_ok) {
        user_login_log(u, logline_level_error, "user token mint failed", "error", str_from(err.text), nullptr, STR(""));
        user_login_oauth_error(out, 500, "server_error", "failed to mint token");
    } else {
        user_login_log(u, logline_level_info, "user token minted", "user", grant.user, "role", person.role);
        out->status = 200;
        out->content_type = STR("application/json");
        buf_clear(&out->body);
        auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
        struct auth_json j;
        auth_json_begin(&j, &out->body);
        auth_json_str(&j, "token", buf_str(&token));
        auth_json_i64(&j, "expires_at", exp);
        auth_json_i64(&j, "expires_in_hours", USER_LOGIN_TOKEN_TTL_S / 3600);
        auth_json_end(&j);
    }
    buf_drop(&token);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &person);
    lang_clear(alloc_heap(), &auth_rec_user_login_desc, &grant);
    yyjson_doc_free(doc);
}

void auth_user_login_answer(struct auth_user_login *u, enum auth_user_login_route route,
                            const struct auth_server_request *req, struct auth_server_answer *out) {
    switch (route) {
    case auth_user_login_start:
        user_login_start(u, req, out);
        return;
    case auth_user_login_token:
        user_login_token(u, req, out);
        return;
    }
}

static int64_t user_login_expires_ms(const void *msg) {
    return ((const struct auth_rec_user_login *)msg)->expires_ms;
}

STATUS enum status auth_user_login_sweep(struct auth_user_login *u, uint32_t *removed, struct error *err) {
    return auth_store_sweep(u->store, auth_record_user_login, u->now(u->now_ctx) * 1000, user_login_expires_ms,
                            removed, err);
}
