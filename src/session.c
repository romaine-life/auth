// A browser's sign-in (ORD-1174 piece 5; auth-service's Better Auth sessions): the session cookie
// every app under the cookie's domain shares, and the routes the apps call with it.
//
// - GET /api/auth/get-session: { session, user } for the browser's cookie, or null (200 either
//   way: glimmung, kill-me and crenellation read any other status as auth being down).
// - GET /api/auth/token: the signed-in user's token, { token }, for an app's page to send as its
//   bearer (my-homepage, tank-operator); 401 without a session.
// - POST /api/auth/sign-out: the session ended, { success: true } (tank, kill-me, glimmung,
//   crenellation). POST /sign-out: the same from a form, answered with a redirect to its
//   callbackURL (my-homepage).
// - CORS on every /api/auth/* answer, for the trusted origins only.
//
// A session is a 32-byte random token in the browser's cookie and an auth.session record keyed by
// the token's SHA-256, so the log holds nothing a browser could present and a token is only ever
// compared through its hash. It lives Better Auth's seven days, renewed to seven from now when it is
// used a day or more after it was last renewed. An expired one is deleted when it is presented and by
// the server's hourly sweep (auth_sessions_sweep). No token, cookie value or code is written to the
// log.
//
// The cookie keeps Better Auth's name (with __Secure- when the issuer is https) and attributes:
// HttpOnly, SameSite=Lax, Path=/, on cookie_domain. Only its value's form is new, so a session the
// TypeScript service made isn't one here: everyone signs in once more at cutover.
//
// Trusted origins: the issuer's own, the config's trusted_origins (each matched exactly), and the
// store's managed origins, each a pattern https://*.<labels> whose '*' stands for exactly one
// non-empty label of [a-z0-9-] and whose rest is matched exactly, with no port.
#include <string.h>

#include <netclient.h>
#include <psa/crypto.h>
#include <serve.h>
#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"

enum : int64_t {
    SESSION_LIFE_S = 7 * 24 * 60 * 60, // Better Auth's expiresIn
    SESSION_RENEW_S = 24 * 60 * 60,    // its updateAge: renewed when used this long after the last
    SESSION_TOKEN_TTL_S = 15 * 60,     // the jwt plugin's 15m
};
enum : size_t {
    SESSION_TOKEN_BYTES = 32,
    SESSION_TOKEN_CHARS = 43, // the token as base64url, unpadded
};

#define SESSION_COOKIE "better-auth.session_token"


// The service accounts' email domains (auth-service src/synthetic-email.ts): no browser session is
// ever one of theirs.
static const char *const session_service_domains[] = {
    "service.machine.romaine.life",         "service.tank.romaine.life",
    "service.mcp-k8s.romaine.life",         "service.mcp-argocd.romaine.life",
    "service.mcp-azure-personal.romaine.life", "service.tank-operator.romaine.life",
    "service.glimmung.romaine.life",
};

struct auth_sessions {
    struct auth_store *store;
    const struct auth_signer *signer;
    struct buf own_origin;
    struct buf *trusted;
    size_t trusted_count;
    struct buf cookie_domain;
    bool secure; // the issuer is https: the cookie is Secure and named __Secure-
    auth_clock_fn *now;
    void *now_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

static int64_t session_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

// The origin of an absolute http(s) URL: everything before the first '/', '?' or '#' after its
// "://". "" when it isn't one, or its authority holds userinfo.
str auth_origin_of(str url) {
    size_t sep = str_find(url, STR("://"));
    if (sep == url.len || !(str_eq(str_slice(url, 0, sep), STR("https")) || str_eq(str_slice(url, 0, sep), STR("http")))) {
        return (str){};
    }
    size_t end = sep + 3;
    while (end < url.len && url.ptr[end] != '/' && url.ptr[end] != '?' && url.ptr[end] != '#') {
        end++;
    }
    str origin = str_slice(url, 0, end);
    if (end == sep + 3 || str_find(origin, STR("@")) < origin.len) {
        return (str){};
    }
    return origin;
}

const char *auth_sessions_origin_problem(str origin) {
    size_t sep = str_find(origin, STR("://"));
    if (sep == origin.len) {
        return "isn't scheme://host";
    }
    str scheme = str_slice(origin, 0, sep);
    if (!str_eq(scheme, STR("https")) && !str_eq(scheme, STR("http"))) {
        return "isn't http or https";
    }
    str rest = str_slice(origin, sep + 3, origin.len);
    size_t colon = str_find(rest, STR(":"));
    str host = str_slice(rest, 0, colon);
    if (host.len == 0) {
        return "has no host";
    }
    for (size_t i = 0; i < host.len; i++) {
        char ch = host.ptr[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.')) {
            return "has a host that isn't lowercase letters, digits, '-' and '.'";
        }
    }
    if (colon < rest.len) {
        str port = str_slice(rest, colon + 1, rest.len);
        if (port.len == 0 || port.len > 5 || port.ptr[0] == '0') {
            return "has a port that isn't 1 to 65535";
        }
        int64_t n = 0;
        for (size_t i = 0; i < port.len; i++) {
            if (port.ptr[i] < '0' || port.ptr[i] > '9') {
                return "has a port that isn't 1 to 65535";
            }
            n = n * 10 + (port.ptr[i] - '0');
        }
        if (n > 65535) {
            return "has a port that isn't 1 to 65535";
        }
    }
    return nullptr;
}

const char *auth_sessions_domain_problem(str domain) {
    if (domain.len == 0) {
        return nullptr;
    }
    bool label_start = true;
    for (size_t i = 0; i < domain.len; i++) {
        char ch = domain.ptr[i];
        if (ch == '.') {
            if (label_start) {
                return "has an empty label";
            }
            label_start = true;
            continue;
        }
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) {
            return "isn't lowercase letters, digits, '-' and '.'";
        }
        label_start = false;
    }
    return label_start ? "ends with '.'" : nullptr;
}

struct auth_sessions *auth_sessions_new(const struct auth_sessions_options *o) {
    struct auth_sessions *s = ALLOC(alloc_heap(), struct auth_sessions, 1);
    *s = (struct auth_sessions){.store = o->store,
                                .signer = o->signer,
                                .trusted_count = o->trusted_count,
                                .now = session_system_now,
                                .log = o->log,
                                .log_ctx = o->log_ctx};
    // Where browsers reach it (its public_url, or its issuer): the cookie's Secure, its own origin.
    str reached = o->public_url.len > 0 ? o->public_url : auth_signer_issuer(o->signer);
    s->secure = str_starts_with(reached, STR("https://"));
    buf_init(&s->own_origin, alloc_heap());
    buf_put(&s->own_origin, auth_origin_of(reached));
    buf_init(&s->cookie_domain, alloc_heap());
    buf_put(&s->cookie_domain, o->cookie_domain);
    if (o->trusted_count > 0) {
        s->trusted = ALLOC(alloc_heap(), struct buf, o->trusted_count);
        for (size_t i = 0; i < o->trusted_count; i++) {
            buf_init(&s->trusted[i], alloc_heap());
            buf_put(&s->trusted[i], buf_str(&o->trusted[i]));
        }
    }
    return s;
}

void auth_sessions_free(struct auth_sessions *s) {
    if (s == nullptr) {
        return;
    }
    for (size_t i = 0; i < s->trusted_count; i++) {
        buf_drop(&s->trusted[i]);
    }
    if (s->trusted_count > 0) {
        ALLOC_DROP(alloc_heap(), s->trusted, s->trusted_count);
    }
    buf_drop(&s->cookie_domain);
    buf_drop(&s->own_origin);
    ALLOC_DROP(alloc_heap(), s, 1);
}

void auth_sessions_set_clock(struct auth_sessions *s, auth_clock_fn *now, void *ctx) {
    s->now = now;
    s->now_ctx = ctx;
}

static void session_log(struct auth_sessions *s, enum logline_level level, const char *msg, const char *name,
                        str value) {
    if (s->log == nullptr) {
        return;
    }
    const struct logline_field fields[] = {{str_from(name), value}};
    s->log(s->log_ctx, level, str_from(msg), fields, name == nullptr ? 0 : 1);
}

// ---- origins

static bool session_label_char(char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
}

// Whether pattern is a managed origin's form (validateWildcard's): "https://*." then two or more
// non-empty labels of [a-z0-9-], with no port, path or second '*'.
static bool session_pattern_ok(str pattern) {
    static const str head = STR("https://*.");
    if (!str_starts_with(pattern, head)) {
        return false;
    }
    str rest = str_slice(pattern, head.len, pattern.len);
    size_t labels = 0;
    size_t len = 0;
    for (size_t i = 0; i <= rest.len; i++) {
        if (i == rest.len || rest.ptr[i] == '.') {
            if (len == 0) {
                return false;
            }
            labels++;
            len = 0;
            continue;
        }
        if (!session_label_char(rest.ptr[i])) {
            return false;
        }
        len++;
    }
    return labels >= 2;
}

// Whether origin is pattern's '*' as exactly one non-empty label of [a-z0-9-], and the rest equal.
static bool session_pattern_matches(str pattern, str origin) {
    if (!session_pattern_ok(pattern)) {
        return false;
    }
    static const str scheme = STR("https://");
    if (!str_starts_with(origin, scheme)) {
        return false;
    }
    str host = str_slice(origin, scheme.len, origin.len);
    size_t dot = str_find(host, STR("."));
    if (dot == 0 || dot == host.len) {
        return false;
    }
    for (size_t i = 0; i < dot; i++) {
        if (!session_label_char(host.ptr[i])) {
            return false;
        }
    }
    // pattern's rest after "https://*", from its '.', equals host's from its first '.'.
    return str_eq(str_slice(host, dot, host.len), str_slice(pattern, STR("https://*").len, pattern.len));
}

struct session_managed {
    str origin;
    bool matched;
};

static bool session_managed_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    struct session_managed *m = ctx;
    const struct auth_rec_managed_origin *r = msg;
    m->matched = session_pattern_matches(r->wildcard, m->origin);
    return !m->matched;
}

bool auth_sessions_origin_trusted(struct auth_sessions *s, str origin) {
    if (origin.len == 0) {
        return false;
    }
    if (str_eq(origin, buf_str(&s->own_origin))) {
        return true;
    }
    for (size_t i = 0; i < s->trusted_count; i++) {
        if (str_eq(origin, buf_str(&s->trusted[i]))) {
            return true;
        }
    }
    struct session_managed m = {.origin = origin};
    struct error err;
    if (auth_store_each(s->store, auth_record_managed_origin, STR(""), session_managed_each, &m, &err) != status_ok) {
        // A store that can't be read trusts nothing more.
        session_log(s, logline_level_error, "managed origins unread", "error", str_from(err.text));
        return false;
    }
    return m.matched;
}

// Whether url is one a browser may be sent to after signing in or out: a path on this host ("/x",
// never "//" or a backslash, which browsers read as another host), or an absolute URL whose origin
// is trusted. Neither may hold a space or a control character.
bool auth_sessions_callback_ok(struct auth_sessions *s, str url) {
    for (size_t i = 0; i < url.len; i++) {
        unsigned char ch = (unsigned char)url.ptr[i];
        if (ch <= ' ' || ch == 0x7f || ch == '\\') {
            return false;
        }
    }
    if (str_starts_with(url, STR("/"))) {
        return !str_starts_with(url, STR("//"));
    }
    return auth_sessions_origin_trusted(s, auth_origin_of(url));
}

void auth_sessions_cors(struct auth_sessions *s, const struct auth_server_request *req, struct auth_server_answer *out) {
    auth_answer_field(out, STR("Vary"), STR("Origin"));
    if (!auth_sessions_origin_trusted(s, req->origin)) {
        return;
    }
    auth_answer_field(out, STR("Access-Control-Allow-Origin"), req->origin);
    auth_answer_field(out, STR("Access-Control-Allow-Credentials"), STR("true"));
    if (str_eq(req->method, STR("OPTIONS"))) {
        auth_answer_field(out, STR("Access-Control-Allow-Methods"), STR("GET, POST, OPTIONS"));
        auth_answer_field(out, STR("Access-Control-Allow-Headers"), STR("Authorization, Content-Type"));
        auth_answer_field(out, STR("Access-Control-Max-Age"), STR("600"));
    }
}

// ---- the cookie

static str session_cookie_name(const struct auth_sessions *s) {
    return s->secure ? STR("__Secure-" SESSION_COOKIE) : STR(SESSION_COOKIE);
}

// The value of the first cookie named name in a Cookie header, false when there's none.
bool auth_cookie_value(str header, str name, str *value) {
    str rest = header;
    while (rest.len > 0) {
        size_t semi = str_find(rest, STR(";"));
        str pair = auth_trim_space(str_slice(rest, 0, semi));
        rest = semi < rest.len ? str_slice(rest, semi + 1, rest.len) : (str){};
        size_t eq = str_find(pair, STR("="));
        if (eq < pair.len && str_eq(str_slice(pair, 0, eq), name)) {
            *value = str_slice(pair, eq + 1, pair.len);
            return true;
        }
    }
    return false;
}

// A Set-Cookie for the session cookie: value for max_age seconds, or "" and 0 to clear it, with the
// same attributes either way so the browser replaces the one it holds.
static void session_set_cookie(struct auth_sessions *s, struct auth_server_answer *out, str value, int64_t max_age) {
    struct buf line;
    buf_init(&line, alloc_heap());
    buf_put(&line, session_cookie_name(s));
    buf_put_byte(&line, '=');
    buf_put(&line, value);
    buf_format(&line, "; Max-Age=%lld", (long long)max_age);
    if (s->cookie_domain.len > 0) {
        buf_put(&line, STR("; Domain="));
        buf_put(&line, buf_str(&s->cookie_domain));
    }
    buf_put(&line, STR("; Path=/; HttpOnly"));
    if (s->secure) {
        buf_put(&line, STR("; Secure"));
    }
    buf_put(&line, STR("; SameSite=Lax"));
    auth_answer_field(out, STR("Set-Cookie"), buf_str(&line));
    buf_drop(&line);
}

static bool session_token_form(str token) {
    if (token.len != SESSION_TOKEN_CHARS) {
        return false;
    }
    for (size_t i = 0; i < token.len; i++) {
        char ch = token.ptr[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' ||
              ch == '_')) {
            return false;
        }
    }
    return true;
}

// The record's key for token: its SHA-256 as base64url.
STATUS enum status auth_hash_key(str token, struct buf *key, struct error *err) {
    uint8_t digest[32];
    size_t len = 0;
    if (netclient_crypto_start(err) != status_ok ||
        psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)token.ptr, token.len, digest, sizeof digest, &len) !=
            PSA_SUCCESS) {
        error_set(err, "a session's token couldn't be hashed");
        return status_failed;
    }
    auth_base64(key, digest, len, true);
    return status_ok;
}

bool auth_sessions_service_email(str email) {
    size_t at = str_find(email, STR("@"));
    if (at == email.len) {
        return false;
    }
    str domain = str_slice(email, at + 1, email.len);
    for (size_t i = 0; i < sizeof session_service_domains / sizeof session_service_domains[0]; i++) {
        if (auth_equal_fold_ascii(domain, str_from(session_service_domains[i]))) {
            return true;
        }
    }
    return false;
}

// A change of one record, true when it was done; stale and refused are false, with why in err for
// refused.
STATUS static enum status session_put(struct auth_sessions *s, str key, uint64_t version,
                                      const struct auth_rec_session *msg, bool *done, struct error *err) {
    const struct auth_store_put put = {.record = auth_record_session, .key = key, .version = version, .msg = msg};
    enum house_result result = HOUSE_DONE;
    struct buf why;
    buf_init(&why, alloc_heap());
    enum status st = auth_store_change(s->store, &put, 1, &result, &why, err);
    if (st == status_ok && result == HOUSE_REFUSED) {
        error_set(err, "the store refused the change: %.*s", (int)why.len, why.ptr);
        st = status_failed;
    }
    *done = st == status_ok && result == HOUSE_DONE;
    buf_drop(&why);
    return st;
}

STATUS enum status auth_sessions_start(struct auth_sessions *s, str user, struct auth_server_answer *out,
                                       struct error *err) {
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    enum status st = auth_store_get(s->store, auth_record_user, user, &u, &version, &found, err);
    if (st == status_ok && !found) {
        error_set(err, "there's no user %.*s", (int)user.len, user.ptr);
        st = status_failed;
    } else if (st == status_ok && auth_sessions_service_email(u.email)) {
        error_set(err, "machine/service accounts cannot start human sessions");
        st = status_failed;
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    uint8_t random[SESSION_TOKEN_BYTES];
    struct buf token;
    struct buf key;
    buf_init(&token, alloc_heap());
    buf_init(&key, alloc_heap());
    if (st == status_ok) {
        st = auth_random(random, sizeof random, err);
    }
    if (st == status_ok) {
        auth_base64(&token, random, sizeof random, true);
        st = auth_hash_key(buf_str(&token), &key, err);
    }
    int64_t now = s->now(s->now_ctx);
    bool done = false;
    if (st == status_ok) {
        const struct auth_rec_session rec = {
            .user = user, .expires_ms = (now + SESSION_LIFE_S) * 1000, .created_ms = now * 1000, .updated_ms = now * 1000};
        st = session_put(s, buf_str(&key), 0, &rec, &done, err);
    }
    if (st == status_ok && !done) {
        // A new key of 256 random bits already there.
        error_set(err, "a new session's key was taken");
        st = status_failed;
    }
    if (st == status_ok) {
        session_set_cookie(s, out, buf_str(&token), SESSION_LIFE_S);
        session_log(s, logline_level_info, "signed in", "user", user);
    }
    memset(random, 0, sizeof random);
    if (token.cap > 0) {
        memset(token.ptr, 0, token.cap);
    }
    buf_drop(&token);
    buf_drop(&key);
    return st;
}

// ---- finding the browser's session

struct session_found {
    bool any;      // a live session and its user
    bool presented; // the request carried a session cookie of the token's form
    struct buf key;
    uint64_t version;
    struct auth_rec_session session;
    struct auth_rec_user user;
};

static void session_found_drop(struct session_found *f) {
    lang_clear(alloc_heap(), &auth_rec_session_desc, &f->session);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &f->user);
    buf_drop(&f->key);
}

// Deletes the record at key, read at version; a record changed since stays.
static void session_delete(struct auth_sessions *s, str key, uint64_t version) {
    bool done = false;
    struct error err;
    if (session_put(s, key, version, nullptr, &done, &err) != status_ok) {
        session_log(s, logline_level_error, "session not deleted", "error", str_from(err.text));
    }
}

// The browser's live session, and its user, into f. An expired one, or one whose user has gone, is
// deleted, and the cookie cleared; a live one used a day after it was last renewed is renewed, and
// its cookie set again. renew false leaves it as it is (sign-out). Fails only when the store does.
STATUS static enum status session_find(struct auth_sessions *s, const struct auth_server_request *req, bool renew,
                                       struct session_found *f, struct auth_server_answer *out, struct error *err) {
    *f = (struct session_found){};
    buf_init(&f->key, alloc_heap());
    str token = {};
    if (!auth_cookie_value(req->cookie, session_cookie_name(s), &token) || !session_token_form(token)) {
        return status_ok;
    }
    f->presented = true;
    if (auth_hash_key(token, &f->key, err) != status_ok) {
        return status_failed;
    }
    bool found = false;
    if (auth_store_get(s->store, auth_record_session, buf_str(&f->key), &f->session, &f->version, &found, err) !=
        status_ok) {
        return status_failed;
    }
    if (!found) {
        session_set_cookie(s, out, STR(""), 0);
        return status_ok;
    }
    int64_t now = s->now(s->now_ctx);
    bool live = f->session.expires_ms > now * 1000;
    bool user_found = false;
    if (live) {
        uint64_t user_version = 0;
        if (auth_store_get(s->store, auth_record_user, f->session.user, &f->user, &user_version, &user_found, err) !=
            status_ok) {
            return status_failed;
        }
    }
    if (!live || !user_found) {
        session_delete(s, buf_str(&f->key), f->version);
        session_set_cookie(s, out, STR(""), 0);
        return status_ok;
    }
    f->any = true;
    if (renew && f->session.expires_ms - SESSION_LIFE_S * 1000 + SESSION_RENEW_S * 1000 <= now * 1000) {
        struct auth_rec_session renewed = f->session;
        renewed.expires_ms = (now + SESSION_LIFE_S) * 1000;
        renewed.updated_ms = now * 1000;
        bool done = false;
        if (session_put(s, buf_str(&f->key), f->version, &renewed, &done, err) != status_ok) {
            return status_failed;
        }
        // Stale: another request renewed it, or ended it, meanwhile; this one answers as it read.
        if (done) {
            f->session.expires_ms = renewed.expires_ms;
            f->session.updated_ms = renewed.updated_ms;
            session_set_cookie(s, out, token, SESSION_LIFE_S);
        }
    }
    return status_ok;
}

// ---- the answers

static void session_iso(struct buf *out, int64_t ms) {
    int64_t year = 0;
    int month = 0, day = 0, hour = 0, minute = 0, second = 0;
    int64_t t = ms >= 0 ? ms / 1000 : (ms - 999) / 1000;
    auth_civil(t, &year, &month, &day, &hour, &minute, &second);
    buf_format(out, "\"%04lld-%02d-%02dT%02d:%02d:%02d.%03dZ\"", (long long)year, month, day, hour, minute, second,
               (int)(ms - t * 1000));
}

static void session_time(struct auth_json *j, const char *key, int64_t ms) {
    struct buf iso;
    buf_init(&iso, alloc_heap());
    session_iso(&iso, ms);
    auth_json_raw(j, key, buf_str(&iso));
    buf_drop(&iso);
}

static void session_internal(struct auth_sessions *s, struct auth_server_answer *out, const struct error *err) {
    session_log(s, logline_level_error, "session request failed", "error", str_from(err->text));
    out->status = 500;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    buf_put(&out->body, STR("{\"code\":\"INTERNAL_SERVER_ERROR\",\"message\":\"Failed to get session\"}"));
}

static void session_refuse(struct auth_server_answer *out, uint16_t status, const char *code, const char *message) {
    out->status = status;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "code", str_from(code));
    auth_json_str(&j, "message", str_from(message));
    auth_json_end(&j);
}

// GET /api/auth/get-session.
static void session_get(struct auth_sessions *s, const struct auth_server_request *req, struct auth_server_answer *out) {
    auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
    auth_answer_field(out, STR("Pragma"), STR("no-cache"));
    struct session_found f;
    struct error err;
    if (session_find(s, req, true, &f, out, &err) != status_ok) {
        session_internal(s, out, &err);
        session_found_drop(&f);
        return;
    }
    if (!f.any) {
        buf_put(&out->body, STR("null"));
        session_found_drop(&f);
        return;
    }
    struct buf part;
    buf_init(&part, alloc_heap());
    struct auth_json j;
    buf_put(&out->body, STR("{\"session\":"));
    auth_json_begin(&j, &part);
    auth_json_str(&j, "id", buf_str(&f.key));
    auth_json_str(&j, "userId", f.session.user);
    session_time(&j, "expiresAt", f.session.expires_ms);
    session_time(&j, "createdAt", f.session.created_ms);
    session_time(&j, "updatedAt", f.session.updated_ms);
    auth_json_end(&j);
    buf_put(&out->body, buf_str(&part));
    buf_clear(&part);
    buf_put(&out->body, STR(",\"user\":"));
    auth_json_begin(&j, &part);
    auth_json_str(&j, "id", f.session.user);
    auth_json_str(&j, "name", f.user.name);
    auth_json_str(&j, "email", f.user.email);
    auth_json_bool(&j, "emailVerified", f.user.email_verified);
    if (f.user.image.len > 0) {
        auth_json_str(&j, "image", f.user.image);
    } else {
        auth_json_raw(&j, "image", STR("null"));
    }
    session_time(&j, "createdAt", f.user.created_ms);
    session_time(&j, "updatedAt", f.user.updated_ms);
    auth_json_str(&j, "role", f.user.role);
    auth_json_str(&j, "apps", f.user.apps);
    auth_json_end(&j);
    buf_put(&out->body, buf_str(&part));
    buf_put_byte(&out->body, '}');
    buf_drop(&part);
    session_found_drop(&f);
}

// The user's apps as the token's claim: their JSON object, or {} for anything else (as
// definePayload made of a column it couldn't parse).
void auth_user_apps(str apps, struct buf *out) {
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)apps.ptr, apps.len, YYJSON_READ_NUMBER_AS_RAW, &alc, nullptr);
    if (doc != nullptr && yyjson_is_obj(yyjson_doc_get_root(doc))) {
        auth_json_write_value(out, yyjson_doc_get_root(doc));
    } else {
        buf_put(out, STR("{}"));
    }
    yyjson_doc_free(doc);
}

STATUS enum status auth_user_token(const struct auth_signer *signer, str id, const struct auth_rec_user *u,
                                   int64_t ttl_s, struct buf *token, int64_t *exp, struct error *err) {
    struct buf apps;
    buf_init(&apps, alloc_heap());
    auth_user_apps(u->apps, &apps);
    const struct auth_pair claims[] = {{STR("email"), u->email}, {STR("name"), u->name}, {STR("role"), u->role}};
    const struct auth_pair json_claims[] = {{STR("apps"), buf_str(&apps)}};
    enum status st = auth_signer_sign_json(signer, id, auth_signer_issuer(signer), ttl_s, claims,
                                           sizeof claims / sizeof claims[0], json_claims, 1, token, exp, err);
    buf_drop(&apps);
    return st;
}

STATUS enum status auth_sessions_user(struct auth_sessions *s, const struct auth_server_request *req,
                                      struct auth_server_answer *out, struct buf *user, struct buf *role, bool *found,
                                      struct error *err) {
    struct session_found f;
    enum status st = session_find(s, req, true, &f, out, err);
    *found = st == status_ok && f.any;
    if (*found) {
        buf_put(user, f.session.user);
        buf_put(role, f.user.role);
    }
    session_found_drop(&f);
    return st;
}

STATUS enum status auth_sessions_signed_in(struct auth_sessions *s, const struct auth_server_request *req,
                                           struct auth_server_answer *out, struct auth_signed_in *in, bool *found,
                                           struct error *err) {
    struct session_found f;
    enum status st = session_find(s, req, true, &f, out, err);
    *found = st == status_ok && f.any;
    if (*found) {
        buf_put(&in->user, f.session.user);
        buf_put(&in->session, buf_str(&f.key));
        in->created_ms = f.session.created_ms;
        in->expires_ms = f.session.expires_ms;
    }
    session_found_drop(&f);
    return st;
}

STATUS enum status auth_sessions_live(struct auth_sessions *s, str key, bool *live, struct error *err) {
    *live = false;
    struct auth_rec_session session = {};
    uint64_t version = 0;
    bool found = false;
    enum status st = auth_store_get(s->store, auth_record_session, key, &session, &version, &found, err);
    *live = st == status_ok && found && session.expires_ms > s->now(s->now_ctx) * 1000;
    lang_clear(alloc_heap(), &auth_rec_session_desc, &session);
    return st;
}

// GET /api/auth/token.
static void session_token(struct auth_sessions *s, const struct auth_server_request *req,
                          struct auth_server_answer *out) {
    struct session_found f;
    struct error err;
    if (session_find(s, req, true, &f, out, &err) != status_ok) {
        session_internal(s, out, &err);
        session_found_drop(&f);
        return;
    }
    if (!f.any) {
        session_refuse(out, 401, "UNAUTHORIZED", "Unauthorized");
        session_found_drop(&f);
        return;
    }
    struct buf token;
    buf_init(&token, alloc_heap());
    int64_t exp = 0;
    if (auth_user_token(s->signer, f.session.user, &f.user, SESSION_TOKEN_TTL_S, &token, &exp, &err) != status_ok) {
        session_internal(s, out, &err);
    } else {
        struct auth_json j;
        auth_json_begin(&j, &out->body);
        auth_json_str(&j, "token", buf_str(&token));
        auth_json_end(&j);
    }
    buf_drop(&token);
    session_found_drop(&f);
}

// Better Auth's origin check on a POST that carries cookies: its Origin, or its Referer's origin
// when it has none, must be trusted. A POST without cookies has nothing to forge.
static bool session_origin_ok(struct auth_sessions *s, const struct auth_server_request *req) {
    if (req->cookie.len == 0) {
        return true;
    }
    str origin = req->origin.len > 0 ? req->origin : auth_origin_of(req->referer);
    return !str_eq(origin, STR("null")) && auth_sessions_origin_trusted(s, origin);
}

// Ends the browser's session, if it has one, and clears its cookie.
STATUS static enum status session_end(struct auth_sessions *s, const struct auth_server_request *req,
                                      struct auth_server_answer *out, struct error *err) {
    struct session_found f;
    enum status st = session_find(s, req, false, &f, out, err);
    if (st == status_ok && f.any) {
        session_delete(s, buf_str(&f.key), f.version);
        session_log(s, logline_level_info, "signed out", "user", f.session.user);
    }
    session_found_drop(&f);
    buf_clear(&out->fields);
    session_set_cookie(s, out, STR(""), 0);
    return st;
}

// POST /api/auth/sign-out: { success: true }. A callbackURL, in a JSON body or the query, must be one
// auth_sessions_callback_ok takes, as Better Auth's origin check required.
static void session_sign_out(struct auth_sessions *s, const struct auth_server_request *req,
                             struct auth_server_answer *out) {
    if (!session_origin_ok(s, req)) {
        session_refuse(out, 403, req->origin.len == 0 && req->referer.len == 0 ? "MISSING_OR_NULL_ORIGIN" : "INVALID_ORIGIN",
                       req->origin.len == 0 && req->referer.len == 0 ? "Missing or null Origin" : "Invalid origin");
        return;
    }
    // Better Auth's body.callbackURL || query.callbackURL: the body's when it is a non-empty string,
    // and a body's that is something else refused (its "expected a string").
    struct buf callback;
    buf_init(&callback, alloc_heap());
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = req->body.len > 0 ? yyjson_read_opts((char *)req->body.ptr, req->body.len, YYJSON_READ_NOFLAG,
                                                             &alc, nullptr)
                                        : nullptr;
    yyjson_val *v = doc != nullptr ? yyjson_obj_get(yyjson_doc_get_root(doc), "callbackURL") : nullptr;
    bool typed = v == nullptr || yyjson_is_str(v) || yyjson_is_null(v);
    if (yyjson_is_str(v)) {
        buf_put(&callback, (str){yyjson_get_str(v), yyjson_get_len(v)});
    }
    if (callback.len == 0) {
        buf_clear(&callback);
        (void)serve_query_get(req->query, STR("callbackURL"), &callback);
    }
    bool callback_ok = callback.len == 0 || auth_sessions_callback_ok(s, buf_str(&callback));
    yyjson_doc_free(doc);
    buf_drop(&callback);
    if (!typed) {
        session_refuse(out, 400, "BAD_REQUEST", "Invalid callbackURL: expected a string");
        return;
    }
    if (!callback_ok) {
        session_refuse(out, 403, "INVALID_CALLBACK_URL", "Invalid callbackURL");
        return;
    }
    struct error err;
    if (session_end(s, req, out, &err) != status_ok) {
        // Better Auth logged a session it couldn't delete and cleared the cookie all the same.
        session_log(s, logline_level_error, "session not deleted", "error", str_from(err.text));
    }
    buf_put(&out->body, STR("{\"success\":true}"));
}

// POST /sign-out, from a form: the session ended, PC sign-in paused for the browser's session, and
// a redirect to the callbackURL (the form's, else the query's), or to / when it isn't one
// auth_sessions_callback_ok takes.
static void session_sign_out_form(struct auth_sessions *s, const struct auth_server_request *req,
                                  struct auth_server_answer *out) {
    if (!session_origin_ok(s, req)) {
        out->status = 403;
        out->content_type = STR("text/plain; charset=utf-8");
        buf_put(&out->body, STR("sign-out refused: the request came from a page auth doesn't trust"));
        return;
    }
    struct buf callback;
    buf_init(&callback, alloc_heap());
    bool form = str_starts_with(req->content_type, STR("application/x-www-form-urlencoded"));
    if (!(form && serve_query_get(req->body, STR("callbackURL"), &callback))) {
        buf_clear(&callback);
        (void)serve_query_get(req->query, STR("callbackURL"), &callback);
    }
    if (callback.len == 0 || !auth_sessions_callback_ok(s, buf_str(&callback))) {
        buf_clear(&callback);
        buf_put(&callback, STR("/"));
    }
    struct error err;
    if (session_end(s, req, out, &err) != status_ok) {
        session_log(s, logline_level_error, "session not deleted", "error", str_from(err.text));
    }
    auth_answer_field(out, STR("Set-Cookie"),
                      s->secure ? STR(AUTH_PC_PAUSED_COOKIE "=1; Path=/; HttpOnly; Secure; SameSite=Lax")
                                : STR(AUTH_PC_PAUSED_COOKIE "=1; Path=/; HttpOnly; SameSite=Lax"));
    auth_answer_field(out, STR("Location"), buf_str(&callback));
    out->status = 302;
    out->content_type = STR("");
    buf_drop(&callback);
}

void auth_sessions_answer(struct auth_sessions *s, enum auth_session_route route, const struct auth_server_request *req,
                          struct auth_server_answer *out) {
    switch (route) {
    case auth_session_get:
        session_get(s, req, out);
        return;
    case auth_session_token:
        session_token(s, req, out);
        return;
    case auth_session_sign_out:
        session_sign_out(s, req, out);
        return;
    case auth_session_sign_out_form:
        session_sign_out_form(s, req, out);
        return;
    }
}

// ---- the sweep

struct session_expired {
    int64_t now_ms;
    int64_t (*expires_ms)(const void *msg);
    struct buf found; // a line for each expired one: its key (base64url), a space, its version
};

static bool session_expired_each(void *ctx, str key, uint64_t version, const void *msg) {
    struct session_expired *e = ctx;
    if (e->expires_ms(msg) <= e->now_ms) {
        buf_put(&e->found, key);
        buf_format(&e->found, " %llu\n", (unsigned long long)version);
    }
    return true;
}

STATUS enum status auth_store_sweep(struct auth_store *store, enum auth_record r, int64_t now_ms,
                                    int64_t (*expires_ms)(const void *msg), uint32_t *removed, struct error *err) {
    *removed = 0;
    struct session_expired e = {.now_ms = now_ms, .expires_ms = expires_ms};
    buf_init(&e.found, alloc_heap());
    enum status st = auth_store_each(store, r, STR(""), session_expired_each, &e, err);
    str rest = buf_str(&e.found);
    while (st == status_ok && rest.len > 0) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        rest = str_slice(rest, nl + 1, rest.len);
        size_t space = str_find(line, STR(" "));
        uint64_t version = 0;
        for (size_t i = space + 1; i < line.len; i++) {
            version = version * 10 + (uint64_t)(line.ptr[i] - '0');
        }
        const struct auth_store_put put = {.record = r, .key = str_slice(line, 0, space), .version = version};
        enum house_result result = HOUSE_DONE;
        struct buf why;
        buf_init(&why, alloc_heap());
        st = auth_store_change(store, &put, 1, &result, &why, err);
        if (st == status_ok && result == HOUSE_REFUSED) {
            error_set(err, "the store refused a delete: %.*s", (int)why.len, why.ptr);
            st = status_failed;
        }
        buf_drop(&why);
        // Stale: presented and deleted, or renewed, since the list was read.
        if (st == status_ok && result == HOUSE_DONE) {
            (*removed)++;
        }
    }
    buf_drop(&e.found);
    return st;
}

static int64_t session_expires_ms(const void *msg) {
    return ((const struct auth_rec_session *)msg)->expires_ms;
}

STATUS enum status auth_sessions_sweep(struct auth_sessions *s, uint32_t *removed, struct error *err) {
    return auth_store_sweep(s->store, auth_record_session, s->now(s->now_ctx) * 1000, session_expires_ms, removed, err);
}
