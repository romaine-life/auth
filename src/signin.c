// Signing in with Microsoft or Google (ORD-1174 piece 5; auth-service's Better Auth social
// providers): the OpenID Connect client that ends in a browser session (session.c).
//
// - GET or POST /sign-in/<provider>: the browser sent to the provider. A GET's callbackURL (else /)
//   is where it lands once signed in, and must be a page auth trusts (auth_sessions_callback_ok); a
//   POST, from the sign-in page's buttons, lands on /. prompt, when given, is passed on.
// - GET /api/auth/callback/<provider>: the provider's answer. Its code is redeemed for tokens, the
//   id_token checked, the person found or made, a session started, and the browser sent to its
//   callbackURL; any failure sends it to /api/auth/error?error=<code>, Better Auth's codes.
//
// A flow is an auth.sign-in record keyed by the SHA-256 of its state, and a cookie holding its PKCE
// verifier, which only this browser has: the record holds the verifier's challenge, so the log has
// nothing that redeems a code. A flow is used once (its record deleted at the callback, whatever
// the outcome) and lasts ten minutes; expired ones are swept with the sessions.
//
// The id_token is checked in full, where Better Auth's callback only decoded it: the provider's
// signature (its published keys), iss (Microsoft's per tenant: "https://login.microsoftonline.com/
// {tid}/v2.0" with the token's own tid), aud (our client id), exp, and the flow's nonce.
//
// Who it is: an account of (provider, sub) is that account's user. Otherwise a user of the token's
// email is linked to it only when both the provider and the user say the email is verified (Better
// Auth's default), and refused as account_not_linked when not. Otherwise a user is made, pending
// (no app takes them until an admin approves them), with no photo: nothing reads one.
#include <string.h>

#include <serve.h>
#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"
#include "base/ascii.h"

// A flow lasts ten minutes; its cookie, as Better Auth's state cookie, five.
enum : int64_t { SIGNIN_LIFE_S = 10 * 60, SIGNIN_COOKIE_S = 5 * 60 };
enum : size_t { SIGNIN_RANDOM_BYTES = 32 };

#define SIGNIN_STATE_COOKIE "better-auth.state"

struct auth_signin {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_trust *trust;
    struct buf public_url;
    bool secure;
    struct auth_signin_provider providers[AUTH_SIGNIN_PROVIDERS];
    struct buf strings[AUTH_SIGNIN_PROVIDERS][7]; // each provider's strings, copied
    size_t provider_count;
    auth_post_fn *post;
    void *post_ctx;
    auth_clock_fn *now;
    void *now_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

static int64_t signin_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

static str signin_copy(struct buf *b, str s) {
    buf_init(b, alloc_heap());
    buf_put(b, s);
    return buf_str(b);
}

struct auth_signin *auth_signin_new(const struct auth_signin_options *o) {
    if (o->provider_count > AUTH_SIGNIN_PROVIDERS) {
        fault("auth: %zu sign-in providers, more than %u", o->provider_count, (unsigned)AUTH_SIGNIN_PROVIDERS);
    }
    struct auth_signin *s = ALLOC(alloc_heap(), struct auth_signin, 1);
    *s = (struct auth_signin){.store = o->store,
                              .sessions = o->sessions,
                              .trust = o->trust,
                              .provider_count = o->provider_count,
                              .post = o->post,
                              .post_ctx = o->post_ctx,
                              .now = signin_system_now,
                              .log = o->log,
                              .log_ctx = o->log_ctx};
    str public_url = signin_copy(&s->public_url, o->public_url);
    s->secure = str_starts_with(public_url, STR("https://"));
    for (size_t i = 0; i < o->provider_count; i++) {
        const struct auth_signin_provider *p = &o->providers[i];
        struct buf *b = s->strings[i];
        s->providers[i] = (struct auth_signin_provider){
            .name = signin_copy(&b[0], p->name),
            .client_id = signin_copy(&b[1], p->client_id),
            .client_secret = signin_copy(&b[2], p->client_secret),
            .authorize_url = signin_copy(&b[3], p->authorize_url),
            .token_url = signin_copy(&b[4], p->token_url),
            .scope = signin_copy(&b[5], p->scope),
            .prompt = signin_copy(&b[6], p->prompt),
            .extra = p->extra,
            .microsoft = p->microsoft,
        };
    }
    return s;
}

void auth_signin_free(struct auth_signin *s) {
    if (s == nullptr) {
        return;
    }
    for (size_t i = 0; i < s->provider_count; i++) {
        for (size_t j = 0; j < 7; j++) {
            if (j == 2 && s->strings[i][j].cap > 0) {
                memset(s->strings[i][j].ptr, 0, s->strings[i][j].cap); // the client secret
            }
            buf_drop(&s->strings[i][j]);
        }
    }
    buf_drop(&s->public_url);
    ALLOC_DROP(alloc_heap(), s, 1);
}

void auth_signin_set_clock(struct auth_signin *s, auth_clock_fn *now, void *ctx) {
    s->now = now;
    s->now_ctx = ctx;
}

static void signin_log(struct auth_signin *s, enum logline_level level, const char *msg, str provider, const char *name,
                       str value) {
    if (s->log == nullptr) {
        return;
    }
    const struct logline_field fields[] = {{STR("provider"), provider}, {str_from(name), value}};
    s->log(s->log_ctx, level, str_from(msg), fields, name == nullptr ? 1 : 2);
}

static const struct auth_signin_provider *signin_provider(const struct auth_signin *s, str name) {
    for (size_t i = 0; i < s->provider_count; i++) {
        if (str_eq(s->providers[i].name, name)) {
            return &s->providers[i];
        }
    }
    return nullptr;
}

static str signin_state_cookie(const struct auth_signin *s) {
    return s->secure ? STR("__Secure-" SIGNIN_STATE_COOKIE) : STR(SIGNIN_STATE_COOKIE);
}

// The flow's cookie: value for max_age seconds, or "" and 0 to clear it. Unlike the session's it is
// the auth host's alone (no Domain): no other app has a use for it.
static void signin_set_cookie(struct auth_signin *s, struct auth_server_answer *out, str value, int64_t max_age) {
    struct buf line;
    buf_init(&line, alloc_heap());
    buf_put(&line, signin_state_cookie(s));
    buf_put_byte(&line, '=');
    buf_put(&line, value);
    buf_format(&line, "; Max-Age=%lld; Path=/; HttpOnly", (long long)max_age);
    if (s->secure) {
        buf_put(&line, STR("; Secure"));
    }
    buf_put(&line, STR("; SameSite=Lax"));
    auth_answer_field(out, STR("Set-Cookie"), buf_str(&line));
    buf_drop(&line);
}

STATUS static enum status signin_random(struct buf *out, struct error *err) {
    uint8_t bytes[SIGNIN_RANDOM_BYTES];
    if (auth_random(bytes, sizeof bytes, err) != status_ok) {
        return status_failed;
    }
    base64_encode(out, base64_url_raw, (str){(const char *)bytes, sizeof bytes});
    memset(bytes, 0, sizeof bytes);
    return status_ok;
}

// A new record id as Better Auth made them: 32 of [A-Za-z0-9].
STATUS enum status auth_record_id(struct buf *out, struct error *err) {
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    size_t made = 0;
    while (made < 32) {
        uint8_t bytes[48];
        if (auth_random(bytes, sizeof bytes, err) != status_ok) {
            return status_failed;
        }
        for (size_t i = 0; i < sizeof bytes && made < 32; i++) {
            // 248 = 4 * 62: the bytes past it would favor the first characters.
            if (bytes[i] < 248) {
                buf_put_byte(out, chars[bytes[i] % 62]);
                made++;
            }
        }
    }
    return status_ok;
}

static void signin_text(struct auth_server_answer *out, uint16_t status, const char *text) {
    out->status = status;
    out->content_type = STR("text/plain; charset=utf-8");
    buf_clear(&out->body);
    buf_put(&out->body, str_from(text));
}

static void signin_redirect(struct auth_server_answer *out, str location) {
    out->status = 302;
    out->content_type = STR("");
    buf_clear(&out->body);
    auth_answer_field(out, STR("Location"), location);
}

// ---- the start

static void signin_param(struct buf *url, const char *name, str value) {
    buf_put_byte(url, str_find(buf_str(url), STR("?")) < url->len ? '&' : '?');
    buf_put(url, str_from(name));
    buf_put_byte(url, '=');
    auth_query_escape(url, value);
}

static void signin_redirect_uri(const struct auth_signin *s, str provider, struct buf *out) {
    buf_put(out, buf_str(&s->public_url));
    buf_put(out, STR("/api/auth/callback/"));
    buf_put(out, provider);
}

static void signin_start(struct auth_signin *s, const struct auth_signin_provider *p,
                         const struct auth_server_request *req, struct auth_server_answer *out) {
    // A GET's callbackURL; a POST (the sign-in page's buttons) lands on /, as TypeScript's did.
    struct buf callback;
    buf_init(&callback, alloc_heap());
    if (!str_eq(req->method, STR("POST"))) {
        (void)serve_query_get(req->query, STR("callbackURL"), &callback);
    }
    if (callback.len == 0) {
        buf_put(&callback, STR("/"));
    }
    struct buf prompt;
    buf_init(&prompt, alloc_heap());
    if (!serve_query_get(req->query, STR("prompt"), &prompt) || prompt.len == 0) {
        buf_clear(&prompt);
        buf_put(&prompt, p->prompt);
    }
    struct buf state, verifier, nonce, key, challenge, url;
    buf_init(&state, alloc_heap());
    buf_init(&verifier, alloc_heap());
    buf_init(&nonce, alloc_heap());
    buf_init(&key, alloc_heap());
    buf_init(&challenge, alloc_heap());
    buf_init(&url, alloc_heap());
    struct error err;
    enum status st = status_ok;
    if (!auth_sessions_callback_ok(s->sessions, buf_str(&callback))) {
        signin_log(s, logline_level_warn, "sign-in refused", p->name, "reason", STR("callbackURL isn't trusted"));
        signin_text(out, 403, "sign-in refused: callbackURL isn't a page auth trusts");
        st = status_failed;
    } else if (signin_random(&state, &err) != status_ok || signin_random(&verifier, &err) != status_ok ||
               signin_random(&nonce, &err) != status_ok || auth_hash_key(buf_str(&state), &key, &err) != status_ok ||
               auth_hash_key(buf_str(&verifier), &challenge, &err) != status_ok) {
        st = status_failed;
    } else {
        int64_t now = s->now(s->now_ctx);
        const struct auth_rec_sign_in rec = {.provider = p->name,
                                             .callback_url = buf_str(&callback),
                                             .code_challenge = buf_str(&challenge),
                                             .nonce = buf_str(&nonce),
                                             .created_ms = now * 1000,
                                             .expires_ms = (now + SIGNIN_LIFE_S) * 1000};
        const struct auth_store_put put = {.record = auth_record_sign_in, .key = buf_str(&key), .msg = &rec};
        enum house_result result = HOUSE_DONE;
        struct buf why;
        buf_init(&why, alloc_heap());
        st = auth_store_change(s->store, &put, 1, &result, &why, &err);
        if (st == status_ok && result != HOUSE_DONE) {
            error_set(&err, "a sign-in's record wasn't kept: %.*s", (int)why.len, why.ptr);
            st = status_failed;
        }
        buf_drop(&why);
    }
    if (st == status_ok) {
        buf_put(&url, p->authorize_url);
        signin_param(&url, "response_type", STR("code"));
        signin_param(&url, "client_id", p->client_id);
        signin_param(&url, "state", buf_str(&state));
        signin_param(&url, "scope", p->scope);
        struct buf redirect_uri;
        buf_init(&redirect_uri, alloc_heap());
        signin_redirect_uri(s, p->name, &redirect_uri);
        signin_param(&url, "redirect_uri", buf_str(&redirect_uri));
        buf_drop(&redirect_uri);
        if (prompt.len > 0) {
            signin_param(&url, "prompt", buf_str(&prompt));
        }
        signin_param(&url, "code_challenge_method", STR("S256"));
        signin_param(&url, "code_challenge", buf_str(&challenge));
        signin_param(&url, "nonce", buf_str(&nonce));
        if (p->extra.len > 0) {
            buf_put_byte(&url, '&');
            buf_put(&url, p->extra);
        }
        signin_set_cookie(s, out, buf_str(&verifier), SIGNIN_COOKIE_S);
        signin_redirect(out, buf_str(&url));
    } else if (out->status != 403) {
        signin_log(s, logline_level_error, "sign-in failed", p->name, "error", str_from(err.text));
        signin_text(out, 500, "sign-in failed");
    }
    if (verifier.cap > 0) {
        memset(verifier.ptr, 0, verifier.cap);
    }
    buf_drop(&url);
    buf_drop(&challenge);
    buf_drop(&key);
    buf_drop(&nonce);
    buf_drop(&verifier);
    buf_drop(&state);
    buf_drop(&prompt);
    buf_drop(&callback);
}

// ---- the callback

// Sends the browser to the error page with Better Auth's code, logging it and, when there is one,
// why in words.
static void signin_fail(struct auth_signin *s, struct auth_server_answer *out, str provider, str code, str detail) {
    if (s->log != nullptr) {
        const struct logline_field fields[] = {
            {STR("provider"), provider}, {STR("reason"), code}, {STR("detail"), detail}};
        s->log(s->log_ctx, logline_level_warn, STR("sign-in refused"), fields, detail.len > 0 ? 3 : 2);
    }
    struct buf url;
    buf_init(&url, alloc_heap());
    buf_put(&url, buf_str(&s->public_url));
    buf_put(&url, STR("/api/auth/error"));
    signin_param(&url, "error", code);
    signin_redirect(out, buf_str(&url));
    buf_drop(&url);
}

// The flow the callback's state names, read and deleted. False, with Better Auth's code in *code,
// when there's none, it is another provider's, the browser isn't the one that started it, or it has
// expired.
STATUS static enum status signin_flow(struct auth_signin *s, str provider, const struct auth_server_request *req,
                                      str state, struct auth_rec_sign_in *rec, struct buf *verifier, const char **code,
                                      struct error *err) {
    *code = nullptr;
    if (state.len == 0) {
        *code = "state_not_found";
        return status_ok;
    }
    struct buf key;
    buf_init(&key, alloc_heap());
    uint64_t version = 0;
    bool found = false;
    enum status st = auth_hash_key(state, &key, err);
    if (st == status_ok) {
        st = auth_store_get(s->store, auth_record_sign_in, buf_str(&key), rec, &version, &found, err);
    }
    if (st == status_ok && found) {
        // Used once, whatever comes of it.
        const struct auth_store_put put = {.record = auth_record_sign_in, .key = buf_str(&key), .version = version};
        enum house_result result = HOUSE_DONE;
        struct buf why;
        buf_init(&why, alloc_heap());
        st = auth_store_change(s->store, &put, 1, &result, &why, err);
        buf_drop(&why);
        // Stale: another callback took it first.
        found = st == status_ok && result == HOUSE_DONE;
    }
    buf_drop(&key);
    if (st != status_ok) {
        return st;
    }
    str cookie = {};
    struct buf challenge;
    buf_init(&challenge, alloc_heap());
    bool presented = auth_cookie_value(req->cookie, signin_state_cookie(s), &cookie) && cookie.len > 0;
    if (presented) {
        st = auth_hash_key(cookie, &challenge, err);
    }
    if (st == status_ok &&
        (!found || !presented || !str_eq(rec->provider, provider) || !str_eq(buf_str(&challenge), rec->code_challenge) ||
         rec->expires_ms <= s->now(s->now_ctx) * 1000)) {
        *code = "state_mismatch";
    } else if (st == status_ok) {
        buf_put(verifier, cookie);
    }
    buf_drop(&challenge);
    return st;
}

// What the provider's token endpoint gave for code: its id_token and scope. False, with why in
// detail, when it refused or answered something else.
static bool signin_redeem(struct auth_signin *s, const struct auth_signin_provider *p, str code, str verifier,
                          struct buf *id_token, struct buf *scope, struct buf *detail) {
    struct buf form;
    buf_init(&form, alloc_heap());
    struct buf redirect_uri;
    buf_init(&redirect_uri, alloc_heap());
    signin_redirect_uri(s, p->name, &redirect_uri);
    buf_put(&form, STR("grant_type=authorization_code&code="));
    auth_query_escape(&form, code);
    buf_put(&form, STR("&code_verifier="));
    auth_query_escape(&form, verifier);
    buf_put(&form, STR("&redirect_uri="));
    auth_query_escape(&form, buf_str(&redirect_uri));
    buf_put(&form, STR("&client_id="));
    auth_query_escape(&form, p->client_id);
    buf_put(&form, STR("&client_secret="));
    auth_query_escape(&form, p->client_secret);
    struct buf body;
    buf_init(&body, alloc_heap());
    uint16_t status = 0;
    struct error err;
    bool ok = false;
    if (s->post(s->post_ctx, p->token_url, buf_str(&form), &status, &body, &err) != status_ok) {
        buf_put(detail, str_from(err.text));
    } else {
        yyjson_alc alc;
        auth_yyjson_alc(&alc);
        yyjson_doc *doc = yyjson_read_opts((char *)body.ptr, body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
        yyjson_val *root = yyjson_doc_get_root(doc);
        yyjson_val *token = yyjson_obj_get(root, "id_token");
        yyjson_val *granted = yyjson_obj_get(root, "scope");
        if (status != 200) {
            // The provider's error code alone: its description can echo what was sent.
            yyjson_val *e = yyjson_obj_get(root, "error");
            buf_format(detail, "the token endpoint answered HTTP %u", (unsigned)status);
            if (yyjson_is_str(e)) {
                buf_put(detail, STR(": "));
                buf_put(detail, (str){yyjson_get_str(e), yyjson_get_len(e) > 64 ? 64 : yyjson_get_len(e)});
            }
        } else if (!yyjson_is_str(token)) {
            buf_put(detail, STR("the token endpoint gave no id_token"));
        } else {
            buf_put(id_token, (str){yyjson_get_str(token), yyjson_get_len(token)});
            if (yyjson_is_str(granted)) {
                // Better Auth kept the scopes joined by ','.
                str g = {yyjson_get_str(granted), yyjson_get_len(granted)};
                for (size_t i = 0; i < g.len; i++) {
                    buf_put_byte(scope, g.ptr[i] == ' ' ? ',' : g.ptr[i]);
                }
            }
            ok = true;
        }
        yyjson_doc_free(doc);
    }
    if (body.cap > 0) {
        memset(body.ptr, 0, body.cap); // its access and refresh tokens, which auth doesn't keep
    }
    memset(form.ptr, 0, form.cap);
    buf_drop(&body);
    buf_drop(&redirect_uri);
    buf_drop(&form);
    return ok;
}

// Who the id_token says signed in.
struct signin_person {
    str sub;
    str email; // lowercased into email_lower
    struct buf email_lower;
    str name;
    bool email_verified;
};

static bool signin_claim_is(const struct auth_token *t, const char *name, str value) {
    for (size_t i = 0; i < t->len; i++) {
        if (str_eq(buf_str(&t->claims[i].name), str_from(name)) && str_eq(buf_str(&t->claims[i].value), value)) {
            return true;
        }
    }
    return false;
}

// Checks the id_token in full (see the head) and reads the person from it. False, with why in
// detail, when it isn't one to take.
static bool signin_person_of(struct auth_signin *s, const struct auth_signin_provider *p, str id_token, str nonce,
                             struct auth_token *t, struct signin_person *person, struct buf *detail) {
    struct error err;
    if (auth_trust_check(s->trust, id_token, t, &err) != status_ok) {
        buf_put(detail, str_from(err.text));
        return false;
    }
    str v = {};
    if (!signin_claim_is(t, "aud", p->client_id)) {
        buf_put(detail, STR("the id_token isn't for this provider's client"));
        return false;
    }
    if (p->microsoft ? !str_starts_with(buf_str(&t->iss), STR("https://login.microsoftonline.com/"))
                     : !(str_eq(buf_str(&t->iss), STR("https://accounts.google.com")) ||
                         str_eq(buf_str(&t->iss), STR("accounts.google.com")))) {
        buf_put(detail, STR("the id_token's issuer isn't this provider's"));
        return false;
    }
    if (!auth_token_claim(t, STR("nonce"), &v) || !str_eq(v, nonce)) {
        buf_put(detail, STR("the id_token's nonce isn't this sign-in's"));
        return false;
    }
    if (!auth_token_claim(t, STR("sub"), &person->sub) || person->sub.len == 0) {
        buf_put(detail, STR("the id_token has no sub"));
        return false;
    }
    (void)auth_token_claim(t, STR("email"), &person->email);
    (void)auth_token_claim(t, STR("name"), &person->name);
    ascii_to_lower(&person->email_lower, person->email);
    // Google's email_verified; Microsoft's when it sends one, else the email among its verified
    // ones (optional claims), as Better Auth's providers read them.
    if (auth_token_claim(t, STR("email_verified"), &v)) {
        person->email_verified = str_eq(v, STR("true"));
    } else if (p->microsoft && person->email.len > 0) {
        person->email_verified = signin_claim_is(t, "verified_primary_email", person->email) ||
                                 signin_claim_is(t, "verified_secondary_email", person->email);
    }
    return true;
}

struct signin_account_find {
    str provider;
    str account;
    struct buf user;
    bool found;
};

static bool signin_account_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    struct signin_account_find *f = ctx;
    const struct auth_rec_account *a = msg;
    if (str_eq(a->provider, f->provider) && str_eq(a->account, f->account)) {
        buf_put(&f->user, a->user);
        f->found = true;
    }
    return !f->found;
}

struct signin_user_find {
    str email;
    struct buf id;
    bool found;
};

static bool signin_user_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)version;
    struct signin_user_find *f = ctx;
    const struct auth_rec_user *u = msg;
    if (str_eq(u->email, f->email)) {
        buf_put(&f->id, key);
        f->found = true;
    }
    return !f->found;
}

// Applies puts as one change; false, with why in detail, when it wasn't done.
static bool signin_change(struct auth_signin *s, const struct auth_store_put *puts, size_t count, struct buf *detail) {
    enum house_result result = HOUSE_DONE;
    struct buf why;
    buf_init(&why, alloc_heap());
    struct error err;
    bool done = false;
    if (auth_store_change(s->store, puts, (uint32_t)count, &result, &why, &err) != status_ok) {
        buf_put(detail, str_from(err.text));
    } else if (result != HOUSE_DONE) {
        buf_put(detail, result == HOUSE_STALE ? STR("a record changed meanwhile") : buf_str(&why));
    } else {
        done = true;
    }
    buf_drop(&why);
    return done;
}

// The user the person signs in as, into user; false with Better Auth's code in *code when none may
// be.
static bool signin_user(struct auth_signin *s, const struct auth_signin_provider *p, const struct signin_person *person,
                        str scope, struct buf *user, const char **code, struct buf *detail) {
    struct error err;
    int64_t now_ms = s->now(s->now_ctx) * 1000;
    struct signin_account_find af = {.provider = p->name, .account = person->sub};
    buf_init(&af.user, alloc_heap());
    bool ok = auth_store_each(s->store, auth_record_account, STR(""), signin_account_each, &af, &err) == status_ok;
    if (!ok) {
        buf_put(detail, str_from(err.text));
        *code = "internal_server_error";
        buf_drop(&af.user);
        return false;
    }
    str email = buf_str(&person->email_lower);
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    struct buf id;
    buf_init(&id, alloc_heap());
    bool linked = af.found;
    if (af.found) {
        buf_put(&id, buf_str(&af.user));
    } else if (email.len > 0) {
        struct signin_user_find uf = {.email = email};
        buf_init(&uf.id, alloc_heap());
        if (auth_store_each(s->store, auth_record_user, STR(""), signin_user_each, &uf, &err) != status_ok) {
            buf_put(detail, str_from(err.text));
            *code = "internal_server_error";
            ok = false;
        } else if (uf.found) {
            buf_put(&id, buf_str(&uf.id));
        }
        buf_drop(&uf.id);
    }
    if (ok && id.len > 0 &&
        auth_store_get(s->store, auth_record_user, buf_str(&id), &u, &version, &found, &err) != status_ok) {
        buf_put(detail, str_from(err.text));
        *code = "internal_server_error";
        ok = false;
    }
    if (ok && id.len > 0 && !found) {
        // An account whose user has gone.
        buf_put(detail, STR("the provider account's user is gone"));
        *code = "internal_server_error";
        ok = false;
    }
    if (ok && !linked && email.len == 0) {
        *code = "email_not_found";
        ok = false;
    }
    if (ok && found && !linked && !(person->email_verified && u.email_verified)) {
        // Better Auth's default: an email links two sign-ins only when both say it is verified.
        *code = "account_not_linked";
        ok = false;
    }
    if (ok && found) {
        // The provider's verified email, when it is the user's, marks the user's verified.
        bool verify = person->email_verified && !u.email_verified && str_eq(email, u.email);
        struct auth_rec_user updated = u;
        updated.email_verified = true;
        updated.updated_ms = now_ms;
        struct buf account_id;
        buf_init(&account_id, alloc_heap());
        struct auth_store_put puts[2];
        size_t count = 0;
        if (!linked) {
            if (auth_record_id(&account_id, &err) != status_ok) {
                buf_put(detail, str_from(err.text));
                ok = false;
            }
            const struct auth_rec_account a = {.user = buf_str(&id),
                                               .provider = p->name,
                                               .account = person->sub,
                                               .scope = scope,
                                               .created_ms = now_ms,
                                               .updated_ms = now_ms};
            puts[count++] = (struct auth_store_put){
                .record = auth_record_account, .key = buf_str(&account_id), .version = 0, .msg = &a};
            if (verify) {
                puts[count++] = (struct auth_store_put){
                    .record = auth_record_user, .key = buf_str(&id), .version = version, .msg = &updated};
            }
            ok = ok && signin_change(s, puts, count, detail);
            if (ok) {
                signin_log(s, logline_level_info, "provider account linked", p->name, "user", buf_str(&id));
            }
        } else if (verify) {
            puts[0] = (struct auth_store_put){
                .record = auth_record_user, .key = buf_str(&id), .version = version, .msg = &updated};
            ok = signin_change(s, puts, 1, detail);
        }
        buf_drop(&account_id);
        if (!ok && *code == nullptr) {
            *code = linked ? "internal_server_error" : "unable_to_link_account";
        }
    } else if (ok) {
        if (auth_sessions_service_email(email)) {
            // A service account's domain is never a person's (the TypeScript user.create hook).
            buf_put(detail, STR("the email is in a reserved service domain"));
            *code = "unable_to_create_user";
            ok = false;
        }
        struct buf account_id;
        buf_init(&account_id, alloc_heap());
        if (ok && (auth_record_id(&id, &err) != status_ok || auth_record_id(&account_id, &err) != status_ok)) {
            buf_put(detail, str_from(err.text));
            ok = false;
        }
        if (ok) {
            const struct auth_rec_user nu = {.email = email,
                                             .name = person->name,
                                             .email_verified = person->email_verified,
                                             .role = STR("pending"),
                                             .apps = STR("{}"),
                                             .created_ms = now_ms,
                                             .updated_ms = now_ms};
            const struct auth_rec_account a = {.user = buf_str(&id),
                                               .provider = p->name,
                                               .account = person->sub,
                                               .scope = scope,
                                               .created_ms = now_ms,
                                               .updated_ms = now_ms};
            const struct auth_store_put puts[2] = {
                {.record = auth_record_user, .key = buf_str(&id), .version = 0, .msg = &nu},
                {.record = auth_record_account, .key = buf_str(&account_id), .version = 0, .msg = &a}};
            ok = signin_change(s, puts, 2, detail);
            if (ok) {
                signin_log(s, logline_level_info, "user created", p->name, "user", buf_str(&id));
            }
        }
        buf_drop(&account_id);
        if (!ok && *code == nullptr) {
            *code = "unable_to_create_user";
        }
    }
    if (ok) {
        buf_put(user, buf_str(&id));
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    buf_drop(&id);
    buf_drop(&af.user);
    return ok;
}

static void signin_callback(struct auth_signin *s, str provider, const struct auth_server_request *req,
                            struct auth_server_answer *out) {
    // The flow's cookie is spent whatever comes of it.
    signin_set_cookie(s, out, STR(""), 0);
    struct buf state, code, error;
    buf_init(&state, alloc_heap());
    buf_init(&code, alloc_heap());
    buf_init(&error, alloc_heap());
    (void)serve_query_get(req->query, STR("state"), &state);
    (void)serve_query_get(req->query, STR("code"), &code);
    (void)serve_query_get(req->query, STR("error"), &error);
    struct auth_rec_sign_in rec = {};
    struct buf verifier, id_token, scope, detail, user, provider_error;
    buf_init(&verifier, alloc_heap());
    buf_init(&id_token, alloc_heap());
    buf_init(&scope, alloc_heap());
    buf_init(&detail, alloc_heap());
    buf_init(&user, alloc_heap());
    buf_init(&provider_error, alloc_heap());
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct signin_person person = {};
    buf_init(&person.email_lower, alloc_heap());
    const char *fail = nullptr;
    struct error err;
    const struct auth_signin_provider *p = signin_provider(s, provider);
    if (signin_flow(s, provider, req, buf_str(&state), &rec, &verifier, &fail, &err) != status_ok) {
        buf_put(&detail, str_from(err.text));
        fail = "internal_server_error";
    } else if (fail != nullptr) {
        // As named.
    } else if (error.len > 0) {
        // The provider's own refusal (the person cancelled, consent denied): its code, if it is one.
        bool plain = error.len <= 64;
        for (size_t i = 0; i < error.len; i++) {
            char ch = error.ptr[i];
            plain = plain && ((ch >= 'a' && ch <= 'z') || ch == '_');
        }
        buf_put(&provider_error, plain ? buf_str(&error) : STR("invalid_request"));
        fail = (const char *)nullptr;
    } else if (code.len == 0) {
        fail = "no_code";
    } else if (p == nullptr) {
        fail = "oauth_provider_not_found";
    } else if (!signin_redeem(s, p, buf_str(&code), buf_str(&verifier), &id_token, &scope, &detail)) {
        fail = "invalid_code";
    } else if (!signin_person_of(s, p, buf_str(&id_token), rec.nonce, &token, &person, &detail)) {
        fail = "unable_to_get_user_info";
    } else if (signin_user(s, p, &person, buf_str(&scope), &user, &fail, &detail)) {
        if (auth_sessions_start(s->sessions, buf_str(&user), out, &err) != status_ok) {
            buf_put(&detail, str_from(err.text));
            fail = "unable_to_create_session";
        } else {
            signin_redirect(out, rec.callback_url);
        }
    }
    if (provider_error.len > 0) {
        signin_fail(s, out, provider, buf_str(&provider_error), STR(""));
    } else if (fail != nullptr) {
        signin_fail(s, out, provider, str_from(fail), buf_str(&detail));
    }
    if (verifier.cap > 0) {
        memset(verifier.ptr, 0, verifier.cap);
    }
    if (code.cap > 0) {
        memset(code.ptr, 0, code.cap);
    }
    buf_drop(&person.email_lower);
    auth_token_drop(&token);
    buf_drop(&provider_error);
    buf_drop(&user);
    buf_drop(&detail);
    buf_drop(&scope);
    buf_drop(&id_token);
    buf_drop(&verifier);
    lang_clear(alloc_heap(), &auth_rec_sign_in_desc, &rec);
    buf_drop(&error);
    buf_drop(&code);
    buf_drop(&state);
}

// GET /api/auth/error: where a sign-in that didn't finish lands, naming Better Auth's code. The
// page's look comes with the other pages (piece 8).
static void signin_error_page(const struct auth_server_request *req, struct auth_server_answer *out) {
    struct buf error;
    buf_init(&error, alloc_heap());
    (void)serve_query_get(req->query, STR("error"), &error);
    struct buf text;
    buf_init(&text, alloc_heap());
    buf_put(&text, STR("Sign-in didn't finish"));
    bool plain = error.len > 0 && error.len <= 64;
    for (size_t i = 0; i < error.len; i++) {
        char ch = error.ptr[i];
        plain = plain && ((ch >= 'a' && ch <= 'z') || ch == '_');
    }
    if (plain) {
        buf_put(&text, STR(": "));
        buf_put(&text, buf_str(&error));
    }
    buf_put(&text, STR(".\n"));
    out->status = 200;
    out->content_type = STR("text/plain; charset=utf-8");
    buf_clear(&out->body);
    buf_put(&out->body, buf_str(&text));
    buf_drop(&text);
    buf_drop(&error);
}

void auth_signin_answer(struct auth_signin *s, enum auth_signin_route route, str provider,
                        const struct auth_server_request *req, struct auth_server_answer *out) {
    switch (route) {
    case auth_signin_start: {
        const struct auth_signin_provider *p = signin_provider(s, provider);
        if (p == nullptr) {
            signin_text(out, 503, "sign-in with this provider isn't set up here");
            return;
        }
        signin_start(s, p, req, out);
        return;
    }
    case auth_signin_callback:
        signin_callback(s, provider, req, out);
        return;
    case auth_signin_error:
        signin_error_page(req, out);
        return;
    }
}

static int64_t signin_expires_ms(const void *msg) {
    return ((const struct auth_rec_sign_in *)msg)->expires_ms;
}

STATUS enum status auth_signin_sweep(struct auth_signin *s, uint32_t *removed, struct error *err) {
    return auth_store_sweep(s->store, auth_record_sign_in, s->now(s->now_ctx) * 1000, signin_expires_ms, removed, err);
}
