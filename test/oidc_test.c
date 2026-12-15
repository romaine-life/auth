// The OIDC provider (src/oidc.c, ORD-1174 piece 6), in-process, as the romaine.life apps drive it:
// the browser's authorize request, the code at the app's redirect_uri, the app's token request and
// its userinfo call.
#include <test_harness.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static const str issuer = STR("https://auth.romaine.life");
static const str grafana_cb = STR("https://grafana.romaine.life/login/generic_oauth");
static const str argocd_cb = STR("https://argocd.romaine.life/auth/callback");
static const str chess_cb = STR("https://chess-tactics.com/api/auth/callback");
static const str verifier = STR("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-and-some-more");
static const str secret = STR("grafana+secret/1=");

static int64_t test_now;

static int64_t test_clock(void *ctx) {
    (void)ctx;
    return test_now;
}

struct world {
    struct buf dir;
    struct auth_store *store;
    struct auth_signer *signer;
    struct auth_sessions *sessions;
    struct auth_oidc *oidc;
    struct buf trusted;
    struct buf log;
    struct buf challenge;
};

static void record_log(void *ctx, enum logline_level level, str msg, const struct logline_field *fields,
                       size_t count) {
    (void)level;
    struct world *w = ctx;
    buf_put(&w->log, msg);
    for (size_t i = 0; i < count; i++) {
        buf_format(&w->log, " %.*s=%.*s", (int)fields[i].key.len, fields[i].key.ptr, (int)fields[i].value.len,
                   fields[i].value.ptr);
    }
    buf_put_byte(&w->log, '\n');
}

static void store_put(struct world *w, enum auth_record r, str key, const void *msg) {
    uint64_t version = 0;
    bool found = false;
    struct error err;
    struct auth_rec_user scratch_user = {};
    struct auth_rec_oauth_client scratch_client = {};
    void *old = r == auth_record_user ? (void *)&scratch_user : (void *)&scratch_client;
    (void)auth_store_get(w->store, r, key, old, &version, &found, &err);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &scratch_user);
    lang_clear(alloc_heap(), &auth_rec_oauth_client_desc, &scratch_client);
    struct auth_store_put p = {.record = r, .key = key, .version = version, .msg = msg};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    (void)auth_store_change(w->store, &p, 1, &result, &why, &err);
    buf_drop(&why);
}

// The client secret as the TypeScript service stored it: its SHA-256 in lowercase hex.
static void secret_hex(str s, struct buf *out) {
    struct buf key, raw;
    buf_init(&key, alloc_heap());
    buf_init(&raw, alloc_heap());
    struct error err;
    (void)auth_hash_key(s, &key, &err);
    (void)auth_base64_decode(buf_str(&key), true, &raw);
    for (size_t i = 0; i < raw.len; i++) {
        buf_format(out, "%02x", (unsigned)(uint8_t)raw.ptr[i]);
    }
    buf_drop(&raw);
    buf_drop(&key);
}

struct client_spec {
    const char *id;
    str secret; // empty for none
    bool public;
    bool skip_consent;
    bool disabled;
    str redirect_uri;
    const char *scopes; // space-separated, or nullptr for none named
    const char *grant;  // a grant type the record names, or nullptr
};

static void put_client(struct world *w, struct client_spec c) {
    struct buf hex;
    buf_init(&hex, alloc_heap());
    if (c.secret.len > 0) {
        secret_hex(c.secret, &hex);
    }
    struct auth_rec_oauth_client rec = {.client_secret = buf_str(&hex),
                                        .disabled = c.disabled,
                                        .skip_consent = c.skip_consent,
                                        .public = c.public,
                                        .require_pkce = true};
    lang_strs_push(alloc_heap(), &rec.redirect_uris, c.redirect_uri);
    str scopes = c.scopes == nullptr ? STR("") : str_from(c.scopes);
    while (scopes.len > 0) {
        size_t sp = str_find(scopes, STR(" "));
        lang_strs_push(alloc_heap(), &rec.scopes, str_slice(scopes, 0, sp));
        scopes = sp < scopes.len ? str_slice(scopes, sp + 1, scopes.len) : (str){};
    }
    if (c.grant != nullptr) {
        lang_strs_push(alloc_heap(), &rec.grant_types, str_from(c.grant));
    }
    store_put(w, auth_record_oauth_client, str_from(c.id), &rec);
    lang_strs_drop(alloc_heap(), &rec.redirect_uris);
    lang_strs_drop(alloc_heap(), &rec.scopes);
    lang_strs_drop(alloc_heap(), &rec.grant_types);
    buf_drop(&hex);
}

static void put_user(struct world *w, const char *id, const char *name, bool present) {
    struct auth_rec_user u = {.email = STR("ada@example.com"),
                              .name = str_from(name),
                              .email_verified = true,
                              .role = STR("user"),
                              .apps = STR("{\"grafana\":{\"org\":1}}")};
    store_put(w, auth_record_user, str_from(id), present ? &u : nullptr);
}

static void world_open(struct world *w, const char *name) {
    *w = (struct world){};
    test_now = 1797000000;
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-oidc-%s-%u", name, (unsigned)platform_process_id());
    buf_init(&w->dir, alloc_heap());
    platform_path_join(&w->dir, buf_str(&temp), buf_str(&leaf));
    buf_drop(&leaf);
    buf_drop(&temp);
    buf_init(&w->log, alloc_heap());
    buf_init(&w->challenge, alloc_heap());
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    if (auth_store_open(alloc_heap(), buf_str(&w->dir), &w->store, &err) != status_ok ||
        auth_signer_generate(issuer, 2048, &w->signer, &err) != status_ok ||
        auth_hash_key(verifier, &w->challenge, &err) != status_ok) {
        (void)fprintf(stderr, "no world: %s\n", err.text);
    }
    auth_signer_set_clock(w->signer, test_clock, nullptr);
    buf_init(&w->trusted, alloc_heap());
    buf_put(&w->trusted, STR("https://homepage.romaine.life"));
    w->sessions = auth_sessions_new(&(struct auth_sessions_options){.store = w->store,
                                                                    .signer = w->signer,
                                                                    .trusted = &w->trusted,
                                                                    .trusted_count = 1,
                                                                    .cookie_domain = STR("romaine.life"),
                                                                    .log = record_log,
                                                                    .log_ctx = w});
    auth_sessions_set_clock(w->sessions, test_clock, nullptr);
    w->oidc = auth_oidc_new(&(struct auth_oidc_options){.store = w->store,
                                                        .sessions = w->sessions,
                                                        .signer = w->signer,
                                                        .issuer = issuer,
                                                        .log = record_log,
                                                        .log_ctx = w});
    auth_oidc_set_clock(w->oidc, test_clock, nullptr);
    put_client(w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true,
                                       .redirect_uri = grafana_cb});
    put_client(w, (struct client_spec){.id = "argocd", .public = true, .skip_consent = true,
                                       .redirect_uri = argocd_cb});
    put_client(w, (struct client_spec){.id = "chess-tactics", .secret = STR("chess"), .skip_consent = true,
                                       .redirect_uri = chess_cb});
    put_user(w, "u1", "Ada  King Lovelace", true);
}

static void world_close(struct world *w) {
    auth_oidc_free(w->oidc);
    auth_sessions_free(w->sessions);
    auth_signer_free(w->signer);
    auth_store_close(w->store);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    buf_drop(&w->dir);
    buf_drop(&w->trusted);
    buf_drop(&w->log);
    buf_drop(&w->challenge);
}

static bool has(str s, str part) {
    return str_find(s, part) < s.len;
}

static bool field(const struct auth_server_answer *a, const char *name, str *value) {
    str rest = buf_str(&a->fields);
    str want = str_from(name);
    while (rest.len > 0) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        rest = nl < rest.len ? str_slice(rest, nl + 1, rest.len) : (str){};
        size_t colon = str_find(line, STR(": "));
        if (str_eq(str_slice(line, 0, colon), want)) {
            *value = str_slice(line, colon + 2, line.len);
            return true;
        }
    }
    return false;
}

static str location(const struct auth_server_answer *a) {
    str v = {};
    return a->status == 302 && field(a, "Location", &v) ? v : STR("");
}

static void answer_init(struct auth_server_answer *a) {
    *a = (struct auth_server_answer){.status = 200, .content_type = STR("application/json")};
    buf_init(&a->body, alloc_heap());
}

static void answer_clear(struct auth_server_answer *a) {
    a->status = 200;
    a->content_type = STR("application/json");
    a->www_authenticate = (str){};
    buf_clear(&a->body);
    buf_clear(&a->fields);
}

// A browser signed in as user: its Cookie header, into cookie.
static void sign_in(struct world *w, const char *user, struct buf *cookie) {
    struct auth_server_answer a;
    answer_init(&a);
    struct error err;
    (void)auth_sessions_start(w->sessions, str_from(user), &a, &err);
    str set = {};
    buf_init(cookie, alloc_heap());
    if (field(&a, "Set-Cookie", &set)) {
        buf_put(cookie, str_slice(set, 0, str_find(set, STR(";"))));
    }
    auth_server_answer_drop(&a);
}

// An authorize query as the apps send it, for client with redirect_uri, the world's challenge, a
// state, a nonce and scope; extra appended.
static void az_query(struct world *w, const char *client, str redirect_uri, const char *scope, const char *extra,
                     struct buf *out) {
    buf_init(out, alloc_heap());
    buf_put(out, STR("client_id="));
    buf_put(out, str_from(client));
    buf_put(out, STR("&response_type=code&redirect_uri="));
    auth_query_escape(out, redirect_uri);
    if (scope != nullptr) {
        buf_put(out, STR("&scope="));
        auth_query_escape(out, str_from(scope));
    }
    buf_put(out, STR("&state=st%2Fa+te&nonce=n-0S6&code_challenge="));
    buf_put(out, buf_str(&w->challenge));
    buf_put(out, STR("&code_challenge_method=S256"));
    if (extra != nullptr) {
        buf_put(out, str_from(extra));
    }
}

static void authorize(struct world *w, str query, str cookie, struct auth_server_answer *a) {
    answer_clear(a);
    auth_oidc_answer(w->oidc, auth_oidc_authorize,
                     &(struct auth_server_request){.method = STR("GET"),
                                                   .path = STR("/api/auth/oauth2/authorize"),
                                                   .query = query,
                                                   .cookie = cookie},
                     a);
}

static void token(struct world *w, str body, str authorization, struct auth_server_answer *a) {
    answer_clear(a);
    auth_oidc_answer(w->oidc, auth_oidc_token,
                     &(struct auth_server_request){.method = STR("POST"),
                                                   .path = STR("/api/auth/oauth2/token"),
                                                   .content_type = STR("application/x-www-form-urlencoded"),
                                                   .authorization = authorization,
                                                   .body = body},
                     a);
}

static void userinfo(struct world *w, str authorization, struct auth_server_answer *a) {
    answer_clear(a);
    auth_oidc_answer(w->oidc, auth_oidc_userinfo,
                     &(struct auth_server_request){.method = STR("GET"),
                                                   .path = STR("/api/auth/oauth2/userinfo"),
                                                   .authorization = authorization},
                     a);
}

// The code a 302 to redirect_uri carries, into out; false when it isn't one.
static bool code_of(const struct auth_server_answer *a, str redirect_uri, struct buf *out) {
    str loc = location(a);
    buf_init(out, alloc_heap());
    if (!str_starts_with(loc, redirect_uri) ||
        !str_starts_with(str_slice(loc, redirect_uri.len, loc.len), STR("?code="))) {
        return false;
    }
    str rest = str_slice(loc, redirect_uri.len + 6, loc.len);
    buf_put(out, str_slice(rest, 0, str_find(rest, STR("&"))));
    return out->len == 43;
}

// A token request's form for the code, with the verifier and redirect_uri, and more appended.
static void token_form(str code, str ver, str redirect_uri, const char *more, struct buf *out) {
    buf_init(out, alloc_heap());
    buf_put(out, STR("grant_type=authorization_code&code="));
    auth_query_escape(out, code);
    buf_put(out, STR("&code_verifier="));
    auth_query_escape(out, ver);
    buf_put(out, STR("&redirect_uri="));
    auth_query_escape(out, redirect_uri);
    if (more != nullptr) {
        buf_put(out, str_from(more));
    }
}

static const char *const grafana_post = "&client_id=grafana&client_secret=grafana%2Bsecret%2F1%3D";

static bool body_is(const struct auth_server_answer *a, uint16_t status, const char *body) {
    return a->status == status && str_eq(buf_str(&a->body), str_from(body));
}

static bool count_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    (void)msg;
    (*(uint32_t *)ctx)++;
    return true;
}

static uint32_t count(struct world *w, enum auth_record r) {
    uint32_t n = 0;
    struct error err;
    (void)auth_store_each(w->store, r, STR(""), count_each, &n, &err);
    return n;
}

// A JSON string field of a flat answer, into out.
static bool json_field(str body, const char *name, struct buf *out) {
    struct buf key;
    buf_init(&key, alloc_heap());
    buf_format(&key, "\"%s\":\"", name);
    size_t at = str_find(body, buf_str(&key));
    bool ok = at < body.len;
    if (ok) {
        str rest = str_slice(body, at + key.len, body.len);
        buf_put(out, str_slice(rest, 0, str_find(rest, STR("\""))));
    }
    buf_drop(&key);
    return ok;
}

// The payload of a JWT, decoded, into out.
static void payload_of(str jwt, struct buf *out) {
    size_t dot = str_find(jwt, STR("."));
    str rest = str_slice(jwt, dot + 1, jwt.len);
    (void)auth_base64_decode(str_slice(rest, 0, str_find(rest, STR("."))), true, out);
}

// A code for grafana, for a browser with cookie, into code.
static void grafana_code(struct world *w, str cookie, const char *scope, struct buf *code) {
    struct buf q;
    az_query(w, "grafana", grafana_cb, scope, nullptr, &q);
    struct auth_server_answer a;
    answer_init(&a);
    authorize(w, buf_str(&q), cookie, &a);
    (void)code_of(&a, grafana_cb, code);
    auth_server_answer_drop(&a);
    buf_drop(&q);
}

TEST(an_app_signs_a_person_in_with_a_code_and_gets_their_tokens_once) {
    struct world w;
    world_open(&w, "once");
    struct buf cookie, q, code, form, access, id_token, payload, bearer;
    buf_init(&access, alloc_heap());
    buf_init(&id_token, alloc_heap());
    buf_init(&payload, alloc_heap());
    buf_init(&bearer, alloc_heap());
    sign_in(&w, "u1", &cookie);
    test_now += 100; // the session began 100 s before
    az_query(&w, "grafana", grafana_cb, "openid email profile", nullptr, &q);
    struct auth_server_answer a;
    answer_init(&a);
    authorize(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK(code_of(&a, grafana_cb, &code));
    str v = {};
    CHECK(str_ends_with(location(&a), STR("&state=st%2Fa+te&iss=https%3A%2F%2Fauth.romaine.life")));
    CHECK(field(&a, "Cache-Control", &v) && str_eq(v, STR("no-store")));
    CHECK_EQ(count(&w, auth_record_oauth_code), 1U);
    CHECK(has(buf_str(&w.log), STR("authorization code given client=grafana user=u1")));

    token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
    token(&w, buf_str(&form), STR(""), &a);
    CHECK_EQ(a.status, 200);
    CHECK(field(&a, "Cache-Control", &v) && str_eq(v, STR("no-store")));
    CHECK(field(&a, "Pragma", &v) && str_eq(v, STR("no-cache")));
    str b = buf_str(&a.body);
    CHECK(has(b, STR("\"token_type\":\"Bearer\",\"expires_in\":3600,\"expires_at\":1797003700,"
                     "\"scope\":\"openid email profile\",\"id_token\":\"")));
    CHECK(!has(b, STR("refresh_token")));
    CHECK(json_field(b, "access_token", &access));
    CHECK_EQ(access.len, (size_t)43);
    CHECK(json_field(b, "id_token", &id_token));
    payload_of(buf_str(&id_token), &payload);
    str p = buf_str(&payload);
    CHECK(has(p, STR("\"iss\":\"https://auth.romaine.life\",\"sub\":\"u1\",\"aud\":\"grafana\"")));
    CHECK(has(p, STR("\"exp\":1797036100")));
    CHECK(has(p, STR("\"name\":\"Ada  King Lovelace\",\"given_name\":\"Ada King\",\"family_name\":\"Lovelace\"")));
    CHECK(has(p, STR("\"email\":\"ada@example.com\"")));
    CHECK(has(p, STR("\"role\":\"user\"")));
    CHECK(has(p, STR("\"acr\":\"urn:mace:incommon:iap:bronze\",\"nonce\":\"n-0S6\"")));
    CHECK(has(p, STR("\"email_verified\":true")));
    CHECK(has(p, STR("\"groups\":[\"user\"]")));
    CHECK(has(p, STR("\"apps\":{\"grafana\":{\"org\":1}}")));
    CHECK(has(p, STR("\"auth_time\":1797000000")));
    CHECK(!has(p, STR("picture")) && !has(p, STR("sid")));
    CHECK(has(buf_str(&w.log), STR("oauth tokens given client=grafana user=u1")));
    CHECK(!has(buf_str(&w.log), buf_str(&code)) && !has(buf_str(&w.log), buf_str(&access)));
    CHECK_EQ(count(&w, auth_record_oauth_code), 0U);
    CHECK_EQ(count(&w, auth_record_oauth_access), 1U);

    // Once.
    token(&w, buf_str(&form), STR(""), &a);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"invalid code\"}"));

    // userinfo, with the access token: the same claims as the id_token's.
    buf_put(&bearer, STR("Bearer "));
    buf_put(&bearer, buf_str(&access));
    userinfo(&w, buf_str(&bearer), &a);
    CHECK_EQ(a.status, 200);
    CHECK(str_eq(buf_str(&a.body),
                 STR("{\"sub\":\"u1\",\"name\":\"Ada  King Lovelace\",\"given_name\":\"Ada King\",\"family_name\":"
                     "\"Lovelace\",\"email\":\"ada@example.com\",\"role\":\"user\",\"email_verified\":true,"
                     "\"groups\":[\"user\"],\"apps\":{\"grafana\":{\"org\":1}}}")));
    CHECK(field(&a, "Cache-Control", &v) && str_eq(v, STR("no-store")));
    buf_drop(&form);
    buf_drop(&code);

    // HTTP Basic, each part form-escaped in it (RFC 6749 2.3.1); without openid, no id_token, and
    // only the scope's claims.
    grafana_code(&w, buf_str(&cookie), "email", &code);
    token_form(buf_str(&code), verifier, grafana_cb, nullptr, &form);
    token(&w, buf_str(&form), STR("Basic Z3JhZmFuYTpncmFmYW5hJTJCc2VjcmV0JTJGMSUzRA=="), &a);
    CHECK_EQ(a.status, 200);
    CHECK(has(buf_str(&a.body), STR("\"scope\":\"email\"}")));
    CHECK(!has(buf_str(&a.body), STR("id_token")));
    buf_clear(&access);
    CHECK(json_field(buf_str(&a.body), "access_token", &access));
    buf_clear(&bearer);
    buf_put(&bearer, STR("Bearer "));
    buf_put(&bearer, buf_str(&access));
    userinfo(&w, buf_str(&bearer), &a);
    CHECK(body_is(&a, 403, "{\"error\":\"insufficient_scope\",\"error_description\":\"Missing required scope\"}"));
    buf_drop(&form);
    buf_drop(&code);

    // A public client (Argo CD) with its verifier alone; no scope asked is every scope.
    buf_drop(&q);
    az_query(&w, "argocd", argocd_cb, nullptr, nullptr, &q);
    authorize(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK(code_of(&a, argocd_cb, &code));
    token_form(buf_str(&code), verifier, argocd_cb, "&client_id=argocd", &form);
    token(&w, buf_str(&form), STR(""), &a);
    CHECK_EQ(a.status, 200);
    CHECK(has(buf_str(&a.body), STR("\"scope\":\"openid email profile offline_access\"")));
    buf_clear(&id_token);
    buf_clear(&payload);
    CHECK(json_field(buf_str(&a.body), "id_token", &id_token));
    payload_of(buf_str(&id_token), &payload);
    CHECK(has(buf_str(&payload), STR("\"aud\":\"argocd\"")));

    buf_drop(&form);
    buf_drop(&code);
    buf_drop(&q);
    buf_drop(&cookie);
    buf_drop(&access);
    buf_drop(&id_token);
    buf_drop(&payload);
    buf_drop(&bearer);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(an_authorize_request_is_refused_as_the_plugin_refused_it) {
    struct world w;
    world_open(&w, "refused");
    put_client(&w, (struct client_spec){.id = "off", .public = true, .skip_consent = true, .disabled = true,
                                        .redirect_uri = argocd_cb});
    put_client(&w, (struct client_spec){.id = "narrow", .public = true, .skip_consent = true,
                                        .redirect_uri = argocd_cb, .scopes = "openid email"});
    put_client(&w, (struct client_spec){.id = "m2m", .secret = STR("x"), .skip_consent = true,
                                        .redirect_uri = argocd_cb, .grant = "client_credentials"});
    struct buf cookie;
    sign_in(&w, "u1", &cookie);
    struct auth_server_answer a;
    answer_init(&a);
    // Before the redirect_uri is known good: auth's error page, never the client.
    static const struct {
        const char *query;
        const char *error;
    } page[] = {
        {"response_type=code&redirect_uri=x", "?error=invalid_client&error_description=client_id+is+required"},
        {"client_id=grafana&redirect_uri=x", "?error=invalid_request&error_description=response_type+is+required"},
        {"client_id=grafana&response_type=token", "?error=unsupported_response_type&"},
        {"client_id=grafana&response_type=code&prompt=select_account", "?error=unsupported_prompt_select_account&"},
        {"client_id=nobody&response_type=code", "?error=invalid_client&error_description=unknown+client_id"},
        {"client_id=off&response_type=code&redirect_uri=https%3A%2F%2Fargocd.romaine.life%2Fauth%2Fcallback",
         "?error=client_disabled&"},
        {"client_id=m2m&response_type=code&redirect_uri=https%3A%2F%2Fargocd.romaine.life%2Fauth%2Fcallback",
         "?error=unauthorized_client&"},
        {"client_id=grafana&response_type=code", "?error=invalid_redirect&"},
        {"client_id=grafana&response_type=code&redirect_uri="
         "https%3A%2F%2Fgrafana.romaine.life%2Flogin%2Fgeneric_oauth%2F",
         "?error=invalid_redirect&"},
        {"client_id=grafana&response_type=code&redirect_uri=https%3A%2F%2Fargocd.romaine.life%2Fauth%2Fcallback",
         "?error=invalid_redirect&"},
        {"client_id=grafana&client_id=argocd&response_type=code", "?error=invalid_request&"},
        {"client_id=grafana&response_type=code&state=%zz", "?error=invalid_request&"},
        {"client_id=grafana&response_type=code&request_uri=urn%3Ax", "?error=invalid_request_uri&"},
        {"client_id=grafana&response_type=code&request=eyJ", "?error=request_not_supported&"},
    };
    for (size_t i = 0; i < sizeof page / sizeof page[0]; i++) {
        authorize(&w, str_from(page[i].query), buf_str(&cookie), &a);
        CHECK(str_starts_with(location(&a), STR("https://auth.romaine.life/api/auth/error?error=")));
        if (!has(location(&a), str_from(page[i].error))) {
            (void)fprintf(stderr, "case %zu: %.*s\n", i, (int)location(&a).len, location(&a).ptr);
        }
        CHECK(has(location(&a), str_from(page[i].error)));
    }
    // After it: to the client, with the state and this issuer.
    static const struct {
        const char *client;
        const char *scope;
        const char *extra;
        bool no_pkce;
        const char *error;
    } sent[] = {
        {"grafana", "openid groups", nullptr, false,
         "?error=invalid_scope&error_description=a+scope+asked+for+isn%27t+one+this+client+may+have"},
        {"narrow", "openid profile", nullptr, false, "?error=invalid_scope&"},
        {"grafana", "openid", "&code_challenge_method=plain", false, "?error=invalid_request&"},
        {"grafana", "openid", nullptr, true,
         "?error=invalid_request&error_description=pkce+is+required+for+this+client"},
        {"argocd", "openid", nullptr, true,
         "?error=invalid_request&error_description=pkce+is+required+for+public+clients"},
        {"grafana", "openid offline_access", nullptr, true,
         "?error=invalid_request&error_description=pkce+is+required+when+requesting+offline_access+scope"},
        {"grafana", "openid", "&prompt=none+login", false, "?error=invalid_request&"},
        {"grafana", "openid", "&prompt=consent", false, "?error=consent_required&"},
        {"grafana", "openid", "&login_after=soon", false, "?error=invalid_request&"},
    };
    for (size_t i = 0; i < sizeof sent / sizeof sent[0]; i++) {
        struct buf q;
        str cb = str_eq(str_from(sent[i].client), STR("grafana")) ? grafana_cb : argocd_cb;
        if (sent[i].no_pkce) {
            buf_init(&q, alloc_heap());
            buf_format(&q, "client_id=%s&response_type=code&state=s1&scope=", sent[i].client);
            auth_query_escape(&q, str_from(sent[i].scope));
            buf_put(&q, STR("&redirect_uri="));
            auth_query_escape(&q, cb);
        } else {
            az_query(&w, sent[i].client, cb, sent[i].scope, sent[i].extra, &q);
        }
        if (sent[i].extra != nullptr && has(str_from(sent[i].extra), STR("plain"))) {
            // The method given twice is a duplicate; replace it instead.
            buf_drop(&q);
            buf_init(&q, alloc_heap());
            buf_put(&q, STR("client_id=grafana&response_type=code&state=s1&code_challenge="));
            buf_put(&q, buf_str(&w.challenge));
            buf_put(&q, STR("&code_challenge_method=plain&redirect_uri="));
            auth_query_escape(&q, cb);
        }
        authorize(&w, buf_str(&q), buf_str(&cookie), &a);
        str loc = location(&a);
        if (!has(loc, str_from(sent[i].error))) {
            (void)fprintf(stderr, "sent case %zu: %.*s\n", i, (int)loc.len, loc.ptr);
        }
        CHECK(str_starts_with(loc, cb));
        CHECK(has(loc, str_from(sent[i].error)));
        CHECK(str_ends_with(loc, STR("&iss=https%3A%2F%2Fauth.romaine.life")));
        CHECK(has(loc, STR("&state=")));
        buf_drop(&q);
    }
    // A challenge not of S256's form.
    struct buf q;
    buf_init(&q, alloc_heap());
    buf_put(&q, STR("client_id=grafana&response_type=code&code_challenge=short&code_challenge_method=S256&"
                    "redirect_uri="));
    auth_query_escape(&q, grafana_cb);
    authorize(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK(has(location(&a), STR("?error=invalid_request&error_description=code_challenge+must+be")));
    CHECK(!has(location(&a), STR("state=")));
    buf_drop(&q);
    // A client that asks consent: there's no page to ask it on.
    put_client(&w, (struct client_spec){.id = "asks", .public = true, .redirect_uri = argocd_cb});
    az_query(&w, "asks", argocd_cb, "openid", nullptr, &q);
    authorize(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK(has(location(&a), STR("?error=consent_required&")));
    buf_drop(&q);
    CHECK_EQ(count(&w, auth_record_oauth_code), 0U);
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_browser_not_signed_in_or_asked_to_sign_in_again_signs_in_first) {
    struct world w;
    world_open(&w, "first");
    struct buf q, cookie, want, code;
    struct auth_server_answer a;
    answer_init(&a);
    // To the sign-in page, and back to the same request.
    az_query(&w, "grafana", grafana_cb, "openid", nullptr, &q);
    authorize(&w, buf_str(&q), STR(""), &a);
    buf_init(&want, alloc_heap());
    buf_put(&want, STR("/?callbackURL="));
    {
        struct buf self;
        buf_init(&self, alloc_heap());
        buf_put(&self, STR("/api/auth/oauth2/authorize?client_id=grafana&response_type=code&redirect_uri="));
        auth_query_escape(&self, grafana_cb);
        buf_put(&self, STR("&scope=openid&state=st%2Fa+te&nonce=n-0S6&code_challenge="));
        buf_put(&self, buf_str(&w.challenge));
        buf_put(&self, STR("&code_challenge_method=S256"));
        auth_query_escape(&want, buf_str(&self));
        buf_drop(&self);
    }
    CHECK_STR_EQ(location(&a), buf_str(&want));
    // An ended session too, its cookie cleared.
    sign_in(&w, "u1", &cookie);
    test_now += 8 * 24 * 60 * 60;
    authorize(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK_STR_EQ(location(&a), buf_str(&want));
    str v = {};
    CHECK(field(&a, "Set-Cookie", &v) && has(v, STR("Max-Age=0")));
    buf_drop(&cookie);
    buf_drop(&q);
    // A client whose people sign in with Microsoft alone: PC sign-in.
    az_query(&w, "chess-tactics", chess_cb, "openid", nullptr, &q);
    authorize(&w, buf_str(&q), STR(""), &a);
    CHECK(str_starts_with(location(&a), STR("/pc-sign-in?callbackURL=%2Fapi%2Fauth%2Foauth2%2Fauthorize%3Fclient_id%3D"
                                             "chess-tactics%26")));
    buf_drop(&q);
    // prompt=none: no sign-in, an error to the client.
    az_query(&w, "grafana", grafana_cb, "openid", "&prompt=none", &q);
    authorize(&w, buf_str(&q), STR(""), &a);
    CHECK(str_starts_with(location(&a), grafana_cb));
    CHECK(has(location(&a), STR("?error=login_required&error_description=authentication+required&state=")));
    buf_drop(&q);

    // prompt=login, signed in: signs in again, and only a session begun since answers it.
    sign_in(&w, "u1", &cookie);
    test_now += 60;
    az_query(&w, "grafana", grafana_cb, "openid", "&prompt=login", &q);
    authorize(&w, buf_str(&q), buf_str(&cookie), &a);
    buf_clear(&want);
    buf_format(&want, "%%26prompt%%3Dlogin%%26login_after%%3D%lld", (long long)test_now);
    CHECK(str_starts_with(location(&a), STR("/?callbackURL=")));
    CHECK(str_ends_with(location(&a), buf_str(&want)));
    buf_drop(&q);
    struct buf back;
    buf_init(&back, alloc_heap());
    (void)auth_query_unescape(str_slice(location(&a), sizeof "/?callbackURL=" - 1, location(&a).len), &back);
    str again = str_slice(buf_str(&back), str_find(buf_str(&back), STR("?")) + 1, back.len);
    // The old session comes back: signed in again first.
    authorize(&w, again, buf_str(&cookie), &a);
    CHECK(str_starts_with(location(&a), STR("/?callbackURL=")));
    // A session begun since: the code.
    buf_drop(&cookie);
    sign_in(&w, "u1", &cookie);
    authorize(&w, again, buf_str(&cookie), &a);
    CHECK(code_of(&a, grafana_cb, &code));
    buf_drop(&code);
    // prompt=create is asked as login is.
    az_query(&w, "grafana", grafana_cb, "openid", "&prompt=create", &q);
    authorize(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK(str_starts_with(location(&a), STR("/?callbackURL=")) && has(location(&a), STR("login_after")));
    buf_drop(&q);
    // An unknown prompt is ignored, as the plugin ignored it.
    az_query(&w, "grafana", grafana_cb, "openid", "&prompt=whatever", &q);
    authorize(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK(code_of(&a, grafana_cb, &code));
    buf_drop(&code);
    buf_drop(&q);

    buf_drop(&back);
    buf_drop(&cookie);
    buf_drop(&want);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_token_request_is_refused_without_its_client_code_verifier_and_session) {
    struct world w;
    world_open(&w, "token");
    put_client(&w, (struct client_spec){.id = "off", .secret = STR("x"), .skip_consent = true, .disabled = true,
                                        .redirect_uri = grafana_cb});
    struct buf cookie, code, form;
    sign_in(&w, "u1", &cookie);
    struct auth_server_answer a;
    answer_init(&a);
    // Malformed: the code is left.
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    static const struct {
        const char *form;
        const char *authorization;
        uint16_t status;
        const char *body;
    } bad[] = {
        {"grant_type=password", "", 400, "{\"error\":\"unsupported_grant_type\",\"error_description\":\"unsupported "
                                         "grant_type\"}"},
        {"grant_type=client_credentials", "", 400, "{\"error\":\"unsupported_grant_type\","},
        {"grant_type=refresh_token", "", 400, "{\"error\":\"invalid_request\",\"error_description\":\"client_id is "
                                              "required\"}"},
        {"code=x", "", 400, "{\"error\":\"unsupported_grant_type\",\"error_description\":\"missing required "
                            "grant_type\"}"},
        {"grant_type=authorization_code&grant_type=authorization_code", "", 400, "{\"error\":\"invalid_request\","},
        {"grant_type=authorization_code&code=%", "", 400, "{\"error\":\"invalid_request\","},
        {"grant_type=authorization_code&code=C", "", 400,
         "{\"error\":\"invalid_request\",\"error_description\":\"client_id is required\"}"},
        {"grant_type=authorization_code&client_id=grafana", "", 400,
         "{\"error\":\"invalid_request\",\"error_description\":\"code is required\"}"},
        {"grant_type=authorization_code&client_id=grafana&code=C", "", 400,
         "{\"error\":\"invalid_request\",\"error_description\":\"redirect_uri is required\"}"},
        {"grant_type=authorization_code&client_id=grafana&code=C&redirect_uri=x", "", 400,
         "{\"error\":\"invalid_request\",\"error_description\":\"code_verifier is required\"}"},
        {"grant_type=authorization_code&client_secret=x", "Basic Z3JhZmFuYTp4", 400,
         "{\"error\":\"invalid_request\",\"error_description\":\"client credentials were sent two ways\"}"},
        {"grant_type=authorization_code&client_id=argocd", "Basic Z3JhZmFuYTp4", 400,
         "{\"error\":\"invalid_request\",\"error_description\":\"client_id isn't the Authorization header's\"}"},
        {"grant_type=authorization_code", "Basic Z3JhZmFuYQ==", 401, "{\"error\":\"invalid_client\","},
        {"grant_type=authorization_code", "Basic Z3JhZmFuYTo=", 401, "{\"error\":\"invalid_client\","},
        {"grant_type=authorization_code", "Basic !!!", 401, "{\"error\":\"invalid_client\","},
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        token(&w, str_from(bad[i].form), str_from(bad[i].authorization), &a);
        if (!str_starts_with(buf_str(&a.body), str_from(bad[i].body))) {
            (void)fprintf(stderr, "bad case %zu: %u %.*s\n", i, a.status, (int)a.body.len, a.body.ptr);
        }
        CHECK_EQ(a.status, bad[i].status);
        CHECK(str_starts_with(buf_str(&a.body), str_from(bad[i].body)));
        CHECK_EQ(a.www_authenticate.len > 0, bad[i].status == 401);
    }
    // A JSON body isn't a token request.
    answer_clear(&a);
    auth_oidc_answer(w.oidc, auth_oidc_token,
                     &(struct auth_server_request){.method = STR("POST"),
                                                   .content_type = STR("application/json"),
                                                   .body = STR("{\"grant_type\":\"authorization_code\"}")},
                     &a);
    CHECK_EQ(a.status, 400);
    CHECK(has(buf_str(&a.body), STR("x-www-form-urlencoded")));
    CHECK_EQ(count(&w, auth_record_oauth_code), 1U);

    // Each of these takes the code.
    static const struct {
        const char *more;
        const char *ver;
        const char *redirect;
        uint16_t status;
        const char *body;
    } taken[] = {
        {"&client_id=argocd", nullptr, nullptr, 400,
         "{\"error\":\"invalid_grant\",\"error_description\":\"code was issued to another client\"}"},
        {"&client_id=grafana&client_secret=grafana%2Bsecret%2F1%3D", nullptr,
         "https://grafana.romaine.life/login/generic_oauth/", 400,
         "{\"error\":\"invalid_grant\",\"error_description\":\"redirect_uri mismatch\"}"},
        {"&client_id=grafana", nullptr, nullptr, 401,
         "{\"error\":\"invalid_client\",\"error_description\":\"client secret must be provided\"}"},
        {"&client_id=grafana&client_secret=grafana%2Bsecret%2F2%3D", nullptr, nullptr, 401,
         "{\"error\":\"invalid_client\",\"error_description\":\"invalid client_secret\"}"},
        {"&client_id=grafana&client_secret=grafana+secret%2F1%3D", nullptr, nullptr, 401,
         "{\"error\":\"invalid_client\",\"error_description\":\"invalid client_secret\"}"},
        {grafana_post, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-and-some-mor3", nullptr, 400,
         "{\"error\":\"invalid_grant\",\"error_description\":\"PKCE verification failed\"}"},
        {grafana_post, "short", nullptr, 400,
         "{\"error\":\"invalid_grant\",\"error_description\":\"PKCE verification failed\"}"},
    };
    for (size_t i = 0; i < sizeof taken / sizeof taken[0]; i++) {
        buf_drop(&code);
        grafana_code(&w, buf_str(&cookie), "openid", &code);
        token_form(buf_str(&code), taken[i].ver == nullptr ? verifier : str_from(taken[i].ver),
                   taken[i].redirect == nullptr ? grafana_cb : str_from(taken[i].redirect), taken[i].more, &form);
        token(&w, buf_str(&form), STR(""), &a);
        if (!str_eq(buf_str(&a.body), str_from(taken[i].body))) {
            (void)fprintf(stderr, "taken case %zu: %u %.*s\n", i, a.status, (int)a.body.len, a.body.ptr);
        }
        CHECK(body_is(&a, taken[i].status, taken[i].body));
        buf_drop(&form);
        // Gone: the right request now finds no code.
        token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
        token(&w, buf_str(&form), STR(""), &a);
        CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"invalid code\"}"));
        buf_drop(&form);
    }
    // The challenge itself as the verifier.
    buf_drop(&code);
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    token_form(buf_str(&code), buf_str(&w.challenge), grafana_cb, grafana_post, &form);
    token(&w, buf_str(&form), STR(""), &a);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"PKCE verification failed\"}"));
    buf_drop(&form);
    // A public client that sends a secret.
    buf_drop(&code);
    struct buf q;
    az_query(&w, "argocd", argocd_cb, "openid", nullptr, &q);
    authorize(&w, buf_str(&q), buf_str(&cookie), &a);
    (void)code_of(&a, argocd_cb, &code);
    token_form(buf_str(&code), verifier, argocd_cb, "&client_id=argocd&client_secret=x", &form);
    token(&w, buf_str(&form), STR(""), &a);
    CHECK(body_is(&a, 401, "{\"error\":\"invalid_client\",\"error_description\":\"public client, client secret "
                           "should not be received\"}"));
    buf_drop(&form);
    buf_drop(&q);

    // Expired at ten minutes, not a second before.
    buf_drop(&code);
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    test_now += 599;
    token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
    token(&w, buf_str(&form), STR(""), &a);
    CHECK_EQ(a.status, 200);
    buf_drop(&form);
    buf_drop(&code);
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    test_now += 600;
    token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
    token(&w, buf_str(&form), STR(""), &a);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"code expired\"}"));
    buf_drop(&form);
    buf_drop(&code);

    // The client disabled since the code.
    put_client(&w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true,
                                        .redirect_uri = grafana_cb});
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    put_client(&w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true, .disabled = true,
                                        .redirect_uri = grafana_cb});
    token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
    token(&w, buf_str(&form), STR(""), &a);
    CHECK(body_is(&a, 401, "{\"error\":\"invalid_client\",\"error_description\":\"client is disabled\"}"));
    put_client(&w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true,
                                        .redirect_uri = grafana_cb});
    buf_drop(&form);
    buf_drop(&code);

    // The person gone since the code.
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    put_user(&w, "u1", "", false);
    token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
    token(&w, buf_str(&form), STR(""), &a);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"user no longer exists\"}"));
    put_user(&w, "u1", "Ada", true);
    buf_drop(&form);
    buf_drop(&code);

    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

// Ends the session whose Cookie header is cookie, as signing out does.
static void end_session(struct world *w, str cookie) {
    str value = str_slice(cookie, str_find(cookie, STR("=")) + 1, cookie.len);
    struct buf key;
    buf_init(&key, alloc_heap());
    struct error err;
    (void)auth_hash_key(value, &key, &err);
    struct auth_rec_session old = {};
    uint64_t version = 0;
    bool found = false;
    (void)auth_store_get(w->store, auth_record_session, buf_str(&key), &old, &version, &found, &err);
    lang_clear(alloc_heap(), &auth_rec_session_desc, &old);
    struct auth_store_put p = {.record = auth_record_session, .key = buf_str(&key), .version = version};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    (void)auth_store_change(w->store, &p, 1, &result, &why, &err);
    buf_drop(&why);
    buf_drop(&key);
}

TEST(a_code_needs_its_session_still_live) {
    struct world w;
    world_open(&w, "session");
    struct buf cookie, code, form;
    sign_in(&w, "u1", &cookie);
    // The session ended (signed out) between the code and the exchange.
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    CHECK_EQ(code.len, (size_t)43);
    end_session(&w, buf_str(&cookie));
    token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
    struct auth_server_answer a;
    answer_init(&a);
    token(&w, buf_str(&form), STR(""), &a);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"session no longer exists\"}"));
    buf_drop(&form);
    buf_drop(&code);
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(userinfo_takes_only_a_live_token_with_openid) {
    struct world w;
    world_open(&w, "userinfo");
    struct buf cookie, code, form, access, bearer;
    buf_init(&access, alloc_heap());
    buf_init(&bearer, alloc_heap());
    sign_in(&w, "u1", &cookie);
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
    struct auth_server_answer a;
    answer_init(&a);
    token(&w, buf_str(&form), STR(""), &a);
    (void)json_field(buf_str(&a.body), "access_token", &access);
    buf_put(&bearer, STR("Bearer "));
    buf_put(&bearer, buf_str(&access));

    userinfo(&w, STR(""), &a);
    CHECK_EQ(a.status, 401);
    CHECK_STR_EQ(a.www_authenticate, STR("Bearer"));
    userinfo(&w, STR("Basic eDp5"), &a);
    CHECK_EQ(a.status, 401);
    userinfo(&w, STR("Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), &a);
    CHECK_EQ(a.status, 401);
    CHECK_STR_EQ(a.www_authenticate, STR("Bearer error=\"invalid_token\""));
    // Only openid's claims, and the platform's.
    userinfo(&w, buf_str(&bearer), &a);
    CHECK(body_is(&a, 200,
                  "{\"sub\":\"u1\",\"role\":\"user\",\"groups\":[\"user\"],\"apps\":{\"grafana\":{\"org\":1}}}"));
    // The person gone.
    put_user(&w, "u1", "", false);
    userinfo(&w, buf_str(&bearer), &a);
    CHECK_EQ(a.status, 401);
    put_user(&w, "u1", "Ada", true);
    // The client disabled.
    put_client(&w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true, .disabled = true,
                                        .redirect_uri = grafana_cb});
    userinfo(&w, buf_str(&bearer), &a);
    CHECK_EQ(a.status, 401);
    put_client(&w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true,
                                        .redirect_uri = grafana_cb});
    userinfo(&w, buf_str(&bearer), &a);
    CHECK_EQ(a.status, 200);
    // An hour on, and not a second before.
    test_now += 3599;
    userinfo(&w, buf_str(&bearer), &a);
    CHECK_EQ(a.status, 200);
    test_now += 1;
    userinfo(&w, buf_str(&bearer), &a);
    CHECK_EQ(a.status, 401);
    CHECK(has(buf_str(&a.body), STR("\"error\":\"invalid_token\"")));

    buf_drop(&form);
    buf_drop(&code);
    buf_drop(&cookie);
    buf_drop(&access);
    buf_drop(&bearer);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(the_sweep_deletes_only_expired_codes_and_access_tokens) {
    struct world w;
    world_open(&w, "sweep");
    struct buf cookie, code, form;
    sign_in(&w, "u1", &cookie);
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
    struct auth_server_answer a;
    answer_init(&a);
    token(&w, buf_str(&form), STR(""), &a);
    buf_drop(&code);
    grafana_code(&w, buf_str(&cookie), "openid", &code);
    CHECK_EQ(count(&w, auth_record_oauth_code), 1U);
    CHECK_EQ(count(&w, auth_record_oauth_access), 1U);
    uint32_t removed = 0;
    struct error err;
    test_now += 599;
    CHECK(auth_oidc_sweep(w.oidc, &removed, &err) == status_ok);
    CHECK_EQ(removed, 0U);
    test_now += 1;
    CHECK(auth_oidc_sweep(w.oidc, &removed, &err) == status_ok);
    CHECK_EQ(removed, 1U);
    CHECK_EQ(count(&w, auth_record_oauth_code), 0U);
    test_now += 3000;
    CHECK(auth_oidc_sweep(w.oidc, &removed, &err) == status_ok);
    CHECK_EQ(removed, 1U);
    CHECK_EQ(count(&w, auth_record_oauth_access), 0U);
    buf_drop(&form);
    buf_drop(&code);
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(the_discovery_document_names_the_provider_s_endpoints) {
    struct world w;
    world_open(&w, "discovery");
    struct buf doc;
    buf_init(&doc, alloc_heap());
    auth_oidc_discovery(w.oidc, &doc);
    CHECK_STR_EQ(
        buf_str(&doc),
        STR("{\"issuer\":\"https://auth.romaine.life\",\"jwks_uri\":\"https://auth.romaine.life/api/auth/jwks\","
            "\"authorization_endpoint\":\"https://auth.romaine.life/api/auth/oauth2/authorize\","
            "\"token_endpoint\":\"https://auth.romaine.life/api/auth/oauth2/token\","
            "\"userinfo_endpoint\":\"https://auth.romaine.life/api/auth/oauth2/userinfo\","
            "\"revocation_endpoint\":\"https://auth.romaine.life/api/auth/oauth2/revoke\","
            "\"id_token_signing_alg_values_supported\":[\"RS256\"],\"subject_types_supported\":[\"public\"],"
            "\"response_types_supported\":[\"code\"],\"response_modes_supported\":[\"query\"],"
            "\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],"
            "\"code_challenge_methods_supported\":[\"S256\"],"
            "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\",\"none\"],"
            "\"scopes_supported\":[\"openid\",\"profile\",\"email\",\"offline_access\"],"
            "\"prompt_values_supported\":[\"none\",\"login\",\"create\"],"
            "\"authorization_response_iss_parameter_supported\":true}"));
    buf_drop(&doc);
    world_close(&w);
}

// ---- refresh tokens and revocation (piece 6b)

static void revoke(struct world *w, str body, str authorization, struct auth_server_answer *a) {
    answer_clear(a);
    auth_oidc_answer(w->oidc, auth_oidc_revoke,
                     &(struct auth_server_request){.method = STR("POST"),
                                                   .path = STR("/api/auth/oauth2/revoke"),
                                                   .content_type = STR("application/x-www-form-urlencoded"),
                                                   .authorization = authorization,
                                                   .body = body},
                     a);
}

// A refresh request's form for token, with more appended (the client's credentials, a scope).
static void refresh_form(str token, str more, struct buf *out) {
    buf_init(out, alloc_heap());
    buf_put(out, STR("grant_type=refresh_token&refresh_token="));
    auth_query_escape(out, token);
    buf_put(out, more);
}

// grafana's tokens for a browser with cookie and scope: its access and refresh tokens, cleared
// first; false unless the answer was 200.
static bool grafana_tokens(struct world *w, str cookie, const char *scope, struct buf *access, struct buf *refresh) {
    struct buf code, form;
    grafana_code(w, cookie, scope, &code);
    token_form(buf_str(&code), verifier, grafana_cb, grafana_post, &form);
    struct auth_server_answer a;
    answer_init(&a);
    token(w, buf_str(&form), STR(""), &a);
    buf_clear(access);
    buf_clear(refresh);
    (void)json_field(buf_str(&a.body), "access_token", access);
    (void)json_field(buf_str(&a.body), "refresh_token", refresh);
    bool ok = a.status == 200;
    auth_server_answer_drop(&a);
    buf_drop(&form);
    buf_drop(&code);
    return ok;
}

// A refresh by grafana with token and more: the new tokens into access and refresh, cleared first.
static void grafana_refresh(struct world *w, str token_, const char *more, struct auth_server_answer *a,
                            struct buf *access, struct buf *refresh) {
    struct buf form, extra;
    buf_init(&extra, alloc_heap());
    buf_put(&extra, str_from(grafana_post));
    if (more != nullptr) {
        buf_put(&extra, str_from(more));
    }
    refresh_form(token_, buf_str(&extra), &form);
    token(w, buf_str(&form), STR(""), a);
    buf_clear(access);
    buf_clear(refresh);
    (void)json_field(buf_str(&a->body), "access_token", access);
    (void)json_field(buf_str(&a->body), "refresh_token", refresh);
    buf_drop(&form);
    buf_drop(&extra);
}

// Whether userinfo takes access.
static bool live(struct world *w, str access) {
    struct buf bearer;
    buf_init(&bearer, alloc_heap());
    buf_put(&bearer, STR("Bearer "));
    buf_put(&bearer, access);
    struct auth_server_answer a;
    answer_init(&a);
    userinfo(w, buf_str(&bearer), &a);
    bool ok = a.status == 200;
    auth_server_answer_drop(&a);
    buf_drop(&bearer);
    return ok;
}

TEST(a_refresh_token_rotates_and_one_used_again_ends_the_client_s_tokens_for_the_person) {
    struct world w;
    world_open(&w, "rotate");
    put_user(&w, "u2", "Grace Hopper", true);
    struct buf cookie, cookie2, a1, r1, a2, r2, a3, r3, other_a, other_r, argo_a, argo_r, u2_a, u2_r, id_token, payload;
    struct buf *bufs[] = {&a1, &r1, &a2, &r2, &a3, &r3, &other_a, &other_r, &argo_a, &argo_r, &u2_a, &u2_r,
                          &id_token, &payload};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    sign_in(&w, "u1", &cookie);
    sign_in(&w, "u2", &cookie2);
    test_now += 100;
    CHECK(grafana_tokens(&w, buf_str(&cookie), "openid offline_access email", &a1, &r1));
    CHECK_EQ(r1.len, (size_t)43);
    CHECK_EQ(count(&w, auth_record_oauth_refresh), 1U);
    // Without offline_access, none.
    CHECK(grafana_tokens(&w, buf_str(&cookie), "openid email", &other_a, &other_r));
    CHECK_EQ(other_r.len, (size_t)0);
    CHECK_EQ(count(&w, auth_record_oauth_refresh), 1U);

    // Rotated: new tokens, the same scopes, the first sign-in's auth_time and no nonce.
    test_now += 1000;
    struct auth_server_answer a;
    answer_init(&a);
    grafana_refresh(&w, buf_str(&r1), nullptr, &a, &a2, &r2);
    CHECK_EQ(a.status, 200);
    str v = {};
    CHECK(field(&a, "Cache-Control", &v) && str_eq(v, STR("no-store")));
    CHECK(has(buf_str(&a.body), STR("\"token_type\":\"Bearer\",\"expires_in\":3600,\"expires_at\":1797004700,"
                                    "\"refresh_token\":\"")));
    CHECK(has(buf_str(&a.body), STR("\"scope\":\"openid offline_access email\",\"id_token\":\"")));
    CHECK_EQ(r2.len, (size_t)43);
    CHECK(!str_eq(buf_str(&r2), buf_str(&r1)) && !str_eq(buf_str(&a2), buf_str(&a1)));
    CHECK(json_field(buf_str(&a.body), "id_token", &id_token));
    payload_of(buf_str(&id_token), &payload);
    CHECK(has(buf_str(&payload), STR("\"aud\":\"grafana\"")));
    CHECK(has(buf_str(&payload), STR("\"auth_time\":1797000000")));
    CHECK(has(buf_str(&payload), STR("\"email\":\"ada@example.com\"")));
    CHECK(!has(buf_str(&payload), STR("nonce")));
    CHECK(has(buf_str(&w.log), STR("oauth tokens refreshed client=grafana user=u1")));
    CHECK(!has(buf_str(&w.log), buf_str(&r1)) && !has(buf_str(&w.log), buf_str(&r2)));
    CHECK(live(&w, buf_str(&a1)) && live(&w, buf_str(&a2)));
    CHECK_EQ(count(&w, auth_record_oauth_refresh), 2U);

    // Fewer scopes; one not granted is refused and leaves the token as it was.
    grafana_refresh(&w, buf_str(&r2), "&scope=openid+profile", &a, &a3, &r3);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_scope\",\"error_description\":\"a scope asked for wasn't granted, "
                           "or isn't one this client may have\"}"));
    grafana_refresh(&w, buf_str(&r2), "&scope=openid", &a, &a3, &r3);
    CHECK_EQ(a.status, 200);
    CHECK(has(buf_str(&a.body), STR("\"scope\":\"openid\",\"id_token\":\"")));
    CHECK(!has(buf_str(&a.body), STR("\"email\"")));
    CHECK_EQ(r3.len, (size_t)43);

    // Other families: grafana's second for u1, Argo CD's for u1 and grafana's for u2.
    CHECK(grafana_tokens(&w, buf_str(&cookie), "openid offline_access", &other_a, &other_r));
    CHECK(grafana_tokens(&w, buf_str(&cookie2), "openid offline_access", &u2_a, &u2_r));
    {
        struct buf q, code, form;
        az_query(&w, "argocd", argocd_cb, "openid offline_access", nullptr, &q);
        authorize(&w, buf_str(&q), buf_str(&cookie), &a);
        CHECK(code_of(&a, argocd_cb, &code));
        token_form(buf_str(&code), verifier, argocd_cb, "&client_id=argocd", &form);
        token(&w, buf_str(&form), STR(""), &a);
        (void)json_field(buf_str(&a.body), "access_token", &argo_a);
        (void)json_field(buf_str(&a.body), "refresh_token", &argo_r);
        CHECK_EQ(argo_r.len, (size_t)43);
        buf_drop(&form);
        buf_drop(&code);
        buf_drop(&q);
    }

    // r1, used, comes again: every grafana refresh token of u1's ends, with their access tokens.
    grafana_refresh(&w, buf_str(&r1), nullptr, &a, &a3, &r3);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"invalid refresh token\"}"));
    CHECK(has(buf_str(&w.log), STR("a used refresh token came again; the client's tokens for the person ended "
                                   "client=grafana user=u1")));
    CHECK(!live(&w, buf_str(&a1)) && !live(&w, buf_str(&a2)) && !live(&w, buf_str(&other_a)));
    grafana_refresh(&w, buf_str(&other_r), nullptr, &a, &a3, &r3);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"invalid refresh token\"}"));
    // An access token given without a refresh token stays, and so do the other families.
    CHECK(live(&w, buf_str(&u2_a)) && live(&w, buf_str(&argo_a)));
    grafana_refresh(&w, buf_str(&u2_r), nullptr, &a, &a3, &r3);
    CHECK_EQ(a.status, 200);
    {
        struct buf form;
        refresh_form(buf_str(&argo_r), STR("&client_id=argocd"), &form);
        token(&w, buf_str(&form), STR(""), &a);
        CHECK_EQ(a.status, 200);
        buf_drop(&form);
    }

    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
    buf_drop(&cookie);
    buf_drop(&cookie2);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_refresh_token_family_ends_ninety_days_after_its_first_token) {
    struct world w;
    world_open(&w, "family-end");
    struct buf cookie, access, r, next;
    buf_init(&access, alloc_heap());
    buf_init(&r, alloc_heap());
    buf_init(&next, alloc_heap());
    sign_in(&w, "u1", &cookie);
    CHECK(grafana_tokens(&w, buf_str(&cookie), "openid offline_access", &access, &r));
    struct auth_server_answer a;
    answer_init(&a);
    // The session it began under may end: a refresh token outlives it, as the plugin's did.
    end_session(&w, buf_str(&cookie));
    test_now += 89 * 24 * 60 * 60;
    grafana_refresh(&w, buf_str(&r), nullptr, &a, &access, &next);
    CHECK_EQ(a.status, 200);
    buf_clear(&r);
    buf_put(&r, buf_str(&next));
    test_now += 24 * 60 * 60 - 1;
    grafana_refresh(&w, buf_str(&r), nullptr, &a, &access, &next);
    CHECK_EQ(a.status, 200);
    buf_clear(&r);
    buf_put(&r, buf_str(&next));
    test_now += 1;
    grafana_refresh(&w, buf_str(&r), nullptr, &a, &access, &next);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"refresh token expired\"}"));
    // Swept then, every one of the family.
    CHECK_EQ(count(&w, auth_record_oauth_refresh), 3U);
    uint32_t removed = 0;
    struct error err;
    CHECK(auth_oidc_sweep(w.oidc, &removed, &err) == status_ok);
    CHECK_EQ(count(&w, auth_record_oauth_refresh), 0U);
    buf_drop(&access);
    buf_drop(&r);
    buf_drop(&next);
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_refresh_is_refused_without_its_client_and_person) {
    struct world w;
    world_open(&w, "refresh-refused");
    put_client(&w, (struct client_spec){.id = "m2m", .secret = STR("x"), .skip_consent = true,
                                        .redirect_uri = argocd_cb, .grant = "client_credentials"});
    struct buf cookie, access, r, next, form;
    buf_init(&access, alloc_heap());
    buf_init(&r, alloc_heap());
    buf_init(&next, alloc_heap());
    sign_in(&w, "u1", &cookie);
    CHECK(grafana_tokens(&w, buf_str(&cookie), "openid offline_access", &access, &r));
    struct auth_server_answer a;
    answer_init(&a);
    static const struct {
        const char *more;
        uint16_t status;
        const char *body;
    } bad[] = {
        {"", 400, "{\"error\":\"invalid_request\",\"error_description\":\"client_id is required\"}"},
        {"&client_id=grafana", 401,
         "{\"error\":\"invalid_client\",\"error_description\":\"client secret must be provided\"}"},
        {"&client_id=grafana&client_secret=nope", 401,
         "{\"error\":\"invalid_client\",\"error_description\":\"invalid client_secret\"}"},
        {"&client_id=argocd", 400,
         "{\"error\":\"invalid_grant\",\"error_description\":\"refresh token was issued to another client\"}"},
        {"&client_id=m2m&client_secret=x", 400,
         "{\"error\":\"unauthorized_client\",\"error_description\":\"client is not authorized to use grant type "
         "refresh_token\"}"},
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        refresh_form(buf_str(&r), str_from(bad[i].more), &form);
        token(&w, buf_str(&form), STR(""), &a);
        if (!str_eq(buf_str(&a.body), str_from(bad[i].body))) {
            (void)fprintf(stderr, "refresh case %zu: %u %.*s\n", i, a.status, (int)a.body.len, a.body.ptr);
        }
        CHECK(body_is(&a, bad[i].status, bad[i].body));
        buf_drop(&form);
    }
    token(&w, STR("grant_type=refresh_token&client_id=grafana"), STR(""), &a);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_request\",\"error_description\":\"refresh_token is required\"}"));
    grafana_refresh(&w, STR("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), nullptr, &a, &access, &next);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"invalid refresh token\"}"));
    // The client disabled; the person gone. Neither uses the token.
    put_client(&w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true, .disabled = true,
                                        .redirect_uri = grafana_cb});
    grafana_refresh(&w, buf_str(&r), nullptr, &a, &access, &next);
    CHECK(body_is(&a, 401, "{\"error\":\"invalid_client\",\"error_description\":\"client is disabled\"}"));
    put_client(&w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true,
                                        .redirect_uri = grafana_cb});
    put_user(&w, "u1", "", false);
    grafana_refresh(&w, buf_str(&r), nullptr, &a, &access, &next);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"user no longer exists\"}"));
    put_user(&w, "u1", "Ada", true);
    // A scope the client may no longer have.
    put_client(&w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true,
                                        .redirect_uri = grafana_cb, .scopes = "offline_access email"});
    grafana_refresh(&w, buf_str(&r), nullptr, &a, &access, &next);
    CHECK_EQ(a.status, 400);
    CHECK(has(buf_str(&a.body), STR("\"error\":\"invalid_scope\"")));
    put_client(&w, (struct client_spec){.id = "grafana", .secret = secret, .skip_consent = true,
                                        .redirect_uri = grafana_cb});
    // Still the client's after all of them.
    grafana_refresh(&w, buf_str(&r), nullptr, &a, &access, &next);
    CHECK_EQ(a.status, 200);
    buf_drop(&access);
    buf_drop(&r);
    buf_drop(&next);
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_client_revokes_its_tokens_at_sign_out) {
    struct world w;
    world_open(&w, "revoke");
    struct buf cookie, a1, r1, a2, r2, other_a, other_r, form;
    struct buf *bufs[] = {&a1, &r1, &a2, &r2, &other_a, &other_r};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    sign_in(&w, "u1", &cookie);
    CHECK(grafana_tokens(&w, buf_str(&cookie), "openid offline_access", &a1, &r1));
    struct auth_server_answer a;
    answer_init(&a);
    grafana_refresh(&w, buf_str(&r1), nullptr, &a, &a2, &r2);
    CHECK(grafana_tokens(&w, buf_str(&cookie), "openid offline_access", &other_a, &other_r));

    // Refused: no client, a wrong secret (by Basic, which says so), no token.
    revoke(&w, STR("token=x"), STR(""), &a);
    CHECK(body_is(&a, 401, "{\"error\":\"invalid_client\",\"error_description\":\"missing required credentials\"}"));
    revoke(&w, STR("token=x"), STR("Basic Z3JhZmFuYTp4"), &a);
    CHECK(body_is(&a, 401, "{\"error\":\"invalid_client\",\"error_description\":\"invalid client_secret\"}"));
    CHECK_STR_EQ(a.www_authenticate, STR("Basic realm=\"auth\""));
    revoke(&w, STR("client_id=grafana&client_secret=grafana%2Bsecret%2F1%3D"), STR(""), &a);
    CHECK(body_is(&a, 400, "{\"error\":\"invalid_request\",\"error_description\":\"token is required\"}"));
    answer_clear(&a);
    auth_oidc_answer(w.oidc, auth_oidc_revoke,
                     &(struct auth_server_request){.method = STR("POST"),
                                                   .content_type = STR("application/json"),
                                                   .body = STR("{\"token\":\"x\"}")},
                     &a);
    CHECK_EQ(a.status, 400);

    // A token that isn't one, or is another client's: answered as revoked, and nothing changes.
    revoke(&w, STR("token=AAAA&client_id=grafana&client_secret=grafana%2Bsecret%2F1%3D"), STR(""), &a);
    CHECK_EQ(a.status, 200);
    CHECK_EQ(a.body.len, (size_t)0);
    buf_init(&form, alloc_heap());
    buf_put(&form, STR("client_id=argocd&token="));
    buf_put(&form, buf_str(&r2));
    revoke(&w, buf_str(&form), STR(""), &a);
    CHECK_EQ(a.status, 200);
    buf_clear(&form);
    buf_put(&form, STR("client_id=argocd&token="));
    buf_put(&form, buf_str(&a2));
    revoke(&w, buf_str(&form), STR(""), &a);
    CHECK_EQ(a.status, 200);
    CHECK(live(&w, buf_str(&a2)));

    // An access token, whatever the hint: only it.
    buf_clear(&form);
    buf_put(&form, STR("token_type_hint=refresh_token&token="));
    buf_put(&form, buf_str(&a1));
    buf_put(&form, str_from(grafana_post));
    revoke(&w, buf_str(&form), STR(""), &a);
    CHECK_EQ(a.status, 200);
    CHECK(!live(&w, buf_str(&a1)) && live(&w, buf_str(&a2)));
    CHECK(has(buf_str(&w.log), STR("oauth access token revoked client=grafana user=u1")));

    // The refresh token (as Chess Tactics sends it, by Basic): it and its family's access tokens.
    buf_clear(&form);
    buf_put(&form, STR("token_type_hint=access_token&token="));
    buf_put(&form, buf_str(&r2));
    revoke(&w, buf_str(&form), STR("Basic Z3JhZmFuYTpncmFmYW5hJTJCc2VjcmV0JTJGMSUzRA=="), &a);
    CHECK_EQ(a.status, 200);
    CHECK(has(buf_str(&w.log), STR("oauth refresh token revoked client=grafana user=u1")));
    CHECK(!live(&w, buf_str(&a2)));
    CHECK(!has(buf_str(&w.log), buf_str(&r2)) && !has(buf_str(&w.log), buf_str(&a2)));
    // The other family stays...
    CHECK(live(&w, buf_str(&other_a)));
    // ...until the revoked one comes again, to be revoked or refreshed.
    revoke(&w, buf_str(&form), STR("Basic Z3JhZmFuYTpncmFmYW5hJTJCc2VjcmV0JTJGMSUzRA=="), &a);
    CHECK_EQ(a.status, 200);
    CHECK(has(buf_str(&w.log), STR("a used refresh token came to be revoked; the client's tokens for the person "
                                   "ended client=grafana user=u1")));
    CHECK(!live(&w, buf_str(&other_a)));
    grafana_refresh(&w, buf_str(&other_r), nullptr, &a, &a1, &r1);
    CHECK_EQ(a.status, 400);
    CHECK_EQ(count(&w, auth_record_oauth_refresh), 0U);

    buf_drop(&form);
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}
