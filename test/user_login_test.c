// The CLI's personal sign-in (src/user_login.c, ORD-1174 piece 5), in-process, as
// `romaine-auth user-login` (client.c) and homepage-bookmarks drive it: the browser's GET with a
// loopback redirect_uri, a state and an S256 challenge; the code at the loopback; the app's POST.
#include <test_harness.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static const str issuer = STR("https://auth.romaine.life");
static const str callback = STR("http://127.0.0.1:8723/callback");
static const str verifier = STR("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-and-some-more");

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
    struct auth_user_login *ul;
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

static void world_open(struct world *w, const char *name) {
    *w = (struct world){};
    test_now = 1797000000;
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-ul-%s-%u", name, (unsigned)platform_process_id());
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
    w->ul = auth_user_login_new(&(struct auth_user_login_options){.store = w->store,
                                                                  .sessions = w->sessions,
                                                                  .signer = w->signer,
                                                                  .public_url = issuer,
                                                                  .log = record_log,
                                                                  .log_ctx = w});
    auth_user_login_set_clock(w->ul, test_clock, nullptr);
}

static void world_close(struct world *w) {
    auth_user_login_free(w->ul);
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

static void answer_init(struct auth_server_answer *a) {
    *a = (struct auth_server_answer){.status = 200, .content_type = STR("application/json")};
    buf_init(&a->body, alloc_heap());
}

static void answer_clear(struct auth_server_answer *a) {
    a->status = 200;
    a->content_type = STR("application/json");
    buf_clear(&a->body);
    buf_clear(&a->fields);
}

static void put_user(struct world *w, const char *id, const char *role) {
    uint64_t version = 0;
    bool found = false;
    struct error err;
    struct auth_rec_user old = {};
    (void)auth_store_get(w->store, auth_record_user, str_from(id), &old, &version, &found, &err);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &old);
    struct auth_rec_user u = {.email = STR("ada@example.com"),
                              .name = STR("Ada"),
                              .email_verified = true,
                              .role = role == nullptr ? STR("") : str_from(role),
                              .apps = STR("{\"homepage\":{\"theme\":\"dark\"}}")};
    struct auth_store_put p = {.record = auth_record_user,
                               .key = str_from(id),
                               .version = version,
                               .msg = role == nullptr ? nullptr : &u};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    (void)auth_store_change(w->store, &p, 1, &result, &why, &err);
    buf_drop(&why);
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

// The user-login query for redirect_uri, the world's challenge, and state.
static void login_query(struct world *w, str redirect_uri, const char *state, struct buf *out) {
    buf_init(out, alloc_heap());
    buf_put(out, STR("redirect_uri="));
    auth_query_escape(out, redirect_uri);
    buf_put(out, STR("&code_challenge="));
    buf_put(out, buf_str(&w->challenge));
    buf_put(out, STR("&code_challenge_method=S256"));
    if (state != nullptr) {
        buf_put(out, STR("&state="));
        auth_query_escape(out, str_from(state));
    }
}

static void start(struct world *w, str query, str cookie, struct auth_server_answer *a) {
    answer_clear(a);
    auth_user_login_answer(w->ul, auth_user_login_start,
                           &(struct auth_server_request){.method = STR("GET"),
                                                         .path = STR("/api/auth/cli/user-login"),
                                                         .query = query,
                                                         .cookie = cookie},
                           a);
}

static void exchange(struct world *w, str body, struct auth_server_answer *a) {
    answer_clear(a);
    auth_user_login_answer(w->ul, auth_user_login_token,
                           &(struct auth_server_request){.method = STR("POST"),
                                                         .path = STR("/api/auth/cli/user-token"),
                                                         .content_type = STR("application/json"),
                                                         .body = body},
                           a);
}

static void token_body(str code, str ver, str redirect_uri, struct buf *out) {
    buf_init(out, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, out);
    auth_json_str(&j, "code", code);
    auth_json_str(&j, "code_verifier", ver);
    auth_json_str(&j, "grant_type", STR("authorization_code"));
    auth_json_str(&j, "redirect_uri", redirect_uri);
    auth_json_end(&j);
}

// The code a 302 to the loopback carries, into out; false when it isn't one.
static bool code_of(const struct auth_server_answer *a, str redirect_uri, struct buf *out) {
    str location = {};
    buf_init(out, alloc_heap());
    if (a->status != 302 || !field(a, "Location", &location) || !str_starts_with(location, redirect_uri) ||
        !str_starts_with(str_slice(location, redirect_uri.len, location.len), STR("?code="))) {
        return false;
    }
    str rest = str_slice(location, redirect_uri.len + 6, location.len);
    buf_put(out, str_slice(rest, 0, str_find(rest, STR("&"))));
    return out->len == 43;
}

static bool oauth_error(const struct auth_server_answer *a, uint16_t status, const char *body) {
    return a->status == status && str_eq(buf_str(&a->body), str_from(body));
}

static bool count_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    (void)msg;
    (*(uint32_t *)ctx)++;
    return true;
}

static uint32_t codes(struct world *w) {
    uint32_t n = 0;
    struct error err;
    (void)auth_store_each(w->store, auth_record_user_login, STR(""), count_each, &n, &err);
    return n;
}

// A signed-in browser's code, from a fresh start, into code.
static void fresh_code(struct world *w, str cookie, struct buf *code) {
    struct buf q;
    login_query(w, callback, "s", &q);
    struct auth_server_answer a;
    answer_init(&a);
    start(w, buf_str(&q), cookie, &a);
    (void)code_of(&a, callback, code);
    auth_server_answer_drop(&a);
    buf_drop(&q);
}

TEST(a_signed_in_person_gets_their_own_token_through_the_loopback_once) {
    struct world w;
    world_open(&w, "once");
    put_user(&w, "u1", "user");
    struct buf cookie, q, code, body;
    sign_in(&w, "u1", &cookie);
    login_query(&w, callback, "st/a te+1", &q);
    struct auth_server_answer a;
    answer_init(&a);
    start(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK(code_of(&a, callback, &code));
    str v = {};
    CHECK(field(&a, "Location", &v) && str_ends_with(v, STR("&state=st%2Fa+te%2B1")));
    CHECK(field(&a, "Cache-Control", &v) && str_eq(v, STR("no-store")));
    CHECK_EQ(codes(&w), 1U);

    token_body(buf_str(&code), verifier, callback, &body);
    exchange(&w, buf_str(&body), &a);
    CHECK_EQ(a.status, 200);
    CHECK(field(&a, "Cache-Control", &v) && str_eq(v, STR("no-store")));
    CHECK(has(buf_str(&a.body), STR(",\"expires_at\":1797086400,\"expires_in_hours\":24}")));
    // The token: the person's, as /api/auth/token's, for a day.
    str b = buf_str(&a.body);
    str tok = str_slice(b, 10, str_find(b, STR("\",\"expires_at\"")) - 10);
    size_t dot = str_find(tok, STR("."));
    str rest = str_slice(tok, dot + 1, tok.len);
    struct buf payload;
    buf_init(&payload, alloc_heap());
    CHECK(auth_base64_decode(str_slice(rest, 0, str_find(rest, STR("."))), true, &payload));
    str p = buf_str(&payload);
    CHECK(has(p, STR("\"sub\":\"u1\"")));
    CHECK(has(p, STR("\"aud\":\"https://auth.romaine.life\"")));
    CHECK(has(p, STR("\"exp\":1797086400")));
    CHECK(has(p, STR("\"email\":\"ada@example.com\",\"name\":\"Ada\",\"role\":\"user\"")));
    CHECK(has(p, STR("\"apps\":{\"homepage\":{\"theme\":\"dark\"}}")));
    CHECK(!has(p, STR("purpose")) && !has(p, STR("device")));
    buf_drop(&payload);
    CHECK(has(buf_str(&w.log), STR("user token minted user=u1 role=user")));
    CHECK(!has(buf_str(&w.log), buf_str(&code)));
    CHECK_EQ(codes(&w), 0U);

    // Once.
    exchange(&w, buf_str(&body), &a);
    CHECK(oauth_error(&a, 400, "{\"error\":\"invalid_grant\"}"));
    buf_drop(&body);
    buf_drop(&code);

    // Without a state, the code alone; localhost and [::1] are loopbacks too.
    const str loopbacks[] = {STR("http://localhost:49152/callback"), STR("http://[::1]:8723/"),
                             STR("HTTP://LocalHost:1")};
    for (size_t i = 0; i < sizeof loopbacks / sizeof loopbacks[0]; i++) {
        buf_drop(&q);
        login_query(&w, loopbacks[i], nullptr, &q);
        start(&w, buf_str(&q), buf_str(&cookie), &a);
        CHECK(code_of(&a, loopbacks[i], &code));
        CHECK(field(&a, "Location", &v) && !has(v, STR("state=")));
        token_body(buf_str(&code), verifier, loopbacks[i], &body);
        exchange(&w, buf_str(&body), &a);
        CHECK_EQ(a.status, 200);
        buf_drop(&body);
        buf_drop(&code);
    }
    buf_drop(&q);
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_browser_not_signed_in_signs_in_first_and_a_pending_person_gets_no_code) {
    struct world w;
    world_open(&w, "first");
    struct buf q;
    login_query(&w, callback, "abc", &q);
    struct auth_server_answer a;
    answer_init(&a);
    start(&w, buf_str(&q), STR(""), &a);
    CHECK_EQ(a.status, 302);
    str v = {};
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_put(&want, STR("/pc-sign-in?callbackURL=https%3A%2F%2Fauth.romaine.life%2Fapi%2Fauth%2Fcli%2Fuser-login"
                       "%3Fredirect_uri%3Dhttp%253A%252F%252F127.0.0.1%253A8723%252Fcallback%26code_challenge%3D"));
    buf_put(&want, buf_str(&w.challenge));
    buf_put(&want, STR("%26code_challenge_method%3DS256%26state%3Dabc"));
    CHECK(field(&a, "Location", &v) && str_eq(v, buf_str(&want)));
    buf_drop(&want);
    CHECK_EQ(codes(&w), 0U);

    // A session that has ended: signed in again, and its cookie cleared on the way.
    put_user(&w, "u1", "admin");
    struct buf cookie;
    sign_in(&w, "u1", &cookie);
    test_now += 8 * 24 * 60 * 60;
    start(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK(field(&a, "Location", &v) && str_starts_with(v, STR("/pc-sign-in?")));
    CHECK(field(&a, "Set-Cookie", &v) && has(v, STR("Max-Age=0")));
    buf_drop(&cookie);

    // A person not approved, or approved no longer.
    put_user(&w, "u2", "pending");
    sign_in(&w, "u2", &cookie);
    start(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK_EQ(a.status, 403);
    CHECK(has(buf_str(&a.body), STR("pending admin approval")));
    CHECK_EQ(codes(&w), 0U);
    buf_drop(&cookie);
    buf_drop(&q);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(only_a_loopback_callback_with_an_s256_challenge_gets_a_code) {
    struct world w;
    world_open(&w, "check");
    put_user(&w, "u1", "user");
    struct buf cookie;
    sign_in(&w, "u1", &cookie);
    struct auth_server_answer a;
    answer_init(&a);
    const struct {
        const char *uri;
        const char *why;
    } bad[] = {
        {"", "redirect_uri is required"},
        {"/callback", "redirect_uri must be an absolute URL"},
        {"https://127.0.0.1:8723/callback", "redirect_uri must use http"},
        {"http://user:pw@127.0.0.1:8723/callback", "redirect_uri must not contain credentials"},
        {"http://127.0.0.1@evil.example:8723/", "redirect_uri must not contain credentials"},
        {"http://127.0.0.1/callback", "redirect_uri must include an explicit port"},
        {"http://127.0.0.1:/callback", "redirect_uri must include an explicit port"},
        {"http://127.0.0.1:80/callback", "redirect_uri must include an explicit port"},
        {"http://127.0.0.1:0/callback", "redirect_uri must include an explicit port"},
        {"http://127.0.0.1:65536/callback", "redirect_uri must include an explicit port"},
        {"http://127.0.0.1:87x3/callback", "redirect_uri must include an explicit port"},
        {"http://[::1]/callback", "redirect_uri must include an explicit port"},
        {"http://evil.example:8723/callback", "redirect_uri must target localhost, 127.0.0.1, or ::1"},
        {"http://127.0.0.1.evil.example:8723/", "redirect_uri must target localhost, 127.0.0.1, or ::1"},
        {"http://127.1:8723/callback", "redirect_uri must target localhost, 127.0.0.1, or ::1"},
        {"http://[::2]:8723/callback", "redirect_uri must target localhost, 127.0.0.1, or ::1"},
        {"http://127.0.0.1:8723/callback#x", "redirect_uri must not have a fragment"},
        {"http://127.0.0.1:8723/callback?code=x", "redirect_uri must not have a query"},
        {"http://127.0.0.1:8723/a b", "redirect_uri must be printable ASCII"},
        {"http://127.0.0.1:8723/\r\nSet-Cookie:x", "redirect_uri must be printable ASCII"},
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        struct buf q;
        login_query(&w, str_from(bad[i].uri), nullptr, &q);
        start(&w, buf_str(&q), buf_str(&cookie), &a);
        CHECK_EQ(a.status, 400);
        if (!str_eq(buf_str(&a.body), str_from(bad[i].why))) {
            (void)fprintf(stderr, "%s: %.*s\n", bad[i].uri, (int)a.body.len, a.body.ptr);
            CHECK(false);
        }
        buf_drop(&q);
    }
    const struct {
        const char *query;
        const char *why;
    } pkce[] = {
        {"redirect_uri=http%3A%2F%2F127.0.0.1%3A8723%2F", "code_challenge is required when redirect_uri is set"},
        {"redirect_uri=http%3A%2F%2F127.0.0.1%3A8723%2F&code_challenge=short",
         "code_challenge must be base64url text, 43-128 characters"},
        {"redirect_uri=http%3A%2F%2F127.0.0.1%3A8723%2F&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c%3D",
         "code_challenge must be base64url text, 43-128 characters"},
        {"redirect_uri=http%3A%2F%2F127.0.0.1%3A8723%2F&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
         "&code_challenge_method=plain",
         "only code_challenge_method=S256 is supported"},
    };
    for (size_t i = 0; i < sizeof pkce / sizeof pkce[0]; i++) {
        start(&w, str_from(pkce[i].query), buf_str(&cookie), &a);
        CHECK_EQ(a.status, 400);
        CHECK(str_eq(buf_str(&a.body), str_from(pkce[i].why)));
    }
    // The method may be left out; a state is kept whole, up to 500 characters.
    start(&w,
          STR("redirect_uri=http%3A%2F%2F127.0.0.1%3A8723%2F&code_challenge="
              "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
          buf_str(&cookie), &a);
    CHECK_EQ(a.status, 302);
    struct buf state;
    buf_init(&state, alloc_heap());
    for (size_t i = 0; i < 501; i++) {
        buf_put_byte(&state, 'x');
    }
    struct buf q;
    login_query(&w, callback, nullptr, &q);
    buf_put(&q, STR("&state="));
    buf_put(&q, buf_str(&state));
    start(&w, buf_str(&q), buf_str(&cookie), &a);
    CHECK_EQ(a.status, 400);
    CHECK(str_eq(buf_str(&a.body), STR("state must be 500 characters or fewer")));
    CHECK_EQ(codes(&w), 1U);
    buf_drop(&q);
    buf_drop(&state);
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_code_is_exchanged_only_with_its_verifier_and_callback_while_its_person_may) {
    struct world w;
    world_open(&w, "exchange");
    put_user(&w, "u1", "user");
    struct buf cookie, code, body;
    sign_in(&w, "u1", &cookie);
    struct auth_server_answer a;
    answer_init(&a);

    // What isn't a token request, with the code left alone.
    fresh_code(&w, buf_str(&cookie), &code);
    const struct {
        const char *body;
        uint16_t status;
        const char *answer;
    } bad[] = {
        {"", 400, "{\"error\":\"unsupported_grant_type\"}"},
        {"not json", 400, "{\"error\":\"invalid_request\",\"error_description\":\"invalid JSON body\"}"},
        {"[1]", 400, "{\"error\":\"invalid_request\",\"error_description\":\"JSON body must be an object\"}"},
        {"{\"grant_type\":\"refresh_token\"}", 400, "{\"error\":\"unsupported_grant_type\"}"},
        {"{\"grant_type\":\"authorization_code\"}", 400,
         "{\"error\":\"invalid_request\",\"error_description\":\"code is required\"}"},
        {"{\"grant_type\":\"authorization_code\",\"code\":\"x\"}", 400,
         "{\"error\":\"invalid_request\",\"error_description\":\"code_verifier is required\"}"},
        {"{\"grant_type\":\"authorization_code\",\"code\":\"x\",\"code_verifier\":\"y\"}", 400,
         "{\"error\":\"invalid_request\",\"error_description\":\"redirect_uri is required\"}"},
        {"{\"grant_type\":\"authorization_code\",\"code\":\"x\",\"code_verifier\":\"y\",\"redirect_uri\":\"z\"}", 400,
         "{\"error\":\"invalid_grant\"}"},
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        exchange(&w, str_from(bad[i].body), &a);
        if (!oauth_error(&a, bad[i].status, bad[i].answer)) {
            (void)fprintf(stderr, "%s: %u %.*s\n", bad[i].body, a.status, (int)a.body.len, a.body.ptr);
            CHECK(false);
        }
    }
    CHECK_EQ(codes(&w), 1U);

    // Another callback, or verifier: refused, and the code is gone.
    token_body(buf_str(&code), verifier, STR("http://127.0.0.1:8724/callback"), &body);
    exchange(&w, buf_str(&body), &a);
    CHECK(oauth_error(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"redirect_uri mismatch\"}"));
    buf_drop(&body);
    token_body(buf_str(&code), verifier, callback, &body);
    exchange(&w, buf_str(&body), &a);
    CHECK(oauth_error(&a, 400, "{\"error\":\"invalid_grant\"}"));
    buf_drop(&body);
    buf_drop(&code);
    const str verifiers[] = {STR("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-and-some-mord"), STR("short"),
                             STR("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-and-some-more ")};
    for (size_t i = 0; i < sizeof verifiers / sizeof verifiers[0]; i++) {
        fresh_code(&w, buf_str(&cookie), &code);
        token_body(buf_str(&code), verifiers[i], callback, &body);
        exchange(&w, buf_str(&body), &a);
        CHECK(oauth_error(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"PKCE verification failed\"}"));
        buf_drop(&body);
        buf_drop(&code);
    }
    // The challenge itself isn't the verifier.
    fresh_code(&w, buf_str(&cookie), &code);
    token_body(buf_str(&code), buf_str(&w.challenge), callback, &body);
    exchange(&w, buf_str(&body), &a);
    CHECK_EQ(a.status, 400);
    buf_drop(&body);
    buf_drop(&code);

    // A verifier that hashes to the challenge but isn't RFC 7636's (too short, or a character
    // outside its set) is refused all the same.
    const str malformed[] = {STR("too-short"), STR("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk+and+some+more")};
    for (size_t i = 0; i < sizeof malformed / sizeof malformed[0]; i++) {
        struct buf challenge, q2;
        buf_init(&challenge, alloc_heap());
        struct error herr;
        CHECK(auth_hash_key(malformed[i], &challenge, &herr) == status_ok);
        buf_init(&q2, alloc_heap());
        buf_put(&q2, STR("redirect_uri="));
        auth_query_escape(&q2, callback);
        buf_put(&q2, STR("&code_challenge="));
        buf_put(&q2, buf_str(&challenge));
        start(&w, buf_str(&q2), buf_str(&cookie), &a);
        CHECK(code_of(&a, callback, &code));
        token_body(buf_str(&code), malformed[i], callback, &body);
        exchange(&w, buf_str(&body), &a);
        CHECK(oauth_error(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"PKCE verification failed\"}"));
        buf_drop(&body);
        buf_drop(&code);
        buf_drop(&q2);
        buf_drop(&challenge);
    }

    // Five minutes on, expired (and taken all the same).
    fresh_code(&w, buf_str(&cookie), &code);
    test_now += 5 * 60;
    token_body(buf_str(&code), verifier, callback, &body);
    exchange(&w, buf_str(&body), &a);
    CHECK(oauth_error(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"code expired\"}"));
    CHECK_EQ(codes(&w), 0U);
    buf_drop(&body);
    buf_drop(&code);
    test_now -= 5 * 60;
    fresh_code(&w, buf_str(&cookie), &code);
    test_now += 5 * 60 - 1;
    token_body(buf_str(&code), verifier, callback, &body);
    exchange(&w, buf_str(&body), &a);
    CHECK_EQ(a.status, 200);
    buf_drop(&body);
    buf_drop(&code);
    test_now -= 5 * 60 - 1;

    // The person demoted, or gone, between the code and its exchange.
    fresh_code(&w, buf_str(&cookie), &code);
    put_user(&w, "u1", "pending");
    token_body(buf_str(&code), verifier, callback, &body);
    exchange(&w, buf_str(&body), &a);
    CHECK(oauth_error(&a, 403, "{\"error\":\"access_denied\",\"error_description\":\"account is not approved\"}"));
    buf_drop(&body);
    buf_drop(&code);
    put_user(&w, "u1", "user");
    fresh_code(&w, buf_str(&cookie), &code);
    put_user(&w, "u1", nullptr);
    token_body(buf_str(&code), verifier, callback, &body);
    exchange(&w, buf_str(&body), &a);
    CHECK(oauth_error(&a, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"user no longer exists\"}"));
    buf_drop(&body);
    buf_drop(&code);
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(the_sweep_deletes_only_expired_user_login_codes) {
    struct world w;
    world_open(&w, "sweep");
    put_user(&w, "u1", "user");
    struct buf cookie, code;
    sign_in(&w, "u1", &cookie);
    fresh_code(&w, buf_str(&cookie), &code);
    buf_drop(&code);
    test_now += 120;
    fresh_code(&w, buf_str(&cookie), &code);
    buf_drop(&code);
    test_now += 180;
    uint32_t removed = 0;
    struct error err;
    CHECK(auth_user_login_sweep(w.ul, &removed, &err) == status_ok);
    CHECK_EQ(removed, 1U);
    CHECK_EQ(codes(&w), 1U);
    buf_drop(&cookie);
    world_close(&w);
}
