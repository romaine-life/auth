// A browser's session (src/session.c, ORD-1174 piece 5), in-process: a store and a signer of the
// test's own, and a clock the test moves. What the apps read is Better Auth's: get-session's
// { session, user } or null, /token's { token }, sign-out's { success }, the cookie's name and
// attributes.
#include <test_harness.h>
#include <psa/crypto.h>
#include <string.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static const str issuer = STR("https://auth.romaine.life");
static const str cookie_name = STR("__Secure-better-auth.session_token");

static int64_t test_now;

static int64_t test_clock(void *ctx) {
    (void)ctx;
    return test_now;
}

static void quiet(void *ctx, enum logline_level level, str msg, const struct logline_field *fields, size_t count) {
    (void)ctx;
    (void)level;
    (void)msg;
    (void)fields;
    (void)count;
}

struct world {
    struct buf dir;
    struct auth_store *store;
    struct auth_signer *signer;
    struct auth_trust *users;
    struct auth_sessions *sessions;
    struct buf trusted[2];
};

static void world_open(struct world *w, const char *name) {
    test_now = 1797000000;
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-session-%s-%u", name, (unsigned)platform_process_id());
    buf_init(&w->dir, alloc_heap());
    platform_path_join(&w->dir, buf_str(&temp), buf_str(&leaf));
    buf_drop(&leaf);
    buf_drop(&temp);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    w->store = nullptr;
    w->signer = nullptr;
    if (auth_store_open(alloc_heap(), buf_str(&w->dir), &w->store, &err) != status_ok ||
        auth_signer_generate(issuer, 2048, &w->signer, &err) != status_ok) {
        (void)fprintf(stderr, "no world: %s\n", err.text);
    }
    auth_signer_set_clock(w->signer, test_clock, nullptr);
    w->users = auth_trust_new(nullptr, nullptr);
    auth_trust_set_clock(w->users, test_clock, nullptr);
    auth_trust_signer(w->users, w->signer, issuer);
    buf_init(&w->trusted[0], alloc_heap());
    buf_put(&w->trusted[0], STR("https://homepage.romaine.life"));
    buf_init(&w->trusted[1], alloc_heap());
    buf_put(&w->trusted[1], STR("http://localhost:5173"));
    w->sessions = auth_sessions_new(&(struct auth_sessions_options){.store = w->store,
                                                                    .signer = w->signer,
                                                                    .trusted = w->trusted,
                                                                    .trusted_count = 2,
                                                                    .cookie_domain = STR("romaine.life"),
                                                                    .log = quiet});
    auth_sessions_set_clock(w->sessions, test_clock, nullptr);
}

static void world_close(struct world *w) {
    auth_sessions_free(w->sessions);
    buf_drop(&w->trusted[0]);
    buf_drop(&w->trusted[1]);
    auth_trust_free(w->users);
    auth_signer_free(w->signer);
    auth_store_close(w->store);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    buf_drop(&w->dir);
}

// msg at key, over what is there (read into old, a message of r's type); nullptr deletes it.
static void put(struct world *w, enum auth_record r, const char *key, const void *msg, void *old) {
    uint64_t version = 0;
    bool found = false;
    struct error err;
    (void)auth_store_get(w->store, r, str_from(key), old, &version, &found, &err);
    lang_clear(alloc_heap(), auth_record_desc(r), old);
    struct auth_store_put p = {.record = r, .key = str_from(key), .version = version, .msg = msg};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    (void)auth_store_change(w->store, &p, 1, &result, &why, &err);
    buf_drop(&why);
}

static void put_user(struct world *w, const char *id, const char *email, const char *role, const char *apps) {
    struct auth_rec_user u = {.email = str_from(email),
                              .name = STR("Ada"),
                              .email_verified = true,
                              .role = str_from(role),
                              .apps = str_from(apps),
                              .created_ms = 1700000000123,
                              .updated_ms = 1700000000456};
    struct auth_rec_user old = {};
    put(w, auth_record_user, id, &u, &old);
}

static void remove_user(struct world *w, const char *id) {
    struct auth_rec_user old = {};
    put(w, auth_record_user, id, nullptr, &old);
}

static void put_managed(struct world *w, const char *id, const char *wildcard) {
    struct auth_rec_managed_origin m = {.project = STR("tank-operator"), .wildcard = str_from(wildcard)};
    struct auth_rec_managed_origin old = {};
    put(w, auth_record_managed_origin, id, &m, &old);
}

static bool count_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    (void)msg;
    (*(uint32_t *)ctx)++;
    return true;
}

static uint32_t session_count(struct world *w) {
    uint32_t n = 0;
    struct error err;
    (void)auth_store_each(w->store, auth_record_session, STR(""), count_each, &n, &err);
    return n;
}

// The value of an answer's nth header called name, false when it has fewer.
static bool field(const struct auth_server_answer *a, const char *name, size_t nth, str *value) {
    str rest = buf_str(&a->fields);
    str want = str_from(name);
    while (rest.len > 0) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        rest = nl < rest.len ? str_slice(rest, nl + 1, rest.len) : (str){};
        size_t colon = str_find(line, STR(": "));
        if (str_eq(str_slice(line, 0, colon), want)) {
            if (nth == 0) {
                *value = str_slice(line, colon + 2, line.len);
                return true;
            }
            nth--;
        }
    }
    return false;
}

static bool has(str s, const char *part) {
    return str_find(s, str_from(part)) < s.len;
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

// A session for user: its token, from the Set-Cookie line, into token.
static void start(struct world *w, const char *user, struct buf *token) {
    struct auth_server_answer a;
    answer_init(&a);
    struct error err;
    CHECK(auth_sessions_start(w->sessions, str_from(user), &a, &err) == status_ok);
    str line = {};
    CHECK(field(&a, "Set-Cookie", 0, &line));
    size_t eq = str_find(line, STR("="));
    size_t semi = str_find(line, STR(";"));
    buf_init(token, alloc_heap());
    buf_put(token, str_slice(line, eq + 1, semi - eq - 1));
    auth_server_answer_drop(&a);
}

static void cookie_of(str token, struct buf *out) {
    buf_init(out, alloc_heap());
    buf_put(out, STR("theme=dark; "));
    buf_put(out, cookie_name);
    buf_put_byte(out, '=');
    buf_put(out, token);
}

static void call(struct world *w, enum auth_session_route route, const char *method, str cookie, str origin, str body,
                 struct auth_server_answer *a) {
    answer_clear(a);
    auth_sessions_answer(
        w->sessions, route,
        &(struct auth_server_request){.method = str_from(method), .cookie = cookie, .origin = origin, .body = body}, a);
}

TEST(a_session_is_started_found_and_ended) {
    struct world w;
    world_open(&w, "life");
    put_user(&w, "u1", "ada@example.com", "admin", "{\"fzt\":{\"theme\":\"dark\"}}");
    struct buf token;
    {
        struct auth_server_answer a;
        answer_init(&a);
        struct error err;
        CHECK(auth_sessions_start(w.sessions, STR("u1"), &a, &err) == status_ok);
        str line = {};
        CHECK(field(&a, "Set-Cookie", 0, &line));
        CHECK(str_starts_with(line, STR("__Secure-better-auth.session_token=")));
        CHECK(str_ends_with(line, STR("; Max-Age=604800; Domain=romaine.life; Path=/; HttpOnly; Secure; SameSite=Lax")));
        auth_server_answer_drop(&a);
    }
    start(&w, "u1", &token);
    CHECK_EQ(token.len, 43U);
    CHECK_EQ(session_count(&w), 2U);

    // The record is keyed by the token's SHA-256, and the token itself is nowhere in the store.
    uint8_t digest[32];
    size_t len = 0;
    struct error err;
    (void)netclient_crypto_start(&err);
    (void)psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)token.ptr, token.len, digest, sizeof digest, &len);
    struct buf key;
    buf_init(&key, alloc_heap());
    auth_base64(&key, digest, len, true);
    struct auth_rec_session rec = {};
    uint64_t version = 0;
    bool found = false;
    CHECK(auth_store_get(w.store, auth_record_session, buf_str(&key), &rec, &version, &found, &err) == status_ok);
    CHECK(found);
    CHECK_STR_EQ(rec.user, STR("u1"));
    CHECK_EQ(rec.expires_ms, (test_now + 7 * 86400) * 1000);
    lang_clear(alloc_heap(), &auth_rec_session_desc, &rec);
    CHECK(auth_store_get(w.store, auth_record_session, buf_str(&token), &rec, &version, &found, &err) == status_ok);
    CHECK(!found);

    struct buf cookie;
    cookie_of(buf_str(&token), &cookie);
    struct auth_server_answer a;
    answer_init(&a);
    call(&w, auth_session_get, "GET", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK_EQ(a.status, 200U);
    str body = buf_str(&a.body);
    CHECK(has(body, "\"user\":{\"id\":\"u1\",\"name\":\"Ada\",\"email\":\"ada@example.com\",\"emailVerified\":true,"
                    "\"image\":null,\"createdAt\":\"2023-11-14T22:13:20.123Z\",\"updatedAt\":\"2023-11-14T22:13:20.456Z\","
                    "\"role\":\"admin\",\"apps\":\"{\\\"fzt\\\":{\\\"theme\\\":\\\"dark\\\"}}\"}"));
    CHECK(has(body, "\"userId\":\"u1\""));
    struct buf id;
    buf_init(&id, alloc_heap());
    buf_put(&id, STR("{\"session\":{\"id\":\""));
    buf_put(&id, buf_str(&key));
    buf_put(&id, STR("\","));
    CHECK(str_starts_with(body, buf_str(&id)));
    buf_drop(&id);
    // The token is the cookie's alone: never in an answer a page's script can read.
    CHECK_EQ(str_find(body, buf_str(&token)), body.len);
    str v = {};
    CHECK(field(&a, "Cache-Control", 0, &v));
    CHECK_STR_EQ(v, STR("no-store"));
    // Used within the day: not renewed, so no cookie is set.
    CHECK(!field(&a, "Set-Cookie", 0, &v));

    // Signed out: the record goes, the cookie is cleared with the same attributes, and the old
    // cookie then finds nothing.
    call(&w, auth_session_sign_out, "POST", buf_str(&cookie), STR("https://homepage.romaine.life"), STR("{}"), &a);
    CHECK_EQ(a.status, 200U);
    CHECK_STR_EQ(buf_str(&a.body), STR("{\"success\":true}"));
    CHECK(field(&a, "Set-Cookie", 0, &v));
    CHECK_STR_EQ(v, STR("__Secure-better-auth.session_token=; Max-Age=0; Domain=romaine.life; Path=/; HttpOnly; "
                        "Secure; SameSite=Lax"));
    CHECK(!field(&a, "Set-Cookie", 1, &v));
    CHECK_EQ(session_count(&w), 1U);
    call(&w, auth_session_get, "GET", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK_EQ(a.status, 200U);
    CHECK_STR_EQ(buf_str(&a.body), STR("null"));
    call(&w, auth_session_token, "GET", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK_EQ(a.status, 401U);

    auth_server_answer_drop(&a);
    buf_drop(&cookie);
    buf_drop(&key);
    buf_drop(&token);
    world_close(&w);
}

TEST(a_session_is_renewed_a_day_after_and_ends_seven_days_after) {
    struct world w;
    world_open(&w, "renew");
    put_user(&w, "u1", "ada@example.com", "user", "{}");
    struct buf token;
    start(&w, "u1", &token);
    struct buf cookie;
    cookie_of(buf_str(&token), &cookie);
    int64_t started = test_now;
    struct auth_server_answer a;
    answer_init(&a);
    str v = {};

    test_now = started + 86400 - 1;
    call(&w, auth_session_get, "GET", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK(has(buf_str(&a.body), "\"userId\":\"u1\""));
    CHECK(!field(&a, "Set-Cookie", 0, &v));

    // A day after: renewed to seven days from now, the same token set again.
    test_now = started + 86400;
    call(&w, auth_session_get, "GET", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK(field(&a, "Set-Cookie", 0, &v));
    CHECK(has(v, "Max-Age=604800"));
    CHECK(str_starts_with(v, cookie_name));
    CHECK(str_find(v, buf_str(&token)) < v.len);
    // 1797000000 is 2026-12-11T14:40:00Z; a day on, plus seven.
    CHECK(has(buf_str(&a.body), "\"expiresAt\":\"2026-12-19T14:40:00.000Z\""));

    // Seven days after the renewal, less a second: still there (and renewed again, a day having
    // passed). Seven days after that: gone, deleted, and the cookie cleared.
    int64_t renewed = started + 86400 + 7 * 86400 - 1;
    test_now = renewed;
    call(&w, auth_session_token, "GET", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK_EQ(a.status, 200U);
    test_now = renewed + 7 * 86400 - 1;
    call(&w, auth_session_get, "GET", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK(has(buf_str(&a.body), "\"userId\":\"u1\""));
    // Renewed once more there; seven days after it, it is gone.
    test_now = renewed + 7 * 86400 - 1 + 7 * 86400;
    call(&w, auth_session_get, "GET", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK_STR_EQ(buf_str(&a.body), STR("null"));
    CHECK(field(&a, "Set-Cookie", 0, &v));
    CHECK(has(v, "Max-Age=0"));
    CHECK_EQ(session_count(&w), 0U);

    auth_server_answer_drop(&a);
    buf_drop(&cookie);
    buf_drop(&token);
    world_close(&w);
}

TEST(the_sweep_deletes_only_expired_sessions) {
    struct world w;
    world_open(&w, "sweep");
    put_user(&w, "u1", "ada@example.com", "user", "{}");
    int64_t started = test_now;
    struct buf t1, t2, t3;
    start(&w, "u1", &t1);
    test_now = started + 100;
    start(&w, "u1", &t2);
    test_now = started + 200;
    start(&w, "u1", &t3);
    uint32_t removed = 99;
    struct error err;
    test_now = started + 7 * 86400 - 1;
    CHECK(auth_sessions_sweep(w.sessions, &removed, &err) == status_ok);
    CHECK_EQ(removed, 0U);
    test_now = started + 7 * 86400 + 100;
    CHECK(auth_sessions_sweep(w.sessions, &removed, &err) == status_ok);
    CHECK_EQ(removed, 2U);
    CHECK_EQ(session_count(&w), 1U);
    test_now = started + 7 * 86400 + 200;
    CHECK(auth_sessions_sweep(w.sessions, &removed, &err) == status_ok);
    CHECK_EQ(removed, 1U);
    CHECK_EQ(session_count(&w), 0U);
    buf_drop(&t1);
    buf_drop(&t2);
    buf_drop(&t3);
    world_close(&w);
}

TEST(a_token_is_the_signed_in_users_for_fifteen_minutes) {
    struct world w;
    world_open(&w, "token");
    put_user(&w, "u1", "ada@example.com", "pending", "{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[]}");
    put_user(&w, "u2", "bob@example.com", "user", "not json");
    struct auth_server_answer a;
    answer_init(&a);
    call(&w, auth_session_token, "GET", STR(""), STR(""), STR(""), &a);
    CHECK_EQ(a.status, 401U);
    CHECK_STR_EQ(buf_str(&a.body), STR("{\"code\":\"UNAUTHORIZED\",\"message\":\"Unauthorized\"}"));

    // As the jwt plugin signed it: sub, the issuer as iss and aud, 15 minutes, and email, name, role
    // and apps (an object). A pending account gets one too, as it did; apps refuse it.
    struct buf token;
    start(&w, "u1", &token);
    struct buf cookie;
    cookie_of(buf_str(&token), &cookie);
    call(&w, auth_session_token, "GET", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK_EQ(a.status, 200U);
    str body = buf_str(&a.body);
    CHECK(str_starts_with(body, STR("{\"token\":\"")));
    str jwt = str_slice(body, 10, body.len - 12);
    struct auth_token t;
    auth_token_init(&t, alloc_heap());
    struct error err;
    CHECK(auth_trust_check(w.users, jwt, &t, &err) == status_ok);
    str v = {};
    CHECK(auth_token_claim(&t, STR("sub"), &v) && str_eq(v, STR("u1")));
    CHECK(auth_token_claim(&t, STR("aud"), &v) && str_eq(v, issuer));
    CHECK(auth_token_claim(&t, STR("role"), &v) && str_eq(v, STR("pending")));
    CHECK(auth_token_claim(&t, STR("email"), &v) && str_eq(v, STR("ada@example.com")));
    CHECK(auth_token_claim(&t, STR("apps.fzt.owner_sub"), &v) && str_eq(v, STR("u1")));
    CHECK(auth_token_claim(&t, STR("exp"), &v));
    struct buf exp;
    buf_init(&exp, alloc_heap());
    buf_format(&exp, "%lld", (long long)(test_now + 900));
    CHECK_STR_EQ(v, buf_str(&exp));
    buf_drop(&exp);
    auth_token_drop(&t);

    // apps that aren't a JSON object are {} in the token, as definePayload made them.
    struct buf token2;
    start(&w, "u2", &token2);
    struct buf cookie2;
    cookie_of(buf_str(&token2), &cookie2);
    call(&w, auth_session_token, "GET", buf_str(&cookie2), STR(""), STR(""), &a);
    body = buf_str(&a.body);
    jwt = str_slice(body, 10, body.len - 12);
    auth_token_init(&t, alloc_heap());
    CHECK(auth_trust_check(w.users, jwt, &t, &err) == status_ok);
    CHECK(!auth_token_claim(&t, STR("apps"), &v));
    auth_token_drop(&t);

    auth_server_answer_drop(&a);
    buf_drop(&cookie2);
    buf_drop(&token2);
    buf_drop(&cookie);
    buf_drop(&token);
    world_close(&w);
}

TEST(only_a_live_session_of_a_user_still_there_is_found) {
    struct world w;
    world_open(&w, "found");
    put_user(&w, "u1", "ada@example.com", "admin", "{}");
    put_user(&w, "svc", "pod-1@service.tank.romaine.life", "service", "{}");
    put_user(&w, "svc2", "x@Service.Machine.Romaine.Life", "service", "{}");
    struct auth_server_answer a;
    answer_init(&a);
    struct error err;
    // A service account never gets a browser session.
    CHECK(auth_sessions_start(w.sessions, STR("svc"), &a, &err) == status_failed);
    CHECK(auth_sessions_start(w.sessions, STR("svc2"), &a, &err) == status_failed);
    CHECK(auth_sessions_start(w.sessions, STR("nobody"), &a, &err) == status_failed);
    CHECK_EQ(session_count(&w), 0U);

    struct buf token;
    start(&w, "u1", &token);
    // Cookies that aren't the session's are no session, and nothing is looked up or set for them.
    static const char *const not_ours[] = {
        "better-auth.session_token=%s",                  // without __Secure- on an https issuer
        "__Secure-better-auth.session_token=%s.sig",     // Better Auth's signed form
        "__Secure-better-auth.session_token=x%s",        // too long
        "__secure-better-auth.session_token=%s",         // another name
        "__Secure-better-auth.session_token =%s",        // likewise
    };
    for (size_t i = 0; i < sizeof not_ours / sizeof not_ours[0]; i++) {
        struct buf c;
        buf_init(&c, alloc_heap());
        str fmt = str_from(not_ours[i]);
        size_t at = str_find(fmt, STR("%s"));
        buf_put(&c, str_slice(fmt, 0, at));
        buf_put(&c, buf_str(&token));
        buf_put(&c, str_slice(fmt, at + 2, fmt.len));
        call(&w, auth_session_get, "GET", buf_str(&c), STR(""), STR(""), &a);
        CHECK_STR_EQ(buf_str(&a.body), STR("null"));
        str v = {};
        CHECK(!field(&a, "Set-Cookie", 0, &v));
        buf_drop(&c);
    }
    // A token of the right form that no session has: null, and the cookie cleared.
    struct buf c;
    cookie_of(STR("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), &c);
    call(&w, auth_session_get, "GET", buf_str(&c), STR(""), STR(""), &a);
    CHECK_STR_EQ(buf_str(&a.body), STR("null"));
    str v = {};
    CHECK(field(&a, "Set-Cookie", 0, &v) && has(v, "Max-Age=0"));
    buf_drop(&c);

    // The user gone: the session is no one's, and is deleted.
    cookie_of(buf_str(&token), &c);
    remove_user(&w, "u1");
    call(&w, auth_session_get, "GET", buf_str(&c), STR(""), STR(""), &a);
    CHECK_STR_EQ(buf_str(&a.body), STR("null"));
    CHECK_EQ(session_count(&w), 0U);
    buf_drop(&c);

    auth_server_answer_drop(&a);
    buf_drop(&token);
    world_close(&w);
}

TEST(cors_echoes_only_a_trusted_origin) {
    struct world w;
    world_open(&w, "cors");
    put_managed(&w, "m1", "https://*.tank.dev.romaine.life");
    put_managed(&w, "m3", "https://*.life"); // too broad: matches nothing
    put_managed(&w, "m4", "https://a*.glimmung.dev.romaine.life");
    put_managed(&w, "m5", "https://*.dev.romaine.life:8443");
    static const char *const trusted[] = {
        "https://auth.romaine.life",          // the issuer's own
        "https://homepage.romaine.life",      // the config's
        "http://localhost:5173",              // likewise
        "https://slot-1.tank.dev.romaine.life", // a managed pattern's one label
    };
    static const char *const refused[] = {
        "",
        "null",
        "http://homepage.romaine.life",              // another scheme
        "https://homepage.romaine.life:443",         // a port added
        "https://homepage.romaine.life/",            // a path
        "https://homepage.romaine.life.",            // a trailing dot
        "https://HOMEPAGE.romaine.life",             // another case
        "https://x.homepage.romaine.life",           // an extra label
        "https://homepage.romaine.life.evil.com",    // a suffix
        "https://evilhomepage.romaine.life",         // a prefix
        "http://localhost:5174",                     // another port
        "http://localhost",                          // no port
        "https://a.b.tank.dev.romaine.life",         // two labels for the '*'
        "https://.tank.dev.romaine.life",            // an empty label
        "https://tank.dev.romaine.life",             // the pattern's host itself
        "https://evil-tank.dev.romaine.life.evil.com", // a suffix
        "https://slot_1.tank.dev.romaine.life",      // not [a-z0-9-]
        "https://Slot.tank.dev.romaine.life",        // uppercase
        "http://slot.tank.dev.romaine.life",         // http
        "https://slot.tank.dev.romaine.life:443",    // a port
        "https://x.dev.romaine.life:8443",           // the bad pattern m5
        "https://romaine.life",                      // m3 is matched by nothing
        "https://ab.glimmung.dev.romaine.life",      // m4 isn't a pattern
        "https://user@homepage.romaine.life",        // userinfo
    };
    struct auth_server_answer a;
    answer_init(&a);
    str v = {};
    for (size_t i = 0; i < sizeof trusted / sizeof trusted[0]; i++) {
        answer_clear(&a);
        auth_sessions_cors(w.sessions,
                           &(struct auth_server_request){.method = STR("GET"), .origin = str_from(trusted[i])}, &a);
        CHECK(field(&a, "Access-Control-Allow-Origin", 0, &v));
        CHECK_STR_EQ(v, str_from(trusted[i]));
        CHECK(field(&a, "Access-Control-Allow-Credentials", 0, &v) && str_eq(v, STR("true")));
        CHECK(field(&a, "Vary", 0, &v) && str_eq(v, STR("Origin")));
        CHECK(!field(&a, "Access-Control-Allow-Methods", 0, &v));
    }
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        answer_clear(&a);
        auth_sessions_cors(w.sessions,
                           &(struct auth_server_request){.method = STR("OPTIONS"), .origin = str_from(refused[i])}, &a);
        if (field(&a, "Access-Control-Allow-Origin", 0, &v)) {
            (void)fprintf(stderr, "trusted, wrongly: %s\n", refused[i]);
        }
        CHECK(!field(&a, "Access-Control-Allow-Origin", 0, &v));
        CHECK(!field(&a, "Access-Control-Allow-Credentials", 0, &v));
        CHECK(field(&a, "Vary", 0, &v) && str_eq(v, STR("Origin")));
    }
    // A preflight from a trusted origin is told the methods and headers.
    answer_clear(&a);
    auth_sessions_cors(
        w.sessions,
        &(struct auth_server_request){.method = STR("OPTIONS"), .origin = STR("https://slot-1.tank.dev.romaine.life")},
        &a);
    CHECK(field(&a, "Access-Control-Allow-Methods", 0, &v) && str_eq(v, STR("GET, POST, OPTIONS")));
    CHECK(field(&a, "Access-Control-Allow-Headers", 0, &v) && str_eq(v, STR("Authorization, Content-Type")));
    CHECK(field(&a, "Access-Control-Max-Age", 0, &v) && str_eq(v, STR("600")));
    // Never a wildcard.
    CHECK_EQ(str_find(buf_str(&a.fields), STR("Allow-Origin: *")), a.fields.len);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(sign_out_is_refused_from_an_untrusted_page) {
    struct world w;
    world_open(&w, "origin");
    put_user(&w, "u1", "ada@example.com", "user", "{}");
    struct buf token;
    start(&w, "u1", &token);
    struct buf cookie;
    cookie_of(buf_str(&token), &cookie);
    struct auth_server_answer a;
    answer_init(&a);
    call(&w, auth_session_sign_out, "POST", buf_str(&cookie), STR(""), STR(""), &a);
    CHECK_EQ(a.status, 403U);
    CHECK(has(buf_str(&a.body), "MISSING_OR_NULL_ORIGIN"));
    call(&w, auth_session_sign_out, "POST", buf_str(&cookie), STR("null"), STR(""), &a);
    CHECK_EQ(a.status, 403U);
    call(&w, auth_session_sign_out, "POST", buf_str(&cookie), STR("https://evil.example"), STR(""), &a);
    CHECK_EQ(a.status, 403U);
    CHECK(has(buf_str(&a.body), "INVALID_ORIGIN"));
    // A callbackURL that isn't trusted, or isn't a string.
    call(&w, auth_session_sign_out, "POST", buf_str(&cookie), STR("https://homepage.romaine.life"),
         STR("{\"callbackURL\":\"https://evil.example/\"}"), &a);
    CHECK_EQ(a.status, 403U);
    CHECK(has(buf_str(&a.body), "INVALID_CALLBACK_URL"));
    call(&w, auth_session_sign_out, "POST", buf_str(&cookie), STR("https://homepage.romaine.life"),
         STR("{\"callbackURL\":7}"), &a);
    CHECK_EQ(a.status, 400U);
    str v = {};
    CHECK(!field(&a, "Set-Cookie", 0, &v));
    CHECK_EQ(session_count(&w), 1U);
    // The Referer's origin stands in for a missing Origin.
    answer_clear(&a);
    auth_sessions_answer(w.sessions, auth_session_sign_out,
                         &(struct auth_server_request){.method = STR("POST"),
                                                       .cookie = buf_str(&cookie),
                                                       .referer = STR("https://homepage.romaine.life/settings")},
                         &a);
    CHECK_EQ(a.status, 200U);
    CHECK_EQ(session_count(&w), 0U);
    // With no cookie there is nothing to forge: answered, and the cookie cleared.
    call(&w, auth_session_sign_out, "POST", STR(""), STR(""), STR(""), &a);
    CHECK_EQ(a.status, 200U);
    CHECK(field(&a, "Set-Cookie", 0, &v) && has(v, "Max-Age=0"));
    auth_server_answer_drop(&a);
    buf_drop(&cookie);
    buf_drop(&token);
    world_close(&w);
}

TEST(the_sign_out_form_redirects_only_to_a_trusted_page) {
    struct world w;
    world_open(&w, "form");
    put_user(&w, "u1", "ada@example.com", "user", "{}");
    put_managed(&w, "m1", "https://*.tank.dev.romaine.life");
    static const struct {
        const char *body;
        const char *query;
        const char *location;
    } cases[] = {
        {"callbackURL=https%3A%2F%2Fhomepage.romaine.life%2Fhome%3Fx%3D1", "", "https://homepage.romaine.life/home?x=1"},
        {"callbackURL=%2Fadmin", "", "/admin"},
        {"", "callbackURL=https%3A%2F%2Fs1.tank.dev.romaine.life%2F", "https://s1.tank.dev.romaine.life/"},
        {"callbackURL=https%3A%2F%2Fevil.example%2F", "", "/"},
        {"callbackURL=%2F%2Fevil.example", "", "/"},
        {"callbackURL=%2F%5Cevil.example", "", "/"},
        {"callbackURL=https%3A%2F%2Fhomepage.romaine.life%0D%0ASet-Cookie%3A%20x", "", "/"},
        {"callbackURL=https%3A%2F%2Fhomepage.romaine.life%40evil.example%2F", "", "/"},
        {"callbackURL=javascript%3Aalert(1)", "", "/"},
        {"", "", "/"},
    };
    struct auth_server_answer a;
    answer_init(&a);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        struct buf token;
        start(&w, "u1", &token);
        struct buf cookie;
        cookie_of(buf_str(&token), &cookie);
        answer_clear(&a);
        auth_sessions_answer(w.sessions, auth_session_sign_out_form,
                             &(struct auth_server_request){.method = STR("POST"),
                                                           .query = str_from(cases[i].query),
                                                           .cookie = buf_str(&cookie),
                                                           .origin = STR("https://homepage.romaine.life"),
                                                           .content_type = STR("application/x-www-form-urlencoded"),
                                                           .body = str_from(cases[i].body)},
                             &a);
        CHECK_EQ(a.status, 302U);
        str v = {};
        CHECK(field(&a, "Location", 0, &v));
        CHECK_STR_EQ(v, str_from(cases[i].location));
        CHECK(field(&a, "Set-Cookie", 0, &v) && has(v, "session_token=; Max-Age=0; Domain=romaine.life"));
        CHECK(field(&a, "Set-Cookie", 1, &v));
        CHECK_STR_EQ(v, STR("pc-sign-in-paused=1; Path=/; HttpOnly; Secure; SameSite=Lax"));
        CHECK_EQ(session_count(&w), 0U);
        buf_drop(&cookie);
        buf_drop(&token);
    }
    // From an untrusted page, with the browser's cookie: refused, and the session kept.
    struct buf token;
    start(&w, "u1", &token);
    struct buf cookie;
    cookie_of(buf_str(&token), &cookie);
    answer_clear(&a);
    auth_sessions_answer(w.sessions, auth_session_sign_out_form,
                         &(struct auth_server_request){.method = STR("POST"),
                                                       .cookie = buf_str(&cookie),
                                                       .origin = STR("https://evil.example")},
                         &a);
    CHECK_EQ(a.status, 403U);
    CHECK_EQ(session_count(&w), 1U);
    auth_server_answer_drop(&a);
    buf_drop(&cookie);
    buf_drop(&token);
    world_close(&w);
}

TEST(trusted_origins_and_the_cookie_domain_are_checked_in_the_config) {
    CHECK(auth_sessions_origin_problem(STR("https://homepage.romaine.life")) == nullptr);
    CHECK(auth_sessions_origin_problem(STR("http://localhost:3000")) == nullptr);
    CHECK(auth_sessions_origin_problem(STR("https://Homepage.romaine.life")) != nullptr);
    CHECK(auth_sessions_origin_problem(STR("https://homepage.romaine.life/")) != nullptr);
    CHECK(auth_sessions_origin_problem(STR("https://*.romaine.life")) != nullptr);
    CHECK(auth_sessions_origin_problem(STR("ftp://x")) != nullptr);
    CHECK(auth_sessions_origin_problem(STR("http://localhost:0")) != nullptr);
    CHECK(auth_sessions_origin_problem(STR("http://localhost:65536")) != nullptr);
    CHECK(auth_sessions_origin_problem(STR("http://localhost:")) != nullptr);
    CHECK(auth_sessions_origin_problem(STR("https://")) != nullptr);
    CHECK(auth_sessions_domain_problem(STR("")) == nullptr);
    CHECK(auth_sessions_domain_problem(STR("romaine.life")) == nullptr);
    CHECK(auth_sessions_domain_problem(STR(".romaine.life")) != nullptr);
    CHECK(auth_sessions_domain_problem(STR("romaine.life.")) != nullptr);
    CHECK(auth_sessions_domain_problem(STR("Romaine.life")) != nullptr);
    CHECK(auth_sessions_domain_problem(STR("romaine.life; Secure")) != nullptr);
}
