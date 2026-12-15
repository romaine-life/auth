// PC sign-in (src/pc_sign_in.c, ORD-1174 piece 5), in-process: a PC's certificate as pc_cert.c
// writes it, forwarded as the gateway forwards it, and the code redeemed as auth's sign-in page
// redeems it. What the page reads is TypeScript's: the code's {code, expires_in}, redeem's
// {redirect, url}, a refusal's reason.
#include <test_harness.h>
#include <string.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static const str issuer = STR("https://auth.romaine.life");
static const str own = STR("https://auth.romaine.life");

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
    struct auth_pc *pc;
    struct buf trusted;
    struct buf log;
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
    buf_format(&leaf, "auth-pc-%s-%u", name, (unsigned)platform_process_id());
    buf_init(&w->dir, alloc_heap());
    platform_path_join(&w->dir, buf_str(&temp), buf_str(&leaf));
    buf_drop(&leaf);
    buf_drop(&temp);
    buf_init(&w->log, alloc_heap());
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    if (auth_store_open(alloc_heap(), buf_str(&w->dir), &w->store, &err) != status_ok ||
        auth_signer_generate(issuer, 2048, &w->signer, &err) != status_ok) {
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
    w->pc = auth_pc_new(&(struct auth_pc_options){
        .store = w->store, .sessions = w->sessions, .public_url = issuer, .log = record_log, .log_ctx = w});
    auth_pc_set_clock(w->pc, test_clock, nullptr);
}

static void world_close(struct world *w) {
    auth_pc_free(w->pc);
    auth_sessions_free(w->sessions);
    auth_signer_free(w->signer);
    auth_store_close(w->store);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    buf_drop(&w->dir);
    buf_drop(&w->trusted);
    buf_drop(&w->log);
}

static bool has(str s, str part) {
    return str_find(s, part) < s.len;
}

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

// msg at key, over what is there (read into old, a message of r's type).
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

static void put_user(struct world *w, const char *id, const char *role) {
    struct auth_rec_user u = {
        .email = STR("ada@example.com"), .name = STR("Ada"), .email_verified = true, .role = str_from(role)};
    struct auth_rec_user old = {};
    put(w, auth_record_user, id, &u, &old);
}

static void remove_user(struct world *w, const char *id) {
    struct auth_rec_user old = {};
    put(w, auth_record_user, id, nullptr, &old);
}

// A key of the test's own: x is 1..32, y 33..64 plus seed (the certificate's key isn't checked to
// be on the curve; only matched with a device's).
static void key_of(uint8_t seed, struct authclient_p256 *k) {
    for (size_t i = 0; i < 32; i++) {
        k->x[i] = (uint8_t)(i + 1 + seed);
        k->y[i] = (uint8_t)(i + 33 + seed);
    }
}

// A device's JWK for k: its coordinates base64url, as an enrolling PC sends them.
static void jwk_of(const struct authclient_p256 *k, struct buf *out) {
    buf_init(out, alloc_heap());
    buf_put(out, STR("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\""));
    auth_base64(out, k->x, 32, true);
    buf_put(out, STR("\",\"y\":\""));
    auth_base64(out, k->y, 32, true);
    buf_put(out, STR("\"}"));
}

static void put_device(struct world *w, const char *id, const char *user, const char *name, str jwk, int64_t revoked) {
    struct auth_rec_device d = {.user = str_from(user),
                                .name = str_from(name),
                                .public_key_jwk = jwk,
                                .created_ms = 1700000000000,
                                .revoked_ms = revoked};
    struct auth_rec_device old = {};
    put(w, auth_record_device, id, &d, &old);
}

// The X-Forwarded-Client-Cert the gateway writes for a PC certificate over k: its PEM, percent-
// encoded, quoted, among the element's other pairs.
static void xfcc_of(const struct authclient_p256 *k, struct buf *out) {
    uint8_t serial[16] = {1, 2, 3};
    uint8_t sig[64] = {};
    struct buf tbs;
    buf_init(&tbs, alloc_heap());
    authclient_pc_cert_tbs(&tbs, serial, k, 1790000000);
    struct buf der;
    buf_init(&der, alloc_heap());
    authclient_pc_cert_signed(&der, buf_str(&tbs), sig);
    struct buf b64;
    buf_init(&b64, alloc_heap());
    auth_base64(&b64, (const uint8_t *)der.ptr, der.len, false);
    struct buf pem;
    buf_init(&pem, alloc_heap());
    buf_put(&pem, STR("-----BEGIN CERTIFICATE-----\n"));
    for (size_t i = 0; i < b64.len; i += 64) {
        buf_put(&pem, str_slice(buf_str(&b64), i, 64));
        buf_put_byte(&pem, '\n');
    }
    buf_put(&pem, STR("-----END CERTIFICATE-----\n"));
    buf_init(out, alloc_heap());
    buf_put(out, STR("By=spiffe://cluster.local/ns/auth/sa/auth;Hash=0a1b2c;Cert=\""));
    for (size_t i = 0; i < pem.len; i++) {
        char ch = pem.ptr[i];
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' ||
            ch == '_' || ch == '.') {
            buf_put_byte(out, (uint8_t)ch);
        } else {
            buf_format(out, "%%%02X", (unsigned)(uint8_t)ch);
        }
    }
    buf_put(out, STR("\";Subject=\"CN=romaine.life PC sign-in\";URI="));
    buf_drop(&pem);
    buf_drop(&b64);
    buf_drop(&der);
    buf_drop(&tbs);
}

static void code(struct world *w, str origin, str xfcc, struct auth_server_answer *a) {
    answer_clear(a);
    auth_pc_answer(w->pc, auth_pc_code,
                   &(struct auth_server_request){
                       .method = STR("GET"), .path = STR(AUTH_PC_CODE_PATH), .origin = origin, .client_cert = xfcc},
                   a);
}

static void redeem(struct world *w, str origin, str body, struct auth_server_answer *a) {
    answer_clear(a);
    auth_pc_answer(w->pc, auth_pc_redeem,
                   &(struct auth_server_request){.method = STR("POST"),
                                                 .path = STR("/api/auth/pc/redeem"),
                                                 .origin = origin,
                                                 .content_type = STR("application/json"),
                                                 .body = body},
                   a);
}

// The code in a 200's {code, expires_in}, into out.
static void code_of(const struct auth_server_answer *a, struct buf *out) {
    str body = buf_str(&a->body);
    size_t at = str_find(body, STR("\"code\":\""));
    buf_init(out, alloc_heap());
    if (at < body.len) {
        str rest = str_slice(body, at + 8, body.len);
        buf_put(out, str_slice(rest, 0, str_find(rest, STR("\""))));
    }
}

static void redeem_body(str code, const char *callback, struct buf *out) {
    buf_init(out, alloc_heap());
    buf_put(out, STR("{\"code\":\""));
    buf_put(out, code);
    buf_put(out, STR("\""));
    if (callback != nullptr) {
        buf_put(out, STR(",\"callbackURL\":"));
        buf_put(out, str_from(callback));
    }
    buf_put(out, STR("}"));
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

static bool refused(const struct auth_server_answer *a, uint16_t status, const char *reason) {
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "{\"error\":\"PC sign-in unavailable\",\"reason\":\"%s\"}", reason);
    bool is = a->status == status && str_eq(buf_str(&a->body), buf_str(&want));
    buf_drop(&want);
    return is;
}

static bool redeem_refused(const struct auth_server_answer *a, uint16_t status, const char *reason) {
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "{\"code\":\"%s\",\"message\":\"PC sign-in unavailable\"}", reason);
    bool is = a->status == status && str_eq(buf_str(&a->body), buf_str(&want));
    buf_drop(&want);
    return is;
}

TEST(a_pc_signs_its_owners_browser_in_once) {
    struct world w;
    world_open(&w, "once");
    put_user(&w, "u1", "user");
    struct authclient_p256 k;
    key_of(0, &k);
    struct buf jwk, xfcc;
    jwk_of(&k, &jwk);
    put_device(&w, "d1", "u1", "nelson-pc", buf_str(&jwk), 0);
    xfcc_of(&k, &xfcc);
    struct auth_server_answer a;
    answer_init(&a);

    code(&w, own, buf_str(&xfcc), &a);
    CHECK_EQ(a.status, 200);
    struct buf c;
    code_of(&a, &c);
    CHECK_EQ(c.len, 43U);
    CHECK(str_ends_with(buf_str(&a.body), STR("\",\"expires_in\":60}")));
    str v = {};
    CHECK(field(&a, "Access-Control-Allow-Origin", 0, &v) && str_eq(v, own));
    CHECK(field(&a, "Access-Control-Allow-Credentials", 0, &v) && str_eq(v, STR("true")));
    CHECK(field(&a, "Vary", 0, &v) && str_eq(v, STR("Origin")));
    CHECK(field(&a, "Cache-Control", 0, &v) && str_eq(v, STR("no-store")));
    CHECK_EQ(count(&w, auth_record_pc_code), 1U);
    struct auth_rec_device d = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    CHECK(auth_store_get(w.store, auth_record_device, STR("d1"), &d, &version, &found, &err) == status_ok && found);
    CHECK_EQ(d.last_used_ms, 1797000000000);
    lang_clear(alloc_heap(), &auth_rec_device_desc, &d);

    // Redeemed on the main host: a session for the device's sponsor, and where to go.
    struct buf body;
    redeem_body(buf_str(&c), "\"https://homepage.romaine.life/apps\"", &body);
    redeem(&w, own, buf_str(&body), &a);
    CHECK_EQ(a.status, 200);
    CHECK(str_eq(buf_str(&a.body), STR("{\"redirect\":true,\"url\":\"https://homepage.romaine.life/apps\"}")));
    CHECK(field(&a, "Set-Cookie", 0, &v) && str_starts_with(v, STR("__Secure-better-auth.session_token=")));
    CHECK_EQ(count(&w, auth_record_session), 1U);
    CHECK_EQ(count(&w, auth_record_pc_code), 0U);
    CHECK(has(buf_str(&w.log), STR("pc sign-in device=nelson-pc user=u1")));

    // Once.
    redeem(&w, own, buf_str(&body), &a);
    CHECK(redeem_refused(&a, 401, "invalid_code"));
    CHECK_EQ(count(&w, auth_record_session), 1U);
    // The code is nowhere in the log.
    CHECK(!has(buf_str(&w.log), buf_str(&c)));
    buf_drop(&body);

    // Without a callbackURL the browser goes to /; a device's JWK padded or with a leading zero
    // byte is the same key.
    struct buf padded;
    buf_init(&padded, alloc_heap());
    uint8_t x[33] = {0};
    for (size_t i = 0; i < 32; i++) {
        x[i + 1] = k.x[i];
    }
    buf_put(&padded, STR("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\""));
    auth_base64(&padded, x, 33, true);
    buf_put(&padded, STR("=\",\"y\":\""));
    auth_base64(&padded, k.y, 32, true);
    buf_put(&padded, STR("\"}"));
    put_device(&w, "d1", "u1", "nelson-pc", buf_str(&padded), 0);
    code(&w, own, buf_str(&xfcc), &a);
    CHECK_EQ(a.status, 200);
    buf_drop(&c);
    code_of(&a, &c);
    redeem_body(buf_str(&c), nullptr, &body);
    redeem(&w, own, buf_str(&body), &a);
    CHECK(str_eq(buf_str(&a.body), STR("{\"redirect\":true,\"url\":\"/\"}")));
    buf_drop(&body);
    buf_drop(&padded);
    buf_drop(&c);
    buf_drop(&xfcc);
    buf_drop(&jwk);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_code_is_given_only_to_auths_page_for_a_live_approved_devices_key) {
    struct world w;
    world_open(&w, "code");
    put_user(&w, "u1", "admin");
    put_user(&w, "u2", "pending");
    struct authclient_p256 k1, k2, k3, k4, k5, other;
    key_of(0, &k1);
    key_of(1, &k2);
    key_of(2, &k3);
    key_of(3, &k4);
    key_of(4, &k5);
    key_of(9, &other);
    struct buf j1, j2, j3, j4, j5, x1, x2, x3, x4, x5, xo;
    jwk_of(&k1, &j1);
    jwk_of(&k2, &j2);
    jwk_of(&k3, &j3);
    jwk_of(&k4, &j4);
    jwk_of(&k5, &j5);
    put_device(&w, "d1", "u1", "nelson-pc", buf_str(&j1), 0);
    put_device(&w, "d2", "u1", "old-pc", buf_str(&j2), 1790000000000);
    put_device(&w, "d3", "u1", "agent-claude", buf_str(&j3), 0);
    put_device(&w, "d4", "u2", "pending-pc", buf_str(&j4), 0);
    put_device(&w, "d5", "gone", "orphan-pc", buf_str(&j5), 0);
    xfcc_of(&k1, &x1);
    xfcc_of(&k2, &x2);
    xfcc_of(&k3, &x3);
    xfcc_of(&k4, &x4);
    xfcc_of(&k5, &x5);
    xfcc_of(&other, &xo);
    struct auth_server_answer a;
    answer_init(&a);

    // Only auth's own page's fetch: exactly its origin.
    const str origins[] = {STR(""), STR("https://homepage.romaine.life"), STR("https://auth.romaine.life:443"),
                           STR("http://auth.romaine.life"), STR("https://auth.romaine.life.evil.example"),
                           STR("null")};
    for (size_t i = 0; i < sizeof origins / sizeof origins[0]; i++) {
        code(&w, origins[i], buf_str(&x1), &a);
        CHECK(refused(&a, 403, "origin_not_allowed"));
    }

    // A certificate the gateway forwarded, exactly one.
    struct buf two;
    buf_init(&two, alloc_heap());
    buf_put(&two, buf_str(&x1));
    buf_put(&two, STR(","));
    buf_put(&two, buf_str(&x1));
    struct buf second;
    buf_init(&second, alloc_heap());
    buf_put(&second, buf_str(&x1));
    buf_put(&second, STR(",By=spiffe://cluster.local/ns/other/sa/other"));
    struct buf twice;
    buf_init(&twice, alloc_heap());
    buf_put(&twice, buf_str(&x1));
    buf_put(&twice, STR(";cert=x"));
    const str missing[] = {STR(""), buf_str(&two), buf_str(&twice), STR("Hash=abc"), STR("Cert=%zz"),
                           STR("Cert=\"-----BEGIN%20CERTIFICATE-----"), STR("=x;Cert=y"),
                           STR("Cert=not-a-certificate"), buf_str(&second)};
    for (size_t i = 0; i < sizeof missing / sizeof missing[0]; i++) {
        code(&w, own, missing[i], &a);
        CHECK(refused(&a, 401, "no_certificate"));
    }
    code(&w, own, STR("Cert=\"-----BEGIN%20CERTIFICATE-----%0AAAAA%0A-----END%20CERTIFICATE-----%0A\""), &a);
    CHECK(refused(&a, 401, "unsupported_certificate"));

    // A key no live, human device has.
    code(&w, own, buf_str(&xo), &a);
    CHECK(refused(&a, 401, "device_not_registered"));
    code(&w, own, buf_str(&x2), &a);
    CHECK(refused(&a, 401, "device_not_registered"));
    code(&w, own, buf_str(&x3), &a);
    CHECK(refused(&a, 401, "device_not_registered"));
    // A sponsor not approved, or gone.
    code(&w, own, buf_str(&x4), &a);
    CHECK(refused(&a, 403, "account_not_approved"));
    code(&w, own, buf_str(&x5), &a);
    CHECK(refused(&a, 403, "account_not_approved"));
    CHECK_EQ(count(&w, auth_record_pc_code), 0U);
    // Each refusal still carries the CORS headers, so the page reads it.
    str v = {};
    CHECK(field(&a, "Access-Control-Allow-Origin", 0, &v) && str_eq(v, own));
    CHECK(has(buf_str(&w.log), STR("pc sign-in refused reason=account_not_approved")));

    // The key's case-insensitive name, and a quoted value holding ';' and an escaped quote, are read
    // as Envoy writes them.
    struct buf odd;
    buf_init(&odd, alloc_heap());
    buf_put(&odd, STR("Subject=\"CN=a;b \\\"c\\\"\"; CERT"));
    buf_put(&odd, str_slice(buf_str(&x1), str_find(buf_str(&x1), STR("=\"-----")), SIZE_MAX));
    code(&w, own, buf_str(&odd), &a);
    CHECK_EQ(a.status, 200);
    buf_drop(&odd);

    // The preflight: auth's origin alone.
    answer_clear(&a);
    auth_pc_answer(
        w.pc, auth_pc_code,
        &(struct auth_server_request){.method = STR("OPTIONS"), .path = STR(AUTH_PC_CODE_PATH), .origin = own}, &a);
    CHECK_EQ(a.status, 204);
    CHECK(field(&a, "Access-Control-Allow-Origin", 0, &v) && str_eq(v, own));
    CHECK(field(&a, "Access-Control-Allow-Methods", 0, &v) && str_eq(v, STR("GET")));
    CHECK(field(&a, "Access-Control-Max-Age", 0, &v) && str_eq(v, STR("600")));
    answer_clear(&a);
    auth_pc_answer(w.pc, auth_pc_code,
                   &(struct auth_server_request){.method = STR("OPTIONS"),
                                                 .path = STR(AUTH_PC_CODE_PATH),
                                                 .origin = STR("https://homepage.romaine.life")},
                   &a);
    CHECK_EQ(a.status, 403);
    CHECK(!field(&a, "Access-Control-Allow-Origin", 0, &v));

    buf_drop(&twice);
    buf_drop(&second);
    buf_drop(&two);
    struct buf *bufs[] = {&j1, &j2, &j3, &j4, &j5, &x1, &x2, &x3, &x4, &x5, &xo};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_code_is_redeemed_only_by_auths_page_while_its_device_and_person_still_may) {
    struct world w;
    world_open(&w, "redeem");
    put_user(&w, "u1", "user");
    put_user(&w, "u2", "admin");
    struct authclient_p256 k;
    key_of(0, &k);
    struct buf jwk, xfcc, c, body;
    jwk_of(&k, &jwk);
    put_device(&w, "d1", "u1", "nelson-pc", buf_str(&jwk), 0);
    xfcc_of(&k, &xfcc);
    struct auth_server_answer a;
    answer_init(&a);
    code(&w, own, buf_str(&xfcc), &a);
    code_of(&a, &c);

    // Refusals that leave the code for auth's own page: another origin, an untrusted callbackURL,
    // one that isn't a string.
    redeem_body(buf_str(&c), "\"/\"", &body);
    redeem(&w, STR("https://homepage.romaine.life"), buf_str(&body), &a);
    CHECK(redeem_refused(&a, 403, "origin_not_allowed"));
    redeem(&w, STR(""), buf_str(&body), &a);
    CHECK(redeem_refused(&a, 403, "origin_not_allowed"));
    buf_drop(&body);
    const char *untrusted[] = {"\"https://evil.example/\"", "\"//evil.example\"", "\"/\\\\evil.example\""};
    for (size_t i = 0; i < sizeof untrusted / sizeof untrusted[0]; i++) {
        redeem_body(buf_str(&c), untrusted[i], &body);
        redeem(&w, own, buf_str(&body), &a);
        CHECK_EQ(a.status, 403);
        CHECK(has(buf_str(&a.body), STR("INVALID_CALLBACK_URL")));
        buf_drop(&body);
    }
    redeem_body(buf_str(&c), "7", &body);
    redeem(&w, own, buf_str(&body), &a);
    CHECK_EQ(a.status, 400);
    buf_drop(&body);
    CHECK_EQ(count(&w, auth_record_pc_code), 1U);
    redeem(&w, own, STR("not json"), &a);
    CHECK(redeem_refused(&a, 401, "invalid_code"));
    redeem(&w, own, STR("{\"code\":7}"), &a);
    CHECK(redeem_refused(&a, 401, "invalid_code"));

    // A minute on, it's gone (and taken all the same).
    test_now += 60;
    redeem_body(buf_str(&c), nullptr, &body);
    redeem(&w, own, buf_str(&body), &a);
    CHECK(redeem_refused(&a, 401, "invalid_code"));
    CHECK_EQ(count(&w, auth_record_pc_code), 0U);
    buf_drop(&body);
    buf_drop(&c);

    // The device revoked, an agent's, or now another person's, between the code and its redeeming.
    const struct {
        const char *user;
        const char *name;
        int64_t revoked;
    } changed[] = {{"u1", "nelson-pc", 1797000000000}, {"u1", "agent-nelson-pc", 0}, {"u2", "nelson-pc", 0}};
    for (size_t i = 0; i < sizeof changed / sizeof changed[0]; i++) {
        put_device(&w, "d1", "u1", "nelson-pc", buf_str(&jwk), 0);
        code(&w, own, buf_str(&xfcc), &a);
        CHECK_EQ(a.status, 200);
        code_of(&a, &c);
        put_device(&w, "d1", changed[i].user, changed[i].name, buf_str(&jwk), changed[i].revoked);
        redeem_body(buf_str(&c), nullptr, &body);
        redeem(&w, own, buf_str(&body), &a);
        CHECK(redeem_refused(&a, 401, "device_revoked"));
        buf_drop(&body);
        buf_drop(&c);
    }
    // The person no longer approved, or gone.
    put_device(&w, "d1", "u1", "nelson-pc", buf_str(&jwk), 0);
    for (size_t i = 0; i < 2; i++) {
        put_user(&w, "u1", "user");
        code(&w, own, buf_str(&xfcc), &a);
        code_of(&a, &c);
        if (i == 0) {
            put_user(&w, "u1", "pending");
        } else {
            remove_user(&w, "u1");
        }
        redeem_body(buf_str(&c), nullptr, &body);
        redeem(&w, own, buf_str(&body), &a);
        CHECK(redeem_refused(&a, 403, "account_not_approved"));
        buf_drop(&body);
        buf_drop(&c);
    }
    CHECK_EQ(count(&w, auth_record_session), 0U);
    buf_drop(&xfcc);
    buf_drop(&jwk);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(the_sweep_deletes_only_expired_codes) {
    struct world w;
    world_open(&w, "sweep");
    put_user(&w, "u1", "user");
    struct authclient_p256 k;
    key_of(0, &k);
    struct buf jwk, xfcc;
    jwk_of(&k, &jwk);
    put_device(&w, "d1", "u1", "nelson-pc", buf_str(&jwk), 0);
    xfcc_of(&k, &xfcc);
    struct auth_server_answer a;
    answer_init(&a);
    code(&w, own, buf_str(&xfcc), &a);
    test_now += 30;
    code(&w, own, buf_str(&xfcc), &a);
    test_now += 30;
    uint32_t removed = 0;
    struct error err;
    CHECK(auth_pc_sweep(w.pc, &removed, &err) == status_ok);
    CHECK_EQ(removed, 1U);
    CHECK_EQ(count(&w, auth_record_pc_code), 1U);
    test_now += 30;
    CHECK(auth_pc_sweep(w.pc, &removed, &err) == status_ok);
    CHECK_EQ(removed, 1U);
    CHECK_EQ(count(&w, auth_record_pc_code), 0U);
    buf_drop(&xfcc);
    buf_drop(&jwk);
    auth_server_answer_drop(&a);
    world_close(&w);
}
