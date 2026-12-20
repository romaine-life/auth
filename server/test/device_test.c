// A home machine's enroll and tokens (src/device.c, ORD-1174 piece 4), in-process: a store and a
// signer of the test's own, a P-256 key standing for the machine's, and a clock the test moves.
// The refusals are the TypeScript service's (auth-service src/device-helpers.ts), reason for reason.
#include <test_harness.h>
#include <psa/crypto.h>
#include <string.h>
#include <yyjson.h>
#include <ssh_world.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static const str issuer = STR("https://auth.example");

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
    struct auth_devices *devices;
    struct auth_sshca *ca;
};

static void world_open(struct world *w, const char *name, str tailscale) {
    test_now = 1797000000;
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-device-%s-%u", name, (unsigned)platform_process_id());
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
    auth_trust_set_jose_time(w->users, 0); // as the server sets it
    // RFC 8410's example key, as the CA (sshca_test.c reads it for its known answer).
    static const char ca_pem[] = "-----BEGIN PRIVATE KEY-----\n"
                                 "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
                                 "-----END PRIVATE KEY-----\n";
    w->ca = nullptr;
    if (auth_sshca_read(str_from(ca_pem), &w->ca, &err) != status_ok) {
        (void)fprintf(stderr, "no CA: %s\n", err.text);
    }
    w->devices = auth_devices_new(&(struct auth_devices_options){.store = w->store,
                                                                 .signer = w->signer,
                                                                 .users = w->users,
                                                                 .ssh_ca = w->ca,
                                                                 .tailscale_audience = tailscale,
                                                                 .log = quiet});
    auth_devices_set_clock(w->devices, test_clock, nullptr);
}

static void world_close(struct world *w) {
    auth_devices_free(w->devices);
    auth_sshca_free(w->ca);
    auth_trust_free(w->users);
    auth_signer_free(w->signer);
    auth_store_close(w->store);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    buf_drop(&w->dir);
}

static void put_user(struct world *w, const char *id, const char *role, const char *apps) {
    struct auth_rec_user u = {
        .email = STR("ada@example.com"), .name = STR("Ada"), .role = str_from(role), .apps = str_from(apps)};
    struct auth_store_put put = {.record = auth_record_user, .key = str_from(id), .msg = &u};
    uint64_t version = 0;
    bool found = false;
    struct auth_rec_user old = {};
    struct error err;
    (void)auth_store_get(w->store, auth_record_user, str_from(id), &old, &version, &found, &err);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &old);
    put.version = version;
    enum house_result r;
    struct buf why;
    buf_init(&why, alloc_heap());
    (void)auth_store_change(w->store, &put, 1, &r, &why, &err);
    buf_drop(&why);
}

// A user's token from the server's own signer, with role, and extra claims after.
static void user_token(struct world *w, const char *role, const struct auth_pair *extra, size_t count,
                       struct buf *out) {
    struct auth_pair claims[4] = {{STR("role"), str_from(role)}, {STR("email"), STR("ada@example.com")}};
    for (size_t i = 0; i < count; i++) {
        claims[2 + i] = extra[i];
    }
    buf_init(out, alloc_heap());
    buf_put(out, STR("Bearer "));
    int64_t exp = 0;
    struct error err;
    (void)auth_signer_sign_json(w->signer, STR("u1"), issuer, 3600, claims, 2 + count, nullptr, 0, out, &exp, &err);
}

// A machine's key: P-256, as the device's TPM holds one.
struct machine_key {
    psa_key_id_t id;
    struct buf x;
    struct buf y;
};

static void machine_key_new(struct machine_key *k) {
    struct error err;
    (void)netclient_crypto_start(&err);
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    (void)psa_generate_key(&attrs, &k->id);
    uint8_t point[65];
    size_t len = 0;
    (void)psa_export_public_key(k->id, point, sizeof point, &len);
    buf_init(&k->x, alloc_heap());
    buf_init(&k->y, alloc_heap());
    base64_encode(&k->x, base64_url_raw, (str){(const char *)&point[1], 32});
    base64_encode(&k->y, base64_url_raw, (str){(const char *)&point[33], 32});
}

static void machine_key_drop(struct machine_key *k) {
    (void)psa_destroy_key(k->id);
    buf_drop(&k->y);
    buf_drop(&k->x);
}

static void enroll_body(const struct machine_key *k, const char *name, const char *extra, struct buf *out) {
    buf_init(out, alloc_heap());
    buf_format(out, "{\"name\":\"%s\",\"public_key_jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"%.*s\",\"y\":\"%.*s\"%s}}",
               name, (int)k->x.len, k->x.ptr, (int)k->y.len, k->y.ptr, extra);
}

// An assertion as a machine's client makes one, with the parts a test changes.
struct assertion {
    const char *alg;
    const char *sub; // nullptr: the device's id
    const char *aud; // nullptr: the token URL
    int64_t life;
    const char *jti;
    const char *request_hash; // nullptr: none
};

static void assertion_make(const struct machine_key *k, str device, const struct assertion *a, struct buf *out) {
    struct buf header;
    buf_init(&header, alloc_heap());
    buf_format(&header, "{\"alg\":\"%s\",\"kid\":\"%.*s\",\"typ\":\"JWT\"}", a->alg != nullptr ? a->alg : "ES256",
               (int)device.len, device.ptr);
    // sub and aud default to the device and the token URL.
    struct buf payload;
    buf_init(&payload, alloc_heap());
    struct buf sub;
    buf_init(&sub, alloc_heap());
    buf_put(&sub, a->sub != nullptr ? str_from(a->sub) : device);
    buf_format(&payload,
               "{\"iss\":\"%.*s\",\"sub\":\"%.*s\",\"aud\":\"%s\",\"iat\":%lld,\"exp\":%lld,\"jti\":\"%s\"%s%s%s}",
               (int)device.len, device.ptr, (int)sub.len, sub.ptr,
               a->aud != nullptr ? a->aud : "https://auth.example/api/auth/device/token", (long long)test_now,
               (long long)(test_now + a->life), a->jti != nullptr ? a->jti : "j1",
               a->request_hash != nullptr ? ",\"request_hash\":\"" : "",
               a->request_hash != nullptr ? a->request_hash : "", a->request_hash != nullptr ? "\"" : "");
    buf_drop(&sub);
    buf_init(out, alloc_heap());
    base64_encode(out, base64_url_raw, buf_str(&header));
    buf_put_byte(out, '.');
    base64_encode(out, base64_url_raw, buf_str(&payload));
    uint8_t sig[64];
    size_t len = 0;
    (void)psa_sign_message(k->id, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)out->ptr, out->len, sig, sizeof sig,
                           &len);
    buf_put_byte(out, '.');
    base64_encode(out, base64_url_raw, (str){(const char *)sig, len});
    buf_drop(&payload);
    buf_drop(&header);
}

struct reply {
    uint16_t status;
    struct buf body;
    str www_authenticate;
};

static void call(struct world *w, enum auth_device_route route, str authorization, str body, struct reply *r) {
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct auth_server_request req = {
        .method = STR("POST"), .path = STR("/x"), .authorization = authorization, .body = body};
    auth_devices_answer(w->devices, route, &req, &a);
    r->status = a.status;
    r->body = a.body;
    r->www_authenticate = a.www_authenticate;
}

// A string member of a reply's JSON, copied into out (cleared first).
static void member(const struct reply *r, const char *name, struct buf *out) {
    buf_clear(out);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts(r->body.ptr, r->body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *v = doc != nullptr ? yyjson_obj_get(yyjson_doc_get_root(doc), name) : nullptr;
    if (yyjson_is_str(v)) {
        buf_put(out, (str){yyjson_get_str(v), yyjson_get_len(v)});
    } else if (yyjson_is_int(v)) {
        buf_format(out, "%lld", (long long)yyjson_get_sint(v));
    }
    yyjson_doc_free(doc);
}

static bool says(const struct reply *r, const char *reason) {
    struct buf got;
    buf_init(&got, alloc_heap());
    member(r, "reason", &got);
    bool same = str_eq(buf_str(&got), str_from(reason));
    if (!same) {
        (void)fprintf(stderr, "wanted %s, got %u %.*s\n", reason, r->status, (int)r->body.len, r->body.ptr);
    }
    buf_drop(&got);
    return same;
}

// Enrolls key as name for u1 (an admin); the device's id into id.
static uint16_t enroll(struct world *w, const struct machine_key *k, const char *name, struct buf *id) {
    struct buf bearer;
    user_token(w, "admin", nullptr, 0, &bearer);
    struct buf body;
    enroll_body(k, name, "", &body);
    struct reply r;
    call(w, auth_device_enroll, buf_str(&bearer), buf_str(&body), &r);
    buf_init(id, alloc_heap());
    member(&r, "device_id", id);
    uint16_t status = r.status;
    buf_drop(&r.body);
    buf_drop(&body);
    buf_drop(&bearer);
    return status;
}

// Asks for a token for audience with an assertion a.
static void token(struct world *w, const struct machine_key *k, str device, const char *audience,
                  const struct assertion *a, struct reply *r) {
    struct buf assertion;
    assertion_make(k, device, a, &assertion);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"assertion\":\"%.*s\"%s%s%s}", (int)assertion.len, assertion.ptr,
               audience != nullptr ? ",\"audience\":\"" : "", audience != nullptr ? audience : "",
               audience != nullptr ? "\"" : "");
    call(w, auth_device_token, STR(""), buf_str(&body), r);
    buf_drop(&body);
    buf_drop(&assertion);
}

static const struct assertion fresh = {.life = 60};

TEST(an_enrolled_machine_trades_its_assertion_for_a_machine_token) {
    struct world w;
    world_open(&w, "machine", STR(""));
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);

    struct buf bearer;
    user_token(&w, "admin", nullptr, 0, &bearer);
    struct buf body;
    enroll_body(&k, "nelsonpc", "", &body);
    struct reply r;
    call(&w, auth_device_enroll, buf_str(&bearer), buf_str(&body), &r);
    CHECK_EQ(r.status, 200U);
    struct buf v;
    buf_init(&v, alloc_heap());
    member(&r, "token_url", &v);
    CHECK_STR_EQ(buf_str(&v), STR("https://auth.example/api/auth/device/token"));
    member(&r, "machine_subject", &v);
    CHECK_STR_EQ(buf_str(&v), STR("device:u1/nelsonpc"));
    struct buf id;
    buf_init(&id, alloc_heap());
    member(&r, "device_id", &id);
    CHECK(str_starts_with(buf_str(&id), STR("dev_")));
    CHECK_EQ(id.len, 26U);
    buf_drop(&r.body);

    // The machine's account was made with it: a service account, owned by u1, no SSH grants.
    struct auth_rec_user machine = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    CHECK_EQ(auth_store_get(w.store, auth_record_user, STR("device:u1/nelsonpc"), &machine, &version, &found, &err),
             status_ok);
    CHECK(found);
    CHECK_STR_EQ(machine.role, STR("service"));
    CHECK_STR_EQ(machine.apps, STR("{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[]}"));
    CHECK_STR_EQ(machine.name, STR("Machine: nelsonpc"));
    CHECK(str_ends_with(machine.email, STR("@service.machine.romaine.life")));
    CHECK_EQ(machine.email.len, 64U + 29U);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &machine);

    test_now += 5;
    token(&w, &k, buf_str(&id), "machine", &fresh, &r);
    CHECK_EQ(r.status, 200U);
    member(&r, "expires_at", &v);
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "%lld", (long long)(test_now + 900));
    CHECK_STR_EQ(buf_str(&v), buf_str(&want));
    member(&r, "subject", &v);
    CHECK_STR_EQ(buf_str(&v), STR("device:u1/nelsonpc"));
    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    member(&r, "token", &jwt);
    buf_drop(&r.body);

    // The token is one the platform takes: aud the issuer, role service, the machine's grants.
    struct auth_token t;
    auth_token_init(&t, alloc_heap());
    CHECK_EQ(auth_trust_check(w.users, buf_str(&jwt), &t, &err), status_ok);
    str claim = {};
    CHECK(auth_token_claim(&t, STR("role"), &claim));
    CHECK_STR_EQ(claim, STR("service"));
    CHECK(auth_token_claim(&t, STR("purpose"), &claim));
    CHECK_STR_EQ(claim, STR("machine"));
    CHECK(auth_token_claim(&t, STR("device"), &claim));
    CHECK_STR_EQ(claim, STR("nelsonpc"));
    CHECK(auth_token_claim(&t, STR("apps.fzt.owner_sub"), &claim));
    CHECK_STR_EQ(claim, STR("u1"));
    CHECK(auth_token_claim(&t, STR("actor_email"), &claim));
    CHECK(str_ends_with(claim, STR("@service.machine.romaine.life")));
    auth_token_drop(&t);

    // The device was used just now.
    struct auth_rec_device dev = {};
    CHECK_EQ(auth_store_get(w.store, auth_record_device, buf_str(&id), &dev, &version, &found, &err), status_ok);
    CHECK_EQ(dev.last_used_ms, test_now * 1000);
    lang_clear(alloc_heap(), &auth_rec_device_desc, &dev);

    // The same assertion again (same jti, same second) is a replay.
    token(&w, &k, buf_str(&id), "machine", &fresh, &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "assertion_replayed"));
    buf_drop(&r.body);

    buf_drop(&want);
    buf_drop(&jwt);
    buf_drop(&id);
    buf_drop(&v);
    buf_drop(&body);
    buf_drop(&bearer);
    machine_key_drop(&k);
    world_close(&w);
}

TEST(source_and_tailscale_tokens_are_their_audiences_own) {
    struct world w;
    world_open(&w, "audiences", STR("api.tailscale.com/tnet-1"));
    put_user(&w, "u1", "user", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct buf id;
    CHECK_EQ(enroll(&w, &k, "treadmill", &id), 200U);

    struct reply r;
    struct buf v;
    buf_init(&v, alloc_heap());
    token(&w, &k, buf_str(&id), "source", &(struct assertion){.life = 60, .jti = "s1"}, &r);
    CHECK_EQ(r.status, 400U);
    buf_drop(&r.body);

    token(&w, &k, buf_str(&id), "tailscale", &(struct assertion){.life = 60, .jti = "t1"}, &r);
    CHECK_EQ(r.status, 200U);
    member(&r, "audience", &v);
    CHECK_STR_EQ(buf_str(&v), STR("api.tailscale.com/tnet-1"));
    member(&r, "subject", &v);
    CHECK_STR_EQ(buf_str(&v), STR("machine:treadmill"));
    buf_drop(&r.body);

    buf_drop(&v);
    buf_drop(&id);
    machine_key_drop(&k);
    world_close(&w);
}

TEST(the_audience_is_checked_before_the_assertion_is_spent) {
    struct world w;
    world_open(&w, "audience", STR(""));
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct buf id;
    CHECK_EQ(enroll(&w, &k, "nelsonpc", &id), 200U);
    struct reply r;

    token(&w, &k, buf_str(&id), nullptr, &fresh, &r);
    CHECK_EQ(r.status, 400U);
    CHECK(says(&r, "invalid_request"));
    buf_drop(&r.body);
    token(&w, &k, buf_str(&id), "printer", &fresh, &r);
    CHECK_EQ(r.status, 400U);
    CHECK(says(&r, "audience_not_allowed"));
    buf_drop(&r.body);
    // Not served yet: refused before the assertion is checked, so the same one still works.
    token(&w, &k, buf_str(&id), "azure", &fresh, &r);
    CHECK_EQ(r.status, 400U);
    CHECK(says(&r, "audience_not_allowed"));
    buf_drop(&r.body);
    // Tailscale with no audience set up: the assertion is spent by then, as the TypeScript one.
    token(&w, &k, buf_str(&id), "tailscale", &fresh, &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "audience_not_allowed"));
    buf_drop(&r.body);
    token(&w, &k, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "j2"}, &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);

    buf_drop(&id);
    machine_key_drop(&k);
    world_close(&w);
}

TEST(an_assertion_that_isnt_the_devices_own_and_fresh_is_refused) {
    struct world w;
    world_open(&w, "assertion", STR(""));
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct machine_key other;
    machine_key_new(&other);
    struct buf id;
    CHECK_EQ(enroll(&w, &k, "nelsonpc", &id), 200U);
    struct reply r;

    token(&w, &k, STR("dev_nobody"), "machine", &fresh, &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "device_not_registered"));
    buf_drop(&r.body);

    static const struct {
        const char *jti;
        const char *alg;
        const char *sub;
        const char *aud;
        int64_t life;
    } bad[] = {
        {"b1", "ES384", nullptr, nullptr, 60},                    // not ES256
        {"b2", nullptr, "dev_someone", nullptr, 60},              // sub isn't the device
        {"b3", nullptr, nullptr, "https://elsewhere/token", 60}, // aud isn't this server's
        {"b4", nullptr, nullptr, nullptr, 301},                   // longer than five minutes
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        token(&w, &k, buf_str(&id), "machine",
              &(struct assertion){.jti = bad[i].jti, .alg = bad[i].alg, .sub = bad[i].sub, .aud = bad[i].aud,
                                  .life = bad[i].life},
              &r);
        CHECK_EQ(r.status, 401U);
        CHECK(says(&r, "invalid_assertion"));
        buf_drop(&r.body);
    }
    // Signed by another key.
    token(&w, &other, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "b5"}, &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_assertion"));
    buf_drop(&r.body);
    // Expired past the half minute a device's clock gets.
    struct buf old;
    assertion_make(&k, buf_str(&id), &(struct assertion){.life = 60, .jti = "b6"}, &old);
    test_now += 91;
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"assertion\":\"%.*s\",\"audience\":\"machine\"}", (int)old.len, old.ptr);
    call(&w, auth_device_token, STR(""), buf_str(&body), &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_assertion"));
    buf_drop(&r.body);
    // Not a JWT at all.
    call(&w, auth_device_token, STR(""), STR("{\"assertion\":\"nope\",\"audience\":\"machine\"}"), &r);
    CHECK_EQ(r.status, 400U);
    CHECK(says(&r, "invalid_request"));
    buf_drop(&r.body);

    buf_drop(&body);
    buf_drop(&old);
    buf_drop(&id);
    machine_key_drop(&other);
    machine_key_drop(&k);
    world_close(&w);
}

TEST(enroll_takes_a_recent_human_sign_in_and_a_public_key_alone) {
    struct world w;
    world_open(&w, "enroll", STR(""));
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct buf body;
    enroll_body(&k, "nelsonpc", "", &body);
    struct reply r;

    call(&w, auth_device_enroll, STR(""), buf_str(&body), &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_request"));
    buf_drop(&r.body);
    call(&w, auth_device_enroll, STR("Bearer not-a-token"), buf_str(&body), &r);
    CHECK_EQ(r.status, 401U);
    buf_drop(&r.body);

    // A token of the wrong kind: each is 403 invalid_request.
    struct buf bearer;
    const struct auth_pair bot[] = {{STR("purpose"), STR("bot")}};
    const struct auth_pair device[] = {{STR("device"), STR("nas")}};
    const struct {
        const char *role;
        const struct auth_pair *extra;
        size_t count;
    } wrong[] = {{"service", nullptr, 0}, {"pending", nullptr, 0}, {"admin", bot, 1}, {"admin", device, 1}};
    for (size_t i = 0; i < sizeof wrong / sizeof wrong[0]; i++) {
        user_token(&w, wrong[i].role, wrong[i].extra, wrong[i].count, &bearer);
        call(&w, auth_device_enroll, buf_str(&bearer), buf_str(&body), &r);
        CHECK_EQ(r.status, 403U);
        CHECK(says(&r, "invalid_request"));
        buf_drop(&r.body);
        buf_drop(&bearer);
    }
    // A sign-in older than ten minutes.
    user_token(&w, "admin", nullptr, 0, &bearer);
    test_now += 601;
    call(&w, auth_device_enroll, buf_str(&bearer), buf_str(&body), &r);
    CHECK_EQ(r.status, 403U);
    buf_drop(&r.body);
    buf_drop(&bearer);

    // Bodies it refuses.
    user_token(&w, "admin", nullptr, 0, &bearer);
    struct buf bad;
    enroll_body(&k, "NelsonPC", "", &bad);
    call(&w, auth_device_enroll, buf_str(&bearer), buf_str(&bad), &r);
    CHECK_EQ(r.status, 400U);
    buf_drop(&r.body);
    buf_drop(&bad);
    enroll_body(&k, "nelsonpc", ",\"d\":\"secret\"", &bad);
    call(&w, auth_device_enroll, buf_str(&bearer), buf_str(&bad), &r);
    CHECK_EQ(r.status, 400U);
    buf_drop(&r.body);
    buf_drop(&bad);
    enroll_body(&k, "agent-nelsonpc", "", &bad);
    call(&w, auth_device_enroll, buf_str(&bearer), buf_str(&bad), &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "invalid_request"));
    buf_drop(&r.body);
    buf_drop(&bad);
    call(&w, auth_device_enroll, buf_str(&bearer), STR("[1]"), &r);
    CHECK_EQ(r.status, 400U);
    buf_drop(&r.body);

    // A token that says user, for an account the store says is pending.
    put_user(&w, "u1", "pending", "{}");
    call(&w, auth_device_enroll, buf_str(&bearer), buf_str(&body), &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "account_not_approved"));
    buf_drop(&r.body);

    buf_drop(&bearer);
    buf_drop(&body);
    machine_key_drop(&k);
    world_close(&w);
}

TEST(enrolling_a_name_again_revokes_the_old_key_and_keeps_the_grants) {
    struct world w;
    world_open(&w, "reenroll", STR(""));
    put_user(&w, "u1", "admin", "{}");
    struct machine_key first;
    machine_key_new(&first);
    struct machine_key second;
    machine_key_new(&second);
    struct buf old_id;
    CHECK_EQ(enroll(&w, &first, "nelsonpc", &old_id), 200U);
    // An administrator granted the machine an SSH login since.
    put_user(&w, "device:u1/nelsonpc", "service", "{\"ssh\":[{\"target\":\"nas\",\"user\":\"nelson\"}]}");
    struct buf new_id;
    CHECK_EQ(enroll(&w, &second, "nelsonpc", &new_id), 200U);
    CHECK(!str_eq(buf_str(&old_id), buf_str(&new_id)));

    struct reply r;
    token(&w, &first, buf_str(&old_id), "machine", &fresh, &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "device_revoked"));
    buf_drop(&r.body);
    token(&w, &second, buf_str(&new_id), "machine", &(struct assertion){.life = 60, .jti = "j9"}, &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);

    struct auth_rec_user machine = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    CHECK_EQ(auth_store_get(w.store, auth_record_user, STR("device:u1/nelsonpc"), &machine, &version, &found, &err),
             status_ok);
    CHECK(str_find(machine.apps, STR("\"nas\"")) < machine.apps.len);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &machine);

    buf_drop(&new_id);
    buf_drop(&old_id);
    machine_key_drop(&second);
    machine_key_drop(&first);
    world_close(&w);
}

TEST(a_disabled_machine_a_demoted_owner_and_an_agents_audience_are_refused) {
    struct world w;
    world_open(&w, "refused", STR("api.tailscale.com/tnet-1"));
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct buf id;
    CHECK_EQ(enroll(&w, &k, "nelsonpc", &id), 200U);
    struct reply r;

    put_user(&w, "device:u1/nelsonpc", "disabled", "{}");
    token(&w, &k, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "d1"}, &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "account_not_approved"));
    buf_drop(&r.body);

    put_user(&w, "device:u1/nelsonpc", "service", "{}");
    put_user(&w, "u1", "pending", "{}");
    token(&w, &k, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "d2"}, &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "account_not_approved"));
    buf_drop(&r.body);
    put_user(&w, "u1", "admin", "{}");

    // An agent's device (approved by an administrator, so put here directly) asks for tailscale.
    struct auth_rec_device agent = {
        .user = STR("u1"), .name = STR("agent-nelsonpc"), .created_ms = test_now * 1000};
    struct buf jwk;
    buf_init(&jwk, alloc_heap());
    buf_format(&jwk, "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"%.*s\",\"y\":\"%.*s\"}", (int)k.x.len, k.x.ptr,
               (int)k.y.len, k.y.ptr);
    agent.public_key_jwk = buf_str(&jwk);
    struct auth_store_put put = {.record = auth_record_device, .key = STR("dev_agent"), .msg = &agent};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    struct error err;
    CHECK_EQ(auth_store_change(w.store, &put, 1, &result, &why, &err), status_ok);
    token(&w, &k, STR("dev_agent"), "tailscale", &(struct assertion){.life = 60, .jti = "a1"}, &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "audience_not_allowed"));
    buf_drop(&r.body);
    token(&w, &k, STR("dev_agent"), "machine", &(struct assertion){.life = 60, .jti = "a2"}, &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);

    buf_drop(&why);
    buf_drop(&jwk);
    buf_drop(&id);
    machine_key_drop(&k);
    world_close(&w);
}

TEST(a_json_claim_must_be_json) {
    struct auth_signer *s = nullptr;
    struct error err;
    CHECK_EQ(auth_signer_generate(issuer, 2048, &s, &err), status_ok);
    struct buf out;
    buf_init(&out, alloc_heap());
    int64_t exp = 0;
    const struct auth_pair bad[] = {{STR("apps"), STR("{not json")}};
    CHECK_EQ(auth_signer_sign_json(s, STR("x"), issuer, 60, nullptr, 0, bad, 1, &out, &exp, &err), status_failed);
    const struct auth_pair reserved[] = {{STR("exp"), STR("1")}};
    CHECK_EQ(auth_signer_sign_json(s, STR("x"), issuer, 60, nullptr, 0, reserved, 1, &out, &exp, &err), status_failed);
    CHECK_EQ(out.len, 0U);
    buf_drop(&out);
    auth_signer_free(s);
}

// ---- SSH certificates

// The request an SSH certificate is asked with: its fields, and the request_hash a machine's
// client signs for them, made here from the JSON as Go writes it (keys sorted) by hand.
struct ssh_ask {
    const char *target;
    const char *user;
    const char *public_key;
};

static void ssh_hash(const struct ssh_ask *q, struct buf *out) {
    struct buf json;
    buf_init(&json, alloc_heap());
    buf_put(&json, STR("{\"audience\":\"ssh\",\"public_key\":"));
    auth_json_string(&json, str_from(q->public_key));
    buf_put(&json, STR(",\"target\":"));
    auth_json_string(&json, str_from(q->target));
    buf_put(&json, STR(",\"user\":"));
    auth_json_string(&json, str_from(q->user));
    buf_put_byte(&json, '}');
    uint8_t digest[32];
    size_t len = 0;
    (void)psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)json.ptr, json.len, digest, sizeof digest, &len);
    buf_init(out, alloc_heap());
    for (size_t i = 0; i < len; i++) {
        buf_format(out, "%02x", digest[i]);
    }
    buf_drop(&json);
}

// Asks for a certificate for q, with an assertion bound to signed_for (q itself when nullptr).
static void ssh_token(struct world *w, const struct machine_key *k, str device, const char *jti,
                      const struct ssh_ask *q, const struct ssh_ask *signed_for, struct reply *r) {
    struct buf hash;
    ssh_hash(signed_for != nullptr ? signed_for : q, &hash);
    struct buf assertion;
    assertion_make(k, device, &(struct assertion){.life = 60, .jti = jti, .request_hash = hash.ptr}, &assertion);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"assertion\":\"%.*s\",\"audience\":\"ssh\",\"public_key\":", (int)assertion.len,
               assertion.ptr);
    auth_json_string(&body, str_from(q->public_key));
    buf_put(&body, STR(",\"target\":"));
    auth_json_string(&body, str_from(q->target));
    buf_put(&body, STR(",\"user\":"));
    auth_json_string(&body, str_from(q->user));
    buf_put_byte(&body, '}');
    call(w, auth_device_token, STR(""), buf_str(&body), r);
    buf_drop(&body);
    buf_drop(&assertion);
    buf_drop(&hash);
}

// The device's ed25519 SSH key, and its public line without the newline.
static void ssh_user_key(struct ssh_world_key *k, struct buf *line) {
    struct error err;
    (void)ssh_world_key_generate(k, &err);
    buf_init(line, alloc_heap());
    ssh_world_key_public_line(k, STR("nelsonpc"), line);
    while (line->len > 0 && (line->ptr[line->len - 1] == '\n' || line->ptr[line->len - 1] == ' ')) {
        line->len--;
    }
    buf_put_byte(line, '\0');
    line->len--;
}

static const char nas_grant[] = "{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[{\"target\":\"nas\",\"user\":\"nelson\"}]}";

TEST(a_granted_machine_gets_a_certificate_for_its_login) {
    struct world w;
    world_open(&w, "ssh", STR(""));
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct buf id;
    CHECK_EQ(enroll(&w, &k, "nelsonpc", &id), 200U);
    put_user(&w, "device:u1/nelsonpc", "service", nas_grant);
    struct ssh_world_key user;
    struct buf pub;
    ssh_user_key(&user, &pub);

    struct reply r;
    const struct ssh_ask q = {.target = "nas", .user = "nelson", .public_key = pub.ptr};
    ssh_token(&w, &k, buf_str(&id), "s1", &q, nullptr, &r);
    CHECK_EQ(r.status, 200U);
    struct buf v;
    buf_init(&v, alloc_heap());
    member(&r, "principal", &v);
    CHECK_STR_EQ(buf_str(&v), STR("device:u1/nelsonpc@nas/nelson"));
    member(&r, "subject", &v);
    CHECK_STR_EQ(buf_str(&v), STR("device:u1/nelsonpc"));
    member(&r, "expires_at", &v);
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "%lld", (long long)(test_now + 600));
    CHECK_STR_EQ(buf_str(&v), buf_str(&want));
    struct buf cert;
    buf_init(&cert, alloc_heap());
    member(&r, "certificate", &cert);
    buf_drop(&r.body);
    // A certificate for the device's SSH key, that ssh-world signs in with.
    struct buf wire;
    buf_init(&wire, alloc_heap());
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(ssh_world_cert_read(buf_str(&cert), &user, &wire, &why), status_ok);
    struct buf der;
    buf_init(&der, alloc_heap());
    CHECK(base64_decode(&der, base64_standard, str_slice(buf_str(&cert), str_find(buf_str(&cert), STR(" ")) + 1, SIZE_MAX)));
    struct buf key_id;
    buf_init(&key_id, alloc_heap());
    buf_format(&key_id, "device:u1/nelsonpc/%.*s", (int)id.len, id.ptr);
    CHECK(str_find(buf_str(&der), buf_str(&key_id)) < der.len);

    // The same assertion's jti again is a replay, as any token's.
    ssh_token(&w, &k, buf_str(&id), "s1", &q, nullptr, &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "assertion_replayed"));
    buf_drop(&r.body);

    buf_drop(&key_id);
    buf_drop(&der);
    buf_drop(&why);
    buf_drop(&wire);
    buf_drop(&cert);
    buf_drop(&want);
    buf_drop(&v);
    buf_drop(&pub);
    ssh_world_key_wipe(&user);
    buf_drop(&id);
    machine_key_drop(&k);
    world_close(&w);
}

TEST(a_certificate_is_only_for_the_request_signed_and_a_login_granted) {
    struct world w;
    world_open(&w, "sshrefused", STR(""));
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct buf id;
    CHECK_EQ(enroll(&w, &k, "nelsonpc", &id), 200U);
    put_user(&w, "device:u1/nelsonpc", "service",
             "{\"ssh\":[{\"target\":\"nas\",\"user\":\"nelson\"},{\"target\":\"nas\",\"user\":\"root\"}]}");
    struct ssh_world_key user;
    struct buf pub;
    ssh_user_key(&user, &pub);
    struct reply r;

    // Signed for nelson, asked for root: both granted, but the assertion isn't for this request.
    const struct ssh_ask nelson = {.target = "nas", .user = "nelson", .public_key = pub.ptr};
    const struct ssh_ask root = {.target = "nas", .user = "root", .public_key = pub.ptr};
    ssh_token(&w, &k, buf_str(&id), "r1", &root, &nelson, &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_assertion"));
    buf_drop(&r.body);
    // No request_hash at all.
    struct buf assertion;
    assertion_make(&k, buf_str(&id), &(struct assertion){.life = 60, .jti = "r2"}, &assertion);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"assertion\":\"%.*s\",\"audience\":\"ssh\",\"target\":\"nas\",\"user\":\"nelson\"}",
               (int)assertion.len, assertion.ptr);
    call(&w, auth_device_token, STR(""), buf_str(&body), &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_assertion"));
    buf_drop(&r.body);
    // A field that isn't a string.
    call(&w, auth_device_token, STR(""), STR("{\"assertion\":\"a.b.c\",\"audience\":\"ssh\",\"target\":7}"), &r);
    CHECK_EQ(r.status, 400U);
    CHECK(says(&r, "invalid_request"));
    buf_drop(&r.body);

    // A login with no grant, a host that isn't a host's name, and a key that isn't ed25519.
    const struct ssh_ask ungranted = {.target = "treadmill", .user = "nelson", .public_key = pub.ptr};
    ssh_token(&w, &k, buf_str(&id), "r3", &ungranted, nullptr, &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "access_denied"));
    buf_drop(&r.body);
    const struct ssh_ask odd = {.target = "Nas!", .user = "nelson", .public_key = pub.ptr};
    ssh_token(&w, &k, buf_str(&id), "r4", &odd, nullptr, &r);
    CHECK_EQ(r.status, 400U);
    CHECK(says(&r, "invalid_request"));
    buf_drop(&r.body);
    const struct ssh_ask rsa = {.target = "nas", .user = "nelson", .public_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB"};
    ssh_token(&w, &k, buf_str(&id), "r5", &rsa, nullptr, &r);
    CHECK_EQ(r.status, 400U);
    CHECK(says(&r, "invalid_request"));
    buf_drop(&r.body);
    // Only an agent's device logs in as the agents' account, granted or not.
    put_user(&w, "device:u1/nelsonpc", "service", "{\"ssh\":[{\"target\":\"nas\",\"user\":\"romaine\\\\claude\"}]}");
    const struct ssh_ask agents = {.target = "nas", .user = "romaine\\claude", .public_key = pub.ptr};
    ssh_token(&w, &k, buf_str(&id), "r6", &agents, nullptr, &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "access_denied"));
    buf_drop(&r.body);

    buf_drop(&body);
    buf_drop(&assertion);
    buf_drop(&pub);
    ssh_world_key_wipe(&user);
    buf_drop(&id);
    machine_key_drop(&k);
    world_close(&w);
}

TEST(an_agents_device_logs_in_as_the_agents_account_alone) {
    struct world w;
    world_open(&w, "sshagent", STR(""));
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct buf jwk;
    buf_init(&jwk, alloc_heap());
    buf_format(&jwk, "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"%.*s\",\"y\":\"%.*s\"}", (int)k.x.len, k.x.ptr,
               (int)k.y.len, k.y.ptr);
    struct auth_rec_device agent = {.user = STR("u1"), .name = STR("agent-nelsonpc"), .public_key_jwk = buf_str(&jwk)};
    struct auth_store_put put = {.record = auth_record_device, .key = STR("dev_agent"), .msg = &agent};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    struct error err;
    CHECK_EQ(auth_store_change(w.store, &put, 1, &result, &why, &err), status_ok);
    put_user(&w, "device:u1/agent-nelsonpc", "service",
             "{\"ssh\":[{\"target\":\"nas\",\"user\":\"romaine\\\\claude\"},{\"target\":\"nas\",\"user\":\"nelson\"}]}");
    struct ssh_world_key user;
    struct buf pub;
    ssh_user_key(&user, &pub);
    struct reply r;

    const struct ssh_ask nelson = {.target = "nas", .user = "nelson", .public_key = pub.ptr};
    ssh_token(&w, &k, STR("dev_agent"), "g1", &nelson, nullptr, &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "access_denied"));
    buf_drop(&r.body);
    const struct ssh_ask agents = {.target = "nas", .user = "romaine\\claude", .public_key = pub.ptr};
    ssh_token(&w, &k, STR("dev_agent"), "g2", &agents, nullptr, &r);
    CHECK_EQ(r.status, 200U);
    struct buf v;
    buf_init(&v, alloc_heap());
    member(&r, "principal", &v);
    CHECK_STR_EQ(buf_str(&v), STR("device:u1/agent-nelsonpc@nas/romaine\\claude"));
    buf_drop(&r.body);

    buf_drop(&v);
    buf_drop(&pub);
    ssh_world_key_wipe(&user);
    buf_drop(&why);
    buf_drop(&jwk);
    machine_key_drop(&k);
    world_close(&w);
}

TEST(without_a_ca_a_certificate_is_the_servers_failure) {
    struct world w;
    world_open(&w, "sshnoca", STR(""));
    auth_devices_free(w.devices);
    w.devices = auth_devices_new(
        &(struct auth_devices_options){.store = w.store, .signer = w.signer, .users = w.users, .log = quiet});
    auth_devices_set_clock(w.devices, test_clock, nullptr);
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct buf id;
    CHECK_EQ(enroll(&w, &k, "nelsonpc", &id), 200U);
    put_user(&w, "device:u1/nelsonpc", "service", nas_grant);
    struct ssh_world_key user;
    struct buf pub;
    ssh_user_key(&user, &pub);
    struct reply r;
    const struct ssh_ask q = {.target = "nas", .user = "nelson", .public_key = pub.ptr};
    ssh_token(&w, &k, buf_str(&id), "n1", &q, nullptr, &r);
    CHECK_EQ(r.status, 500U);
    CHECK(says(&r, "internal"));
    buf_drop(&r.body);
    buf_drop(&pub);
    ssh_world_key_wipe(&user);
    buf_drop(&id);
    machine_key_drop(&k);
    world_close(&w);
}

// ---- grants: POST /api/admin/machines/grants

// A machine's account, subject, with apps.
static void put_machine(struct world *w, const char *subject, const char *apps) {
    struct auth_rec_user u = {.email = STR("0a1b@service.machine.romaine.life"),
                              .name = STR("Machine: nas"),
                              .role = STR("service"),
                              .apps = str_from(apps)};
    struct auth_store_put put = {.record = auth_record_user, .key = str_from(subject), .msg = &u};
    enum house_result r;
    struct buf why;
    buf_init(&why, alloc_heap());
    struct error err;
    (void)auth_store_change(w->store, &put, 1, &r, &why, &err);
    buf_drop(&why);
}

// A token for u1 from the server's own signer, its claims each a name and a JSON value.
static void json_token(struct world *w, const struct auth_pair *json, size_t count, struct buf *out) {
    buf_init(out, alloc_heap());
    buf_put(out, STR("Bearer "));
    int64_t exp = 0;
    struct error err;
    (void)auth_signer_sign_json(w->signer, STR("u1"), issuer, 3600, nullptr, 0, json, count, out, &exp, &err);
}

// The grants route's answer to bearer and body.
static void grants(struct world *w, str bearer, const char *body, struct reply *r) {
    call(w, auth_device_grants, bearer, str_from(body), r);
}

// Whether r is the grants route's own refusal: status, { error: words } and no reason.
static bool refused(const struct reply *r, uint16_t status, const char *words) {
    struct buf got;
    buf_init(&got, alloc_heap());
    member(r, "error", &got);
    bool same = r->status == status && str_eq(buf_str(&got), str_from(words));
    member(r, "reason", &got);
    // Only a 401 challenges the caller.
    same = same && got.len == 0 && (status == 401 || r->www_authenticate.len == 0);
    if (!same) {
        (void)fprintf(stderr, "wanted %u %s, got %u %.*s\n", status, words, r->status, (int)r->body.len, r->body.ptr);
    }
    buf_drop(&got);
    return same;
}

static const char sign_in[] = "recent personal administrator sign-in required";
static const char catch_all[] = "machine grants request refused";
static const char nas_subject[] = "device:u1/nas";

// The machine's apps as the store keeps them, into out.
static void stored_apps(struct world *w, const char *subject, struct buf *out) {
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    buf_clear(out);
    if (auth_store_get(w->store, auth_record_user, str_from(subject), &u, &version, &found, &err) == status_ok &&
        found) {
        buf_put(out, u.apps);
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
}

TEST(an_administrator_sets_a_machines_grants) {
    struct world w;
    world_open(&w, "grants", STR(""));
    put_user(&w, "u1", "admin", "{}");
    put_machine(&w, nas_subject, "{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[]}");
    struct buf bearer;
    user_token(&w, "admin", nullptr, 0, &bearer);
    struct reply r;
    static const char body[] = "{\"subject\":\"device:u1/nas\",\"apps\":{\"fzt\":{\"owner_sub\":\"u1\"},"
                               "\"ssh\":[{\"target\":\"nas\",\"user\":\"nelson\"},{\"target\":\"nas.home\","
                               "\"user\":\"Ada.Lovelace@romaine\"}]}}";
    grants(&w, buf_str(&bearer), body, &r);
    CHECK_EQ(r.status, 200U);
    // The answer is { subject, apps }, apps as sent.
    CHECK_STR_EQ(buf_str(&r.body), str_from(body));
    buf_drop(&r.body);
    struct buf apps;
    buf_init(&apps, alloc_heap());
    stored_apps(&w, nas_subject, &apps);
    CHECK_STR_EQ(buf_str(&apps), STR("{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[{\"target\":\"nas\",\"user\":\"nelson\"},"
                                     "{\"target\":\"nas.home\",\"user\":\"Ada.Lovelace@romaine\"}]}"));
    // apps without ssh at all, which TypeScript took; and an empty body, TypeScript's {}.
    grants(&w, buf_str(&bearer), "{\"subject\":\"device:u1/nas\",\"apps\":{}}", &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    stored_apps(&w, nas_subject, &apps);
    CHECK_STR_EQ(buf_str(&apps), STR("{}"));
    grants(&w, buf_str(&bearer), " \n", &r);
    CHECK(refused(&r, 404, "unknown machine account"));
    buf_drop(&r.body);

    buf_drop(&apps);
    buf_drop(&bearer);
    world_close(&w);
}

TEST(grants_take_only_a_recent_personal_administrators_sign_in) {
    struct world w;
    world_open(&w, "grantsbearer", STR(""));
    put_user(&w, "u1", "admin", "{}");
    put_machine(&w, nas_subject, "{}");
    static const char body[] = "{\"subject\":\"device:u1/nas\",\"apps\":{}}";
    struct reply r;

    // No bearer: 401 with RFC 6750's challenge and no error code.
    grants(&w, STR(""), body, &r);
    CHECK(refused(&r, 401, sign_in));
    CHECK_STR_EQ(r.www_authenticate, STR("Bearer"));
    buf_drop(&r.body);
    grants(&w, STR("Basic dTE6eA=="), body, &r);
    CHECK(refused(&r, 401, sign_in));
    CHECK_STR_EQ(r.www_authenticate, STR("Bearer"));
    buf_drop(&r.body);
    // A token that doesn't verify: 401 with RFC 6750's invalid_token (TypeScript's catch-all said 400).
    grants(&w, STR("Bearer not.a.token"), body, &r);
    CHECK(refused(&r, 401, catch_all));
    CHECK_STR_EQ(r.www_authenticate, STR("Bearer error=\"invalid_token\""));
    buf_drop(&r.body);
    // TypeScript took the bearer as it came, so a second space before it isn't trimmed away.
    struct buf bearer;
    user_token(&w, "admin", nullptr, 0, &bearer);
    struct buf spaced;
    buf_init(&spaced, alloc_heap());
    buf_put(&spaced, STR("Bearer  "));
    buf_put(&spaced, str_slice(buf_str(&bearer), 7, SIZE_MAX));
    grants(&w, buf_str(&spaced), body, &r);
    CHECK(refused(&r, 401, catch_all));
    CHECK_STR_EQ(r.www_authenticate, STR("Bearer error=\"invalid_token\""));
    buf_drop(&r.body);
    buf_drop(&spaced);

    // Each token the role check and checkEnrollToken refuse, read as signed.
    const struct {
        struct auth_pair claims[2];
        size_t count;
    } tokens[] = {
        {{{STR("role"), STR("\"user\"")}}, 1},
        {{{STR("role"), STR("[\"admin\"]")}}, 1},
        {{{STR("role"), STR("\"Admin\"")}}, 1},
        {{{STR("email"), STR("\"ada@example.com\"")}}, 1},
        {{{STR("role"), STR("\"admin\"")}, {STR("device"), STR("\"nelsonpc\"")}}, 2},
        {{{STR("role"), STR("\"admin\"")}, {STR("purpose"), STR("\"bot\"")}}, 2},
    };
    for (size_t i = 0; i < sizeof tokens / sizeof tokens[0]; i++) {
        struct buf t;
        json_token(&w, tokens[i].claims, tokens[i].count, &t);
        grants(&w, buf_str(&t), body, &r);
        CHECK(refused(&r, 403, sign_in));
        buf_drop(&r.body);
        buf_drop(&t);
    }
    // A device claim that isn't a string is no device's, as TypeScript's typeof check had it.
    const struct auth_pair numbered[] = {{STR("role"), STR("\"admin\"")}, {STR("device"), STR("7")}};
    struct buf t;
    json_token(&w, numbered, 2, &t);
    grants(&w, buf_str(&t), body, &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    buf_drop(&t);

    // The sign-in's age: ten minutes and no more.
    test_now += 600;
    grants(&w, buf_str(&bearer), body, &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    test_now += 1;
    grants(&w, buf_str(&bearer), body, &r);
    CHECK(refused(&r, 403, sign_in));
    buf_drop(&r.body);
    test_now -= 601;
    buf_drop(&bearer);

    // Expired by jose's rule, with no clock tolerance: refused from exp on, as an invalid token.
    user_token(&w, "admin", nullptr, 0, &bearer);
    test_now += 3600;
    grants(&w, buf_str(&bearer), body, &r);
    CHECK(refused(&r, 401, catch_all));
    CHECK_STR_EQ(r.www_authenticate, STR("Bearer error=\"invalid_token\""));
    buf_drop(&r.body);
    test_now -= 3600;
    buf_drop(&bearer);

    // The sponsor's own account: still an administrator, and approved.
    user_token(&w, "admin", nullptr, 0, &bearer);
    put_user(&w, "u1", "user", "{}");
    grants(&w, buf_str(&bearer), body, &r);
    CHECK(refused(&r, 403, "administrator required"));
    buf_drop(&r.body);
    put_user(&w, "u1", "service", "{}");
    grants(&w, buf_str(&bearer), body, &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "account_not_approved"));
    buf_drop(&r.body);

    buf_drop(&bearer);
    world_close(&w);
}

// A refusal of the grants route: a body, its status, and its words (the route's own) or its
// reason (machineSshPrincipal's, { error, reason }).
struct grants_case {
    const char *body;
    uint16_t status;
    const char *words;
    const char *reason;
};

static const struct grants_case grants_refusals[] = {
    {"[]", 400, "machine grants request refused", nullptr},
    {"{", 400, "machine grants request refused", nullptr},
    {"\"device:u1/nas\"", 400, "machine grants request refused", nullptr},
    // A member named twice: JSON.parse kept the last, so it's refused rather than read otherwise.
    {"{\"subject\":\"device:u1/nas\",\"subject\":\"u1\",\"apps\":{}}", 400, "machine grants request refused", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[{\"target\":\"nas\",\"target\":\"x\",\"user\":\"nelson\"}]}}",
     400, "machine grants request refused", nullptr},
    {"{\"subject\":\"u1\",\"apps\":{}}", 404, "unknown machine account", nullptr},
    {"{\"subject\":\"device:u1/nelsonpc\",\"apps\":{}}", 404, "unknown machine account", nullptr},
    {"{\"subject\":[\"device:u1/nas\"],\"apps\":{}}", 404, "unknown machine account", nullptr},
    {"{\"apps\":{}}", 404, "unknown machine account", nullptr},
    {"{\"subject\":\"device:u1/nas\"}", 400, "apps must be an object", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":[]}", 400, "apps must be an object", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":null}", 400, "apps must be an object", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":\"{}\"}", 400, "apps must be an object", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":null}}", 400, "invalid SSH grants", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":{}}}", 400, "invalid SSH grants", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[null]}}", 400, "invalid SSH grants", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[\"nas\"]}}", 400, "invalid SSH grants", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[{\"target\":\"nas\"}]}}", 400, "invalid SSH grants", nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[{\"target\":\"nas\",\"user\":7}]}}", 400, "invalid SSH grants",
     nullptr},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[{\"target\":\"NAS\",\"user\":\"nelson\"}]}}", 400, nullptr,
     "invalid_request"},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[{\"target\":\"nas\",\"user\":\"-nelson\"}]}}", 400, nullptr,
     "invalid_request"},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[{\"target\":\"nas\",\"user\":\"nel son\"}]}}", 400, nullptr,
     "invalid_request"},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[{\"target\":\"nas\",\"user\":\"nelson\"},"
     "{\"target\":\"\",\"user\":\"nelson\"}]}}",
     400, nullptr, "invalid_request"},
    {"{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[{\"target\":\"nas\",\"user\":\"romaine\\\\claude\"}]}}", 403,
     nullptr, "access_denied"},
    {"{\"subject\":\"device:u1/agent-nelsonpc\",\"apps\":{\"ssh\":[{\"target\":\"nas\",\"user\":\"nelson\"}]}}", 403,
     nullptr, "access_denied"},
};

TEST(grants_go_only_to_a_machine_and_each_is_one_it_may_hold) {
    struct world w;
    world_open(&w, "grantsbody", STR(""));
    put_user(&w, "u1", "admin", "{}");
    put_machine(&w, nas_subject, "{\"ssh\":[]}");
    put_machine(&w, "device:u1/agent-nelsonpc", "{\"ssh\":[]}");
    struct buf bearer;
    user_token(&w, "admin", nullptr, 0, &bearer);
    struct reply r;
    struct buf apps;
    buf_init(&apps, alloc_heap());
    for (size_t i = 0; i < sizeof grants_refusals / sizeof grants_refusals[0]; i++) {
        const struct grants_case *g = &grants_refusals[i];
        grants(&w, buf_str(&bearer), g->body, &r);
        if (g->words != nullptr) {
            CHECK(refused(&r, g->status, g->words));
        } else {
            CHECK_EQ(r.status, g->status);
            CHECK(says(&r, g->reason));
        }
        buf_drop(&r.body);
        // Nothing refused was kept.
        stored_apps(&w, nas_subject, &apps);
        CHECK_STR_EQ(buf_str(&apps), STR("{\"ssh\":[]}"));
    }
    // Nesting: apps.a holding 31 arrays, one inside the next, is the deepest taken; 32 is refused.
    for (size_t arrays = 31; arrays <= 32; arrays++) {
        struct buf deep;
        buf_init(&deep, alloc_heap());
        buf_put(&deep, STR("{\"subject\":\"device:u1/nas\",\"apps\":{\"ssh\":[],\"a\":"));
        for (size_t i = 0; i < arrays; i++) {
            buf_put_byte(&deep, '[');
        }
        for (size_t i = 0; i < arrays; i++) {
            buf_put_byte(&deep, ']');
        }
        buf_put(&deep, STR("}}"));
        call(&w, auth_device_grants, buf_str(&bearer), buf_str(&deep), &r); // a buf has no NUL
        if (arrays == 31) {
            CHECK_EQ(r.status, 200U);
        } else {
            CHECK(refused(&r, 400, catch_all));
        }
        buf_drop(&r.body);
        buf_drop(&deep);
    }
    // The agents' account is an agent device's alone.
    grants(&w, buf_str(&bearer),
           "{\"subject\":\"device:u1/agent-nelsonpc\",\"apps\":{\"ssh\":[{\"target\":\"nas\",\"user\":\"romaine\\\\claude\"}]}}",
           &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);

    buf_drop(&apps);
    buf_drop(&bearer);
    world_close(&w);
}

// ---- adopt (AUT-21 10c): a PC the other instance knows takes a device record here by its machine
// token from there, which the trust file lets vouch for device-adopt, and an assertion by its key.

static const str cloud_iss = STR("https://cloud.example");

struct adopt_world {
    struct world w;
    struct auth_signer *cloud;
    struct buf trust_path;
    struct auth_peers *peers;
};

static void adopt_open(struct adopt_world *a, const char *name, bool trusted) {
    world_open(&a->w, name, STR(""));
    struct error err;
    a->cloud = nullptr;
    (void)auth_signer_generate(cloud_iss, 2048, &a->cloud, &err);
    auth_signer_set_clock(a->cloud, test_clock, nullptr);
    buf_init(&a->trust_path, alloc_heap());
    buf_format(&a->trust_path, "%.*s.trust.json", (int)a->w.dir.len, a->w.dir.ptr);
    struct buf jwks, file;
    buf_init(&jwks, alloc_heap());
    buf_init(&file, alloc_heap());
    auth_signer_jwks(a->cloud, &jwks);
    buf_format(&file,
               "{\"issuers\":[{\"iss\":\"https://cloud.example\",\"audience\":\"https://cloud.example\",\"keys\":%.*s}],"
               "\"grants\":[{\"name\":\"home-pcs\",\"iss\":\"https://cloud.example\","
               "\"claims\":{\"purpose\":\"machine\"},\"vouches\":[\"device-adopt\"],\"access\":\"read\"},"
               "{\"name\":\"home-users\",\"iss\":\"https://cloud.example\",\"claims\":{\"role\":\"user\"},"
               "\"vouches\":[\"user-adopt\"],\"access\":\"read\"},"
               "{\"name\":\"home-admins\",\"iss\":\"https://cloud.example\",\"claims\":{\"role\":\"admin\"},"
               "\"vouches\":[\"user-adopt\"],\"access\":\"read\"}]}",
               (int)jwks.len, jwks.ptr);
    a->peers = nullptr;
    if (trusted && (platform_file_write(buf_str(&a->trust_path), buf_str(&file), &err) != status_ok ||
                    auth_peers_load(buf_str(&a->trust_path), &a->peers, &err) != status_ok)) {
        (void)fprintf(stderr, "no trust file: %s\n", err.text);
    }
    auth_peers_set_clock(a->peers, test_clock, nullptr);
    buf_drop(&file);
    buf_drop(&jwks);
    auth_devices_free(a->w.devices);
    a->w.devices = auth_devices_new(&(struct auth_devices_options){
        .store = a->w.store, .signer = a->w.signer, .users = a->w.users, .peers = a->peers, .log = quiet});
    auth_devices_set_clock(a->w.devices, test_clock, nullptr);
}

static void adopt_close(struct adopt_world *a) {
    world_close(&a->w);
    auth_peers_free(a->peers);
    auth_signer_free(a->cloud);
    struct error err;
    (void)platform_file_remove(buf_str(&a->trust_path), &err);
    buf_drop(&a->trust_path);
}

// A machine token as the other instance signs one (auth-service machineTokenInput): sub
// device:<owner>/<name>, its aud the issuer, and no owner_sub.
static void cloud_token(struct auth_signer *s, const char *purpose, const char *owner, const char *name,
                        struct buf *out) {
    struct buf sub;
    buf_init(&sub, alloc_heap());
    buf_format(&sub, "device:%s/%s", owner, name);
    struct auth_pair claims[] = {
        {STR("purpose"), str_from(purpose)}, {STR("device"), str_from(name)}, {STR("role"), STR("service")}};
    buf_init(out, alloc_heap());
    int64_t exp = 0;
    struct error err;
    (void)auth_signer_sign_json(s, buf_str(&sub), cloud_iss, 900, claims, sizeof claims / sizeof claims[0], nullptr,
                                0, out, &exp, &err);
    buf_drop(&sub);
}

static const struct assertion adopt_assertion = {
    .aud = "https://auth.example/api/auth/device/adopt", .life = 60, .jti = "adopt-1"};

// Adopts with token, the assertion signed by signer under kid, and key's public half in the body.
static void adopt(struct world *w, str token, const struct machine_key *key, const struct machine_key *signer,
                  const char *kid, struct reply *r) {
    struct buf assertion;
    assertion_make(signer, str_from(kid), &adopt_assertion, &assertion);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body,
               "{\"token\":\"%.*s\",\"assertion\":\"%.*s\",\"public_key_jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\","
               "\"x\":\"%.*s\",\"y\":\"%.*s\"}}",
               (int)token.len, token.ptr, (int)assertion.len, assertion.ptr, (int)key->x.len, key->x.ptr,
               (int)key->y.len, key->y.ptr);
    call(w, auth_device_adopt, STR(""), buf_str(&body), r);
    buf_drop(&body);
    buf_drop(&assertion);
}

TEST(a_pc_the_other_instance_vouches_for_adopts_its_device_and_its_owner_is_vouched_for) {
    struct adopt_world a;
    adopt_open(&a, "adopt", true);
    struct machine_key k;
    machine_key_new(&k);
    struct buf jwt;
    cloud_token(a.cloud, "machine", "u1", "nelsonpc", &jwt);
    struct reply r;
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/nelsonpc", &r);
    CHECK_EQ(r.status, 200U);
    struct buf id, v;
    buf_init(&id, alloc_heap());
    buf_init(&v, alloc_heap());
    member(&r, "device_id", &id);
    CHECK(str_starts_with(buf_str(&id), STR("dev_")));
    member(&r, "name", &v);
    CHECK_STR_EQ(buf_str(&v), STR("nelsonpc"));
    member(&r, "token_url", &v);
    CHECK_STR_EQ(buf_str(&v), STR("https://auth.example/api/auth/device/token"));
    member(&r, "machine_subject", &v);
    CHECK_STR_EQ(buf_str(&v), STR("device:u1/nelsonpc"));
    buf_drop(&r.body);

    // The owner isn't a user here, but the cloud's token vouched for them (Ruling 7): the device's
    // key gets this instance's machine tokens while that vouch is fresh.
    token(&a.w, &k, buf_str(&id), "machine", &fresh, &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    // An owner approved here needs no vouch.
    put_user(&a.w, "u1", "admin", "{}");
    token(&a.w, &k, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "j2"}, &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);

    // The same assertion again is spent.
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/nelsonpc", &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "assertion_replayed"));
    buf_drop(&r.body);

    buf_drop(&v);
    buf_drop(&id);
    buf_drop(&jwt);
    machine_key_drop(&k);
    adopt_close(&a);
}

TEST(adopt_refuses_a_forged_token_a_wrong_purpose_and_another_key) {
    struct adopt_world a;
    adopt_open(&a, "adopt-refused", true);
    struct machine_key k, other;
    machine_key_new(&k);
    machine_key_new(&other);
    struct reply r;

    // Forged: the other instance's issuer, signed by a key the trust file doesn't name.
    struct auth_signer *forger = nullptr;
    struct error err;
    CHECK_EQ(auth_signer_generate(cloud_iss, 2048, &forger, &err), status_ok);
    auth_signer_set_clock(forger, test_clock, nullptr);
    struct buf jwt;
    cloud_token(forger, "machine", "u1", "nelsonpc", &jwt);
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/nelsonpc", &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_token"));
    buf_drop(&r.body);
    buf_drop(&jwt);
    auth_signer_free(forger);

    // The wrong purpose: a person's token from there vouches for nothing here.
    cloud_token(a.cloud, "user", "u1", "nelsonpc", &jwt);
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/nelsonpc", &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_token"));
    buf_drop(&r.body);
    buf_drop(&jwt);

    cloud_token(a.cloud, "machine", "u1", "nelsonpc", &jwt);
    // The assertion signed by a key other than the one registered.
    adopt(&a.w, buf_str(&jwt), &k, &other, "device:u1/nelsonpc", &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_assertion"));
    buf_drop(&r.body);
    // An assertion that isn't for the token's machine.
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/treadmill", &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_assertion"));
    buf_drop(&r.body);
    buf_drop(&jwt);

    // A token whose subject isn't its device's names no owner here.
    {
        struct auth_pair claims[] = {{STR("purpose"), STR("machine")}, {STR("device"), STR("nelsonpc")}};
        int64_t exp = 0;
        buf_init(&jwt, alloc_heap());
        CHECK_EQ(auth_signer_sign_json(a.cloud, STR("device:u1/treadmill"), cloud_iss, 900, claims, 2, nullptr, 0,
                                       &jwt, &exp, &err),
                 status_ok);
        adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/treadmill", &r);
        CHECK_EQ(r.status, 403U);
        CHECK(says(&r, "invalid_token"));
        buf_drop(&r.body);
        buf_drop(&jwt);
    }

    // An agent device isn't adopted.
    cloud_token(a.cloud, "machine", "u1", "agent-one", &jwt);
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/agent-one", &r);
    CHECK_EQ(r.status, 403U);
    buf_drop(&r.body);
    buf_drop(&jwt);

    machine_key_drop(&other);
    machine_key_drop(&k);
    adopt_close(&a);
}

TEST(without_a_trust_file_nothing_is_adopted) {
    struct adopt_world a;
    adopt_open(&a, "adopt-untrusted", false);
    struct machine_key k;
    machine_key_new(&k);
    struct buf jwt;
    cloud_token(a.cloud, "machine", "u1", "nelsonpc", &jwt);
    struct reply r;
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/nelsonpc", &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_token"));
    buf_drop(&r.body);
    buf_drop(&jwt);
    machine_key_drop(&k);
    adopt_close(&a);
}

// ---- a person's record from the other instance (AUT-21 10d) --------------------------------------

// A person's token as the other instance signs one: sub and role, and extra claims after.
static void person_token(struct auth_signer *s, const char *sub, const char *role, const struct auth_pair *extra,
                         size_t count, struct buf *out) {
    struct auth_pair claims[5] = {
        {STR("role"), str_from(role)}, {STR("email"), STR("ada@example.com")}, {STR("name"), STR("Ada")}};
    for (size_t i = 0; i < count; i++) {
        claims[3 + i] = extra[i];
    }
    buf_init(out, alloc_heap());
    int64_t exp = 0;
    struct error err;
    (void)auth_signer_sign_json(s, str_from(sub), cloud_iss, 3600, claims, 3 + count, nullptr, 0, out, &exp, &err);
}

static void user_adopt(struct world *w, str token, struct reply *r) {
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"token\":\"%.*s\"}", (int)token.len, token.ptr);
    call(w, auth_device_user_adopt, STR(""), buf_str(&body), r);
    buf_drop(&body);
}

// Adopts nelsonpc for owner, with key k.
static void adopt_pc(struct adopt_world *a, const struct machine_key *k, const char *owner, struct buf *id) {
    struct buf jwt, kid;
    cloud_token(a->cloud, "machine", owner, "nelsonpc", &jwt);
    buf_init(&kid, alloc_heap());
    buf_format(&kid, "device:%s/nelsonpc", owner);
    struct reply r;
    adopt(&a->w, buf_str(&jwt), k, k, buf_str(&kid).ptr, &r);
    CHECK_EQ(r.status, 200U);
    buf_init(id, alloc_heap());
    member(&r, "device_id", id);
    buf_drop(&r.body);
    buf_drop(&kid);
    buf_drop(&jwt);
}

static void home_role(struct world *w, const char *id, struct buf *out) {
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    buf_clear(out);
    if (auth_store_get(w->store, auth_record_user, str_from(id), &u, &version, &found, &err) == status_ok && found) {
        buf_put(out, u.role);
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
}

TEST(a_devices_owner_approved_there_is_a_user_here_and_its_device_gets_tokens) {
    struct adopt_world a;
    adopt_open(&a, "user-adopt", true);
    struct machine_key k;
    machine_key_new(&k);
    struct buf id;
    adopt_pc(&a, &k, "u1", &id);
    struct buf jwt;
    person_token(a.cloud, "u1", "user", nullptr, 0, &jwt);
    struct reply r;
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    struct buf v;
    buf_init(&v, alloc_heap());
    member(&r, "role", &v);
    CHECK_STR_EQ(buf_str(&v), STR("user"));
    buf_drop(&r.body);
    home_role(&a.w, "u1", &v);
    CHECK_STR_EQ(buf_str(&v), STR("user"));
    // The device's key now gets this instance's tokens.
    token(&a.w, &k, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "j-ua"}, &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    // Again changes nothing.
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    buf_drop(&jwt);
    buf_drop(&v);
    buf_drop(&id);
    machine_key_drop(&k);
    adopt_close(&a);
}

TEST(a_role_here_is_never_looser_than_the_clouds) {
    struct adopt_world a;
    adopt_open(&a, "user-adopt-role", true);
    struct machine_key k;
    machine_key_new(&k);
    struct buf id, jwt, v;
    adopt_pc(&a, &k, "u1", &id);
    buf_init(&v, alloc_heap());
    struct reply r;
    // An admin here who is a user there is a user here.
    put_user(&a.w, "u1", "admin", "{}");
    person_token(a.cloud, "u1", "user", nullptr, 0, &jwt);
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    buf_drop(&jwt);
    home_role(&a.w, "u1", &v);
    CHECK_STR_EQ(buf_str(&v), STR("user"));
    // An admin there doesn't raise a user here.
    person_token(a.cloud, "u1", "admin", nullptr, 0, &jwt);
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    member(&r, "role", &v);
    CHECK_STR_EQ(buf_str(&v), STR("user"));
    buf_drop(&r.body);
    // Disabled here stays disabled.
    put_user(&a.w, "u1", "disabled", "{}");
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    home_role(&a.w, "u1", &v);
    CHECK_STR_EQ(buf_str(&v), STR("disabled"));
    buf_drop(&jwt);
    buf_drop(&v);
    buf_drop(&id);
    machine_key_drop(&k);
    adopt_close(&a);
}

TEST(user_adopt_refuses_a_forged_token_another_kind_and_a_person_with_no_device_here) {
    struct adopt_world a;
    adopt_open(&a, "user-adopt-refused", true);
    struct machine_key k;
    machine_key_new(&k);
    struct buf id, jwt, v;
    adopt_pc(&a, &k, "u1", &id);
    buf_init(&v, alloc_heap());
    struct reply r;

    // Forged: the cloud's issuer, another key.
    struct auth_signer *forger = nullptr;
    struct error err;
    CHECK_EQ(auth_signer_generate(cloud_iss, 2048, &forger, &err), status_ok);
    auth_signer_set_clock(forger, test_clock, nullptr);
    person_token(forger, "u1", "admin", nullptr, 0, &jwt);
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_token"));
    buf_drop(&r.body);
    buf_drop(&jwt);
    auth_signer_free(forger);

    // The wrong kind: a machine's token (role service) vouches for no user.
    cloud_token(a.cloud, "machine", "u1", "nelsonpc", &jwt);
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_token"));
    buf_drop(&r.body);
    buf_drop(&jwt);
    // A bot's, and a device's person token, are no person's own.
    person_token(a.cloud, "u1", "user", &(struct auth_pair){STR("purpose"), STR("bot")}, 1, &jwt);
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 403U);
    buf_drop(&r.body);
    buf_drop(&jwt);
    person_token(a.cloud, "u1", "user", &(struct auth_pair){STR("device"), STR("nelsonpc")}, 1, &jwt);
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 403U);
    buf_drop(&r.body);
    buf_drop(&jwt);

    // Approved there, but owning no device here.
    person_token(a.cloud, "u2", "admin", nullptr, 0, &jwt);
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "no_device"));
    buf_drop(&r.body);
    buf_drop(&jwt);
    home_role(&a.w, "u2", &v);
    CHECK_EQ(v.len, (size_t)0);
    home_role(&a.w, "u1", &v);
    CHECK_EQ(v.len, (size_t)0);

    buf_drop(&v);
    buf_drop(&id);
    machine_key_drop(&k);
    adopt_close(&a);
}

TEST(without_a_trust_file_no_user_is_adopted) {
    struct adopt_world a;
    adopt_open(&a, "user-adopt-untrusted", false);
    struct buf jwt;
    person_token(a.cloud, "u1", "user", nullptr, 0, &jwt);
    struct reply r;
    user_adopt(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_token"));
    buf_drop(&r.body);
    buf_drop(&jwt);
    adopt_close(&a);
}

// ---- the cloud's grants, mirrored (AUT-21 10e, Ruling 5): adopt copies the vouched machine
// token's SSH grants, and POST /api/auth/device/grants makes them the cloud's again each run.

// cloud_token's, carrying apps (a JSON object) as the cloud's machine token does.
static void cloud_token_apps(struct auth_signer *s, const char *owner, const char *name, const char *apps,
                             struct buf *out) {
    struct buf sub;
    buf_init(&sub, alloc_heap());
    buf_format(&sub, "device:%s/%s", owner, name);
    struct auth_pair claims[] = {
        {STR("purpose"), STR("machine")}, {STR("device"), str_from(name)}, {STR("role"), STR("service")}};
    struct auth_pair json[] = {{STR("apps"), str_from(apps)}};
    buf_init(out, alloc_heap());
    int64_t exp = 0;
    struct error err;
    (void)auth_signer_sign_json(s, buf_str(&sub), cloud_iss, 900, claims, sizeof claims / sizeof claims[0], json, 1,
                                out, &exp, &err);
    buf_drop(&sub);
}

static void home_apps(struct world *w, const char *subject, struct buf *out) {
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    buf_clear(out);
    if (auth_store_get(w->store, auth_record_user, str_from(subject), &u, &version, &found, &err) == status_ok &&
        found) {
        buf_put(out, u.apps);
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
}

static void mirror(struct world *w, str token, struct reply *r) {
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"token\":\"%.*s\"}", (int)token.len, token.ptr);
    call(w, auth_device_grants_mirror, STR(""), buf_str(&body), r);
    buf_drop(&body);
}

TEST(an_adopted_machines_ssh_grants_are_the_clouds_removals_included) {
    struct adopt_world a;
    adopt_open(&a, "grants-mirror", true);
    struct machine_key k;
    machine_key_new(&k);
    struct buf jwt;
    cloud_token_apps(a.cloud, "u1", "nelsonpc",
                     "{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[{\"target\":\"upstairspc\",\"user\":\"nelson\"}]}", &jwt);
    struct reply r;
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/nelsonpc", &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    // Adopt copied them.
    struct buf apps;
    buf_init(&apps, alloc_heap());
    home_apps(&a.w, "device:u1/nelsonpc", &apps);
    CHECK_STR_EQ(buf_str(&apps),
                 STR("{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[{\"target\":\"upstairspc\",\"user\":\"nelson\"}]}"));
    buf_drop(&jwt);

    // The cloud grants another: mirrored, both.
    cloud_token_apps(a.cloud, "u1", "nelsonpc",
                     "{\"ssh\":[{\"target\":\"upstairspc\",\"user\":\"nelson\"},{\"target\":\"treadmill\",\"user\":"
                     "\"nelson\"}]}",
                     &jwt);
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    home_apps(&a.w, "device:u1/nelsonpc", &apps);
    CHECK_STR_EQ(buf_str(&apps), STR("{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[{\"target\":\"upstairspc\",\"user\":"
                                     "\"nelson\"},{\"target\":\"treadmill\",\"user\":\"nelson\"}]}"));
    // Sent again (a replay, or the next run): the same.
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    buf_drop(&jwt);

    // The cloud takes them all away: so does home. The owner here stays the token's.
    cloud_token_apps(a.cloud, "u1", "nelsonpc", "{\"fzt\":{\"owner_sub\":\"someone-else\"}}", &jwt);
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    home_apps(&a.w, "device:u1/nelsonpc", &apps);
    CHECK_STR_EQ(buf_str(&apps), STR("{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[]}"));
    buf_drop(&jwt);

    // A grant the certificate route wouldn't issue is refused, and nothing changes.
    cloud_token_apps(a.cloud, "u1", "nelsonpc", "{\"ssh\":[{\"target\":\"UPSTAIRS PC\",\"user\":\"nelson\"}]}", &jwt);
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 400U);
    buf_drop(&r.body);
    home_apps(&a.w, "device:u1/nelsonpc", &apps);
    CHECK_STR_EQ(buf_str(&apps), STR("{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[]}"));
    buf_drop(&jwt);

    buf_drop(&apps);
    machine_key_drop(&k);
    adopt_close(&a);
}

TEST(grants_mirror_refuses_a_forged_token_a_machine_not_adopted_and_an_agent) {
    struct adopt_world a;
    adopt_open(&a, "grants-mirror-refused", true);
    struct machine_key k;
    machine_key_new(&k);
    struct buf id;
    adopt_pc(&a, &k, "u1", &id);
    const char *grant = "{\"ssh\":[{\"target\":\"upstairspc\",\"user\":\"nelson\"}]}";
    struct reply r;
    // Signed by a key the trust file doesn't name.
    struct auth_signer *forger = nullptr;
    struct error err;
    (void)auth_signer_generate(cloud_iss, 2048, &forger, &err);
    auth_signer_set_clock(forger, test_clock, nullptr);
    struct buf jwt;
    cloud_token_apps(forger, "u1", "nelsonpc", grant, &jwt);
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 401U);
    CHECK(says(&r, "invalid_token"));
    buf_drop(&r.body);
    buf_drop(&jwt);
    // A machine the cloud knows but this instance never adopted.
    cloud_token_apps(a.cloud, "u1", "treadmill", grant, &jwt);
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 404U);
    buf_drop(&r.body);
    buf_drop(&jwt);
    // Another owner's machine of the same name.
    cloud_token_apps(a.cloud, "u2", "nelsonpc", grant, &jwt);
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 404U);
    buf_drop(&r.body);
    buf_drop(&jwt);
    // An agent's device is never adopted, nor mirrored.
    cloud_token_apps(a.cloud, "u1", "agent-x", grant, &jwt);
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 403U);
    buf_drop(&r.body);
    buf_drop(&jwt);
    // None of these touched nelsonpc's.
    struct buf apps;
    buf_init(&apps, alloc_heap());
    home_apps(&a.w, "device:u1/nelsonpc", &apps);
    CHECK_STR_EQ(buf_str(&apps), STR("{\"fzt\":{\"owner_sub\":\"u1\"},\"ssh\":[]}"));
    buf_drop(&apps);
    auth_signer_free(forger);
    buf_drop(&id);
    machine_key_drop(&k);
    adopt_close(&a);
}

static void drop_vouch(struct world *w, const char *owner) {
    struct auth_rec_owner_vouch v = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    CHECK(auth_store_get(w->store, auth_record_owner_vouch, str_from(owner), &v, &version, &found, &err) == status_ok);
    CHECK(found);
    struct auth_store_put put = {.record = auth_record_owner_vouch, .key = str_from(owner), .version = version};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK(auth_store_change(w->store, &put, 1, &result, &why, &err) == status_ok);
    buf_drop(&why);
}

// The cloud's vouch for an owner (AUT-21 Ruling 7): fresh, the owner's adopted device gets machine
// tokens; lapsed, or none at all, home says it doesn't know (409 owner_unvouched, which the client
// takes to the cloud), never account_not_approved; each run's grants re-sync freshens it; and an
// owner disabled here is refused whatever the cloud vouched.
TEST(the_clouds_vouch_for_an_owner_lets_its_devices_have_tokens_while_fresh) {
    struct adopt_world a;
    adopt_open(&a, "owner-vouch", true);
    struct machine_key k;
    machine_key_new(&k);
    struct buf jwt;
    cloud_token(a.cloud, "machine", "u1", "nelsonpc", &jwt);
    struct reply r;
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/nelsonpc", &r);
    CHECK_EQ(r.status, 200U);
    struct buf id;
    buf_init(&id, alloc_heap());
    member(&r, "device_id", &id);
    buf_drop(&r.body);
    buf_drop(&jwt);
    token(&a.w, &k, buf_str(&id), "ssh", &(struct assertion){.life = 60, .jti = "v1"}, &r);
    CHECK(r.status != 409U && r.status != 403U);
    buf_drop(&r.body);

    // An hour on with no run: lapsed. Unknown, not refused.
    test_now += 60 * 60 + 1;
    token(&a.w, &k, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "v2"}, &r);
    CHECK_EQ(r.status, 409U);
    CHECK(says(&r, "owner_unvouched"));
    buf_drop(&r.body);

    // The next run's grants re-sync vouches again.
    cloud_token(a.cloud, "machine", "u1", "nelsonpc", &jwt);
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    buf_drop(&jwt);
    token(&a.w, &k, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "v3"}, &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);

    // No vouch and no record: unknown too.
    drop_vouch(&a.w, "u1");
    token(&a.w, &k, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "v4"}, &r);
    CHECK_EQ(r.status, 409U);
    CHECK(says(&r, "owner_unvouched"));
    buf_drop(&r.body);

    // Disabled here: refused, fresh vouch or not.
    cloud_token(a.cloud, "machine", "u1", "nelsonpc", &jwt);
    mirror(&a.w, buf_str(&jwt), &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    buf_drop(&jwt);
    put_user(&a.w, "u1", "disabled", "{}");
    token(&a.w, &k, buf_str(&id), "machine", &(struct assertion){.life = 60, .jti = "v5"}, &r);
    CHECK_EQ(r.status, 403U);
    CHECK(says(&r, "account_not_approved"));
    buf_drop(&r.body);

    buf_drop(&id);
    machine_key_drop(&k);
    adopt_close(&a);
}

// The vouch counts for the machine exchange alone: enrolling a device still needs the person
// approved here.
TEST(a_vouched_owner_is_no_person_here) {
    struct adopt_world a;
    adopt_open(&a, "owner-vouch-enroll", true);
    struct machine_key k;
    machine_key_new(&k);
    struct buf jwt;
    cloud_token(a.cloud, "machine", "u1", "nelsonpc", &jwt);
    struct reply r;
    adopt(&a.w, buf_str(&jwt), &k, &k, "device:u1/nelsonpc", &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);
    buf_drop(&jwt);
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = true;
    struct error err;
    CHECK(auth_store_get(a.w.store, auth_record_user, STR("u1"), &u, &version, &found, &err) == status_ok);
    EXPECT(!found);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    machine_key_drop(&k);
    adopt_close(&a);
}

// ---- a status request held open (?wait=N) until a decision tells it, or the wait ends

// One request with a method, a path and a query of its own.
static void ask(struct world *w, enum auth_device_route route, const char *method, str path, str query,
                str authorization, str body, struct reply *r) {
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct auth_server_request req = {
        .method = str_from(method), .path = path, .query = query, .authorization = authorization, .body = body};
    auth_devices_answer(w->devices, route, &req, &a);
    r->status = a.status;
    r->body = a.body;
    r->www_authenticate = a.www_authenticate;
}

// An administrator approving a request from the page, a little after the status request is held.
struct decider {
    struct world *w;
    str page;
    str bearer;
    uint16_t status;
};

static void decide_later(void *arg) {
    struct decider *d = arg;
    struct retry_stop *never = retry_stop_new();
    (void)retry_pause(never, 200);
    retry_stop_free(never);
    struct reply r;
    ask(d->w, auth_device_azure_page, "POST", d->page, STR(""), d->bearer, STR("decision=approve"), &r);
    d->status = r.status;
    buf_drop(&r.body);
}

TEST(a_status_held_open_answers_once_decided_or_once_its_wait_ends) {
    struct world w;
    world_open(&w, "held", STR(""));
    // The approval pages take a session or an administrator's token: the world's devices with sessions.
    struct auth_sessions *sessions =
        auth_sessions_new(&(struct auth_sessions_options){.store = w.store, .signer = w.signer, .log = quiet});
    auth_devices_free(w.devices);
    w.devices = auth_devices_new(&(struct auth_devices_options){
        .store = w.store, .signer = w.signer, .users = w.users, .sessions = sessions, .log = quiet});
    auth_devices_set_clock(w.devices, test_clock, nullptr);
    put_user(&w, "u1", "admin", "{}");
    struct machine_key k;
    machine_key_new(&k);
    struct buf device;
    CHECK_EQ(enroll(&w, &k, "nelsonpc", &device), 200U);
    struct reply r;
    test_now += 5;
    token(&w, &k, buf_str(&device), "machine", &fresh, &r);
    CHECK_EQ(r.status, 200U);
    struct buf machine;
    buf_init(&machine, alloc_heap());
    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    member(&r, "token", &jwt);
    buf_drop(&r.body);
    buf_format(&machine, "Bearer %.*s", (int)jwt.len, jwt.ptr);

    ask(&w, auth_device_azure_request, "POST", STR("/api/azure-access/requests"), STR(""), buf_str(&machine),
        STR("{\"minutes\":30,\"reason\":\"a test\"}"), &r);
    CHECK_EQ(r.status, 200U);
    struct buf id;
    buf_init(&id, alloc_heap());
    member(&r, "id", &id);
    buf_drop(&r.body);
    struct buf path;
    buf_init(&path, alloc_heap());
    buf_format(&path, "/api/azure-access/requests/%.*s", (int)id.len, id.ptr);
    struct buf status;
    buf_init(&status, alloc_heap());

    // Undecided: held for the wait, then answered as it stands.
    uint64_t start = platform_timer_ms();
    ask(&w, auth_device_azure_status, "GET", buf_str(&path), STR("wait=0.3"), buf_str(&machine), STR(""), &r);
    uint64_t held = platform_timer_ms() - start;
    CHECK_EQ(r.status, 200U);
    member(&r, "status", &status);
    CHECK_STR_EQ(buf_str(&status), STR("pending"));
    CHECK(held >= 250);
    buf_drop(&r.body);
    // No wait: answered at once.
    ask(&w, auth_device_azure_status, "GET", buf_str(&path), STR(""), buf_str(&machine), STR(""), &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);

    // Decided while held: answered then, long before its 20 s.
    struct buf admin;
    user_token(&w, "admin", nullptr, 0, &admin);
    struct buf page;
    buf_init(&page, alloc_heap());
    buf_format(&page, "/azure-access/%.*s", (int)id.len, id.ptr);
    struct decider d = {.w = &w, .page = buf_str(&page), .bearer = buf_str(&admin)};
    struct platform_thread *t = nullptr;
    struct error err;
    CHECK(platform_thread_start(decide_later, &d, 0, "decider", &t, &err) == status_ok);
    start = platform_timer_ms();
    ask(&w, auth_device_azure_status, "GET", buf_str(&path), STR("wait=20"), buf_str(&machine), STR(""), &r);
    held = platform_timer_ms() - start;
    platform_thread_join(t);
    CHECK_EQ(d.status, 200U);
    CHECK_EQ(r.status, 200U);
    member(&r, "status", &status);
    CHECK_STR_EQ(buf_str(&status), STR("approved"));
    CHECK(held < 10000);
    buf_drop(&r.body);

    // Another machine's request, or none: 404 at once, not held.
    ask(&w, auth_device_azure_status, "GET", STR("/api/azure-access/requests/aza_none"), STR("wait=20"),
        buf_str(&machine), STR(""), &r);
    CHECK_EQ(r.status, 404U);
    buf_drop(&r.body);

    buf_drop(&page);
    buf_drop(&admin);
    buf_drop(&status);
    buf_drop(&path);
    buf_drop(&id);
    buf_drop(&jwt);
    buf_drop(&machine);
    buf_drop(&device);
    machine_key_drop(&k);
    world_close(&w);
    auth_sessions_free(sessions);
}
