// A home machine's enroll and tokens (src/device.c, ORD-1174 piece 4), in-process: a store and a
// signer of the test's own, a P-256 key standing for the machine's, and a clock the test moves.
// The refusals are the TypeScript service's (auth-service src/device-helpers.ts), reason for reason.
#include <ammon_test.h>
#include <psa/crypto.h>
#include <string.h>
#include <yyjson.h>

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
    w->devices = auth_devices_new(&(struct auth_devices_options){
        .store = w->store, .signer = w->signer, .users = w->users, .tailscale_audience = tailscale, .log = quiet});
    auth_devices_set_clock(w->devices, test_clock, nullptr);
}

static void world_close(struct world *w) {
    auth_devices_free(w->devices);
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
    auth_base64_put(&k->x, (str){(const char *)&point[1], 32}, true);
    auth_base64_put(&k->y, (str){(const char *)&point[33], 32}, true);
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
               "{\"iss\":\"%.*s\",\"sub\":\"%.*s\",\"aud\":\"%s\",\"iat\":%lld,\"exp\":%lld,\"jti\":\"%s\"}",
               (int)device.len, device.ptr, (int)sub.len, sub.ptr,
               a->aud != nullptr ? a->aud : "https://auth.example/api/auth/device/token", (long long)test_now,
               (long long)(test_now + a->life), a->jti != nullptr ? a->jti : "j1");
    buf_drop(&sub);
    buf_init(out, alloc_heap());
    auth_base64_put(out, buf_str(&header), true);
    buf_put_byte(out, '.');
    auth_base64_put(out, buf_str(&payload), true);
    uint8_t sig[64];
    size_t len = 0;
    (void)psa_sign_message(k->id, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)out->ptr, out->len, sig, sizeof sig,
                           &len);
    buf_put_byte(out, '.');
    auth_base64_put(out, (str){(const char *)sig, len}, true);
    buf_drop(&payload);
    buf_drop(&header);
}

struct reply {
    uint16_t status;
    struct buf body;
};

static void call(struct world *w, enum auth_device_route route, str authorization, str body, struct reply *r) {
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct auth_server_request req = {
        .method = STR("POST"), .path = STR("/x"), .authorization = authorization, .body = body};
    auth_devices_answer(w->devices, route, &req, &a);
    r->status = a.status;
    r->body = a.body;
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
    CHECK_EQ(r.status, 200U);
    member(&r, "audience", &v);
    CHECK_STR_EQ(buf_str(&v), STR("source"));
    member(&r, "subject", &v);
    CHECK_STR_EQ(buf_str(&v), STR("device:u1/treadmill"));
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
    token(&w, &k, buf_str(&id), "ssh", &fresh, &r);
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
    token(&w, &k, STR("dev_agent"), "source", &(struct assertion){.life = 60, .jti = "a2"}, &r);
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
