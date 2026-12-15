// The approvals (src/approvals.c, ORD-1174 piece 7a), in-process: a machine's requests with its
// own machine token, an approver device's decisions and gives, and what the machine reads back.
// The answers and refusals are the TypeScript service's (auth-service src/server.ts), reason for
// reason.
#include <test_harness.h>
#include <authclient.h>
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

// A device's key: P-256, as a TPM holds one.
struct key {
    psa_key_id_t id;
    struct buf jwk; // the public key as the device record keeps it
};

static void key_new(struct key *k) {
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
    buf_init(&k->jwk, alloc_heap());
    buf_put(&k->jwk, STR("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\""));
    auth_base64_put(&k->jwk, (str){(const char *)&point[1], 32}, true);
    buf_put(&k->jwk, STR("\",\"y\":\""));
    auth_base64_put(&k->jwk, (str){(const char *)&point[33], 32}, true);
    buf_put(&k->jwk, STR("\"}"));
}

static void key_drop(struct key *k) {
    (void)psa_destroy_key(k->id);
    buf_drop(&k->jwk);
}

struct world {
    struct buf dir;
    struct auth_store *store;
    struct auth_signer *signer;
    struct auth_trust *users;
    struct auth_sessions *sessions;
    struct auth_devices *devices;
    struct key approver; // dev_approver, nelsonpc's, u1's
    struct key stranger; // dev_stranger, upstairspc's, u1's, on no approver list
};

static void put(struct world *w, enum auth_record r, const char *key, uint64_t version, const void *msg) {
    struct auth_store_put p = {.record = r, .key = str_from(key), .version = version, .msg = msg};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    struct error err;
    (void)auth_store_change(w->store, &p, 1, &result, &why, &err);
    buf_drop(&why);
}

// A person's or machine's account, made or replaced.
static void put_user(struct world *w, const char *id, const char *role) {
    struct auth_rec_user old = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    (void)auth_store_get(w->store, auth_record_user, str_from(id), &old, &version, &found, &err);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &old);
    struct auth_rec_user u = {.email = STR("ada@example.com"), .name = STR("Ada"), .role = str_from(role)};
    put(w, auth_record_user, id, version, &u);
}

static void put_device(struct world *w, const char *id, const char *name, const struct key *k) {
    struct auth_rec_device d = {.user = STR("u1"), .name = str_from(name), .public_key_jwk = buf_str(&k->jwk)};
    put(w, auth_record_device, id, 0, &d);
}

static const struct auth_approver approvers[] = {{"dev_approver", "nelsonpc"}};

static void world_open(struct world *w, const char *name) {
    test_now = 1797000000;
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-approvals-%s-%u", name, (unsigned)platform_process_id());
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
    auth_trust_set_jose_time(w->users, 0);
    w->sessions = auth_sessions_new(&(struct auth_sessions_options){
        .store = w->store, .signer = w->signer, .cookie_domain = STR("example")});
    auth_sessions_set_clock(w->sessions, test_clock, nullptr);
    w->devices = auth_devices_new(&(struct auth_devices_options){.store = w->store,
                                                                 .signer = w->signer,
                                                                 .users = w->users,
                                                                 .sessions = w->sessions,
                                                                 .approvers = approvers,
                                                                 .approver_count = 1,
                                                                 .log = quiet});
    auth_devices_set_clock(w->devices, test_clock, nullptr);
    put_user(w, "u1", "admin");
    put_user(w, "device:u1/nelsonpc", "service");
    put_user(w, "device:u1/agent-nelsonpc", "service");
    key_new(&w->approver);
    key_new(&w->stranger);
    put_device(w, "dev_approver", "nelsonpc", &w->approver);
    put_device(w, "dev_stranger", "upstairspc", &w->stranger);
}

static void world_close(struct world *w) {
    key_drop(&w->stranger);
    key_drop(&w->approver);
    auth_devices_free(w->devices);
    auth_sessions_free(w->sessions);
    auth_trust_free(w->users);
    auth_signer_free(w->signer);
    auth_store_close(w->store);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    buf_drop(&w->dir);
}

// A machine token for device (u1's), as the device token exchange signs one, as a bearer.
static void machine_bearer(struct world *w, const char *device, struct buf *out) {
    struct buf sub;
    buf_init(&sub, alloc_heap());
    buf_format(&sub, "device:u1/%s", device);
    const struct auth_pair claims[] = {
        {STR("role"), STR("service")}, {STR("purpose"), STR("machine")}, {STR("device"), str_from(device)}};
    buf_init(out, alloc_heap());
    buf_put(out, STR("Bearer "));
    int64_t exp = 0;
    struct error err;
    (void)auth_signer_sign_json(w->signer, buf_str(&sub), issuer, 900, claims, 3, nullptr, 0, out, &exp, &err);
    buf_drop(&sub);
}

struct reply {
    uint16_t status;
    struct buf body;
};

static void call(struct world *w, enum auth_device_route route, const char *method, const char *path,
                 const char *query, str authorization, str body, struct reply *r) {
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct auth_server_request req = {.method = str_from(method),
                                      .path = str_from(path),
                                      .query = str_from(query),
                                      .authorization = authorization,
                                      .body = body};
    auth_devices_answer(w->devices, route, &req, &a);
    r->status = a.status;
    r->body = a.body;
}

// A member of a reply's JSON as text (a number in decimal, null as "null"), into out.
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
    } else if (yyjson_is_null(v)) {
        buf_put(out, STR("null"));
    }
    yyjson_doc_free(doc);
}

static bool has_text(const struct reply *r, const char *name, str want) {
    struct buf got;
    buf_init(&got, alloc_heap());
    member(r, name, &got);
    bool same = str_eq(buf_str(&got), want);
    if (!same) {
        (void)fprintf(stderr, "wanted %s %.*s, got %u %.*s\n", name, (int)want.len, want.ptr, r->status,
                      (int)r->body.len, r->body.ptr);
    }
    buf_drop(&got);
    return same;
}

static bool has(const struct reply *r, const char *name, const char *want) {
    return has_text(r, name, str_from(want));
}

// A device's assertion addressed to aud, binding request_hash.
static void assertion_make(const struct key *k, const char *device, const char *aud, str request_hash,
                           const char *jti, struct buf *out) {
    struct buf header;
    buf_init(&header, alloc_heap());
    buf_format(&header, "{\"alg\":\"ES256\",\"kid\":\"%s\",\"typ\":\"JWT\"}", device);
    struct buf payload;
    buf_init(&payload, alloc_heap());
    buf_format(&payload,
               "{\"iss\":\"%s\",\"sub\":\"%s\",\"aud\":\"%s\",\"iat\":%lld,\"exp\":%lld,\"jti\":\"%s\","
               "\"request_hash\":\"%.*s\"}",
               device, device, aud, (long long)test_now, (long long)(test_now + 60), jti, (int)request_hash.len,
               request_hash.ptr);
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

// The hex SHA-256 of fields as the client's code writes them.
static void fields_hash(const struct authclient_fields *f, struct buf *out) {
    struct buf json;
    buf_init(&json, alloc_heap());
    authclient_fields_json(f, &json);
    uint8_t digest[32];
    size_t len = 0;
    (void)psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)json.ptr, json.len, digest, sizeof digest, &len);
    buf_init(out, alloc_heap());
    for (size_t i = 0; i < len; i++) {
        buf_format(out, "%02x", digest[i]);
    }
    buf_drop(&json);
}

static unsigned jtis;

// An approver's decision, signed by device with key k.
static void decide(struct world *w, const struct key *k, const char *device, const char *kind, str id,
                   const char *decision, struct reply *r) {
    struct authclient_fields f = {};
    authclient_fields_set(&f, STR("decision"), str_from(decision));
    authclient_fields_set(&f, STR("id"), id);
    authclient_fields_set(&f, STR("kind"), str_from(kind));
    struct buf hash;
    fields_hash(&f, &hash);
    authclient_fields_drop(&f);
    char jti[16];
    (void)snprintf(jti, sizeof jti, "d%u", ++jtis);
    struct buf assertion;
    assertion_make(k, device, "https://auth.example/api/approvals/decide", buf_str(&hash), jti, &assertion);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"kind\":\"%s\",\"id\":\"%.*s\",\"decision\":\"%s\",\"assertion\":\"%.*s\"}", kind,
               (int)id.len, id.ptr, decision, (int)assertion.len, assertion.ptr);
    call(w, auth_device_decide, "POST", "/api/approvals/decide", "", STR(""), buf_str(&body), r);
    buf_drop(&body);
    buf_drop(&assertion);
    buf_drop(&hash);
}

// A machine's request on route, its id into id.
static void file(struct world *w, enum auth_device_route route, const char *device, str body,
                 struct reply *r, struct buf *id) {
    struct buf bearer;
    machine_bearer(w, device, &bearer);
    call(w, route, "POST", "/x", "", buf_str(&bearer), body, r);
    buf_init(id, alloc_heap());
    member(r, "id", id);
    buf_drop(&bearer);
}

// A machine's read of a request (path ends in its id) or of its active grants.
static void read_back(struct world *w, enum auth_device_route route, const char *device, const char *base, str id,
                      const char *query, struct reply *r) {
    struct buf bearer;
    machine_bearer(w, device, &bearer);
    struct buf path;
    buf_init(&path, alloc_heap());
    buf_format(&path, "%s%.*s", base, (int)id.len, id.ptr);
    char text[256];
    (void)snprintf(text, sizeof text, "%.*s", (int)path.len, path.ptr);
    call(w, route, "GET", text, query, buf_str(&bearer), STR(""), r);
    buf_drop(&path);
    buf_drop(&bearer);
}

TEST(an_azure_request_is_approved_from_an_approver_device_and_read_back) {
    struct world w;
    world_open(&w, "azure");
    struct reply r;
    struct buf id;
    file(&w, auth_device_azure_request, "nelsonpc", STR("{\"reason\":\"  rotate   the key \",\"minutes\":30}"), &r,
         &id);
    CHECK_EQ(r.status, 200U);
    CHECK(str_starts_with(buf_str(&id), STR("aza_")));
    CHECK(has(&r, "status", "pending"));
    CHECK(has(&r, "reason", "rotate the key"));
    CHECK(has(&r, "session", "null"));
    struct buf url;
    buf_init(&url, alloc_heap());
    buf_format(&url, "https://auth.example/azure-access/%.*s", (int)id.len, id.ptr);
    CHECK(has_text(&r, "approve_url", buf_str(&url)));
    buf_drop(&r.body);

    test_now += 10;
    decide(&w, &w.approver, "dev_approver", "azure-access", buf_str(&id), "approve", &r);
    CHECK_EQ(r.status, 200U);
    CHECK(has(&r, "status", "approved"));
    CHECK(has(&r, "decidedBy", "ada@example.com"));
    struct buf ends;
    buf_init(&ends, alloc_heap());
    buf_format(&ends, "%lld", (long long)(test_now + 30 * 60));
    CHECK(has_text(&r, "grantExpiresAt", buf_str(&ends)));
    buf_drop(&r.body);

    // Decided once: a second decision changes nothing.
    decide(&w, &w.approver, "dev_approver", "azure-access", buf_str(&id), "deny", &r);
    CHECK_EQ(r.status, 409U);
    CHECK(has(&r, "reason", "not_pending"));
    CHECK(has(&r, "status", "approved"));
    buf_drop(&r.body);

    read_back(&w, auth_device_azure_status, "nelsonpc", "/api/azure-access/requests/", buf_str(&id), "wait=5", &r);
    CHECK_EQ(r.status, 200U);
    CHECK(has(&r, "status", "approved"));
    CHECK(has_text(&r, "grant_expires_at", buf_str(&ends)));
    CHECK(has(&r, "decided_by", "ada@example.com"));
    buf_drop(&r.body);

    // Another machine doesn't see it; an Azure grant without a session isn't an active one.
    read_back(&w, auth_device_azure_status, "agent-nelsonpc", "/api/azure-access/requests/", buf_str(&id), "", &r);
    CHECK_EQ(r.status, 404U);
    buf_drop(&r.body);
    read_back(&w, auth_device_break_glass_active, "nelsonpc", "/api/break-glass/active", STR(""), "include=azure",
              &r);
    CHECK_STR_EQ(buf_str(&r.body), STR("[]"));
    buf_drop(&r.body);

    // Past its end it reads expired.
    test_now += 30 * 60;
    read_back(&w, auth_device_azure_status, "nelsonpc", "/api/azure-access/requests/", buf_str(&id), "", &r);
    CHECK(has(&r, "status", "expired"));
    buf_drop(&r.body);
    buf_drop(&ends);
    buf_drop(&url);
    buf_drop(&id);
    world_close(&w);
}

TEST(break_glass_is_asked_for_a_scope_and_given_in_full) {
    struct world w;
    world_open(&w, "glass");
    struct reply r;
    struct buf id;
    file(&w, auth_device_break_glass_request, "nelsonpc", STR("{\"reason\":\"fix\",\"session\":\"s-1\"}"), &r, &id);
    CHECK_EQ(r.status, 400U);
    CHECK(has(&r, "reason", "scope_required"));
    buf_drop(&r.body);
    buf_drop(&id);
    file(&w, auth_device_break_glass_request, "nelsonpc",
         STR("{\"reason\":\"fix\",\"session\":\"s-1\",\"scope\":\"ssh\"}"),
         &r, &id);
    CHECK_EQ(r.status, 400U);
    CHECK(has(&r, "error", "scope \"ssh\" needs a target: \"ssh <target>\""));
    buf_drop(&r.body);
    buf_drop(&id);
    file(&w, auth_device_break_glass_request, "agent-nelsonpc",
         STR("{\"reason\":\"fix\",\"session\":\"s-1\",\"scope\":\"cluster\"}"), &r, &id);
    CHECK_EQ(r.status, 403U);
    CHECK(has(&r, "reason", "not_machine"));
    buf_drop(&r.body);
    buf_drop(&id);

    file(&w, auth_device_break_glass_request, "nelsonpc",
         STR("{\"reason\":\"fix\",\"session\":\"s-1\",\"scope\":\" ssh   upstairspc \"}"), &r, &id);
    CHECK_EQ(r.status, 200U);
    CHECK(str_starts_with(buf_str(&id), STR("bg_")));
    CHECK(has(&r, "scope", "ssh upstairspc"));
    buf_drop(&r.body);
    test_now += 5;
    decide(&w, &w.approver, "dev_approver", "break-glass", buf_str(&id), "approve", &r);
    CHECK_EQ(r.status, 200U);
    buf_drop(&r.body);

    // Nelson gives the session full break-glass from nelsonpc's window.
    struct authclient_fields f = {};
    authclient_fields_set(&f, STR("kind"), STR("break-glass"));
    authclient_fields_set(&f, STR("minutes"), STR("120"));
    authclient_fields_set(&f, STR("session"), STR("s-1"));
    struct buf hash;
    fields_hash(&f, &hash);
    authclient_fields_drop(&f);
    struct buf assertion;
    assertion_make(&w.approver, "dev_approver", "https://auth.example/api/approvals/give", buf_str(&hash), "g1",
                   &assertion);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"kind\":\"break-glass\",\"session\":\"s-1\",\"minutes\":120,\"assertion\":\"%.*s\"}",
               (int)assertion.len, assertion.ptr);
    call(&w, auth_device_give, "POST", "/api/approvals/give", "", STR(""), buf_str(&body), &r);
    CHECK_EQ(r.status, 200U);
    CHECK(has(&r, "status", "approved"));
    buf_drop(&r.body);

    // Both are active, the longest-lasting first: the full grant, then the scoped one.
    read_back(&w, auth_device_break_glass_active, "nelsonpc", "/api/break-glass/active", STR(""), "", &r);
    CHECK_EQ(r.status, 200U);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts(r.body.ptr, r.body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *list = yyjson_doc_get_root(doc);
    CHECK_EQ(yyjson_arr_size(list), 2U);
    CHECK_STR_EQ(str_from(yyjson_get_str(yyjson_obj_get(yyjson_arr_get(list, 0), "kind"))), STR("break-glass"));
    CHECK_STR_EQ(str_from(yyjson_get_str(yyjson_obj_get(yyjson_arr_get(list, 1), "kind"))), STR("scoped"));
    CHECK_STR_EQ(str_from(yyjson_get_str(yyjson_obj_get(yyjson_arr_get(list, 1), "scope"))), STR("ssh upstairspc"));
    yyjson_doc_free(doc);
    buf_drop(&r.body);
    buf_drop(&body);
    buf_drop(&assertion);
    buf_drop(&hash);
    buf_drop(&id);
    world_close(&w);
}

TEST(only_an_approver_device_with_the_request_signed_decides) {
    struct world w;
    world_open(&w, "approver");
    struct reply r;
    struct buf id;
    file(&w, auth_device_azure_request, "nelsonpc", STR("{\"reason\":\"x\"}"), &r, &id);
    buf_drop(&r.body);

    decide(&w, &w.stranger, "dev_stranger", "azure-access", buf_str(&id), "approve", &r);
    CHECK_EQ(r.status, 403U);
    CHECK(has(&r, "reason", "not_approver"));
    buf_drop(&r.body);

    // A decision signed for deny doesn't approve.
    struct authclient_fields f = {};
    authclient_fields_set(&f, STR("decision"), STR("deny"));
    authclient_fields_set(&f, STR("id"), buf_str(&id));
    authclient_fields_set(&f, STR("kind"), STR("azure-access"));
    struct buf hash;
    fields_hash(&f, &hash);
    authclient_fields_drop(&f);
    struct buf assertion;
    assertion_make(&w.approver, "dev_approver", "https://auth.example/api/approvals/decide", buf_str(&hash), "x1",
                   &assertion);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"kind\":\"azure-access\",\"id\":\"%.*s\",\"decision\":\"approve\",\"assertion\":\"%.*s\"}",
               (int)id.len, id.ptr, (int)assertion.len, assertion.ptr);
    call(&w, auth_device_decide, "POST", "/api/approvals/decide", "", STR(""), buf_str(&body), &r);
    CHECK_EQ(r.status, 401U);
    CHECK(has(&r, "reason", "invalid_assertion"));
    buf_drop(&r.body);

    // A demoted administrator's device no longer decides.
    put_user(&w, "u1", "user");
    decide(&w, &w.approver, "dev_approver", "azure-access", buf_str(&id), "approve", &r);
    CHECK_EQ(r.status, 403U);
    CHECK(has(&r, "reason", "not_approver"));
    buf_drop(&r.body);

    // A person's token isn't a machine's.
    const struct auth_pair claims[] = {{STR("role"), STR("admin")}};
    struct buf bearer;
    buf_init(&bearer, alloc_heap());
    buf_put(&bearer, STR("Bearer "));
    int64_t exp = 0;
    struct error err;
    (void)auth_signer_sign_json(w.signer, STR("u1"), issuer, 900, claims, 1, nullptr, 0, &bearer, &exp, &err);
    call(&w, auth_device_azure_request, "POST", "/x", "", buf_str(&bearer), STR("{\"reason\":\"x\"}"), &r);
    CHECK_EQ(r.status, 403U);
    CHECK(has(&r, "reason", "not_machine"));
    buf_drop(&r.body);
    buf_drop(&bearer);
    buf_drop(&body);
    buf_drop(&assertion);
    buf_drop(&hash);
    buf_drop(&id);
    world_close(&w);
}

TEST(an_approved_agent_device_request_makes_the_agents_device) {
    struct world w;
    world_open(&w, "agent");
    struct key agent;
    key_new(&agent);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"public_key_jwk\":%.*s}", (int)agent.jwk.len, agent.jwk.ptr);
    struct reply r;
    struct buf id;
    file(&w, auth_device_agent_request, "nelsonpc", buf_str(&body), &r, &id);
    CHECK_EQ(r.status, 200U);
    CHECK(has(&r, "name", "agent-nelsonpc"));
    buf_drop(&r.body);

    // The PC's own key, filed by mistake, isn't the agents'.
    struct buf again;
    buf_init(&again, alloc_heap());
    buf_format(&again, "{\"public_key_jwk\":%.*s}", (int)w.approver.jwk.len, w.approver.jwk.ptr);
    struct buf other;
    file(&w, auth_device_agent_request, "nelsonpc", buf_str(&again), &r, &other);
    CHECK_EQ(r.status, 400U);
    CHECK(has(&r, "reason", "invalid_request"));
    buf_drop(&r.body);
    buf_drop(&other);

    test_now += 5;
    decide(&w, &w.approver, "dev_approver", "agent-device", buf_str(&id), "approve", &r);
    CHECK_EQ(r.status, 200U);
    CHECK(has(&r, "status", "approved"));
    CHECK(has(&r, "grantExpiresAt", "null"));
    buf_drop(&r.body);

    read_back(&w, auth_device_agent_status, "nelsonpc", "/api/agent-devices/requests/", buf_str(&id), "", &r);
    CHECK_EQ(r.status, 200U);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts(r.body.ptr, r.body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *reg = yyjson_obj_get(yyjson_doc_get_root(doc), "registration");
    str device = str_from(yyjson_get_str(yyjson_obj_get(reg, "device_id")));
    CHECK(str_starts_with(device, STR("dev_")));
    CHECK_STR_EQ(str_from(yyjson_get_str(yyjson_obj_get(reg, "machine_subject"))), STR("device:u1/agent-nelsonpc"));
    CHECK_STR_EQ(str_from(yyjson_get_str(yyjson_obj_get(reg, "token_url"))),
                 STR("https://auth.example/api/auth/device/token"));

    // The device is the request's key, u1's, live.
    struct auth_rec_device dev = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    CHECK_EQ(auth_store_get(w.store, auth_record_device, device, &dev, &version, &found, &err), status_ok);
    CHECK(found);
    CHECK_STR_EQ(dev.name, STR("agent-nelsonpc"));
    CHECK_STR_EQ(dev.user, STR("u1"));
    CHECK(dev.revoked_ms == 0);
    lang_clear(alloc_heap(), &auth_rec_device_desc, &dev);
    yyjson_doc_free(doc);
    buf_drop(&r.body);
    buf_drop(&again);
    buf_drop(&id);
    buf_drop(&body);
    key_drop(&agent);
    world_close(&w);
}

// An approval page's answer to method on path, with cookie and a form body.
static void page(struct world *w, enum auth_device_route route, const char *method, str path, str cookie,
                 str authorization, const char *form, struct auth_server_answer *a) {
    auth_server_answer_drop(a);
    *a = (struct auth_server_answer){};
    buf_init(&a->body, alloc_heap());
    struct auth_server_request req = {.method = str_from(method),
                                      .path = path,
                                      .cookie = cookie,
                                      .authorization = authorization,
                                      .content_type = STR("application/x-www-form-urlencoded"),
                                      .body = str_from(form)};
    auth_devices_answer(w->devices, route, &req, a);
}

static bool says(const struct auth_server_answer *a, uint16_t status, const char *text) {
    bool ok = a->status == status && str_find(buf_str(&a->body), str_from(text)) < a->body.len;
    if (!ok) {
        (void)fprintf(stderr, "wanted %u with %s, got %u %.*s\n", status, text, a->status, (int)a->body.len,
                      a->body.ptr);
    }
    return ok;
}

TEST(an_admin_decides_a_request_on_its_page_and_the_agent_page_takes_no_token) {
    struct world w;
    world_open(&w, "pages");
    struct reply r;
    struct buf id, path, cookie, bearer, where;
    file(&w, auth_device_azure_request, "nelsonpc", STR("{\"reason\":\"rotate <keys>\",\"minutes\":30}"), &r, &id);
    buf_drop(&r.body);
    buf_init(&path, alloc_heap());
    buf_format(&path, "/azure-access/%.*s", (int)id.len, id.ptr);
    buf_init(&where, alloc_heap());
    buf_put(&where, STR("Location: /pc-sign-in?callbackURL="));
    auth_query_escape(&where, buf_str(&path));
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());

    page(&w, auth_device_azure_page, "GET", buf_str(&path), STR(""), STR(""), "", &a);
    CHECK(a.status == 302 && str_find(buf_str(&a.fields), buf_str(&where)) < a.fields.len);
    page(&w, auth_device_azure_page, "POST", buf_str(&path), STR(""), STR(""), "decision=approve", &a);
    CHECK(says(&a, 401, "forbidden"));

    buf_init(&cookie, alloc_heap());
    struct auth_server_answer started = {};
    buf_init(&started.body, alloc_heap());
    struct error err;
    (void)auth_sessions_start(w.sessions, STR("u1"), &started, &err);
    str set = buf_str(&started.fields);
    set = str_slice(set, str_find(set, STR("Set-Cookie: ")) + 12, SIZE_MAX);
    buf_put(&cookie, str_slice(set, 0, str_find(set, STR(";"))));
    auth_server_answer_drop(&started);

    page(&w, auth_device_azure_page, "GET", buf_str(&path), buf_str(&cookie), STR(""), "", &a);
    CHECK(says(&a, 200, "nelsonpc is asking for Azure access for 30 minutes."));
    CHECK(says(&a, 200, "rotate &lt;keys&gt;") && says(&a, 200, "value=\"approve\""));
    page(&w, auth_device_azure_page, "POST", buf_str(&path), buf_str(&cookie), STR(""), "decision=maybe", &a);
    CHECK(says(&a, 400, "invalid decision"));
    page(&w, auth_device_azure_page, "POST", buf_str(&path), buf_str(&cookie), STR(""), "decision=approve", &a);
    CHECK(says(&a, 200, "Approved by ada@example.com: nelsonpc has Azure access until "));
    CHECK(says(&a, 200, "value=\"revoke\""));
    page(&w, auth_device_azure_page, "POST", buf_str(&path), buf_str(&cookie), STR(""), "decision=deny", &a);
    CHECK(says(&a, 409, "Nothing changed: Approved by ada@example.com"));
    page(&w, auth_device_azure_page, "POST", buf_str(&path), buf_str(&cookie), STR(""), "decision=revoke", &a);
    CHECK(says(&a, 200, "Revoked by ada@example.com: no new Azure sign-ins."));
    page(&w, auth_device_azure_page, "GET", STR("/azure-access/aza_nothing"), buf_str(&cookie), STR(""), "", &a);
    CHECK(says(&a, 404, "No Azure access request has that link."));

    // A token that isn't an admin's is refused; the agent device page looks at no token at all.
    machine_bearer(&w, "nelsonpc", &bearer);
    page(&w, auth_device_azure_page, "GET", buf_str(&path), STR(""), buf_str(&bearer), "", &a);
    CHECK(says(&a, 403, "forbidden"));
    page(&w, auth_device_agent_page, "POST", STR("/agent-device/adr_x"), STR(""), buf_str(&bearer),
         "decision=approve", &a);
    CHECK(says(&a, 401, "forbidden"));
    page(&w, auth_device_agent_page, "GET", STR("/agent-device/adr_x"), buf_str(&cookie), STR(""), "", &a);
    CHECK(says(&a, 404, "No agent device request has that link."));

    auth_server_answer_drop(&a);
    buf_drop(&bearer);
    buf_drop(&cookie);
    buf_drop(&where);
    buf_drop(&path);
    buf_drop(&id);
    world_close(&w);
}
