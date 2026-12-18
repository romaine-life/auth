// What ix signs at home in OpenBao's place (src/hometoken.c, src/device.c's home and home-ssh; ix/auth-client's "Who
// signs"), checked by stand-ins for the two that will trust it: a home service, which checks a token as the services
// check OpenBao's (ix/auth-client's verifier: ES256, its issuer's keys at <issuer>/.well-known/keys, its audience and
// device claim); and the cluster's sshd, which takes a certificate by its CA's signature, its principal, its window
// and its extensions, read here as sshd reads them (PROTOCOL.certkeys). Nightly: a whole round through the routes.
#include <test_harness.h>
#include <monocypher-ed25519.h>
#include <psa/crypto.h>
#include <string.h>
#include <yyjson.h>
#include <ssh_world.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static const str issuer = STR("https://auth.example");
static const str home_issuer = STR("https://ix.home.example/home");

static int64_t test_now = 1797000000;

static int64_t test_clock(void *ctx) {
    (void)ctx;
    return test_now;
}

static int64_t test_clock_ns(void *ctx) {
    (void)ctx;
    return test_now * 1'000'000'000;
}

static void quiet(void *ctx, enum logline_level level, str msg, const struct logline_field *fields, size_t count) {
    (void)ctx, (void)level, (void)msg, (void)fields, (void)count;
}

struct world {
    struct buf dir;
    struct auth_store *store;
    struct auth_signer *signer;
    struct auth_trust *users;
    struct auth_sshca *ca;
    struct auth_hometoken *home;
    struct auth_devices *devices;
};

// A P-256 key in SEC1 as converge makes one: its secret and curve alone.
static void home_key_pem(struct buf *out) {
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_EXPORT);
    psa_key_id_t id = 0;
    uint8_t der[51] = {0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20};
    size_t len = 0;
    (void)psa_generate_key(&attrs, &id);
    (void)psa_export_key(id, &der[7], 32, &len);
    (void)psa_destroy_key(id);
    static const uint8_t tail[] = {0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
    memcpy(&der[39], tail, sizeof tail);
    buf_init(out, alloc_heap());
    buf_put(out, STR("-----BEGIN EC PRIVATE KEY-----\n"));
    auth_base64_put(out, (str){(const char *)der, sizeof der}, false);
    buf_put(out, STR("\n-----END EC PRIVATE KEY-----\n"));
}

static void world_open(struct world *w, const char *name) {
    struct error err;
    (void)netclient_crypto_start(&err);
    struct buf temp, leaf;
    buf_init(&temp, alloc_heap());
    buf_init(&leaf, alloc_heap());
    platform_temp_dir(&temp);
    buf_format(&leaf, "auth-home-%s-%u", name, (unsigned)platform_process_id());
    buf_init(&w->dir, alloc_heap());
    platform_path_join(&w->dir, buf_str(&temp), buf_str(&leaf));
    buf_drop(&leaf);
    buf_drop(&temp);
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    if (auth_store_open(alloc_heap(), buf_str(&w->dir), &w->store, &err) != status_ok ||
        auth_signer_generate(issuer, 2048, &w->signer, &err) != status_ok) {
        (void)fprintf(stderr, "no world: %s\n", err.text);
    }
    auth_signer_set_clock(w->signer, test_clock, nullptr);
    w->users = auth_trust_new(nullptr, nullptr);
    auth_trust_set_clock(w->users, test_clock, nullptr);
    auth_trust_signer(w->users, w->signer, issuer);
    auth_trust_set_jose_time(w->users, 0);
    static const char ca_pem[] = "-----BEGIN PRIVATE KEY-----\n"
                                 "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
                                 "-----END PRIVATE KEY-----\n";
    (void)auth_sshca_read(str_from(ca_pem), &w->ca, &err);
    struct buf pem;
    home_key_pem(&pem);
    if (auth_hometoken_read(home_issuer, buf_str(&pem), &w->home, &err) != status_ok) {
        (void)fprintf(stderr, "no home key: %s\n", err.text);
    }
    buf_drop(&pem);
    w->devices = auth_devices_new(&(struct auth_devices_options){
        .store = w->store, .signer = w->signer, .users = w->users, .ssh_ca = w->ca, .home = w->home, .log = quiet});
    auth_devices_set_clock(w->devices, test_clock, nullptr);
}

static void world_close(struct world *w) {
    auth_devices_free(w->devices);
    auth_hometoken_free(w->home);
    auth_sshca_free(w->ca);
    auth_trust_free(w->users);
    auth_signer_free(w->signer);
    auth_store_close(w->store);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    buf_drop(&w->dir);
}

static void put_admin(struct world *w) {
    struct auth_rec_user u = {.email = STR("ada@example.com"), .name = STR("Ada"), .role = STR("admin"), .apps = STR("{}")};
    struct auth_store_put put = {.record = auth_record_user, .key = STR("u1"), .msg = &u};
    enum house_result r;
    struct buf why;
    buf_init(&why, alloc_heap());
    struct error err;
    (void)auth_store_change(w->store, &put, 1, &r, &why, &err);
    buf_drop(&why);
}

struct reply {
    uint16_t status;
    struct buf body;
};

static void call(struct world *w, enum auth_device_route route, str authorization, str body, struct reply *r) {
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct auth_server_request req = {.method = STR("POST"), .path = STR("/x"), .authorization = authorization, .body = body};
    auth_devices_answer(w->devices, route, &req, &a);
    r->status = a.status;
    r->body = a.body;
}

static void member(const struct reply *r, const char *name, struct buf *out) {
    buf_clear(out);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts(r->body.ptr, r->body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *v = doc != nullptr ? yyjson_obj_get(yyjson_doc_get_root(doc), name) : nullptr;
    if (yyjson_is_str(v)) {
        buf_put(out, (str){yyjson_get_str(v), yyjson_get_len(v)});
    }
    yyjson_doc_free(doc);
}

// The machine: its P-256 key, enrolled as name for u1; its device id.
struct machine {
    psa_key_id_t key;
    struct buf id;
};

static void machine_enroll(struct world *w, const char *name, struct machine *m) {
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    (void)psa_generate_key(&attrs, &m->key);
    uint8_t point[65];
    size_t len = 0;
    (void)psa_export_public_key(m->key, point, sizeof point, &len);
    struct buf body, bearer;
    buf_init(&body, alloc_heap());
    buf_init(&bearer, alloc_heap());
    buf_format(&body, "{\"name\":\"%s\",\"public_key_jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"", name);
    auth_base64_put(&body, (str){(const char *)&point[1], 32}, true);
    buf_put(&body, STR("\",\"y\":\""));
    auth_base64_put(&body, (str){(const char *)&point[33], 32}, true);
    buf_put(&body, STR("\"}}"));
    const struct auth_pair claims[] = {{STR("role"), STR("admin")}, {STR("email"), STR("ada@example.com")}};
    buf_put(&bearer, STR("Bearer "));
    int64_t exp = 0;
    struct error err;
    (void)auth_signer_sign_json(w->signer, STR("u1"), issuer, 3600, claims, 2, nullptr, 0, &bearer, &exp, &err);
    struct reply r;
    call(w, auth_device_enroll, buf_str(&bearer), buf_str(&body), &r);
    buf_init(&m->id, alloc_heap());
    member(&r, "device_id", &m->id);
    buf_drop(&r.body);
    buf_drop(&bearer);
    buf_drop(&body);
}

static void machine_drop(struct machine *m) {
    (void)psa_destroy_key(m->key);
    buf_drop(&m->id);
}

// Asks the token route for fields (a JSON object's members, keys in order, as ix/auth-client sorts them), with an
// assertion bound to them by request_hash, as ix/auth-client's exchange makes it.
static void ask(struct world *w, const struct machine *m, const char *jti, const char *fields, struct reply *r) {
    struct buf object, hash, header, payload, assertion, body;
    struct buf *bufs[] = {&object, &hash, &header, &payload, &assertion, &body};
    for (size_t i = 0; i < 6; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    buf_format(&object, "{%s}", fields);
    uint8_t digest[32];
    size_t len = 0;
    (void)psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)object.ptr, object.len, digest, sizeof digest, &len);
    for (size_t i = 0; i < len; i++) {
        buf_format(&hash, "%02x", digest[i]);
    }
    buf_format(&header, "{\"alg\":\"ES256\",\"kid\":\"%.*s\",\"typ\":\"JWT\"}", (int)m->id.len, m->id.ptr);
    buf_format(&payload,
               "{\"iss\":\"%.*s\",\"sub\":\"%.*s\",\"aud\":\"https://auth.example/api/auth/device/token\",\"iat\":%lld,"
               "\"exp\":%lld,\"jti\":\"%s\",\"request_hash\":\"%.*s\"}",
               (int)m->id.len, m->id.ptr, (int)m->id.len, m->id.ptr, (long long)test_now, (long long)(test_now + 60),
               jti, (int)hash.len, hash.ptr);
    auth_base64_put(&assertion, buf_str(&header), true);
    buf_put_byte(&assertion, '.');
    auth_base64_put(&assertion, buf_str(&payload), true);
    uint8_t sig[64];
    (void)psa_sign_message(m->key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)assertion.ptr, assertion.len, sig,
                           sizeof sig, &len);
    buf_put_byte(&assertion, '.');
    auth_base64_put(&assertion, (str){(const char *)sig, len}, true);
    buf_format(&body, "{\"assertion\":\"%.*s\",%s}", (int)assertion.len, assertion.ptr, fields);
    call(w, auth_device_token, STR(""), buf_str(&body), r);
    for (size_t i = 0; i < 6; i++) {
        buf_drop(bufs[i]);
    }
}

// ---- the stand-in service: it reads the issuer's keys where it reads OpenBao's

STATUS static enum status service_fetch(void *ctx, str url, struct buf *out, struct error *err) {
    const struct world *w = ctx;
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "%.*s/.well-known/keys", (int)home_issuer.len, home_issuer.ptr);
    bool known = str_eq(url, buf_str(&want));
    buf_drop(&want);
    if (!known) {
        error_set(err, "no keys at %.*s", (int)url.len, url.ptr);
        return status_failed;
    }
    auth_hometoken_jwks(w->home, out);
    return status_ok;
}

static void service_report(void *ctx, str why) {
    (void)ctx;
    (void)fprintf(stderr, "service: %.*s\n", (int)why.len, why.ptr);
}

TEST(a_service_that_checks_openbaos_tokens_takes_ixs_by_its_issuer_and_keys) {
    struct world w;
    world_open(&w, "token");
    put_admin(&w);
    struct machine m;
    machine_enroll(&w, "nelsonpc", &m);
    CHECK(m.id.len > 0);

    struct reply r;
    ask(&w, &m, "t1", "\"audience\":\"home\",\"role\":\"kb\"", &r);
    CHECK_EQ(r.status, 200U);
    struct buf token, v;
    buf_init(&token, alloc_heap());
    buf_init(&v, alloc_heap());
    member(&r, "token", &token);
    member(&r, "audience", &v);
    CHECK_STR_EQ(buf_str(&v), STR("kb"));
    buf_drop(&r.body);

    // kb's check: its audience, ix's issuer, the device it names.
    struct authclient_verifier *kb =
        authclient_verifier_new(home_issuer, STR("kb"), service_fetch, &w, service_report, nullptr);
    authclient_verifier_set_clock(kb, test_clock_ns, nullptr);
    struct buf device;
    buf_init(&device, alloc_heap());
    struct error err;
    CHECK_EQ(authclient_verifier_device(kb, buf_str(&token), &device, &err), status_ok);
    CHECK_STR_EQ(buf_str(&device), STR("nelsonpc"));
    // Another service's token isn't kb's.
    struct authclient_verifier *shows =
        authclient_verifier_new(home_issuer, STR("shows"), service_fetch, &w, service_report, nullptr);
    authclient_verifier_set_clock(shows, test_clock_ns, nullptr);
    buf_clear(&device);
    CHECK_EQ(authclient_verifier_device(shows, buf_str(&token), &device, &err), status_failed);
    // It lasts kb's five minutes, as OpenBao's did.
    test_now += 301 + 60;
    buf_clear(&device);
    CHECK_EQ(authclient_verifier_device(kb, buf_str(&token), &device, &err), status_failed);
    test_now -= 301 + 60;

    // fzt-frontend's carries the machine's owner, as its template did.
    ask(&w, &m, "t2", "\"audience\":\"home\",\"role\":\"fzt-frontend\"", &r);
    CHECK_EQ(r.status, 200U);
    member(&r, "token", &token);
    buf_drop(&r.body);
    struct authclient_claims claims;
    CHECK_EQ(authclient_parse_claims(buf_str(&token), &claims, &err), status_ok);
    CHECK_STR_EQ(buf_str(&claims.iss), home_issuer);
    CHECK_STR_EQ(buf_str(&claims.fzt_owner_sub), STR("u1"));
    CHECK_STR_EQ(buf_str(&claims.device), STR("nelsonpc"));
    authclient_claims_drop(&claims);

    // A role no line names isn't signed.
    ask(&w, &m, "t3", "\"audience\":\"home\",\"role\":\"tuimail-backup\"", &r);
    CHECK_EQ(r.status, 400U);
    buf_drop(&r.body);

    authclient_verifier_free(shows);
    authclient_verifier_free(kb);
    buf_drop(&device);
    buf_drop(&v);
    buf_drop(&token);
    machine_drop(&m);
    world_close(&w);
}

// ---- the stand-in sshd: a user certificate, read as sshd reads one

static bool wire_u32(str *p, uint32_t *n) {
    if (p->len < 4) {
        return false;
    }
    const uint8_t *b = (const uint8_t *)p->ptr;
    *n = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
    *p = str_slice(*p, 4, SIZE_MAX);
    return true;
}

static bool wire_u64(str *p, uint64_t *n) {
    uint32_t hi = 0, lo = 0;
    bool ok = wire_u32(p, &hi) && wire_u32(p, &lo);
    *n = (uint64_t)hi << 32 | lo;
    return ok;
}

static bool wire_string(str *p, str *s) {
    uint32_t n = 0;
    if (!wire_u32(p, &n) || p->len < n) {
        return false;
    }
    *s = str_slice(*p, 0, n);
    *p = str_slice(*p, n, SIZE_MAX);
    return true;
}

// Whether sshd, trusting only ca (the key's 32 bytes) for principal, lets the certificate line in for the user key
// now; its extensions, as names one after another, into extensions.
static bool sshd_takes(str line, const uint8_t ca[32], const uint8_t user[32], str principal, int64_t now,
                       struct buf *extensions) {
    struct buf blob;
    buf_init(&blob, alloc_heap());
    size_t space = str_find(line, STR(" "));
    bool ok = str_eq(str_slice(line, 0, space), STR("ssh-ed25519-cert-v01@openssh.com")) &&
              auth_base64_decode(str_slice(line, space + 1, SIZE_MAX), false, &blob);
    str p = buf_str(&blob), kind = {}, nonce = {}, key = {}, id = {}, names = {}, crit = {}, ext = {}, reserved = {},
        signer = {}, signature = {};
    uint64_t serial = 0, after = 0, before = 0;
    uint32_t type = 0;
    ok = ok && wire_string(&p, &kind) && wire_string(&p, &nonce) && wire_string(&p, &key) && wire_u64(&p, &serial) &&
         wire_u32(&p, &type) && wire_string(&p, &id) && wire_string(&p, &names) && wire_u64(&p, &after) &&
         wire_u64(&p, &before) && wire_string(&p, &crit) && wire_string(&p, &ext) && wire_string(&p, &reserved) &&
         wire_string(&p, &signer);
    size_t signed_len = blob.len - p.len;
    ok = ok && wire_string(&p, &signature) && p.len == 0;
    // A user certificate for this key, its signer the CA trusted.
    str signer_kind = {}, signer_key = {}, sig_kind = {}, sig = {};
    ok = ok && type == 1 && key.len == 32 && memcmp(key.ptr, user, 32) == 0 && wire_string(&signer, &signer_kind) &&
         wire_string(&signer, &signer_key) && signer_key.len == 32 && memcmp(signer_key.ptr, ca, 32) == 0 &&
         wire_string(&signature, &sig_kind) && wire_string(&signature, &sig) && sig.len == 64 &&
         crypto_ed25519_check((const uint8_t *)sig.ptr, ca, (const uint8_t *)blob.ptr, signed_len) == 0;
    // In its window, and naming the principal.
    ok = ok && (uint64_t)now >= after && (uint64_t)now < before && crit.len == 0;
    bool named = false;
    str n = {};
    while (ok && names.len > 0 && wire_string(&names, &n)) {
        named = named || str_eq(n, principal);
    }
    ok = ok && named;
    str e = {}, data = {};
    while (ok && ext.len > 0 && wire_string(&ext, &e) && wire_string(&ext, &data)) {
        buf_put(extensions, e);
        buf_put_byte(extensions, ' ');
    }
    buf_drop(&blob);
    return ok;
}

TEST(the_clusters_sshd_takes_ixs_certificate_for_nelson_for_a_week) {
    struct world w;
    world_open(&w, "ssh");
    put_admin(&w);
    struct machine m;
    machine_enroll(&w, "nelsonpc", &m);
    struct ssh_world_key user;
    struct error err;
    CHECK_EQ(ssh_world_key_generate(&user, &err), status_ok);
    struct buf pub;
    buf_init(&pub, alloc_heap());
    ssh_world_key_public_line(&user, STR(""), &pub);
    while (pub.len > 0 && (pub.ptr[pub.len - 1] == '\n' || pub.ptr[pub.len - 1] == ' ')) {
        pub.len--;
    }

    struct buf fields;
    buf_init(&fields, alloc_heap());
    buf_put(&fields, STR("\"audience\":\"home-ssh\",\"public_key\":"));
    auth_json_string(&fields, buf_str(&pub));
    buf_put(&fields, STR(",\"role\":\"cluster\""));
    buf_put_byte(&fields, '\0');
    struct reply r;
    ask(&w, &m, "s1", fields.ptr, &r);
    CHECK_EQ(r.status, 200U);
    struct buf cert, v;
    buf_init(&cert, alloc_heap());
    buf_init(&v, alloc_heap());
    member(&r, "certificate", &cert);
    member(&r, "principal", &v);
    CHECK_STR_EQ(buf_str(&v), STR("nelson"));
    buf_drop(&r.body);

    // The CA the hosts trust: auth's own, its public half as /api/ssh/ca says it.
    struct buf ca_line, ca_blob;
    buf_init(&ca_line, alloc_heap());
    buf_init(&ca_blob, alloc_heap());
    auth_sshca_public_line(w.ca, issuer, &ca_line);
    str b64 = str_slice(buf_str(&ca_line), 12, SIZE_MAX);
    b64 = str_slice(b64, 0, str_find(b64, STR(" ")));
    CHECK(auth_base64_decode(b64, false, &ca_blob));
    CHECK_EQ(ca_blob.len, 51U);
    const uint8_t *ca = (const uint8_t *)&ca_blob.ptr[19];

    struct buf ext;
    buf_init(&ext, alloc_heap());
    CHECK(sshd_takes(buf_str(&cert), ca, user.public_key, STR("nelson"), test_now, &ext));
    CHECK_STR_EQ(buf_str(&ext), STR("permit-port-forwarding permit-pty "));
    // nelson's alone, and a week: no other login, and not after.
    buf_clear(&ext);
    CHECK(!sshd_takes(buf_str(&cert), ca, user.public_key, STR("root"), test_now, &ext));
    CHECK(sshd_takes(buf_str(&cert), ca, user.public_key, STR("nelson"), test_now + 168 * 3600 - 1, &ext));
    CHECK(!sshd_takes(buf_str(&cert), ca, user.public_key, STR("nelson"), test_now + 168 * 3600, &ext));
    // Another CA's sshd doesn't take it.
    uint8_t other[32];
    memcpy(other, ca, 32);
    other[0] ^= 1;
    CHECK(!sshd_takes(buf_str(&cert), other, user.public_key, STR("nelson"), test_now, &ext));

    buf_drop(&ext);
    buf_drop(&ca_blob);
    buf_drop(&ca_line);
    buf_drop(&v);
    buf_drop(&cert);
    buf_drop(&fields);
    buf_drop(&pub);
    ssh_world_key_wipe(&user);
    machine_drop(&m);
    world_close(&w);
}
