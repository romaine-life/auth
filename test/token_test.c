// Tokens (src/token.c, src/signer.c, ORD-1174; ix/source's tests of ORD-1173, moved with the code):
// base64url and RSA's public keys, the signer and what it publishes, tokens checked against a signer
// and against key sets read through fetch (RS256 and ES256), each refusal, the key set read again
// only for a key it lacks, and rules and public targets.
#include <test_harness.h>

#include "../src/auth_internal.h"

#include <netclient.h>
#include <psa/crypto.h>
#include <yyjson.h>

static const char issuer_url[] = "https://source.example";

// One signer for the whole run (a 2048-bit key takes a while to make), freed at exit before
// ix/base's leak list is read (registered after it, so run before it).
static struct auth_signer *the_signer = nullptr;

static void test_signer_free(void) {
    auth_signer_free(the_signer);
    the_signer = nullptr;
}

static struct auth_signer *test_signer(void) {
    if (the_signer == nullptr) {
        struct error err;
        if (auth_signer_generate(str_from(issuer_url), 2048, &the_signer, &err) != status_ok ||
            atexit(test_signer_free) != 0) {
            (void)fprintf(stderr, "no signer: %s\n", err.text);
            abort();
        }
    }
    return the_signer;
}

// A clock the test sets.
static int64_t test_now = 1'800'000'000;
static int64_t test_clock(void *ctx) {
    (void)ctx;
    return test_now;
}

static void sign(str sub, str aud, int64_t ttl, const struct auth_pair *claims, size_t count, struct buf *out) {
    struct error err;
    buf_clear(out);
    auth_signer_set_clock(test_signer(), test_clock, nullptr);
    CHECK(auth_signer_sign(test_signer(), sub, aud, ttl, claims, count, out, &err) == status_ok);
}

TEST(base64_written_and_base64url_read_strictly) {
    struct buf out;
    buf_init(&out, alloc_heap());
    str cases[] = {STR(""), STR("f"), STR("fo"), STR("foo"), STR("foob"), STR("fooba"), STR("foobar")};
    const char *std[] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
    const char *url[] = {"", "Zg", "Zm8", "Zm9v", "Zm9vYg", "Zm9vYmE", "Zm9vYmFy"};
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        buf_clear(&out);
        auth_base64_put(&out, cases[i], false);
        CHECK_STR_EQ(buf_str(&out), str_from(std[i]));
        buf_clear(&out);
        auth_base64_put(&out, cases[i], true);
        CHECK_STR_EQ(buf_str(&out), str_from(url[i]));
        buf_clear(&out);
        CHECK(auth_base64url_strict(str_from(url[i]), &out));
        CHECK_STR_EQ(buf_str(&out), cases[i]);
    }
    buf_clear(&out);
    auth_base64_put(&out, STR("\xfb\xff"), true);
    CHECK_STR_EQ(buf_str(&out), STR("-_8"));
    // Stray bits after the last character ("Zh" is "Zg" with one set) make a second spelling.
    const char *bad_url[] = {"Z", "Zg=", "Zh", "a+b", "a/b", "a b"};
    for (size_t i = 0; i < sizeof bad_url / sizeof bad_url[0]; i++) {
        buf_clear(&out);
        CHECK(!auth_base64url_strict(str_from(bad_url[i]), &out));
        CHECK_EQ(out.len, (size_t)0);
    }
    buf_drop(&out);
}

TEST(rsa_public_keys_are_der_both_ways) {
    struct buf der;
    buf_init(&der, alloc_heap());
    // A modulus whose first bit is set takes a zero in front; the exponent 65537 doesn't.
    auth_rsa_public_der(STR("\x00\x80\x01"), STR("\x01\x00\x01"), &der);
    CHECK_STR_EQ(buf_str(&der), STR("\x30\x0a\x02\x03\x00\x80\x01\x02\x03\x01\x00\x01"));
    str n;
    str e;
    CHECK(auth_rsa_public_parse(buf_str(&der), &n, &e));
    CHECK_STR_EQ(n, STR("\x80\x01"));
    CHECK_STR_EQ(e, STR("\x01\x00\x01"));
    // A long modulus takes a long length.
    struct buf big;
    buf_init(&big, alloc_heap());
    for (int i = 0; i < 256; i++) {
        buf_put_byte(&big, (char)(0xc0 + (i % 7)));
    }
    buf_clear(&der);
    auth_rsa_public_der(buf_str(&big), STR("\x03"), &der);
    CHECK(auth_rsa_public_parse(buf_str(&der), &n, &e));
    CHECK_STR_EQ(n, buf_str(&big));
    CHECK_STR_EQ(e, STR("\x03"));
    // Not one SEQUENCE of two positive INTEGERs.
    CHECK(!auth_rsa_public_parse(STR("\x30\x03\x02\x01\x05"), &n, &e));
    CHECK(!auth_rsa_public_parse(STR("\x30\x06\x02\x01\x05\x02\x01\x85"), &n, &e));
    CHECK(!auth_rsa_public_parse(STR("\x30\x06\x02\x01\x05\x02\x01\x05\x00"), &n, &e));
    CHECK(!auth_rsa_public_parse(STR("\x30\x07\x02\x01\x05\x02\x01"), &n, &e));
    buf_drop(&big);
    buf_drop(&der);
}

// The text of name in the JSON object text, or "" (a string's value only).
static void json_member(str text, const char *name, struct buf *out) {
    buf_clear(out);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)text.ptr, text.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    CHECK(doc != nullptr);
    yyjson_val *v = yyjson_obj_get(yyjson_doc_get_root(doc), name);
    if (yyjson_is_str(v)) {
        buf_put(out, (str){yyjson_get_str(v), yyjson_get_len(v)});
    }
    yyjson_doc_free(doc);
}

TEST(the_signer_publishes_its_issuer_and_key) {
    struct auth_signer *s = test_signer();
    CHECK_STR_EQ(auth_signer_issuer(s), str_from(issuer_url));
    struct buf doc;
    buf_init(&doc, alloc_heap());
    struct buf v;
    buf_init(&v, alloc_heap());
    auth_signer_discovery(s, &doc);
    json_member(buf_str(&doc), "issuer", &v);
    CHECK_STR_EQ(buf_str(&v), STR("https://source.example"));
    json_member(buf_str(&doc), "jwks_uri", &v);
    CHECK_STR_EQ(buf_str(&v), STR("https://source.example/.well-known/jwks.json"));
    CHECK(str_find(buf_str(&doc), STR("\"id_token_signing_alg_values_supported\":[\"RS256\"]")) < doc.len);

    buf_clear(&doc);
    auth_signer_jwks(s, &doc);
    CHECK(str_find(buf_str(&doc), STR("\"kty\":\"RSA\"")) < doc.len);
    CHECK(str_find(buf_str(&doc), STR("\"e\":\"AQAB\"")) < doc.len);
    struct buf kid;
    buf_init(&kid, alloc_heap());
    buf_put(&kid, STR("\"kid\":\""));
    buf_put(&kid, auth_signer_kid(s));
    CHECK(str_find(buf_str(&doc), buf_str(&kid)) < doc.len);
    // The kid is a SHA-256 thumbprint: 32 bytes in base64url.
    CHECK_EQ(auth_signer_kid(s).len, (size_t)43);

    // Its key kept as PEM and read back is the same key, so the same kid; a trailing '/' on the
    // issuer is dropped.
    struct buf pem;
    buf_init(&pem, alloc_heap());
    struct error err;
    CHECK(auth_signer_pem(s, &pem, &err) == status_ok);
    CHECK(str_starts_with(buf_str(&pem), STR("-----BEGIN RSA PRIVATE KEY-----\n")));
    struct auth_signer *again = nullptr;
    CHECK(auth_signer_load(STR("https://source.example/"), buf_str(&pem), &again, &err) == status_ok);
    CHECK_STR_EQ(auth_signer_kid(again), auth_signer_kid(s));
    CHECK_STR_EQ(auth_signer_issuer(again), str_from(issuer_url));
    auth_signer_free(again);

    CHECK(auth_signer_load(str_from(issuer_url), STR("not a key"), &again, &err) == status_failed);
    CHECK(again == nullptr);
    CHECK(auth_signer_generate(str_from(issuer_url), 1024, &again, &err) == status_failed);
    buf_drop(&pem);
    buf_drop(&kid);
    buf_drop(&v);
    buf_drop(&doc);
}

TEST(a_token_the_signer_signs_passes_and_carries_its_claims) {
    struct auth_trust *t = auth_trust_new(nullptr, nullptr);
    auth_trust_set_clock(t, test_clock, nullptr);
    auth_trust_signer(t, test_signer(), STR("source"));
    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    const struct auth_pair claims[] = {{STR("repository"), STR("ix/source")}, {STR("ref"), STR("refs/heads/main")}};
    sign(STR("change:42"), STR("source"), 600, claims, 2, &jwt);
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct error err;
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_ok);
    CHECK_STR_EQ(buf_str(&token.iss), str_from(issuer_url));
    str v;
    CHECK(auth_token_claim(&token, STR("sub"), &v));
    CHECK_STR_EQ(v, STR("change:42"));
    CHECK(auth_token_claim(&token, STR("repository"), &v));
    CHECK_STR_EQ(v, STR("ix/source"));
    CHECK(auth_token_claim(&token, STR("exp"), &v));
    CHECK_STR_EQ(v, STR("1800000600"));
    CHECK(auth_token_claim(&token, STR("jti"), &v));
    CHECK_EQ(v.len, (size_t)32);

    // Its time: past exp by more than the leeway, it is refused; within it, not.
    test_now += 600 + auth_token_leeway_s;
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_ok);
    test_now += 1;
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_failed);
    CHECK(str_find(error_text(&err), STR("expired")) < SIZE_MAX);
    CHECK_EQ(token.len, (size_t)0);
    test_now -= 601 + auth_token_leeway_s;
    // Signed later than now (a clock ahead): refused past the leeway.
    test_now += 120;
    sign(STR("change:42"), STR("source"), 600, nullptr, 0, &jwt);
    test_now -= 120;
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_failed);

    // For another audience.
    sign(STR("change:42"), STR("api://AzureADTokenExchange"), 600, nullptr, 0, &jwt);
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_failed);
    CHECK(str_find(error_text(&err), STR("isn't for source")) < SIZE_MAX);

    // A claim the signer sets itself can't be given.
    const struct auth_pair own[] = {{STR("iss"), STR("someone")}};
    CHECK(auth_signer_sign(test_signer(), STR("x"), STR("source"), 600, own, 1, &jwt, &err) == status_failed);
    auth_token_drop(&token);
    buf_drop(&jwt);
    auth_trust_free(t);
}

// jwt with its header or payload replaced by text, signature kept.
static void replace_part(struct buf *jwt, int part, str text) {
    str all = buf_str(jwt);
    size_t d1 = str_find(all, STR("."));
    size_t d2 = d1 + 1 + str_find(str_slice(all, d1 + 1, SIZE_MAX), STR("."));
    struct buf out;
    buf_init(&out, alloc_heap());
    if (part == 0) {
        auth_base64_put(&out, text, true);
        buf_put(&out, str_slice(all, d1, SIZE_MAX));
    } else {
        buf_put(&out, str_slice(all, 0, d1 + 1));
        auth_base64_put(&out, text, true);
        buf_put(&out, str_slice(all, d2, SIZE_MAX));
    }
    buf_clear(jwt);
    buf_put(jwt, buf_str(&out));
    buf_drop(&out);
}

TEST(a_token_changed_or_unsigned_is_refused) {
    struct auth_trust *t = auth_trust_new(nullptr, nullptr);
    auth_trust_set_clock(t, test_clock, nullptr);
    auth_trust_signer(t, test_signer(), STR("source"));
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct error err;
    struct buf jwt;
    buf_init(&jwt, alloc_heap());

    // Its claims changed under the signature.
    sign(STR("change:42"), STR("source"), 600, nullptr, 0, &jwt);
    replace_part(&jwt, 1,
                 STR("{\"iss\":\"https://source.example\",\"sub\":\"change:43\",\"aud\":\"source\",\"exp\":1800000600}"));
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_failed);
    CHECK(str_find(error_text(&err), STR("signature")) < SIZE_MAX);

    // alg none, and HS256 (a key's public half as a shared secret).
    const char *headers[] = {"{\"alg\":\"none\"}", "{\"alg\":\"HS256\"}", "{\"alg\":\"RS256\",\"crit\":[\"x\"]}"};
    for (size_t i = 0; i < sizeof headers / sizeof headers[0]; i++) {
        sign(STR("change:42"), STR("source"), 600, nullptr, 0, &jwt);
        replace_part(&jwt, 0, str_from(headers[i]));
        CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_failed);
    }
    // ES256 named where the issuer signs RS256.
    sign(STR("change:42"), STR("source"), 600, nullptr, 0, &jwt);
    replace_part(&jwt, 0, STR("{\"alg\":\"ES256\"}"));
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_failed);

    // Not a JWT at all.
    const char *junk[] = {"", "a", "a.b", "a.b.c.d", "!!.??.**", "e30.e30.", "e30.e30.e30"};
    for (size_t i = 0; i < sizeof junk / sizeof junk[0]; i++) {
        CHECK(auth_trust_check(t, str_from(junk[i]), &token, &err) == status_failed);
    }

    // Another issuer's token, and one with no expiry.
    sign(STR("change:42"), STR("source"), 600, nullptr, 0, &jwt);
    replace_part(&jwt, 1, STR("{\"iss\":\"https://other.example\",\"aud\":\"source\",\"exp\":1800000600}"));
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_failed);
    CHECK(str_find(error_text(&err), STR("doesn't trust")) < SIZE_MAX);
    buf_drop(&jwt);
    auth_token_drop(&token);
    auth_trust_free(t);
}

// An issuer outside: its key set served through fetch, counted.
struct issuer_keys {
    struct buf jwks;
    int reads;
    bool broken;
};

STATUS static enum status fetch_keys(void *ctx, str url, struct buf *out, struct error *err) {
    struct issuer_keys *k = ctx;
    k->reads++;
    if (k->broken || !str_eq(url, STR("https://bao.example/v1/identity/oidc/.well-known/keys"))) {
        error_set(err, "connection refused");
        return status_failed;
    }
    buf_put(out, buf_str(&k->jwks));
    return status_ok;
}

// An ES256 key in the key store, in *id, its JWK in jwk (kid "ec-1").
static void ec_key(struct buf *jwk, psa_key_id_t *out) {
    struct error err;
    CHECK(netclient_crypto_start(&err) == status_ok);
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_key_id_t id = 0;
    CHECK_EQ(psa_generate_key(&attrs, &id), PSA_SUCCESS);
    uint8_t point[65];
    size_t len = 0;
    CHECK_EQ(psa_export_public_key(id, point, sizeof point, &len), PSA_SUCCESS);
    CHECK_EQ(len, (size_t)65);
    buf_put(jwk, STR("{\"kty\":\"EC\",\"crv\":\"P-256\",\"use\":\"sig\",\"kid\":\"ec-1\",\"x\":\""));
    auth_base64_put(jwk, (str){(const char *)&point[1], 32}, true);
    buf_put(jwk, STR("\",\"y\":\""));
    auth_base64_put(jwk, (str){(const char *)&point[33], 32}, true);
    buf_put(jwk, STR("\"}"));
    *out = id;
}

// A token of payload signed ES256 with key, kid "ec-1", in out.
static void es256(psa_key_id_t key, str payload, struct buf *out) {
    buf_clear(out);
    auth_base64_put(out, STR("{\"alg\":\"ES256\",\"kid\":\"ec-1\",\"typ\":\"JWT\"}"), true);
    buf_put_byte(out, '.');
    auth_base64_put(out, payload, true);
    uint8_t sig[64];
    size_t len = 0;
    CHECK_EQ(psa_sign_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)out->ptr, out->len, sig, sizeof sig,
                              &len),
             PSA_SUCCESS);
    buf_put_byte(out, '.');
    auth_base64_put(out, (str){(const char *)sig, len}, true);
}

TEST(an_outside_issuers_keys_are_read_through_fetch_and_again_only_for_a_new_key) {
    struct issuer_keys k = {};
    buf_init(&k.jwks, alloc_heap());
    struct buf ec;
    buf_init(&ec, alloc_heap());
    psa_key_id_t key = 0;
    ec_key(&ec, &key);
    // OpenBao's set holds an ES256 key and one of a kind source passes over.
    buf_put(&k.jwks, STR("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"AAAA\",\"kid\":\"ed\"},"));
    buf_put(&k.jwks, buf_str(&ec));
    buf_put(&k.jwks, STR("]}"));

    struct auth_trust *t = auth_trust_new(fetch_keys, &k);
    auth_trust_set_clock(t, test_clock, nullptr);
    str bao = STR("https://bao.example/v1/identity/oidc");
    auth_trust_issuer(t, bao, STR("source"), STR("https://bao.example/v1/identity/oidc/.well-known/keys"));
    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    es256(key,
          STR("{\"iss\":\"https://bao.example/v1/identity/oidc\",\"sub\":\"0c1d\",\"aud\":[\"other\",\"source\"],"
              "\"exp\":1800000300,\"iat\":1800000000,\"device\":\"nelsonpc\",\"apps\":{\"fzt\":{\"owner_sub\":\"n\"}},"
              "\"groups\":[\"a\",\"b\"],\"admin\":true}"),
          &jwt);
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct error err;
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_ok);
    CHECK_EQ(k.reads, 1);
    str v;
    CHECK(auth_token_claim(&token, STR("device"), &v));
    CHECK_STR_EQ(v, STR("nelsonpc"));
    CHECK(auth_token_claim(&token, STR("apps.fzt.owner_sub"), &v));
    CHECK_STR_EQ(v, STR("n"));
    CHECK(auth_token_claim(&token, STR("admin"), &v));
    CHECK_STR_EQ(v, STR("true"));
    size_t groups = 0;
    for (size_t i = 0; i < token.len; i++) {
        groups += str_eq(buf_str(&token.claims[i].name), STR("groups")) ? 1 : 0;
    }
    CHECK_EQ(groups, (size_t)2);

    // Held keys are used without reading again.
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_ok);
    CHECK_EQ(k.reads, 1);

    // A token naming a key the set doesn't have reads it again, but not within
    // auth_keys_refresh_s of the last read.
    struct buf other;
    buf_init(&other, alloc_heap());
    buf_put(&other, buf_str(&jwt));
    replace_part(&other, 0, STR("{\"alg\":\"ES256\",\"kid\":\"ec-2\"}"));
    CHECK(auth_trust_check(t, buf_str(&other), &token, &err) == status_failed);
    CHECK_EQ(k.reads, 1);
    test_now += auth_keys_refresh_s;
    CHECK(auth_trust_check(t, buf_str(&other), &token, &err) == status_failed);
    CHECK_EQ(k.reads, 2);
    CHECK(auth_trust_check(t, buf_str(&other), &token, &err) == status_failed);
    CHECK_EQ(k.reads, 2);
    test_now -= auth_keys_refresh_s;
    CHECK(str_find(error_text(&err), STR("doesn't have")) < SIZE_MAX);
    buf_drop(&other);

    // A key set that can't be read says so.
    struct auth_trust *down = auth_trust_new(fetch_keys, &k);
    auth_trust_set_clock(down, test_clock, nullptr);
    auth_trust_issuer(down, bao, STR("source"), STR("https://bao.example/v1/identity/oidc/.well-known/keys"));
    k.broken = true;
    CHECK(auth_trust_check(down, buf_str(&jwt), &token, &err) == status_failed);
    CHECK(str_find(error_text(&err), STR("connection refused")) < SIZE_MAX);
    auth_trust_free(down);

    (void)psa_destroy_key(key);
    auth_token_drop(&token);
    buf_drop(&jwt);
    auth_trust_free(t);
    buf_drop(&ec);
    buf_drop(&k.jwks);
}

TEST(an_outside_issuers_rs256_keys_are_read_from_its_set) {
    // auth.romaine.life's set, as an RS256 issuer serves it: the signer's own JWKS stands in.
    struct issuer_keys k = {};
    buf_init(&k.jwks, alloc_heap());
    auth_signer_jwks(test_signer(), &k.jwks);
    struct auth_trust *t = auth_trust_new(fetch_keys, &k);
    auth_trust_set_clock(t, test_clock, nullptr);
    auth_trust_issuer(t, str_from(issuer_url), STR("source"), STR("https://bao.example/v1/identity/oidc/.well-known/keys"));
    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    sign(STR("nelson"), STR("source"), 600, nullptr, 0, &jwt);
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct error err;
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_ok);
    CHECK_EQ(k.reads, 1);
    auth_token_drop(&token);
    buf_drop(&jwt);
    auth_trust_free(t);
    buf_drop(&k.jwks);
}

// A token of iss with claims, as auth_trust_check gives one.
static void token_of(struct auth_token *t, const char *iss, const struct auth_pair *claims, size_t count) {
    auth_token_init(t, alloc_heap());
    buf_put(&t->iss, str_from(iss));
    for (size_t i = 0; i < count; i++) {
        if (t->len == t->cap) {
            size_t cap = t->cap == 0 ? 8 : t->cap * 2;
            t->claims = t->cap == 0 ? ALLOC(t->a, struct auth_claim, cap) : ALLOC_RESIZE(t->a, t->claims, t->cap, cap);
            t->cap = cap;
        }
        struct auth_claim *c = &t->claims[t->len++];
        buf_init(&c->name, t->a);
        buf_init(&c->value, t->a);
        buf_put(&c->name, claims[i].name);
        buf_put(&c->value, claims[i].value);
    }
}

static const char auth_iss[] = "https://auth.romaine.life";
static const char bao_iss[] = "https://bao.home.romaine.life/v1/identity/oidc";

static const struct auth_pair admin_claims[] = {{STR("role"), STR("admin")}};
static const struct auth_pair at_update_claims[] = {{STR("device"), STR("*pc")}};
static const struct auth_pair step_claims[] = {{STR("sub"), STR("change:*")}};
static const str every_repo[] = {STR("*")};
static const str ix_repos[] = {STR("ix/*")};
static const str own_repo[] = {STR("{repository}")};
static const struct auth_rule grants[] = {
    {.name = STR("people"), .iss = STR("https://auth.romaine.life"), .claims = admin_claims, .claim_count = 1,
     .targets = every_repo, .target_count = 1, .access = auth_access_write},
    {.name = STR("at-update"), .iss = STR("https://bao.home.romaine.life/v1/identity/oidc"), .claims = at_update_claims,
     .claim_count = 1, .targets = ix_repos, .target_count = 1, .access = auth_access_read},
    {.name = STR("steps"), .iss = STR("https://source.example"), .claims = step_claims, .claim_count = 1,
     .targets = own_repo, .target_count = 1, .access = auth_access_write},
};
static const str public_repos[] = {STR("ix/*"), STR("romaine-life/pipeline-templates")};
static const struct auth_rules rules = {
    .rules = grants, .rule_count = 3, .public_targets = public_repos, .public_count = 2};

TEST(grants_give_the_most_any_gives_and_public_repos_are_read_by_anyone) {
    str grant;
    // No one signed in reads what is public, and nothing else.
    CHECK_EQ(auth_rules_access(&rules, nullptr, STR("ix/source"), &grant), auth_access_read);
    CHECK_STR_EQ(grant, STR(""));
    CHECK_EQ(auth_rules_access(&rules, nullptr, STR("romaine-life/pipeline-templates"), &grant), auth_access_read);
    CHECK_EQ(auth_rules_access(&rules, nullptr, STR("nelsong6/avatar-pack"), &grant), auth_access_none);
    CHECK_EQ(auth_rules_access(&rules, nullptr, STR("ix"), &grant), auth_access_none);

    struct auth_token t;
    const struct auth_pair admin[] = {{STR("sub"), STR("u1")}, {STR("role"), STR("admin")}};
    token_of(&t, auth_iss, admin, 2);
    CHECK_EQ(auth_rules_access(&rules, &t, STR("nelsong6/avatar-pack"), &grant), auth_access_write);
    CHECK_STR_EQ(grant, STR("people"));
    auth_token_drop(&t);

    const struct auth_pair user[] = {{STR("sub"), STR("u2")}, {STR("role"), STR("user")}};
    token_of(&t, auth_iss, user, 2);
    CHECK_EQ(auth_rules_access(&rules, &t, STR("nelsong6/avatar-pack"), &grant), auth_access_none);
    CHECK_EQ(auth_rules_access(&rules, &t, STR("ix/source"), &grant), auth_access_read);
    auth_token_drop(&t);

    // The claims of one issuer don't count for another's grant.
    token_of(&t, bao_iss, admin, 2);
    CHECK_EQ(auth_rules_access(&rules, &t, STR("nelsong6/avatar-pack"), &grant), auth_access_none);
    auth_token_drop(&t);

    const struct auth_pair pc[] = {{STR("device"), STR("nelsonpc")}};
    token_of(&t, bao_iss, pc, 1);
    CHECK_EQ(auth_rules_access(&rules, &t, STR("ix/source"), &grant), auth_access_read);
    CHECK_STR_EQ(grant, STR("at-update"));
    CHECK_EQ(auth_rules_access(&rules, &t, STR("nelsong6/openbao"), &grant), auth_access_none);
    auth_token_drop(&t);

    const struct auth_pair laptop[] = {{STR("device"), STR("laptop")}};
    token_of(&t, bao_iss, laptop, 1);
    CHECK_EQ(auth_rules_access(&rules, &t, STR("ix/source"), &grant), auth_access_read);
    CHECK_STR_EQ(grant, STR(""));
    auth_token_drop(&t);

    // A step's token writes the repo its claim names, and no other.
    const struct auth_pair step[] = {{STR("sub"), STR("change:42")}, {STR("repository"), STR("ix/anvil")}};
    token_of(&t, issuer_url, step, 2);
    CHECK_EQ(auth_rules_access(&rules, &t, STR("ix/anvil"), &grant), auth_access_write);
    CHECK_STR_EQ(grant, STR("steps"));
    CHECK_EQ(auth_rules_access(&rules, &t, STR("ix/source"), &grant), auth_access_read);
    CHECK_EQ(auth_rules_access(&rules, &t, STR("nelsong6/openbao"), &grant), auth_access_none);
    auth_token_drop(&t);

    // A claim the grant names that the token doesn't have.
    const struct auth_pair no_repo[] = {{STR("sub"), STR("change:42")}};
    token_of(&t, issuer_url, no_repo, 1);
    CHECK_EQ(auth_rules_access(&rules, &t, STR("nelsong6/openbao"), &grant), auth_access_none);
    auth_token_drop(&t);
}

// A trust over the outside issuer's ES256 key (kid "ec-1"), its keys read through k.
static struct auth_trust *bao_trust(struct issuer_keys *k, psa_key_id_t *key) {
    buf_init(&k->jwks, alloc_heap());
    struct buf ec;
    buf_init(&ec, alloc_heap());
    ec_key(&ec, key);
    buf_put(&k->jwks, STR("{\"keys\":["));
    buf_put(&k->jwks, buf_str(&ec));
    buf_put(&k->jwks, STR("]}"));
    buf_drop(&ec);
    struct auth_trust *t = auth_trust_new(fetch_keys, k);
    auth_trust_set_clock(t, test_clock, nullptr);
    auth_trust_issuer(t, STR("https://bao.example/v1/identity/oidc"), STR("source"),
                      STR("https://bao.example/v1/identity/oidc/.well-known/keys"));
    return t;
}

// Whether t takes a token of the bao issuer's for source with times (a JSON fragment).
static bool takes(struct auth_trust *t, psa_key_id_t key, const char *times) {
    struct buf payload;
    buf_init(&payload, alloc_heap());
    buf_format(&payload, "{\"iss\":\"https://bao.example/v1/identity/oidc\",\"aud\":\"source\",%s}", times);
    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    es256(key, buf_str(&payload), &jwt);
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct error err;
    bool ok = auth_trust_check(t, buf_str(&jwt), &token, &err) == status_ok;
    auth_token_drop(&token);
    buf_drop(&jwt);
    buf_drop(&payload);
    return ok;
}

// jose's rule (auth_trust_set_jose_time), for a port of a TypeScript check: exp refused at or
// before now - tolerance, nbf after now + tolerance, iat a number but not compared with the clock.
TEST(jose_time_takes_exactly_what_jose_took) {
    struct issuer_keys k = {};
    psa_key_id_t key = 0;
    struct auth_trust *t = bao_trust(&k, &key);
    char times[160];
    const long long now = test_now;

    // The default first: auth_token_leeway_s on each of exp, nbf and iat.
    (void)snprintf(times, sizeof times, "\"exp\":%lld", now - 30);
    CHECK(takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"exp\":%lld,\"iat\":%lld", now + 600, now + 3600);
    CHECK(!takes(t, key, times));

    auth_trust_set_jose_time(t, 0);
    (void)snprintf(times, sizeof times, "\"exp\":%lld", now - 30);
    CHECK(!takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"exp\":%lld", now);
    CHECK(!takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"exp\":%lld", now + 1);
    CHECK(takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"exp\":%lld,\"nbf\":%lld", now + 600, now + 1);
    CHECK(!takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"exp\":%lld,\"nbf\":%lld", now + 600, now);
    CHECK(takes(t, key, times));
    // iat ahead of the clock, with no nbf: jose without maxTokenAge doesn't compare it.
    (void)snprintf(times, sizeof times, "\"exp\":%lld,\"iat\":%lld", now + 600, now + 3600);
    CHECK(takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"exp\":%lld,\"iat\":\"soon\"", now + 600);
    CHECK(!takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"nbf\":%lld", now);
    CHECK(!takes(t, key, times)); // exp is still required

    auth_trust_set_jose_time(t, 5);
    (void)snprintf(times, sizeof times, "\"exp\":%lld", now - 4);
    CHECK(takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"exp\":%lld", now - 5);
    CHECK(!takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"exp\":%lld,\"nbf\":%lld", now + 600, now + 5);
    CHECK(takes(t, key, times));
    (void)snprintf(times, sizeof times, "\"exp\":%lld,\"nbf\":%lld", now + 600, now + 6);
    CHECK(!takes(t, key, times));

    auth_trust_free(t);
    (void)psa_destroy_key(key);
    buf_drop(&k.jwks);
}

// An issuer whose keys can't be read is its outage, said apart from a bad token: when the read
// fails, and while the failed read isn't due again; a read that works ends it.
TEST(keys_that_cant_be_read_are_said_apart_from_a_bad_token) {
    struct issuer_keys k = {};
    psa_key_id_t key = 0;
    struct auth_trust *t = bao_trust(&k, &key);
    struct buf payload;
    buf_init(&payload, alloc_heap());
    buf_format(&payload, "{\"iss\":\"https://bao.example/v1/identity/oidc\",\"aud\":\"source\",\"exp\":%lld}",
               (long long)(test_now + 600));
    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    es256(key, buf_str(&payload), &jwt);
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct error err;
    enum auth_trust_refusal why = auth_trust_refused_token;

    k.broken = true;
    CHECK(auth_trust_check_why(t, buf_str(&jwt), &token, &why, &err) == status_failed);
    CHECK_EQ(why, auth_trust_keys_unread);
    CHECK(str_find(str_from(err.text), STR("couldn't be read")) < strlen(err.text));
    // Not due again yet: still the outage, without another read.
    CHECK(auth_trust_check_why(t, buf_str(&jwt), &token, &why, &err) == status_failed);
    CHECK_EQ(why, auth_trust_keys_unread);
    CHECK_EQ(k.reads, 1);
    // A token refused for itself meanwhile is still its own fault.
    CHECK(auth_trust_check_why(t, STR("not.a-jwt"), &token, &why, &err) == status_failed);
    CHECK_EQ(why, auth_trust_refused_token);

    // Back, and due: read, and taken.
    k.broken = false;
    test_now += auth_keys_refresh_s;
    CHECK(auth_trust_check_why(t, buf_str(&jwt), &token, &why, &err) == status_ok);
    // A key the issuer doesn't have, after a read that worked: the token's fault.
    struct buf other;
    buf_init(&other, alloc_heap());
    psa_key_id_t stranger = 0;
    ec_key(&other, &stranger);
    struct buf forged;
    buf_init(&forged, alloc_heap());
    es256(stranger, buf_str(&payload), &forged);
    CHECK(auth_trust_check_why(t, buf_str(&forged), &token, &why, &err) == status_failed);
    CHECK_EQ(why, auth_trust_refused_token);
    test_now -= auth_keys_refresh_s;

    (void)psa_destroy_key(stranger);
    buf_drop(&forged);
    buf_drop(&other);
    auth_token_drop(&token);
    buf_drop(&jwt);
    buf_drop(&payload);
    auth_trust_free(t);
    (void)psa_destroy_key(key);
    buf_drop(&k.jwks);
}

// Microsoft's multi-tenant issuer: one per tenant, every tenant's keys in one set.
TEST(a_per_tenant_issuer_takes_only_its_own_tenants_iss) {
    struct issuer_keys k = {};
    psa_key_id_t key = 0;
    struct auth_trust *t = bao_trust(&k, &key);
    auth_trust_tenant_issuer(t, STR("https://login.example/{tid}/v2.0"), STR("client-1"),
                             STR("https://bao.example/v1/identity/oidc/.well-known/keys")); // the test fetch's one set
    static const struct {
        const char *iss;
        const char *tid;
        bool taken;
    } cases[] = {
        {"https://login.example/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0", "9188040d-6c67-4c5b-b112-36a304b66dad", true},
        // another tenant's iss than its tid
        {"https://login.example/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", "9188040d-6c67-4c5b-b112-36a304b66dad", false},
        // the template itself, or a tid that isn't a GUID
        {"https://login.example/{tid}/v2.0", "{tid}", false},
        {"https://login.example/common/v2.0", "common", false},
        {"https://login.example/9188040D-6C67-4C5B-B112-36A304B66DAD/v2.0", "9188040D-6C67-4C5B-B112-36A304B66DAD", false},
        {"https://login.example/9188040d-6c67-4c5b-b112-36a304b66da/v2.0", "9188040d-6c67-4c5b-b112-36a304b66da", false},
        {"https://login.example/9188040d/6c67-4c5b-b112-36a304b66dad/v2.0", "9188040d/6c67-4c5b-b112-36a304b66dad", false},
        // more around it
        {"https://login.example/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0/x", "9188040d-6c67-4c5b-b112-36a304b66dad", false},
        {"https://evil.login.example/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0", "9188040d-6c67-4c5b-b112-36a304b66dad", false},
        // no tid
        {"https://login.example/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0", "", false},
    };
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct buf payload;
    buf_init(&payload, alloc_heap());
    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    struct error err;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        buf_clear(&payload);
        buf_format(&payload, "{\"iss\":\"%s\",\"sub\":\"s\",\"aud\":\"client-1\",\"exp\":1800000300", cases[i].iss);
        if (cases[i].tid[0] != '\0') {
            buf_format(&payload, ",\"tid\":\"%s\"", cases[i].tid);
        }
        buf_put_byte(&payload, '}');
        es256(key, buf_str(&payload), &jwt);
        bool taken = auth_trust_check(t, buf_str(&jwt), &token, &err) == status_ok;
        if (taken != cases[i].taken) {
            (void)fprintf(stderr, "case %zu: %s\n", i, taken ? "taken" : err.text);
        }
        CHECK(taken == cases[i].taken);
        if (taken) {
            CHECK_STR_EQ(buf_str(&token.iss), str_from(cases[i].iss));
        }
    }
    // Its audience is its own: a tenant's token for another client is refused.
    buf_clear(&payload);
    buf_put(&payload, STR("{\"iss\":\"https://login.example/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0\",\"sub\":\"s\","
                          "\"aud\":\"source\",\"tid\":\"9188040d-6c67-4c5b-b112-36a304b66dad\",\"exp\":1800000300}"));
    es256(key, buf_str(&payload), &jwt);
    CHECK(auth_trust_check(t, buf_str(&jwt), &token, &err) == status_failed);
    (void)psa_destroy_key(key);
    buf_drop(&jwt);
    buf_drop(&payload);
    auth_token_drop(&token);
    auth_trust_free(t);
    buf_drop(&k.jwks);
}
