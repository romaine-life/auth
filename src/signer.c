// A program as an issuer (ORD-1174, from ix/source's ORD-1173): RS256 tokens (RFC 7519) signed
// with an RSA key it holds, and the OpenID discovery document and JWKS that let others trust them by
// the issuer's URL, as Azure's federated credentials and OpenBao's JWT sign-in read them.
#include "auth_internal.h"

#include <mbedtls/pk.h>
#include <mbedtls/platform_util.h>
#include <netclient.h>
#include <psa/crypto.h>

enum : size_t { SIGNER_MIN_BITS = 2048 };

struct auth_signer {
    struct buf issuer; // no '/' at its end
    struct buf kid;
    struct buf n; // the modulus, big-endian
    struct buf e; // the exponent
    struct buf public_der;
    psa_key_id_t key;
    auth_clock_fn *now;
    void *now_ctx;
};

static int64_t signer_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

static void signer_drop_parts(struct auth_signer *s) {
    buf_drop(&s->public_der);
    buf_drop(&s->e);
    buf_drop(&s->n);
    buf_drop(&s->kid);
    buf_drop(&s->issuer);
}

void auth_signer_free(struct auth_signer *s) {
    if (s == nullptr) {
        return;
    }
    if (s->key != 0) {
        (void)psa_destroy_key(s->key);
    }
    signer_drop_parts(s);
    ALLOC_DROP(alloc_heap(), s, 1);
}

// A signer for issuer over key (in the key store, a key pair of RSA): its public key read, its kid
// worked out. The signer owns key from here, failing or not.
STATUS static enum status signer_make(str issuer, psa_key_id_t key, struct auth_signer **out,
                                             struct error *err) {
    struct auth_signer *s = ALLOC(alloc_heap(), struct auth_signer, 1);
    *s = (struct auth_signer){.key = key, .now = signer_system_now};
    buf_init(&s->issuer, alloc_heap());
    buf_init(&s->kid, alloc_heap());
    buf_init(&s->n, alloc_heap());
    buf_init(&s->e, alloc_heap());
    buf_init(&s->public_der, alloc_heap());
    while (issuer.len > 0 && issuer.ptr[issuer.len - 1] == '/') {
        issuer.len--;
    }
    buf_put(&s->issuer, issuer);
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    if (psa_get_key_attributes(key, &attrs) != PSA_SUCCESS || psa_get_key_type(&attrs) != PSA_KEY_TYPE_RSA_KEY_PAIR) {
        error_set(err, "the key isn't an RSA key pair");
        auth_signer_free(s);
        return status_failed;
    }
    size_t bits = psa_get_key_bits(&attrs);
    psa_reset_key_attributes(&attrs);
    if (bits < SIGNER_MIN_BITS) {
        error_set(err, "the key is %zu bits; a signing key is %zu or more", bits, (size_t)SIGNER_MIN_BITS);
        auth_signer_free(s);
        return status_failed;
    }
    size_t cap = PSA_EXPORT_PUBLIC_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_RSA_KEY_PAIR, bits);
    buf_reserve(&s->public_der, cap);
    size_t len = 0;
    str n;
    str e;
    if (psa_export_public_key(key, (uint8_t *)s->public_der.ptr, cap, &len) != PSA_SUCCESS) {
        error_set(err, "the key's public half couldn't be read");
        auth_signer_free(s);
        return status_failed;
    }
    s->public_der.len = len;
    if (!auth_rsa_public_parse(buf_str(&s->public_der), &n, &e)) {
        error_set(err, "the key's public half isn't an RSAPublicKey");
        auth_signer_free(s);
        return status_failed;
    }
    buf_put(&s->n, n);
    buf_put(&s->e, e);
    // RFC 7638: SHA-256 of the required members in order, no white space.
    struct buf thumb;
    buf_init(&thumb, alloc_heap());
    buf_put(&thumb, STR("{\"e\":\""));
    auth_base64_put(&thumb, buf_str(&s->e), true);
    buf_put(&thumb, STR("\",\"kty\":\"RSA\",\"n\":\""));
    auth_base64_put(&thumb, buf_str(&s->n), true);
    buf_put(&thumb, STR("\"}"));
    uint8_t digest[32];
    size_t dlen = 0;
    psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)thumb.ptr, thumb.len, digest, sizeof digest,
                                       &dlen);
    buf_drop(&thumb);
    if (st != PSA_SUCCESS) {
        error_set(err, "SHA-256 failed");
        auth_signer_free(s);
        return status_failed;
    }
    auth_base64_put(&s->kid, (str){(const char *)digest, dlen}, true);
    *out = s;
    return status_ok;
}

static void signer_attrs(psa_key_attributes_t *attrs) {
    psa_set_key_usage_flags(attrs, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(attrs, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256));
}

STATUS enum status auth_signer_load(str issuer, str pem, struct auth_signer **out, struct error *err) {
    *out = nullptr;
    if (netclient_crypto_start(err) != status_ok) {
        return status_failed;
    }
    // mbedTLS reads PEM only with its zero, counted in its length.
    struct buf text;
    buf_init(&text, alloc_heap());
    buf_put(&text, pem);
    buf_put_byte(&text, '\0');
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    int rc = mbedtls_pk_parse_key(&pk, (const unsigned char *)text.ptr, text.len, nullptr, 0);
    buf_drop(&text);
    if (rc != 0 || mbedtls_pk_get_key_type(&pk) != PSA_KEY_TYPE_RSA_KEY_PAIR) {
        mbedtls_pk_free(&pk);
        error_set(err, rc != 0 ? "the key isn't a PEM private key (PKCS#1 or PKCS#8)" : "the key isn't RSA");
        return status_failed;
    }
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = 0;
    rc = mbedtls_pk_get_psa_attributes(&pk, PSA_KEY_USAGE_SIGN_MESSAGE, &attrs);
    if (rc == 0) {
        signer_attrs(&attrs);
        rc = mbedtls_pk_import_into_psa(&pk, &attrs, &key);
    }
    psa_reset_key_attributes(&attrs);
    mbedtls_pk_free(&pk);
    if (rc != 0) {
        error_set(err, "the key couldn't be taken into PSA's key store");
        return status_failed;
    }
    return signer_make(issuer, key, out, err);
}

STATUS enum status auth_signer_generate(str issuer, size_t bits, struct auth_signer **out, struct error *err) {
    *out = nullptr;
    if (bits < SIGNER_MIN_BITS) {
        error_set(err, "a signing key is %zu bits or more", (size_t)SIGNER_MIN_BITS);
        return status_failed;
    }
    if (netclient_crypto_start(err) != status_ok) {
        return status_failed;
    }
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_RSA_KEY_PAIR);
    psa_set_key_bits(&attrs, bits);
    signer_attrs(&attrs);
    psa_key_id_t key = 0;
    psa_status_t st = psa_generate_key(&attrs, &key);
    psa_reset_key_attributes(&attrs);
    if (st != PSA_SUCCESS) {
        error_set(err, "an RSA key couldn't be made (PSA %d)", (int)st);
        return status_failed;
    }
    return signer_make(issuer, key, out, err);
}

void auth_signer_set_clock(struct auth_signer *s, auth_clock_fn *now, void *ctx) {
    s->now = now;
    s->now_ctx = ctx;
}

STATUS enum status auth_signer_pem(const struct auth_signer *s, struct buf *out, struct error *err) {
    size_t cap = PSA_EXPORT_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_RSA_KEY_PAIR, (size_t)8192);
    struct buf der;
    buf_init(&der, alloc_heap());
    buf_reserve(&der, cap);
    size_t len = 0;
    if (psa_export_key(s->key, (uint8_t *)der.ptr, cap, &len) != PSA_SUCCESS) {
        buf_drop(&der);
        error_set(err, "the key couldn't be written out");
        return status_failed;
    }
    der.len = len;
    struct buf b64;
    buf_init(&b64, alloc_heap());
    auth_base64_put(&b64, buf_str(&der), false);
    buf_put(out, STR("-----BEGIN RSA PRIVATE KEY-----\n"));
    for (size_t i = 0; i < b64.len; i += 64) {
        buf_put(out, str_slice(buf_str(&b64), i, 64));
        buf_put_byte(out, '\n');
    }
    buf_put(out, STR("-----END RSA PRIVATE KEY-----\n"));
    // The key's bytes don't outlive their use here.
    mbedtls_platform_zeroize(der.ptr, der.cap);
    mbedtls_platform_zeroize(b64.ptr, b64.cap);
    buf_drop(&b64);
    buf_drop(&der);
    return status_ok;
}

str auth_signer_issuer(const struct auth_signer *s) {
    return buf_str(&s->issuer);
}

str auth_signer_kid(const struct auth_signer *s) {
    return buf_str(&s->kid);
}

str auth_signer_public_der(const struct auth_signer *s) {
    return buf_str(&s->public_der);
}

void auth_signer_jwk(const struct auth_signer *s, struct buf *out) {
    buf_put(out, STR("{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":"));
    auth_json_string(out, buf_str(&s->kid));
    buf_put(out, STR(",\"n\":\""));
    auth_base64_put(out, buf_str(&s->n), true);
    buf_put(out, STR("\",\"e\":\""));
    auth_base64_put(out, buf_str(&s->e), true);
    buf_put(out, STR("\"}"));
}

void auth_signer_jwks(const struct auth_signer *s, struct buf *out) {
    buf_put(out, STR("{\"keys\":["));
    auth_signer_jwk(s, out);
    buf_put(out, STR("]}"));
}

void auth_signer_discovery(const struct auth_signer *s, struct buf *out) {
    buf_put(out, STR("{\"issuer\":"));
    auth_json_string(out, buf_str(&s->issuer));
    struct buf url;
    buf_init(&url, alloc_heap());
    buf_put(&url, buf_str(&s->issuer));
    buf_put(&url, STR("/.well-known/jwks.json"));
    buf_put(out, STR(",\"jwks_uri\":"));
    auth_json_string(out, buf_str(&url));
    buf_drop(&url);
    buf_put(out, STR(",\"response_types_supported\":[\"id_token\"],\"subject_types_supported\":[\"public\"],"
                     "\"id_token_signing_alg_values_supported\":[\"RS256\"],"
                     "\"claims_supported\":[\"iss\",\"sub\",\"aud\",\"exp\",\"iat\",\"nbf\",\"jti\"]}"));
}

static bool signer_claim_reserved(str name) {
    static const char *const reserved[] = {"iss", "sub", "aud", "iat", "nbf", "exp", "jti"};
    for (size_t i = 0; i < sizeof reserved / sizeof reserved[0]; i++) {
        if (str_eq(name, str_from(reserved[i]))) {
            return true;
        }
    }
    return false;
}

STATUS enum status auth_signer_sign(const struct auth_signer *s, str sub, str aud, int64_t ttl_s,
                                      const struct auth_pair *claims, size_t count, struct buf *out,
                                      struct error *err) {
    int64_t exp = 0;
    return auth_signer_sign_json(s, sub, aud, ttl_s, claims, count, nullptr, 0, out, &exp, err);
}

STATUS enum status auth_signer_sign_json(const struct auth_signer *s, str sub, str aud, int64_t ttl_s,
                                           const struct auth_pair *claims, size_t count,
                                           const struct auth_pair *json_claims, size_t json_count, struct buf *out,
                                           int64_t *exp, struct error *err) {
    *exp = 0;
    if (ttl_s <= 0) {
        error_set(err, "a token lasts a second or more");
        return status_failed;
    }
    for (size_t i = 0; i < count + json_count; i++) {
        str name = i < count ? claims[i].name : json_claims[i - count].name;
        if (signer_claim_reserved(name)) {
            error_set(err, "the claim %.*s is the signer's own", (int)name.len, name.ptr);
            return status_failed;
        }
    }
    struct buf canonical;
    buf_init(&canonical, alloc_heap());
    for (size_t i = 0; i < json_count; i++) {
        buf_clear(&canonical);
        if (!auth_json_canonical(json_claims[i].value, &canonical)) {
            buf_drop(&canonical);
            error_set(err, "the claim %.*s isn't JSON", (int)json_claims[i].name.len, json_claims[i].name.ptr);
            return status_failed;
        }
    }
    buf_drop(&canonical);
    uint8_t random[16];
    if (psa_generate_random(random, sizeof random) != PSA_SUCCESS) {
        error_set(err, "no random bytes for the token's jti");
        return status_failed;
    }
    int64_t now = s->now(s->now_ctx);
    struct buf header;
    buf_init(&header, alloc_heap());
    buf_put(&header, STR("{\"alg\":\"RS256\",\"kid\":"));
    auth_json_string(&header, buf_str(&s->kid));
    buf_put(&header, STR(",\"typ\":\"JWT\"}"));
    struct buf payload;
    buf_init(&payload, alloc_heap());
    buf_put(&payload, STR("{\"iss\":"));
    auth_json_string(&payload, buf_str(&s->issuer));
    buf_put(&payload, STR(",\"sub\":"));
    auth_json_string(&payload, sub);
    buf_put(&payload, STR(",\"aud\":"));
    auth_json_string(&payload, aud);
    buf_format(&payload, ",\"iat\":%lld,\"nbf\":%lld,\"exp\":%lld,\"jti\":\"", (long long)now, (long long)now,
               (long long)(now + ttl_s));
    for (size_t i = 0; i < sizeof random; i++) {
        buf_format(&payload, "%02x", random[i]);
    }
    buf_put_byte(&payload, '"');
    for (size_t i = 0; i < count; i++) {
        buf_put_byte(&payload, ',');
        auth_json_string(&payload, claims[i].name);
        buf_put_byte(&payload, ':');
        auth_json_string(&payload, claims[i].value);
    }
    for (size_t i = 0; i < json_count; i++) {
        buf_put_byte(&payload, ',');
        auth_json_string(&payload, json_claims[i].name);
        buf_put_byte(&payload, ':');
        (void)auth_json_canonical(json_claims[i].value, &payload);
    }
    buf_put_byte(&payload, '}');
    size_t start = out->len;
    auth_base64_put(out, buf_str(&header), true);
    buf_put_byte(out, '.');
    auth_base64_put(out, buf_str(&payload), true);
    buf_drop(&payload);
    buf_drop(&header);
    uint8_t sig[PSA_SIGNATURE_MAX_SIZE];
    size_t sig_len = 0;
    psa_status_t st = psa_sign_message(s->key, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
                                       (const uint8_t *)&out->ptr[start], out->len - start, sig, sizeof sig, &sig_len);
    if (st != PSA_SUCCESS) {
        out->len = start;
        error_set(err, "the token couldn't be signed (PSA %d)", (int)st);
        return status_failed;
    }
    buf_put_byte(out, '.');
    auth_base64_put(out, (str){(const char *)sig, sig_len}, true);
    *exp = now + ttl_s;
    return status_ok;
}
