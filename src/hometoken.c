// The home services' tokens ix signs (ix/auth-client's "Who signs"): ES256 JWTs, as OpenBao's identity tokens are, so
// a service that checks OpenBao's (its keys at <issuer>/.well-known/keys, ES256 alone) checks these by its issuer and
// keys alone. A third class of key, apart from the signer's RS256 one and the SSH CA's ed25519 one: P-256, in SEC1
// ("EC PRIVATE KEY"), as converge makes it once on the services PC. The server reads it and never makes one: a new
// key is a new trust anchor in every service.
#include <string.h>

#include <mbedtls/platform_util.h>
#include <netclient.h>
#include <psa/crypto.h>

#include "auth_internal.h"

struct auth_hometoken {
    psa_key_id_t key;
    struct buf issuer; // no '/' at its end
    struct buf kid;
    struct buf x; // base64url
    struct buf y;
};

// SEC1's ECPrivateKey (RFC 5915) for a P-256 key, as converge writes it: version 1, the 32-byte secret, the curve, and
// no public key (it is the secret's to derive).
static const uint8_t hometoken_head[] = {0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20};
static const uint8_t hometoken_tail[] = {0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
enum : size_t { HOMETOKEN_SECRET = 32, HOMETOKEN_DER = sizeof hometoken_head + HOMETOKEN_SECRET + sizeof hometoken_tail };

void auth_hometoken_free(struct auth_hometoken *h) {
    if (h == nullptr) {
        return;
    }
    (void)psa_destroy_key(h->key);
    buf_drop(&h->y);
    buf_drop(&h->x);
    buf_drop(&h->kid);
    buf_drop(&h->issuer);
    ALLOC_DROP(alloc_heap(), h, 1);
}

STATUS enum status auth_hometoken_read(str issuer, str pem, struct auth_hometoken **out, struct error *err) {
    *out = nullptr;
    static const str begin = STR("-----BEGIN EC PRIVATE KEY-----");
    static const str end = STR("-----END EC PRIVATE KEY-----");
    size_t at = str_find(pem, begin);
    size_t stop = str_find(pem, end);
    if (at == pem.len || stop == pem.len || stop < at + begin.len) {
        error_set(err, "the home token key isn't a SEC1 PEM private key (-----BEGIN EC PRIVATE KEY-----)");
        return status_failed;
    }
    str body = str_slice(pem, at + begin.len, stop - at - begin.len);
    struct buf b64, der;
    buf_init(&b64, alloc_heap());
    buf_init(&der, alloc_heap());
    for (size_t i = 0; i < body.len; i++) {
        if (body.ptr[i] != '\r' && body.ptr[i] != '\n' && body.ptr[i] != ' ' && body.ptr[i] != '\t') {
            buf_put_byte(&b64, (uint8_t)body.ptr[i]);
        }
    }
    bool shaped = auth_base64_decode(buf_str(&b64), false, &der) && der.len == HOMETOKEN_DER &&
                  memcmp(der.ptr, hometoken_head, sizeof hometoken_head) == 0 &&
                  memcmp(&der.ptr[sizeof hometoken_head + HOMETOKEN_SECRET], hometoken_tail, sizeof hometoken_tail) == 0;
    enum status st = status_ok;
    psa_key_id_t key = 0;
    uint8_t point[65];
    size_t len = 0;
    if (!shaped) {
        error_set(err, "the home token key must be a P-256 key in SEC1, its secret and curve alone");
        st = status_failed;
    } else if (netclient_crypto_start(err) != status_ok) {
        st = status_failed;
    } else {
        psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
        psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&attrs, 256);
        psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
        psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
        if (psa_import_key(&attrs, (const uint8_t *)&der.ptr[sizeof hometoken_head], HOMETOKEN_SECRET, &key) !=
                PSA_SUCCESS ||
            psa_export_public_key(key, point, sizeof point, &len) != PSA_SUCCESS || len != sizeof point) {
            (void)psa_destroy_key(key);
            error_set(err, "the home token key isn't a P-256 secret");
            st = status_failed;
        }
    }
    mbedtls_platform_zeroize(der.ptr, der.cap);
    mbedtls_platform_zeroize(b64.ptr, b64.cap);
    buf_drop(&der);
    buf_drop(&b64);
    if (st != status_ok) {
        return st;
    }
    struct auth_hometoken *h = ALLOC_ZEROED(alloc_heap(), struct auth_hometoken, 1);
    h->key = key;
    buf_init(&h->issuer, alloc_heap());
    buf_init(&h->kid, alloc_heap());
    buf_init(&h->x, alloc_heap());
    buf_init(&h->y, alloc_heap());
    while (issuer.len > 0 && issuer.ptr[issuer.len - 1] == '/') {
        issuer.len--;
    }
    buf_put(&h->issuer, issuer);
    auth_base64_put(&h->x, (str){(const char *)&point[1], 32}, true);
    auth_base64_put(&h->y, (str){(const char *)&point[33], 32}, true);
    // Its id: the JWK thumbprint (RFC 7638), the members in order with no spaces.
    struct buf thumb;
    buf_init(&thumb, alloc_heap());
    buf_format(&thumb, "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"%.*s\",\"y\":\"%.*s\"}", (int)h->x.len, h->x.ptr,
               (int)h->y.len, h->y.ptr);
    uint8_t digest[32];
    size_t got = 0;
    if (psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)thumb.ptr, thumb.len, digest, sizeof digest, &got) !=
        PSA_SUCCESS) {
        buf_drop(&thumb);
        auth_hometoken_free(h);
        error_set(err, "the home token key's id couldn't be made");
        return status_failed;
    }
    auth_base64_put(&h->kid, (str){(const char *)digest, got}, true);
    buf_drop(&thumb);
    *out = h;
    return status_ok;
}

str auth_hometoken_issuer(const struct auth_hometoken *h) {
    return buf_str(&h->issuer);
}

void auth_hometoken_jwks(const struct auth_hometoken *h, struct buf *out) {
    buf_format(out, "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"use\":\"sig\",\"alg\":\"ES256\",\"kid\":\"%.*s\",\"x\":\"%.*s\","
                    "\"y\":\"%.*s\"}]}",
               (int)h->kid.len, h->kid.ptr, (int)h->x.len, h->x.ptr, (int)h->y.len, h->y.ptr);
}

void auth_hometoken_discovery(const struct auth_hometoken *h, struct buf *out) {
    struct auth_json j;
    auth_json_begin(&j, out);
    auth_json_str(&j, "issuer", buf_str(&h->issuer));
    struct buf keys;
    buf_init(&keys, alloc_heap());
    buf_format(&keys, "%.*s/.well-known/keys", (int)h->issuer.len, h->issuer.ptr);
    auth_json_str(&j, "jwks_uri", buf_str(&keys));
    buf_drop(&keys);
    auth_json_end(&j);
    // The members a relying party reads beside those (OpenID Connect Discovery 1.0, 3), as OpenBao's says them.
    out->len--; // the object's '}'
    buf_put(out, STR(",\"response_types_supported\":[\"id_token\"],\"subject_types_supported\":[\"public\"],"
                     "\"id_token_signing_alg_values_supported\":[\"ES256\"]}"));
}

STATUS enum status auth_hometoken_sign(const struct auth_hometoken *h, str sub, str aud, int64_t now, int64_t ttl_s,
                                       const struct auth_pair *claims, size_t count, const struct auth_pair *json,
                                       size_t json_count, struct buf *out, int64_t *exp, struct error *err) {
    uint8_t nonce[16];
    if (auth_random(nonce, sizeof nonce, err) != status_ok) {
        return status_failed;
    }
    struct buf header, payload, jti, input;
    buf_init(&header, alloc_heap());
    buf_init(&payload, alloc_heap());
    buf_init(&jti, alloc_heap());
    buf_init(&input, alloc_heap());
    buf_format(&header, "{\"alg\":\"ES256\",\"kid\":\"%.*s\",\"typ\":\"JWT\"}", (int)h->kid.len, h->kid.ptr);
    auth_base64_put(&jti, (str){(const char *)nonce, sizeof nonce}, true);
    *exp = now + ttl_s;
    struct auth_json j;
    auth_json_begin(&j, &payload);
    auth_json_str(&j, "iss", buf_str(&h->issuer));
    auth_json_str(&j, "sub", sub);
    auth_json_str(&j, "aud", aud);
    auth_json_i64(&j, "iat", now);
    auth_json_i64(&j, "nbf", now);
    auth_json_i64(&j, "exp", *exp);
    auth_json_str(&j, "jti", buf_str(&jti));
    // The claims after those, each a string, then each a JSON value written as it is.
    for (size_t i = 0; i < count + json_count; i++) {
        const struct auth_pair *c = i < count ? &claims[i] : &json[i - count];
        buf_put_byte(&payload, ',');
        auth_json_string(&payload, c->name);
        buf_put_byte(&payload, ':');
        if (i < count) {
            auth_json_string(&payload, c->value);
        } else {
            buf_put(&payload, c->value);
        }
    }
    auth_json_end(&j);
    auth_base64_put(&input, buf_str(&header), true);
    buf_put_byte(&input, '.');
    auth_base64_put(&input, buf_str(&payload), true);
    uint8_t sig[64];
    size_t len = 0;
    enum status st = status_ok;
    if (psa_sign_message(h->key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)input.ptr, input.len, sig, sizeof sig,
                         &len) != PSA_SUCCESS ||
        len != sizeof sig) {
        error_set(err, "the home token couldn't be signed");
        st = status_failed;
    } else {
        buf_put(out, buf_str(&input));
        buf_put_byte(out, '.');
        auth_base64_put(out, (str){(const char *)sig, len}, true);
    }
    buf_drop(&input);
    buf_drop(&jti);
    buf_drop(&payload);
    buf_drop(&header);
    return st;
}
