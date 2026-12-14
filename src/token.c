// Tokens checked (ORD-1174, from ix/source's ORD-1173): JWTs against the issuers a program trusts
// (RFC 7515, 7517, 7519; RS256 and ES256 of RFC 7518), and the rules that say what a checked token
// may do. No token is kept: each request brings its own.
#include "auth_internal.h"

#include <psa/crypto.h>
#include <yyjson.h>

// ---- base64url, in its one spelling

bool auth_base64url_strict(str in, struct buf *out) {
    size_t start = out->len;
    if (!auth_base64_decode(in, true, out)) {
        // The lenient decoder can leave what it read before the bad character.
        out->len = start;
        return false;
    }
    // Written back, it must be the same text: no stray bits after the last character.
    struct buf again;
    buf_init(&again, alloc_heap());
    auth_base64_put(&again, str_slice(buf_str(out), start, SIZE_MAX), true);
    bool same = str_eq(buf_str(&again), in);
    buf_drop(&again);
    if (!same) {
        out->len = start;
    }
    return same;
}

// ---- yyjson over the heap

static void *token_json_malloc(void *ctx, size_t size) {
    return alloc_c_malloc(ctx, size, ALLOC_SITE);
}

static void *token_json_realloc(void *ctx, void *ptr, size_t old_size, size_t size) {
    (void)old_size;
    return alloc_c_realloc(ctx, ptr, size, ALLOC_SITE);
}

static void token_json_free(void *ctx, void *ptr) {
    alloc_c_free(ctx, ptr, ALLOC_SITE);
}

void auth_yyjson_alc(struct yyjson_alc *alc) {
    *alc = (yyjson_alc){
        .malloc = token_json_malloc, .realloc = token_json_realloc, .free = token_json_free, .ctx = alloc_heap()};
}

static yyjson_doc *token_json_read(str text) {
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    return yyjson_read_opts((char *)text.ptr, text.len, YYJSON_READ_NOFLAG, &alc, nullptr);
}

static str token_json_str(yyjson_val *v) {
    return yyjson_is_str(v) ? (str){yyjson_get_str(v), yyjson_get_len(v)} : (str){};
}

// ---- DER: an RSA public key (RFC 8017's RSAPublicKey)

static void token_der_len(struct buf *out, size_t len) {
    if (len < 0x80) {
        buf_put_byte(out, (char)len);
        return;
    }
    uint8_t bytes[sizeof(size_t)];
    size_t n = 0;
    for (size_t l = len; l > 0; l >>= 8) {
        bytes[n++] = (uint8_t)(l & 0xff);
    }
    buf_put_byte(out, (char)(0x80 | n));
    while (n > 0) {
        buf_put_byte(out, (char)bytes[--n]);
    }
}

// A positive INTEGER of big-endian bytes, leading zeros dropped and one put back when the first
// bit is set.
static void token_der_uint(struct buf *out, str bytes) {
    while (bytes.len > 1 && bytes.ptr[0] == 0) {
        bytes = str_slice(bytes, 1, SIZE_MAX);
    }
    bool pad = bytes.len == 0 || ((uint8_t)bytes.ptr[0] & 0x80) != 0;
    buf_put_byte(out, 0x02);
    token_der_len(out, bytes.len + (pad ? 1 : 0));
    if (pad) {
        buf_put_byte(out, 0);
    }
    buf_put(out, bytes);
}

void auth_rsa_public_der(str n, str e, struct buf *out) {
    struct buf body;
    buf_init(&body, alloc_heap());
    token_der_uint(&body, n);
    token_der_uint(&body, e);
    buf_put_byte(out, 0x30);
    token_der_len(out, body.len);
    buf_put(out, buf_str(&body));
    buf_drop(&body);
}

// One element of in: its tag and contents, in is moved past it. False when it doesn't hold one.
static bool token_der_next(str *in, uint8_t *tag, str *contents) {
    if (in->len < 2) {
        return false;
    }
    *tag = (uint8_t)in->ptr[0];
    uint8_t first = (uint8_t)in->ptr[1];
    size_t at = 2;
    size_t len = first;
    if (first & 0x80) {
        size_t n = first & 0x7f;
        if (n == 0 || n > 4 || in->len < 2 + n) {
            return false;
        }
        len = 0;
        for (size_t i = 0; i < n; i++) {
            len = (len << 8) | (uint8_t)in->ptr[2 + i];
        }
        at += n;
    }
    if (len > in->len - at) {
        return false;
    }
    *contents = str_slice(*in, at, len);
    *in = str_slice(*in, at + len, SIZE_MAX);
    return true;
}

static bool token_der_positive(str *in, str *value) {
    uint8_t tag = 0;
    if (!token_der_next(in, &tag, value) || tag != 0x02 || value->len == 0 || ((uint8_t)value->ptr[0] & 0x80) != 0) {
        return false;
    }
    while (value->len > 1 && value->ptr[0] == 0) {
        *value = str_slice(*value, 1, SIZE_MAX);
    }
    return true;
}

bool auth_rsa_public_parse(str der, str *n, str *e) {
    uint8_t tag = 0;
    str seq;
    if (!token_der_next(&der, &tag, &seq) || tag != 0x30 || der.len != 0) {
        return false;
    }
    return token_der_positive(&seq, n) && token_der_positive(&seq, e) && seq.len == 0;
}

// ---- the claims a token passed with

void auth_token_init(struct auth_token *t, struct allocator *a) {
    *t = (struct auth_token){.a = a};
    buf_init(&t->iss, a);
}

static void token_clear(struct auth_token *t) {
    for (size_t i = 0; i < t->len; i++) {
        buf_drop(&t->claims[i].name);
        buf_drop(&t->claims[i].value);
    }
    t->len = 0;
    buf_clear(&t->iss);
}

void auth_token_drop(struct auth_token *t) {
    token_clear(t);
    if (t->cap > 0) {
        ALLOC_DROP(t->a, t->claims, t->cap);
    }
    buf_drop(&t->iss);
    *t = (struct auth_token){};
}

static void token_add(struct auth_token *t, str name, str value) {
    if (t->len == t->cap) {
        size_t cap = t->cap == 0 ? 16 : t->cap * 2;
        t->claims = t->cap == 0 ? ALLOC(t->a, struct auth_claim, cap) : ALLOC_RESIZE(t->a, t->claims, t->cap, cap);
        t->cap = cap;
    }
    struct auth_claim *c = &t->claims[t->len++];
    buf_init(&c->name, t->a);
    buf_init(&c->value, t->a);
    buf_put(&c->name, name);
    buf_put(&c->value, value);
}

bool auth_token_claim(const struct auth_token *t, str name, str *value) {
    for (size_t i = 0; i < t->len; i++) {
        if (str_eq(buf_str(&t->claims[i].name), name)) {
            *value = buf_str(&t->claims[i].value);
            return true;
        }
    }
    return false;
}

// v's claims, named name (objects' members with a dot, arrays' elements each under name).
static void token_flatten(struct auth_token *t, struct buf *name, yyjson_val *v) {
    if (yyjson_is_obj(v)) {
        size_t at = name->len;
        yyjson_obj_iter it = yyjson_obj_iter_with(v);
        yyjson_val *key;
        while ((key = yyjson_obj_iter_next(&it)) != nullptr) {
            name->len = at;
            if (at > 0) {
                buf_put_byte(name, '.');
            }
            buf_put(name, token_json_str(key));
            token_flatten(t, name, yyjson_obj_iter_get_val(key));
        }
        name->len = at;
    } else if (yyjson_is_arr(v)) {
        yyjson_arr_iter it = yyjson_arr_iter_with(v);
        yyjson_val *item;
        while ((item = yyjson_arr_iter_next(&it)) != nullptr) {
            token_flatten(t, name, item);
        }
    } else if (yyjson_is_str(v)) {
        token_add(t, buf_str(name), token_json_str(v));
    } else {
        yyjson_alc alc;
        auth_yyjson_alc(&alc);
        size_t len = 0;
        char *text = yyjson_val_write_opts(v, YYJSON_WRITE_NOFLAG, &alc, &len, nullptr);
        if (text != nullptr) {
            token_add(t, buf_str(name), (str){text, len});
            alc.free(alc.ctx, text);
        }
    }
}

// ---- the issuers a program trusts

enum token_key_kind : uint8_t {
    token_key_rsa, // RS256; material is an RSAPublicKey (DER)
    token_key_ec,  // ES256; material is P-256's uncompressed point (65 bytes)
};

struct token_key {
    struct buf kid;
    enum token_key_kind kind;
    struct buf material;
};

struct token_keyset {
    struct token_key *items;
    size_t len;
    size_t cap;
};

struct token_issuer {
    struct buf iss;
    struct buf audience;
    struct buf keys_url;
    // iss names "{tid}": a token's iss must be it with the token's tid claim, a GUID, in its place.
    bool per_tenant;
    const struct auth_signer *signer; // its key is the signer's, and keys stays empty
    struct token_keyset keys;          // under the trust's lock
    bool fixed;                         // keys were given, not read: never read again
    bool read;                          // the keys were read once
    bool read_failed;                   // the last read of them failed
    int64_t next_read;                  // when they may be read again (the trust's clock)
};

struct auth_trust {
    struct platform_mutex lock; // over each issuer's keys, read, read_failed and next_read
    auth_fetch_fn *fetch;
    void *fetch_ctx;
    auth_clock_fn *now;
    void *now_ctx;
    bool jose_time; // auth_trust_set_jose_time's rule, with tolerance_s
    int64_t tolerance_s;
    struct token_issuer *issuers;
    size_t len;
    size_t cap;
};

static void token_keyset_drop(struct token_keyset *k) {
    for (size_t i = 0; i < k->len; i++) {
        buf_drop(&k->items[i].kid);
        buf_drop(&k->items[i].material);
    }
    if (k->cap > 0) {
        ALLOC_DROP(alloc_heap(), k->items, k->cap);
    }
    *k = (struct token_keyset){};
}

static struct token_key *token_keyset_add(struct token_keyset *k) {
    if (k->len == k->cap) {
        size_t cap = k->cap == 0 ? 4 : k->cap * 2;
        k->items = k->cap == 0 ? ALLOC(alloc_heap(), struct token_key, cap)
                               : ALLOC_RESIZE(alloc_heap(), k->items, k->cap, cap);
        k->cap = cap;
    }
    struct token_key *key = &k->items[k->len++];
    *key = (struct token_key){};
    buf_init(&key->kid, alloc_heap());
    buf_init(&key->material, alloc_heap());
    return key;
}

// The keys of a JWKS (RFC 7517) that sign RS256 or ES256, into out. A key for another use or of
// another kind is passed over, as an issuer may publish them.
STATUS static enum status token_keyset_read(str jwks, struct token_keyset *out, struct error *err) {
    yyjson_doc *doc = token_json_read(jwks);
    yyjson_val *keys = doc != nullptr ? yyjson_obj_get(yyjson_doc_get_root(doc), "keys") : nullptr;
    if (!yyjson_is_arr(keys)) {
        error_set(err, "the key set isn't JSON with a keys array");
        yyjson_doc_free(doc);
        return status_failed;
    }
    struct buf a;
    buf_init(&a, alloc_heap());
    struct buf b;
    buf_init(&b, alloc_heap());
    yyjson_arr_iter it = yyjson_arr_iter_with(keys);
    yyjson_val *jwk;
    while ((jwk = yyjson_arr_iter_next(&it)) != nullptr) {
        str kty = token_json_str(yyjson_obj_get(jwk, "kty"));
        str use = token_json_str(yyjson_obj_get(jwk, "use"));
        str alg = token_json_str(yyjson_obj_get(jwk, "alg"));
        if (use.len > 0 && !str_eq(use, STR("sig"))) {
            continue;
        }
        buf_clear(&a);
        buf_clear(&b);
        if (str_eq(kty, STR("RSA")) && (alg.len == 0 || str_eq(alg, STR("RS256")))) {
            if (!auth_base64url_strict(token_json_str(yyjson_obj_get(jwk, "n")), &a) ||
                !auth_base64url_strict(token_json_str(yyjson_obj_get(jwk, "e")), &b) || a.len < 256 ||
                b.len == 0) {
                continue; // under 2048 bits, or not RSA's numbers
            }
            struct token_key *key = token_keyset_add(out);
            key->kind = token_key_rsa;
            auth_rsa_public_der(buf_str(&a), buf_str(&b), &key->material);
            buf_put(&key->kid, token_json_str(yyjson_obj_get(jwk, "kid")));
        } else if (str_eq(kty, STR("EC")) && str_eq(token_json_str(yyjson_obj_get(jwk, "crv")), STR("P-256")) &&
                   (alg.len == 0 || str_eq(alg, STR("ES256")))) {
            if (!auth_base64url_strict(token_json_str(yyjson_obj_get(jwk, "x")), &a) ||
                !auth_base64url_strict(token_json_str(yyjson_obj_get(jwk, "y")), &b) || a.len != 32 ||
                b.len != 32) {
                continue;
            }
            struct token_key *key = token_keyset_add(out);
            key->kind = token_key_ec;
            buf_put_byte(&key->material, 0x04);
            buf_put(&key->material, buf_str(&a));
            buf_put(&key->material, buf_str(&b));
            buf_put(&key->kid, token_json_str(yyjson_obj_get(jwk, "kid")));
        }
    }
    buf_drop(&b);
    buf_drop(&a);
    yyjson_doc_free(doc);
    return status_ok;
}

static int64_t token_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

struct auth_trust *auth_trust_new(auth_fetch_fn *fetch, void *fetch_ctx) {
    struct auth_trust *t = ALLOC(alloc_heap(), struct auth_trust, 1);
    *t = (struct auth_trust){.fetch = fetch, .fetch_ctx = fetch_ctx, .now = token_system_now};
    platform_mutex_init(&t->lock);
    return t;
}

void auth_trust_free(struct auth_trust *t) {
    if (t == nullptr) {
        return;
    }
    for (size_t i = 0; i < t->len; i++) {
        buf_drop(&t->issuers[i].iss);
        buf_drop(&t->issuers[i].audience);
        buf_drop(&t->issuers[i].keys_url);
        token_keyset_drop(&t->issuers[i].keys);
    }
    if (t->cap > 0) {
        ALLOC_DROP(alloc_heap(), t->issuers, t->cap);
    }
    platform_mutex_finish(&t->lock);
    ALLOC_DROP(alloc_heap(), t, 1);
}

void auth_trust_set_clock(struct auth_trust *t, auth_clock_fn *now, void *ctx) {
    t->now = now;
    t->now_ctx = ctx;
}

void auth_trust_set_jose_time(struct auth_trust *t, int64_t tolerance_s) {
    t->jose_time = true;
    t->tolerance_s = tolerance_s;
}

static struct token_issuer *token_trust_add(struct auth_trust *t, str iss, str audience) {
    if (t->len == t->cap) {
        size_t cap = t->cap == 0 ? 4 : t->cap * 2;
        t->issuers = t->cap == 0 ? ALLOC(alloc_heap(), struct token_issuer, cap)
                                 : ALLOC_RESIZE(alloc_heap(), t->issuers, t->cap, cap);
        t->cap = cap;
    }
    struct token_issuer *i = &t->issuers[t->len++];
    *i = (struct token_issuer){};
    buf_init(&i->iss, alloc_heap());
    buf_init(&i->audience, alloc_heap());
    buf_init(&i->keys_url, alloc_heap());
    buf_put(&i->iss, iss);
    buf_put(&i->audience, audience);
    return i;
}

void auth_trust_issuer(struct auth_trust *t, str iss, str audience, str keys_url) {
    struct token_issuer *i = token_trust_add(t, iss, audience);
    buf_put(&i->keys_url, keys_url);
}

enum status auth_trust_issuer_jwks(struct auth_trust *t, str iss, str audience, str jwks, struct error *err) {
    struct token_keyset keys = {};
    if (token_keyset_read(jwks, &keys, err) != status_ok) {
        token_keyset_drop(&keys);
        return status_failed;
    }
    if (keys.len == 0) {
        error_set(err, "the key set holds no RS256 or ES256 signing key");
        token_keyset_drop(&keys);
        return status_failed;
    }
    struct token_issuer *i = token_trust_add(t, iss, audience);
    i->keys = keys;
    i->fixed = true;
    i->read = true;
    return status_ok;
}

void auth_trust_tenant_issuer(struct auth_trust *t, str iss, str audience, str keys_url) {
    if (str_find(iss, STR("{tid}")) == iss.len) {
        fault("auth: a per-tenant issuer must name {tid}");
    }
    struct token_issuer *i = token_trust_add(t, iss, audience);
    buf_put(&i->keys_url, keys_url);
    i->per_tenant = true;
}

void auth_trust_signer(struct auth_trust *t, const struct auth_signer *signer, str audience) {
    struct token_issuer *i = token_trust_add(t, auth_signer_issuer(signer), audience);
    i->signer = signer;
}

// The key of issuer that kid names (any of kind when kid is empty and it has one of that kind
// alone), its kind and material copied into out. The issuer's keys are read when they never have
// been, or when none matches and auth_keys_refresh_s has passed since the last read. *unread is set
// when it fails because the keys couldn't be read: now, or by the last read, not yet due again.
STATUS static enum status token_trust_key(struct auth_trust *t, struct token_issuer *issuer, str kid,
                                           enum token_key_kind kind, struct buf *out, bool *unread,
                                           struct error *err) {
    if (issuer->signer != nullptr) {
        if (kind != token_key_rsa || (kid.len > 0 && !str_eq(kid, auth_signer_kid(issuer->signer)))) {
            error_set(err, "the token names a key its issuer doesn't have");
            return status_failed;
        }
        buf_put(out, auth_signer_public_der(issuer->signer));
        return status_ok;
    }
    for (int round = 0; round < 2; round++) {
        platform_mutex_lock(&t->lock);
        const struct token_key *found = nullptr;
        size_t of_kind = 0;
        for (size_t k = 0; k < issuer->keys.len; k++) {
            const struct token_key *key = &issuer->keys.items[k];
            if (key->kind != kind) {
                continue;
            }
            of_kind++;
            if (kid.len > 0 ? str_eq(buf_str(&key->kid), kid) : of_kind == 1) {
                found = key;
            }
        }
        if (kid.len == 0 && of_kind != 1) {
            found = nullptr;
        }
        if (found != nullptr) {
            buf_put(out, buf_str(&found->material));
            platform_mutex_unlock(&t->lock);
            return status_ok;
        }
        int64_t now = t->now(t->now_ctx);
        bool may_read = round == 0 && !issuer->fixed && t->fetch != nullptr &&
                        (!issuer->read || now >= issuer->next_read);
        if (may_read) {
            issuer->read = true;
            issuer->next_read = now + auth_keys_refresh_s;
        }
        bool last_failed = issuer->read_failed;
        int64_t next_read = issuer->next_read;
        platform_mutex_unlock(&t->lock);
        if (!may_read && round == 0 && last_failed) {
            *unread = true;
            error_set(err, "the keys of %.*s couldn't be read: the last read failed, and it's tried again in %lld s",
                      (int)issuer->iss.len, issuer->iss.ptr, (long long)(next_read - now));
            return status_failed;
        }
        if (!may_read) {
            break;
        }
        // Read outside the lock, so a slow issuer holds up only the tokens waiting on it.
        struct buf jwks;
        buf_init(&jwks, alloc_heap());
        struct token_keyset keys = {};
        enum status st = t->fetch(t->fetch_ctx, buf_str(&issuer->keys_url), &jwks, err);
        if (st == status_ok) {
            st = token_keyset_read(buf_str(&jwks), &keys, err);
        }
        buf_drop(&jwks);
        if (st != status_ok) {
            token_keyset_drop(&keys);
            platform_mutex_lock(&t->lock);
            issuer->read_failed = true;
            platform_mutex_unlock(&t->lock);
            *unread = true;
            char why[sizeof err->text];
            (void)snprintf(why, sizeof why, "%s", err->text);
            error_set(err, "the keys of %.*s couldn't be read: %s", (int)issuer->iss.len, issuer->iss.ptr, why);
            return status_failed;
        }
        platform_mutex_lock(&t->lock);
        token_keyset_drop(&issuer->keys);
        issuer->keys = keys;
        issuer->read_failed = false;
        platform_mutex_unlock(&t->lock);
    }
    error_set(err, "the token names a key %.*s doesn't have", (int)issuer->iss.len, issuer->iss.ptr);
    return status_failed;
}

// Whether sig is key's signature (RS256 or ES256) of input.
static bool token_verify(enum token_key_kind kind, str key, str input, str sig) {
    struct error err;
    if (netclient_crypto_start(&err) != status_ok) {
        return false;
    }
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_algorithm_t alg = 0;
    if (kind == token_key_rsa) {
        alg = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256);
        psa_set_key_type(&attrs, PSA_KEY_TYPE_RSA_PUBLIC_KEY);
    } else {
        if (sig.len != 64) {
            return false;
        }
        alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
        psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&attrs, 256);
    }
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attrs, alg);
    psa_key_id_t id = 0;
    if (psa_import_key(&attrs, (const uint8_t *)key.ptr, key.len, &id) != PSA_SUCCESS) {
        return false;
    }
    psa_status_t st = psa_verify_message(id, alg, (const uint8_t *)input.ptr, input.len, (const uint8_t *)sig.ptr,
                                         sig.len);
    (void)psa_destroy_key(id);
    return st == PSA_SUCCESS;
}

// A NumericDate claim (RFC 7519 2) in *out: false when it is there but isn't a number.
static bool token_date(yyjson_val *payload, const char *name, bool *present, int64_t *out) {
    yyjson_val *v = yyjson_obj_get(payload, name);
    *present = v != nullptr;
    if (v == nullptr) {
        return true;
    }
    if (!yyjson_is_num(v)) {
        return false;
    }
    double d = yyjson_get_num(v);
    if (!(d > -9.0e15 && d < 9.0e15)) {
        return false;
    }
    *out = (int64_t)d;
    return true;
}

// Whether payload's aud (a string or an array of them) holds audience.
static bool token_aud_holds(yyjson_val *payload, str audience) {
    yyjson_val *aud = yyjson_obj_get(payload, "aud");
    if (yyjson_is_str(aud)) {
        return str_eq(token_json_str(aud), audience);
    }
    if (!yyjson_is_arr(aud)) {
        return false;
    }
    yyjson_arr_iter it = yyjson_arr_iter_with(aud);
    yyjson_val *item;
    while ((item = yyjson_arr_iter_next(&it)) != nullptr) {
        if (str_eq(token_json_str(item), audience)) {
            return true;
        }
    }
    return false;
}

STATUS static enum status token_check_payload(struct auth_trust *t, const struct token_issuer *issuer,
                                               yyjson_val *payload, struct error *err) {
    if (!token_aud_holds(payload, buf_str(&issuer->audience))) {
        error_set(err, "the token isn't for %.*s", (int)issuer->audience.len, issuer->audience.ptr);
        return status_failed;
    }
    int64_t now = t->now(t->now_ctx);
    bool has = false;
    int64_t exp = 0;
    if (!token_date(payload, "exp", &has, &exp) || !has) {
        error_set(err, "the token has no expiry");
        return status_failed;
    }
    // jose's rule (auth_trust_set_jose_time), or the leeway on each.
    bool expired = t->jose_time ? exp <= now - t->tolerance_s : now > exp + auth_token_leeway_s;
    if (expired) {
        error_set(err, "the token expired %lld s ago", (long long)(now - exp));
        return status_failed;
    }
    int64_t ahead = t->jose_time ? t->tolerance_s : auth_token_leeway_s;
    int64_t nbf = 0;
    if (!token_date(payload, "nbf", &has, &nbf) || (has && nbf > now + ahead)) {
        error_set(err, "the token isn't valid yet");
        return status_failed;
    }
    int64_t iat = 0;
    if (!token_date(payload, "iat", &has, &iat) || (has && !t->jose_time && iat > now + ahead)) {
        error_set(err, "the token was issued in the future");
        return status_failed;
    }
    return status_ok;
}

// A token's three parts, decoded: what auth_trust_check reads, freed by it.
struct token_jwt {
    struct buf header;
    struct buf payload;
    struct buf sig;
    struct buf key;
    yyjson_doc *hdoc;
    yyjson_doc *pdoc;
    bool unread; // the issuer's keys couldn't be read
};

// Whether tid is a GUID (lowercase, 8-4-4-4-12) and iss is pattern with it for "{tid}".
static bool token_tenant_iss(str pattern, str tid, str iss) {
    if (tid.len != 36) {
        return false;
    }
    for (size_t i = 0; i < tid.len; i++) {
        char ch = tid.ptr[i];
        bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? ch != '-' : !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) {
            return false;
        }
    }
    size_t at = str_find(pattern, STR("{tid}"));
    str head = str_slice(pattern, 0, at);
    str tail = str_slice(pattern, at + 5, SIZE_MAX);
    return iss.len == head.len + tid.len + tail.len && str_starts_with(iss, head) && str_ends_with(iss, tail) &&
           str_eq(str_slice(iss, head.len, tid.len), tid);
}

// The check of parts j, the token's signing input being input.
STATUS static enum status token_check_parts(struct auth_trust *t, struct token_jwt *j, str input,
                                                   struct auth_token *out, struct error *err) {
    j->hdoc = token_json_read(buf_str(&j->header));
    j->pdoc = token_json_read(buf_str(&j->payload));
    yyjson_val *h = yyjson_doc_get_root(j->hdoc);
    yyjson_val *p = yyjson_doc_get_root(j->pdoc);
    if (!yyjson_is_obj(h) || !yyjson_is_obj(p)) {
        error_set(err, "the token's header or claims aren't a JSON object");
        return status_failed;
    }
    str alg = token_json_str(yyjson_obj_get(h, "alg"));
    enum token_key_kind kind = token_key_rsa;
    if (str_eq(alg, STR("ES256"))) {
        kind = token_key_ec;
    } else if (!str_eq(alg, STR("RS256"))) {
        error_set(err, "the token is signed '%.*s', not RS256 or ES256", (int)(alg.len > 20 ? 20 : alg.len), alg.ptr);
        return status_failed;
    }
    if (yyjson_obj_get(h, "crit") != nullptr) {
        error_set(err, "the token's header has crit, which isn't taken here");
        return status_failed;
    }
    str iss = token_json_str(yyjson_obj_get(p, "iss"));
    str tid = token_json_str(yyjson_obj_get(p, "tid"));
    struct token_issuer *issuer = nullptr;
    for (size_t i = 0; i < t->len && issuer == nullptr; i++) {
        if (t->issuers[i].per_tenant ? token_tenant_iss(buf_str(&t->issuers[i].iss), tid, iss)
                                     : str_eq(buf_str(&t->issuers[i].iss), iss)) {
            issuer = &t->issuers[i];
        }
    }
    if (issuer == nullptr) {
        error_set(err, "this program doesn't trust the issuer '%.*s'", (int)(iss.len > 200 ? 200 : iss.len), iss.ptr);
        return status_failed;
    }
    if (token_trust_key(t, issuer, token_json_str(yyjson_obj_get(h, "kid")), kind, &j->key, &j->unread, err) !=
        status_ok) {
        return status_failed;
    }
    if (!token_verify(kind, buf_str(&j->key), input, buf_str(&j->sig))) {
        error_set(err, "the token's signature doesn't match %.*s's key", (int)issuer->iss.len, issuer->iss.ptr);
        return status_failed;
    }
    if (token_check_payload(t, issuer, p, err) != status_ok) {
        return status_failed;
    }
    // A per-tenant issuer's token names its tenant's.
    buf_put(&out->iss, issuer->per_tenant ? iss : buf_str(&issuer->iss));
    struct buf name;
    buf_init(&name, alloc_heap());
    token_flatten(out, &name, p);
    buf_drop(&name);
    return status_ok;
}

STATUS enum status auth_trust_check(struct auth_trust *t, str jwt, struct auth_token *out, struct error *err) {
    enum auth_trust_refusal why = auth_trust_refused_token;
    return auth_trust_check_why(t, jwt, out, &why, err);
}

STATUS enum status auth_trust_check_why(struct auth_trust *t, str jwt, struct auth_token *out,
                                        enum auth_trust_refusal *why, struct error *err) {
    *why = auth_trust_refused_token;
    token_clear(out);
    size_t dot1 = str_find(jwt, STR("."));
    str rest = dot1 < jwt.len ? str_slice(jwt, dot1 + 1, SIZE_MAX) : STR("");
    size_t dot2 = str_find(rest, STR("."));
    str signature = dot2 < rest.len ? str_slice(rest, dot2 + 1, SIZE_MAX) : STR("");
    if (dot1 >= jwt.len || dot2 >= rest.len || str_find(signature, STR(".")) < signature.len) {
        error_set(err, "the token isn't a JWT (three parts with dots between)");
        return status_failed;
    }
    struct token_jwt j = {};
    buf_init(&j.header, alloc_heap());
    buf_init(&j.payload, alloc_heap());
    buf_init(&j.sig, alloc_heap());
    buf_init(&j.key, alloc_heap());
    enum status st = status_failed;
    if (!auth_base64url_strict(str_slice(jwt, 0, dot1), &j.header) ||
        !auth_base64url_strict(str_slice(rest, 0, dot2), &j.payload) ||
        !auth_base64url_strict(signature, &j.sig)) {
        error_set(err, "the token's parts aren't base64url");
    } else {
        st = token_check_parts(t, &j, str_slice(jwt, 0, dot1 + 1 + dot2), out, err);
    }
    if (st != status_ok) {
        token_clear(out);
        *why = j.unread ? auth_trust_keys_unread : auth_trust_refused_token;
    }
    yyjson_doc_free(j.pdoc);
    yyjson_doc_free(j.hdoc);
    buf_drop(&j.key);
    buf_drop(&j.sig);
    buf_drop(&j.payload);
    buf_drop(&j.header);
    return st;
}

// ---- rules

// Whether pattern matches s whole: '*' any run of bytes, any other byte itself.
static bool token_glob(str pattern, str s) {
    size_t p = 0;
    size_t i = 0;
    size_t star = SIZE_MAX;
    size_t mark = 0;
    while (i < s.len) {
        if (p < pattern.len && pattern.ptr[p] == '*') {
            star = p++;
            mark = i;
        } else if (p < pattern.len && pattern.ptr[p] == s.ptr[i]) {
            p++;
            i++;
        } else if (star != SIZE_MAX) {
            p = star + 1;
            i = ++mark;
        } else {
            return false;
        }
    }
    while (p < pattern.len && pattern.ptr[p] == '*') {
        p++;
    }
    return p == pattern.len;
}

static bool token_claim_matches(const struct auth_token *token, const struct auth_pair *want) {
    for (size_t i = 0; i < token->len; i++) {
        if (str_eq(buf_str(&token->claims[i].name), want->name) &&
            token_glob(want->value, buf_str(&token->claims[i].value))) {
            return true;
        }
    }
    return false;
}

static bool token_rule_covers(const struct auth_rule *g, const struct auth_token *token, str target) {
    for (size_t i = 0; i < g->target_count; i++) {
        str pattern = g->targets[i];
        if (pattern.len > 2 && pattern.ptr[0] == '{' && pattern.ptr[pattern.len - 1] == '}') {
            str named;
            if (auth_token_claim(token, str_slice(pattern, 1, pattern.len - 2), &named) && str_eq(named, target)) {
                return true;
            }
        } else if (token_glob(pattern, target)) {
            return true;
        }
    }
    return false;
}

enum auth_access auth_rules_access(const struct auth_rules *r, const struct auth_token *token, str target, str *rule) {
    *rule = STR("");
    enum auth_access best = auth_access_none;
    if (token != nullptr) {
        for (size_t i = 0; i < r->rule_count; i++) {
            const struct auth_rule *rule_g = &r->rules[i];
            if (rule_g->access <= best || !str_eq(rule_g->iss, buf_str(&token->iss)) ||
                !token_rule_covers(rule_g, token, target)) {
                continue;
            }
            bool all = true;
            for (size_t c = 0; c < rule_g->claim_count && all; c++) {
                all = token_claim_matches(token, &rule_g->claims[c]);
            }
            if (all) {
                best = rule_g->access;
                *rule = rule_g->name;
            }
        }
    }
    if (best == auth_access_none) {
        for (size_t i = 0; i < r->public_count; i++) {
            if (token_glob(r->public_targets[i], target)) {
                return auth_access_read;
            }
        }
    }
    return best;
}
