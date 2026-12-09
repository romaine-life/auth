// house: counter pointer-arithmetic
// OpenSSH's key formats as golang.org/x/crypto/ssh reads and writes them (the Rust's sshwire.rs):
// ParseAuthorizedKey (auth's SSH CA key and the certificates it issues), ParsePublicKey,
// MarshalAuthorizedKey and MarshalPrivateKey of an Ed25519 key. Ed25519 keys and certificates are
// read step for step as Go reads them; a key or certificate of another algorithm only has to be
// told valid or not, read here for its wire shape.
#include <stdckdint.h>
#include <stdint.h>
#include <string.h>

#include "auth_internal.h"

struct wire {
    const uint8_t *p;
    size_t len;
};

// Past n bytes; false where fewer are left.
static bool wire_skip(struct wire *r, size_t n) {
    size_t left = 0;
    if (ckd_sub(&left, r->len, n)) {
        return false;
    }
    r->p += n;
    r->len = left;
    return true;
}

static bool wire_u32(struct wire *r, uint32_t *v) {
    if (r->len < 4) {
        return false;
    }
    *v = ((uint32_t)r->p[0] << 24U) | ((uint32_t)r->p[1] << 16U) | ((uint32_t)r->p[2] << 8U) | r->p[3];
    return wire_skip(r, 4);
}

static bool wire_u64(struct wire *r) {
    return wire_skip(r, 8);
}

static bool wire_string(struct wire *r, struct wire *s) {
    uint32_t n = 0;
    if (!wire_u32(r, &n) || r->len < n) {
        return false;
    }
    s->p = r->p;
    s->len = n;
    return wire_skip(r, n);
}

static bool wire_is(struct wire s, str text) {
    return s.len == text.len && memcmp(s.p, text.ptr, text.len) == 0;
}

// Go's parseStringList: strings back to back, all of them whole.
static bool wire_string_list(struct wire b) {
    while (b.len > 0) {
        struct wire s;
        if (!wire_string(&b, &s)) {
            return false;
        }
    }
    return true;
}

static int wire_compare(struct wire a, struct wire b) {
    size_t n = a.len < b.len ? a.len : b.len;
    int c = n > 0 ? memcmp(a.p, b.p, n) : 0;
    if (c != 0) {
        return c;
    }
    return a.len < b.len ? -1 : (a.len > b.len ? 1 : 0);
}

// Go's parseTuples: names in strictly increasing order, each with an empty value or one string and
// nothing after it.
static bool wire_tuples(struct wire b) {
    bool have_last = false;
    struct wire last = {nullptr, 0};
    while (b.len > 0) {
        struct wire name;
        struct wire data;
        if (!wire_string(&b, &name) || !wire_string(&b, &data)) {
            return false;
        }
        if (have_last && wire_compare(last, name) >= 0) {
            return false;
        }
        last = name;
        have_last = true;
        if (data.len > 0) {
            struct wire inner;
            if (!wire_string(&data, &inner) || data.len != 0) {
                return false;
            }
        }
    }
    return true;
}

// Go's parseSignatureBody: a format, a blob, and for a security key's format its flags and
// counter; nothing after.
static bool wire_signature_body(struct wire r) {
    struct wire format;
    struct wire blob;
    if (!wire_string(&r, &format) || !wire_string(&r, &blob)) {
        return false;
    }
    if (format.len >= 3 && memcmp(format.p, "sk-", 3) == 0) {
        uint32_t counter = 0;
        if (r.len < 1) {
            return false;
        }
        r.p++;
        r.len--;
        if (!wire_u32(&r, &counter)) {
            return false;
        }
    }
    return r.len == 0;
}

// An mpint, as Go's parseMPInt takes one: whole, its sign and leading zero as written.
static bool wire_mpint(struct wire *r) {
    struct wire s;
    return wire_string(r, &s);
}

#define WIRE_TEXT(literal) {(literal), sizeof(literal) - 1}
static const str wire_curves[][2] = {
    {WIRE_TEXT("ecdsa-sha2-nistp256"), WIRE_TEXT("nistp256")},
    {WIRE_TEXT("ecdsa-sha2-nistp384"), WIRE_TEXT("nistp384")},
    {WIRE_TEXT("ecdsa-sha2-nistp521"), WIRE_TEXT("nistp521")},
};
static const size_t wire_point_len[] = {65, 97, 133};

// The body of a key of another algorithm after its name, and what follows it; false where it
// isn't one.
// count mpints back to back.
static bool wire_mpints(struct wire *r, int count) {
    for (int i = 0; i < count; i++) {
        if (!wire_mpint(r)) {
            return false;
        }
    }
    return true;
}

static bool wire_other_body(struct wire algo, struct wire *r) {
    if (wire_is(algo, STR("ssh-rsa"))) {
        return wire_mpints(r, 2);
    }
    if (wire_is(algo, STR("ssh-dss"))) {
        return wire_mpints(r, 4);
    }
    for (size_t i = 0; i < 3; i++) {
        if (wire_is(algo, wire_curves[i][0])) {
            struct wire curve;
            struct wire point;
            return wire_string(r, &curve) && wire_is(curve, wire_curves[i][1]) && wire_string(r, &point) &&
                   point.len == wire_point_len[i] && point.p[0] == 4;
        }
    }
    if (wire_is(algo, STR("sk-ecdsa-sha2-nistp256@openssh.com"))) {
        struct wire curve;
        struct wire point;
        struct wire application;
        return wire_string(r, &curve) && wire_is(curve, STR("nistp256")) && wire_string(r, &point) && point.len == 65 &&
               point.p[0] == 4 && wire_string(r, &application);
    }
    if (wire_is(algo, STR("sk-ssh-ed25519@openssh.com"))) {
        struct wire key;
        struct wire application;
        return wire_string(r, &key) && key.len == 32 && wire_string(r, &application);
    }
    return false;
}

// A certificate's fields after its key: Go's parseCert from the serial on.
static bool wire_cert_rest(struct wire r) {
    uint32_t type = 0;
    struct wire key_id;
    struct wire principals;
    struct wire critical;
    struct wire extensions;
    struct wire reserved;
    struct wire signature_key;
    struct wire signature;
    if (!wire_u64(&r) || !wire_u32(&r, &type) || !wire_string(&r, &key_id) || !wire_string(&r, &principals) ||
        !wire_u64(&r) || !wire_u64(&r) || !wire_string(&r, &critical) || !wire_string(&r, &extensions) ||
        !wire_string(&r, &reserved) || !wire_string(&r, &signature_key) || !wire_string(&r, &signature) ||
        r.len != 0) {
        return false;
    }
    uint8_t ignored[32];
    return wire_string_list(principals) && wire_tuples(critical) && wire_tuples(extensions) &&
           auth_parse_public_key((str){(const char *)signature_key.p, signature_key.len}, ignored) != auth_key_none &&
           wire_signature_body(signature);
}

enum auth_key_kind auth_parse_public_key(str blob, uint8_t key[32]) {
    struct wire r = {(const uint8_t *)blob.ptr, blob.len};
    struct wire algo;
    if (!wire_string(&r, &algo)) {
        return auth_key_none;
    }
    if (wire_is(algo, STR("ssh-ed25519"))) {
        struct wire k;
        if (!wire_string(&r, &k) || k.len != 32 || r.len != 0) {
            return auth_key_none;
        }
        memcpy(key, k.p, 32);
        return auth_key_ed25519;
    }
    if (wire_is(algo, STR("ssh-ed25519-cert-v01@openssh.com"))) {
        struct wire nonce;
        struct wire k;
        if (!wire_string(&r, &nonce) || !wire_string(&r, &k) || k.len != 32 || !wire_cert_rest(r)) {
            return auth_key_none;
        }
        memcpy(key, k.p, 32);
        return auth_key_ed25519_cert;
    }
    static const char cert_suffix[] = "-cert-v01@openssh.com";
    size_t suffix = sizeof cert_suffix - 1;
    size_t base_len = 0;
    if (!ckd_sub(&base_len, algo.len, suffix) && base_len > 0 && memcmp(&algo.p[base_len], cert_suffix, suffix) == 0) {
        struct wire base = {algo.p, base_len};
        // sk-ssh-ed25519-cert-v01@openssh.com is the certificate of sk-ssh-ed25519@openssh.com,
        // and so for the ECDSA security key.
        char name[64];
        static const char openssh[] = "@openssh.com";
        if (base.len >= sizeof name - (sizeof openssh - 1)) {
            return auth_key_none;
        }
        memcpy(name, base.p, base.len);
        struct wire full = {(const uint8_t *)name, base.len};
        if (wire_is(base, STR("sk-ssh-ed25519")) || wire_is(base, STR("sk-ecdsa-sha2-nistp256"))) {
            memcpy(name + base.len, openssh, sizeof openssh - 1);
            if (ckd_add(&full.len, base.len, sizeof openssh - 1)) {
                return auth_key_none;
            }
        }
        struct wire nonce;
        if (wire_is(full, STR("ssh-ed25519")) || !wire_string(&r, &nonce) || !wire_other_body(full, &r) ||
            !wire_cert_rest(r)) {
            return auth_key_none;
        }
        return auth_key_other_cert;
    }
    if (!wire_other_body(algo, &r) || r.len != 0) {
        return auth_key_none;
    }
    return auth_key_other;
}

static bool wire_space(char c) {
    return c == ' ' || c == '\t';
}

static size_t wire_index_space(str s) {
    for (size_t i = 0; i < s.len; i++) {
        if (wire_space(s.ptr[i])) {
            return i;
        }
    }
    return s.len;
}

// Go's bytes.TrimSpace over ASCII and the Unicode spaces, as auth_trim_space.
static enum auth_key_kind wire_authorized_key_body(str b, uint8_t key[32]) {
    b = auth_trim_space(b);
    size_t i = wire_index_space(b);
    struct buf blob;
    buf_init(&blob, alloc_heap());
    enum auth_key_kind kind = auth_key_none;
    if (auth_base64_decode(str_slice(b, 0, i), false, &blob)) {
        kind = auth_parse_public_key(buf_str(&blob), key);
    }
    buf_drop(&blob);
    return kind;
}

enum auth_key_kind auth_parse_authorized_key(str text, uint8_t key[32], str *rest_out) {
    str input = text;
    while (input.len > 0) {
        size_t end = str_find(input, STR("\n"));
        str line = str_slice(input, 0, end);
        str rest = end == input.len ? STR("") : str_slice(str_slice(input, end, SIZE_MAX), 1, SIZE_MAX);
        size_t cr = str_find(line, STR("\r"));
        line = str_slice(line, 0, cr);
        line = auth_trim_space(line);
        input = rest;
        if (line.len == 0 || line.ptr[0] == '#') {
            continue;
        }
        size_t i = wire_index_space(line);
        if (i == line.len) {
            continue;
        }
        enum auth_key_kind kind = wire_authorized_key_body(str_slice(line, i, SIZE_MAX), key);
        if (kind != auth_key_none) {
            *rest_out = rest;
            return kind;
        }
        // No key type recognised: maybe options come first.
        bool in_quote = false;
        size_t at = 0;
        char before = 0;
        for (; at < line.len; at++) {
            char c = line.ptr[at];
            if (!in_quote && wire_space(c)) {
                break;
            }
            if (c == '"' && before != '\\') {
                in_quote = !in_quote;
            }
            before = c;
        }
        while (at < line.len && wire_space(line.ptr[at])) {
            at++;
        }
        if (at == line.len) {
            continue;
        }
        line = str_slice(line, at, SIZE_MAX);
        i = wire_index_space(line);
        if (i == line.len) {
            continue;
        }
        kind = wire_authorized_key_body(str_slice(line, i, SIZE_MAX), key);
        if (kind != auth_key_none) {
            *rest_out = rest;
            return kind;
        }
    }
    return auth_key_none;
}

static void wire_put_u32(struct buf *out, uint32_t v) {
    buf_put_byte(out, (char)(v >> 24U));
    buf_put_byte(out, (char)(v >> 16U));
    buf_put_byte(out, (char)(v >> 8U));
    buf_put_byte(out, (char)v);
}

static void wire_put_string(struct buf *out, str s) {
    wire_put_u32(out, (uint32_t)s.len);
    buf_put(out, s);
}

// An Ed25519 public key's wire form (Go's PublicKey.Marshal).
static void wire_ed25519_blob(struct buf *out, const uint8_t key[32]) {
    wire_put_string(out, STR("ssh-ed25519"));
    wire_put_string(out, (str){(const char *)key, 32});
}

void auth_authorized_key_line(struct buf *out, const uint8_t key[32]) {
    struct buf blob;
    buf_init(&blob, alloc_heap());
    wire_ed25519_blob(&blob, key);
    buf_put(out, STR("ssh-ed25519 "));
    auth_base64(out, (const uint8_t *)blob.ptr, blob.len, false);
    buf_put_byte(out, '\n');
    buf_drop(&blob);
}

void auth_private_key_pem(struct buf *out, const uint8_t seed[32], const uint8_t public_key[32], uint32_t check) {
    struct buf private;
    buf_init(&private, alloc_heap());
    wire_put_u32(&private, check);
    wire_put_u32(&private, check);
    wire_put_string(&private, STR("ssh-ed25519"));
    wire_put_string(&private, (str){(const char *)public_key, 32});
    uint8_t both[64];
    memcpy(both, seed, 32);
    memcpy(both + 32, public_key, 32);
    wire_put_string(&private, (str){(const char *)both, 64});
    memset(both, 0, sizeof both);
    wire_put_string(&private, STR(""));
    for (uint8_t i = 1; private.len % 8 != 0; i++) {
        buf_put_byte(&private, (char)i);
    }
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_put(&body, (str){"openssh-key-v1", 15});
    wire_put_string(&body, STR("none"));
    wire_put_string(&body, STR("none"));
    wire_put_string(&body, STR(""));
    wire_put_u32(&body, 1);
    struct buf blob;
    buf_init(&blob, alloc_heap());
    wire_ed25519_blob(&blob, public_key);
    wire_put_string(&body, buf_str(&blob));
    buf_drop(&blob);
    wire_put_string(&body, buf_str(&private));
    memset(private.ptr, 0, private.len);
    buf_drop(&private);
    struct buf b64;
    buf_init(&b64, alloc_heap());
    auth_base64(&b64, (const uint8_t *)body.ptr, body.len, false);
    memset(body.ptr, 0, body.len);
    buf_drop(&body);
    buf_put(out, STR("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    for (str left = buf_str(&b64); left.len > 0; left = str_slice(left, left.len < 64 ? left.len : 64, SIZE_MAX)) {
        buf_put(out, str_slice(left, 0, 64));
        buf_put_byte(out, '\n');
    }
    buf_put(out, STR("-----END OPENSSH PRIVATE KEY-----\n"));
    memset(b64.ptr, 0, b64.len);
    buf_drop(&b64);
}
