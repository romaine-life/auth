// house: counter pointer-arithmetic
// pc-cert's certificate (the Rust's pc_cert.rs): a self-signed certificate over the PC's TPM device
// key, written byte for byte as Go's x509.CreateCertificate writes it from the Go's template, and a
// stored certificate read for the parts the check looks at. os.c keeps it in the Windows store.
#include <stdckdint.h>
#include <string.h>

#include <platform.h>
#include <psa/crypto.h>

#include "auth_internal.h"

// How long a PC sign-in certificate lasts (Go's 10 * 365 * 24 h). Nothing checks its dates: auth
// trusts the key it carries, and revoking the device ends it.
static constexpr int64_t pc_cert_life = 10LL * 365 * 24 * 3600;
// How close to its end a certificate is replaced.
static constexpr int64_t pc_cert_renew_before = 365LL * 24 * 3600;

static const uint8_t oid_ecdsa_sha256[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
static const uint8_t oid_ec_public_key[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
static const uint8_t oid_p256[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
static const uint8_t oid_cn[] = {0x55, 0x04, 0x03};
static const uint8_t oid_key_usage[] = {0x55, 0x1d, 0x0f};
static const uint8_t oid_ext_key_usage[] = {0x55, 0x1d, 0x25};
static const uint8_t oid_basic_constraints[] = {0x55, 0x1d, 0x13};
static const uint8_t oid_client_auth[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};

#define PC_BYTES(a) ((str){(const char *)(a), sizeof(a)})

enum status auth_jwk_public_key(const struct authclient_fields *jwk, struct auth_p256 *out, struct error *err) {
    str crv = STR("");
    str xs = STR("");
    str ys = STR("");
    (void)authclient_fields_get(jwk, STR("crv"), &crv);
    (void)authclient_fields_get(jwk, STR("x"), &xs);
    (void)authclient_fields_get(jwk, STR("y"), &ys);
    struct buf x;
    struct buf y;
    struct buf clean;
    buf_init(&x, alloc_heap());
    buf_init(&y, alloc_heap());
    buf_init(&clean, alloc_heap());
    bool ok = true;
    str parts[] = {xs, ys};
    struct buf *into[] = {&x, &y};
    for (size_t p = 0; p < 2; p++) {
        buf_clear(&clean);
        for (size_t i = 0; i < parts[p].len; i++) {
            if (parts[p].ptr[i] != '\r' && parts[p].ptr[i] != '\n') {
                buf_put_byte(&clean, parts[p].ptr[i]);
            }
        }
        ok = ok && auth_base64_decode(buf_str(&clean), true, into[p]);
    }
    ok = ok && str_eq(crv, STR("P-256")) && x.len == 32 && y.len == 32;
    if (ok) {
        memcpy(out->x, x.ptr, 32);
        memcpy(out->y, y.ptr, 32);
    }
    buf_drop(&x);
    buf_drop(&y);
    buf_drop(&clean);
    if (!ok) {
        error_set(err, "unexpected device public key");
        return status_failed;
    }
    return status_ok;
}

// --- DER, as Go's encoding/asn1 writes it -------------------------------------------------------------

static void pc_tlv(struct buf *out, uint8_t tag, str content) {
    buf_put_byte(out, (char)tag);
    size_t n = content.len;
    if (n < 0x80) {
        buf_put_byte(out, (char)n);
    } else {
        uint8_t bytes[sizeof(size_t)];
        size_t count = 0;
        for (size_t v = n; v > 0U; v >>= 8U) {
            bytes[count++] = (uint8_t)(v & 0xFFU);
        }
        buf_put_byte(out, (char)(0x80U | count));
        while (count > 0) {
            buf_put_byte(out, (char)bytes[--count]);
        }
    }
    buf_put(out, content);
}

// The parts written to a scratch buffer, then wrapped in tag.
struct pc_wrap {
    struct buf body;
};

static void pc_open(struct pc_wrap *w) {
    buf_init(&w->body, alloc_heap());
}

static void pc_close(struct pc_wrap *w, struct buf *out, uint8_t tag) {
    pc_tlv(out, tag, buf_str(&w->body));
    buf_drop(&w->body);
}

// A non-negative INTEGER from its big-endian magnitude.
static void pc_uint(struct buf *out, str magnitude) {
    size_t skip = 0;
    while (skip < magnitude.len && magnitude.ptr[skip] == 0) {
        skip++;
    }
    struct buf m;
    buf_init(&m, alloc_heap());
    if (skip == magnitude.len) {
        buf_put_byte(&m, 0);
    } else {
        if (((uint8_t)magnitude.ptr[skip] & 0x80U) != 0U) {
            buf_put_byte(&m, 0);
        }
        buf_put(&m, str_slice(magnitude, skip, SIZE_MAX));
    }
    pc_tlv(out, 0x02, buf_str(&m));
    buf_drop(&m);
}

static void pc_oid(struct buf *out, str body) {
    pc_tlv(out, 0x06, body);
}

// Go's asn1 time: UTCTime from 1950 to 2049, GeneralizedTime otherwise, in UTC, to the second.
static void pc_time(struct buf *out, int64_t unix) {
    int64_t year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    auth_civil(unix, &year, &month, &day, &hour, &minute, &second);
    struct buf t;
    buf_init(&t, alloc_heap());
    if (year >= 1950 && year < 2050) {
        buf_format(&t, "%02d%02d%02d%02d%02d%02dZ", (int)(year % 100), month, day, hour, minute, second);
        pc_tlv(out, 0x17, buf_str(&t));
    } else {
        buf_format(&t, "%04lld%02d%02d%02d%02d%02dZ", (long long)year, month, day, hour, minute, second);
        pc_tlv(out, 0x18, buf_str(&t));
    }
    buf_drop(&t);
}

// One RDN holding the common name, a PrintableString as Go writes a printable string.
static void pc_name(struct buf *out) {
    struct pc_wrap atv;
    pc_open(&atv);
    pc_oid(&atv.body, PC_BYTES(oid_cn));
    pc_tlv(&atv.body, 0x13, STR(AUTH_PC_CERT_NAME));
    struct pc_wrap set;
    pc_open(&set);
    pc_close(&atv, &set.body, 0x30);
    struct pc_wrap seq;
    pc_open(&seq);
    pc_close(&set, &seq.body, 0x31);
    pc_close(&seq, out, 0x30);
}

static void pc_extension(struct buf *out, str id, bool critical, str value) {
    struct pc_wrap e;
    pc_open(&e);
    pc_oid(&e.body, id);
    if (critical) {
        pc_tlv(&e.body, 0x01, STR("\xff"));
    }
    pc_tlv(&e.body, 0x04, value);
    pc_close(&e, out, 0x30);
}

static void pc_algorithm(struct buf *out) {
    struct pc_wrap alg;
    pc_open(&alg);
    pc_oid(&alg.body, PC_BYTES(oid_ecdsa_sha256));
    pc_close(&alg, out, 0x30);
}

void auth_tbs_certificate(struct buf *out, const uint8_t serial[16], const struct auth_p256 *key, int64_t now) {
    struct pc_wrap tbs;
    pc_open(&tbs);
    struct pc_wrap version;
    pc_open(&version);
    pc_uint(&version.body, STR("\x02"));
    pc_close(&version, &tbs.body, 0xa0);
    pc_uint(&tbs.body, (str){(const char *)serial, 16});
    pc_algorithm(&tbs.body);
    pc_name(&tbs.body);
    struct pc_wrap validity;
    pc_open(&validity);
    pc_time(&validity.body, now - 3600);
    pc_time(&validity.body, now + pc_cert_life);
    pc_close(&validity, &tbs.body, 0x30);
    pc_name(&tbs.body);
    struct pc_wrap spki;
    pc_open(&spki);
    struct pc_wrap spki_alg;
    pc_open(&spki_alg);
    pc_oid(&spki_alg.body, PC_BYTES(oid_ec_public_key));
    pc_oid(&spki_alg.body, PC_BYTES(oid_p256));
    pc_close(&spki_alg, &spki.body, 0x30);
    uint8_t point[66];
    point[0] = 0;
    point[1] = 4;
    memcpy(point + 2, key->x, 32);
    memcpy(point + 34, key->y, 32);
    pc_tlv(&spki.body, 0x03, PC_BYTES(point));
    pc_close(&spki, &tbs.body, 0x30);
    struct pc_wrap exts;
    pc_open(&exts);
    struct buf value;
    buf_init(&value, alloc_heap());
    // KeyUsageDigitalSignature: one bit, the first.
    pc_tlv(&value, 0x03, STR("\x07\x80"));
    pc_extension(&exts.body, PC_BYTES(oid_key_usage), true, buf_str(&value));
    buf_clear(&value);
    struct pc_wrap eku;
    pc_open(&eku);
    pc_oid(&eku.body, PC_BYTES(oid_client_auth));
    pc_close(&eku, &value, 0x30);
    pc_extension(&exts.body, PC_BYTES(oid_ext_key_usage), false, buf_str(&value));
    buf_clear(&value);
    // Not a CA, no path length: an empty SEQUENCE.
    pc_tlv(&value, 0x30, STR(""));
    pc_extension(&exts.body, PC_BYTES(oid_basic_constraints), true, buf_str(&value));
    buf_drop(&value);
    struct pc_wrap ext_seq;
    pc_open(&ext_seq);
    pc_close(&exts, &ext_seq.body, 0x30);
    pc_close(&ext_seq, &tbs.body, 0xa3);
    pc_close(&tbs, out, 0x30);
}

void auth_signed_certificate(struct buf *out, str tbs, const uint8_t sig[64]) {
    struct pc_wrap asn1;
    pc_open(&asn1);
    pc_uint(&asn1.body, (str){(const char *)sig, 32});
    pc_uint(&asn1.body, (str){(const char *)sig + 32, 32});
    struct buf bits;
    buf_init(&bits, alloc_heap());
    buf_put_byte(&bits, 0);
    pc_close(&asn1, &bits, 0x30);
    struct pc_wrap cert;
    pc_open(&cert);
    buf_put(&cert.body, tbs);
    pc_algorithm(&cert.body);
    pc_tlv(&cert.body, 0x03, buf_str(&bits));
    buf_drop(&bits);
    pc_close(&cert, out, 0x30);
}

enum status auth_new_pc_cert(struct authclient_key *key, const struct auth_p256 *pub, int64_t now, struct buf *out,
                             struct error *err) {
    // Go's serial: a random number below 2^127, big-endian.
    uint8_t serial[16];
    if (platform_random(serial, sizeof serial, err) != status_ok) {
        return status_failed;
    }
    serial[0] &= 0x7fU;
    struct buf tbs;
    buf_init(&tbs, alloc_heap());
    auth_tbs_certificate(&tbs, serial, pub, now);
    struct error crypto_err;
    if (netclient_crypto_start(&crypto_err) != status_ok) {
        buf_drop(&tbs);
        error_set(err, "%s", crypto_err.text);
        return status_failed;
    }
    uint8_t digest[32];
    size_t digest_len = 0;
    if (psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)tbs.ptr, tbs.len, digest, sizeof digest, &digest_len) !=
        PSA_SUCCESS) {
        buf_drop(&tbs);
        error_set(err, "hashing the certificate failed");
        return status_failed;
    }
    uint8_t sig[64];
    size_t sig_len = 0;
    struct authclient_error e;
    if (key->ops->sign_digest(key, digest, sig, &sig_len, &e) != status_ok) {
        buf_drop(&tbs);
        return auth_from_client(&e, err);
    }
    if (sig_len != 64) {
        buf_drop(&tbs);
        error_set(err, "invalid P-256 signature from the device key");
        return status_failed;
    }
    auth_signed_certificate(out, buf_str(&tbs), sig);
    buf_drop(&tbs);
    return status_ok;
}

// --- Reading a stored certificate -------------------------------------------------------------------------

struct pc_der {
    const uint8_t *p;
    size_t len;
    uint8_t tag; // the element's tag, where pc_next read it
};

// The next element: its tag and contents; false where it isn't whole DER.
static bool pc_next(struct pc_der *d, struct pc_der *content) {
    if (d->len < 2) {
        return false;
    }
    uint8_t tag = d->p[0];
    size_t n = d->p[1];
    size_t head = 2;
    if (n & 0x80U) {
        size_t count = n & 0x7FU;
        if (count == 0 || count > sizeof(size_t) || ckd_add(&head, head, count) || d->len < head) {
            return false;
        }
        n = 0;
        for (const uint8_t *q = d->p + 2; q < d->p + head; q++) {
            if (ckd_mul(&n, n, (size_t)256)) {
                return false;
            }
            n |= *q;
        }
    }
    size_t whole = 0;
    size_t left = 0;
    if (ckd_add(&whole, head, n) || ckd_sub(&left, d->len, whole)) {
        return false;
    }
    content->p = d->p + head;
    content->len = n;
    content->tag = tag;
    d->p += whole;
    d->len = left;
    return true;
}

static bool pc_expect(struct pc_der *d, uint8_t want, struct pc_der *content) {
    return pc_next(d, content) && content->tag == want;
}

static bool pc_same(struct pc_der d, str bytes) {
    return d.len == bytes.len && memcmp(d.p, bytes.ptr, d.len) == 0;
}

static bool pc_digits(const uint8_t *p, size_t n, int *out) {
    int v = 0;
    for (size_t i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return false;
        }
        v = v * 10 + (p[i] - '0');
    }
    *out = v;
    return true;
}

// Days from 1970-01-01 to a civil date (Howard Hinnant's days_from_civil).
static int64_t pc_days(int64_t y, int m, int d) {
    y -= m <= 2 ? 1 : 0;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static bool pc_read_time(uint8_t tag, struct pc_der t, int64_t *out) {
    int year = 0;
    size_t at = 0;
    if (tag == 0x17 && t.len == 13) {
        if (!pc_digits(t.p, 2, &year)) {
            return false;
        }
        year += year < 50 ? 2000 : 1900;
        at = 2;
    } else if (tag == 0x18 && t.len == 15) {
        if (!pc_digits(t.p, 4, &year)) {
            return false;
        }
        at = 4;
    } else {
        return false;
    }
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    const uint8_t *q = t.p + at;
    if (!pc_digits(q, 2, &month) || !pc_digits(q + 2, 2, &day) || !pc_digits(q + 4, 2, &hour) ||
        !pc_digits(q + 6, 2, &minute) || !pc_digits(q + 8, 2, &second) || q[10] != 'Z') {
        return false;
    }
    *out = pc_days(year, month, day) * 86400 + (int64_t)hour * 3600 + (int64_t)minute * 60 + second;
    return true;
}

// The subject's common name, as Go reads its string kinds.
static void pc_common_name(struct pc_der name, struct buf *out) {
    struct pc_der rdn;
    while (pc_expect(&name, 0x31, &rdn)) {
        struct pc_der atv;
        while (pc_expect(&rdn, 0x30, &atv)) {
            struct pc_der oid;
            struct pc_der value;
            if (!pc_expect(&atv, 0x06, &oid) || !pc_next(&atv, &value) || !pc_same(oid, PC_BYTES(oid_cn))) {
                continue;
            }
            switch (value.tag) {
            case 0x0c:
            case 0x13:
            case 0x16:
            case 0x14:
                buf_clear(out);
                buf_put(out, (str){(const char *)value.p, value.len});
                break;
            case 0x1e:
                buf_clear(out);
                for (const uint8_t *q = value.p; value.p + value.len - q >= 2; q += 2) {
                    uint32_t r = ((uint32_t)q[0] << 8U) | q[1];
                    if (r < 0x80) {
                        buf_put_byte(out, (char)r);
                    } else if (r < 0x800) {
                        buf_put_byte(out, (char)(0xC0U | (r >> 6U)));
                        buf_put_byte(out, (char)(0x80U | (r & 0x3FU)));
                    } else {
                        buf_put_byte(out, (char)(0xE0U | (r >> 12U)));
                        buf_put_byte(out, (char)(0x80U | ((r >> 6U) & 0x3FU)));
                        buf_put_byte(out, (char)(0x80U | (r & 0x3FU)));
                    }
                }
                break;
            default:
                break;
            }
        }
    }
}

bool auth_read_certificate(str der, struct auth_installed *out) {
    buf_init(&out->common_name, alloc_heap());
    out->has_key = false;
    out->not_after = 0;
    struct pc_der all = {(const uint8_t *)der.ptr, der.len, 0};
    struct pc_der cert;
    struct pc_der tbs;
    if (!pc_expect(&all, 0x30, &cert) || !pc_expect(&cert, 0x30, &tbs)) {
        return false;
    }
    struct pc_der part;
    if (!pc_next(&tbs, &part)) {
        return false;
    }
    if (part.tag == 0xa0 && !pc_next(&tbs, &part)) {
        return false;
    }
    // part is the serial; then the signature algorithm, the issuer and the validity.
    struct pc_der alg;
    struct pc_der issuer;
    struct pc_der validity;
    struct pc_der subject;
    struct pc_der spki;
    if (part.tag != 0x02 || !pc_expect(&tbs, 0x30, &alg) || !pc_expect(&tbs, 0x30, &issuer) ||
        !pc_expect(&tbs, 0x30, &validity) || !pc_expect(&tbs, 0x30, &subject) || !pc_expect(&tbs, 0x30, &spki)) {
        return false;
    }
    struct pc_der not_before;
    struct pc_der not_after;
    int64_t before = 0;
    if (!pc_next(&validity, &not_before) || !pc_next(&validity, &not_after) ||
        !pc_read_time(not_before.tag, not_before, &before) ||
        !pc_read_time(not_after.tag, not_after, &out->not_after)) {
        return false;
    }
    pc_common_name(subject, &out->common_name);
    struct pc_der key_alg;
    struct pc_der bits;
    if (!pc_expect(&spki, 0x30, &key_alg) || !pc_expect(&spki, 0x03, &bits)) {
        return false;
    }
    struct pc_der alg_oid;
    struct pc_der params;
    if (pc_expect(&key_alg, 0x06, &alg_oid) && pc_same(alg_oid, PC_BYTES(oid_ec_public_key)) &&
        pc_expect(&key_alg, 0x06, &params) && pc_same(params, PC_BYTES(oid_p256)) && bits.len == 66 &&
        bits.p[0] == 0 && bits.p[1] == 4) {
        out->has_key = true;
        memcpy(out->key.x, bits.p + 2, 32);
        memcpy(out->key.y, bits.p + 34, 32);
    }
    return true;
}

void auth_installed_drop(struct auth_installed *c) {
    buf_drop(&c->common_name);
}

bool auth_pc_cert_current(const struct auth_installed *c, const struct auth_p256 *pub, int64_t now) {
    return c->has_key && memcmp(&c->key, pub, sizeof *pub) == 0 &&
           str_eq(buf_str(&c->common_name), STR(AUTH_PC_CERT_NAME)) && c->not_after > now + pc_cert_renew_before;
}
