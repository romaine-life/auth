// auth's SSH certificate authority (ORD-1174 piece 4; auth-service src/ssh-cert.ts): OpenSSH user
// certificates (PROTOCOL.certkeys, ssh-ed25519-cert-v01@openssh.com) signed with an ed25519 key
// of auth's own, the key every home host's TrustedUserCAKeys names. It is a second class of key,
// apart from the signer's JWT key: an sshd never takes a JWT, and nothing takes this as one.
//
// The key is the TypeScript service's own, as Key Vault holds it: PKCS#8 PEM, the form
// `openssl genpkey -algorithm ed25519` writes. The server reads it from the file its config names
// and never makes one: a new CA key is a new trust anchor on every host.
//
// A certificate is for one principal, with permit-pty and nothing else (no forwarding, no X11, no
// user rc), or, for a release job, a force-command and no extension at all, or, for the home cluster's
// login (as OpenBao's cluster role gave it), permit-pty and permit-port-forwarding; backdated by the
// skew the caller gives.
#include <string.h>

#include <monocypher-ed25519.h>
#include <monocypher.h>

#include "auth_internal.h"

struct auth_sshca {
    uint8_t secret[64]; // the seed, then the public key: Monocypher's form
    uint8_t public_key[32];
};

// PKCS#8's OneAsymmetricKey (RFC 8410) for an ed25519 key, version 0: the 16 bytes before the
// 32-byte seed. Version 1, with the public key after, isn't what Key Vault holds, and is refused.
static const uint8_t sshca_pkcs8_prefix[] = {0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                                             0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
enum : size_t { SSHCA_SEED = 32, SSHCA_DER = sizeof sshca_pkcs8_prefix + SSHCA_SEED };

STATUS enum status auth_sshca_read(str pem, struct auth_sshca **out, struct error *err) {
    *out = nullptr;
    static const str begin = STR("-----BEGIN PRIVATE KEY-----");
    static const str end = STR("-----END PRIVATE KEY-----");
    size_t at = str_find(pem, begin);
    size_t stop = str_find(pem, end);
    if (at == pem.len || stop == pem.len || stop < at + begin.len) {
        error_set(err, "the SSH CA key isn't a PKCS#8 PEM private key (-----BEGIN PRIVATE KEY-----)");
        return status_failed;
    }
    str body = str_slice(pem, at + begin.len, stop - at - begin.len);
    struct buf b64;
    buf_init(&b64, alloc_heap());
    for (size_t i = 0; i < body.len; i++) {
        if (body.ptr[i] != '\r' && body.ptr[i] != '\n' && body.ptr[i] != ' ' && body.ptr[i] != '\t') {
            buf_put_byte(&b64, (uint8_t)body.ptr[i]);
        }
    }
    struct buf der;
    buf_init(&der, alloc_heap());
    bool ok = auth_base64_decode(buf_str(&b64), false, &der) && der.len == SSHCA_DER &&
              memcmp(der.ptr, sshca_pkcs8_prefix, sizeof sshca_pkcs8_prefix) == 0;
    enum status st = status_ok;
    if (!ok) {
        error_set(err, "the SSH CA key must be an ed25519 key in PKCS#8 (openssl genpkey -algorithm ed25519)");
        st = status_failed;
    } else {
        struct auth_sshca *ca = ALLOC(alloc_heap(), struct auth_sshca, 1);
        uint8_t seed[SSHCA_SEED];
        memcpy(seed, &der.ptr[sizeof sshca_pkcs8_prefix], SSHCA_SEED);
        crypto_ed25519_key_pair(ca->secret, ca->public_key, seed); // wipes the seed
        *out = ca;
    }
    crypto_wipe(der.ptr, der.len);
    crypto_wipe(b64.ptr, b64.len);
    buf_drop(&der);
    buf_drop(&b64);
    return st;
}

void auth_sshca_free(struct auth_sshca *ca) {
    if (ca == nullptr) {
        return;
    }
    crypto_wipe(ca, sizeof *ca);
    ALLOC_DROP(alloc_heap(), ca, 1);
}

// ---- the wire (RFC 4251 section 5)

static void sshca_u32(struct buf *out, uint32_t n) {
    const uint8_t b[4] = {(uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
    buf_put(out, (str){(const char *)b, sizeof b});
}

static void sshca_u64(struct buf *out, uint64_t n) {
    sshca_u32(out, (uint32_t)(n >> 32));
    sshca_u32(out, (uint32_t)n);
}

static void sshca_string(struct buf *out, str s) {
    sshca_u32(out, (uint32_t)s.len);
    buf_put(out, s);
}

// string("ssh-ed25519") string(key): the key's blob, as a host and a certificate name it.
static void sshca_key_blob(struct buf *out, const uint8_t key[32]) {
    sshca_string(out, STR("ssh-ed25519"));
    sshca_string(out, (str){(const char *)key, 32});
}

void auth_sshca_public_line(const struct auth_sshca *ca, str issuer, struct buf *out) {
    struct buf blob;
    buf_init(&blob, alloc_heap());
    sshca_key_blob(&blob, ca->public_key);
    buf_put(out, STR("ssh-ed25519 "));
    auth_base64_put(out, buf_str(&blob), false);
    // Named for its instance: the issuer without its scheme, each / a -, then -ssh-ca
    // (auth.romaine.life-ssh-ca; home's ix.romaine.life-auth-ssh-ca), so a host trusting both CAs
    // (AUT-21 Ruling 6) tells their lines apart.
    buf_put_byte(out, ' ');
    str name = issuer;
    size_t scheme = str_find(name, STR("://"));
    if (scheme < name.len) {
        name = str_slice(name, scheme + 3, SIZE_MAX);
    }
    for (size_t i = 0; i < name.len; i++) {
        buf_put_byte(out, name.ptr[i] == '/' ? '-' : (uint8_t)name.ptr[i]);
    }
    buf_put(out, STR("-ssh-ca"));
    buf_drop(&blob);
}

STATUS enum status auth_sshca_sign(const struct auth_sshca *ca, const struct auth_sshca_request *r, struct buf *out,
                                   struct error *err) {
    if (r->key_id.len == 0 || r->principal.len == 0 || r->valid_after < 0 || r->valid_before <= r->valid_after) {
        error_set(err, "a certificate needs a key id, a principal and a window");
        return status_failed;
    }
    // A force command is one line with something on it (TypeScript's check).
    bool broken = false;
    bool blank = true;
    for (size_t i = 0; i < r->force_command.len; i++) {
        char ch = r->force_command.ptr[i];
        broken = broken || ch == '\0' || ch == '\r' || ch == '\n';
        blank = blank && (ch == ' ' || ch == '\t');
    }
    if (r->force_command.len > 0 && (broken || blank)) {
        error_set(err, "a certificate's force command must be one non-empty line");
        return status_failed;
    }
    uint8_t nonce[32];
    if (auth_random(nonce, sizeof nonce, err) != status_ok) {
        return status_failed;
    }
    // The body: everything the signature covers, in PROTOCOL.certkeys' order.
    struct buf body;
    buf_init(&body, alloc_heap());
    sshca_string(&body, STR("ssh-ed25519-cert-v01@openssh.com"));
    sshca_string(&body, (str){(const char *)nonce, sizeof nonce});
    sshca_string(&body, (str){(const char *)r->user_key, 32});
    sshca_u64(&body, 0); // serial
    sshca_u32(&body, 1); // a user certificate
    sshca_string(&body, r->key_id);
    struct buf list;
    buf_init(&list, alloc_heap());
    sshca_string(&list, r->principal);
    sshca_string(&body, buf_str(&list));
    sshca_u64(&body, (uint64_t)r->valid_after);
    sshca_u64(&body, (uint64_t)r->valid_before);
    // Critical options: none, or force-command, whose data is itself a string.
    buf_clear(&list);
    if (r->force_command.len > 0) {
        struct buf data;
        buf_init(&data, alloc_heap());
        sshca_string(&data, r->force_command);
        sshca_string(&list, STR("force-command"));
        sshca_string(&list, buf_str(&data));
        buf_drop(&data);
    }
    sshca_string(&body, buf_str(&list));
    buf_clear(&list);
    // Extensions in name order, as PROTOCOL.certkeys asks.
    if (r->permit_port_forwarding) {
        sshca_string(&list, STR("permit-port-forwarding"));
        sshca_string(&list, STR(""));
    }
    if (r->permit_pty) {
        sshca_string(&list, STR("permit-pty"));
        sshca_string(&list, STR(""));
    }
    sshca_string(&body, buf_str(&list)); // extensions
    sshca_string(&body, STR(""));         // reserved
    buf_clear(&list);
    sshca_key_blob(&list, ca->public_key);
    sshca_string(&body, buf_str(&list)); // the signature key
    uint8_t sig[64];
    crypto_ed25519_sign(sig, ca->secret, (const uint8_t *)body.ptr, body.len);
    buf_clear(&list);
    sshca_string(&list, STR("ssh-ed25519"));
    sshca_string(&list, (str){(const char *)sig, sizeof sig});
    sshca_string(&body, buf_str(&list));
    buf_put(out, STR("ssh-ed25519-cert-v01@openssh.com "));
    auth_base64_put(out, buf_str(&body), false);
    buf_drop(&list);
    buf_drop(&body);
    return status_ok;
}
