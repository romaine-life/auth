// auth's SSH CA (src/sshca.c, ORD-1174 piece 4): its PKCS#8 key read (RFC 8410's example key for a
// known answer), anything else refused, and a certificate that Go's parser (sshwire.c) takes as an
// ed25519 certificate, that ssh-world takes as one for the user's key, whose fields are the
// request's and whose signature is the CA's.
#include <test_harness.h>
#include <monocypher-ed25519.h>
#include <monocypher.h>
#include <ssh_world.h>
#include <string.h>

#include "../src/auth_internal.h"

// RFC 8410 section 10.3's private key, and section 10.1's public key, its pair.
static const char rfc8410_pem[] = "-----BEGIN PRIVATE KEY-----\n"
                                  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
                                  "-----END PRIVATE KEY-----\n";
static const uint8_t rfc8410_public[32] = {0x19, 0xbf, 0x44, 0x09, 0x69, 0x84, 0xcd, 0xfe, 0x85, 0x41, 0xba,
                                           0xc1, 0x67, 0xdc, 0x3b, 0x96, 0xc8, 0x50, 0x86, 0xaa, 0x30, 0xb6,
                                           0xb6, 0xcb, 0x0c, 0x5c, 0x38, 0xad, 0x70, 0x31, 0x66, 0xe1};

TEST(the_ca_key_is_read_from_pkcs8_and_published_as_a_host_trusts_it) {
    struct auth_sshca *ca = nullptr;
    struct error err;
    CHECK_EQ(auth_sshca_read(str_from(rfc8410_pem), &ca, &err), status_ok);
    struct buf line;
    buf_init(&line, alloc_heap());
    auth_sshca_public_line(ca, STR("https://auth.romaine.life"), &line);
    CHECK(str_starts_with(buf_str(&line), STR("ssh-ed25519 ")));
    CHECK(str_ends_with(buf_str(&line), STR(" auth.romaine.life-ssh-ca")));
    // Home's, named for its issuer (AUT-21 Ruling 6), the same key text before the name.
    struct buf home;
    buf_init(&home, alloc_heap());
    auth_sshca_public_line(ca, STR("https://ix.romaine.life/auth"), &home);
    CHECK(str_ends_with(buf_str(&home), STR(" ix.romaine.life-auth-ssh-ca")));
    CHECK(str_starts_with(buf_str(&home), str_slice(buf_str(&line), 0, line.len - STR(" auth.romaine.life-ssh-ca").len)));
    buf_drop(&home);
    uint8_t key[32];
    str rest = {};
    CHECK_EQ(auth_parse_authorized_key(buf_str(&line), key, &rest), auth_key_ed25519);
    CHECK(memcmp(key, rfc8410_public, sizeof key) == 0);
    buf_drop(&line);
    auth_sshca_free(ca);
}

TEST(anything_but_a_pkcs8_ed25519_key_is_refused) {
    static const char *const bad[] = {
        "",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n",
        // An RSA key's PKCS#8 start.
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n",
        // The ed25519 prefix with a seed one byte short.
        ("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVg=\n"
         "-----END PRIVATE KEY-----\n"),
        "-----BEGIN PRIVATE KEY-----\nnot base64!\n-----END PRIVATE KEY-----\n",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        struct auth_sshca *ca = nullptr;
        struct error err;
        CHECK_EQ(auth_sshca_read(str_from(bad[i]), &ca, &err), status_failed);
        CHECK(ca == nullptr);
    }
}

TEST(a_certificate_is_the_requests_signed_by_the_ca) {
    struct auth_sshca *ca = nullptr;
    struct error err;
    CHECK_EQ(auth_sshca_read(str_from(rfc8410_pem), &ca, &err), status_ok);
    struct ssh_world_key user;
    CHECK_EQ(ssh_world_key_generate(&user, &err), status_ok);
    const struct auth_sshca_request r = {.user_key = user.public_key,
                                         .key_id = STR("device:u1/nelsonpc/dev_x"),
                                         .principal = STR("device:u1/nelsonpc@nas/nelson"),
                                         .valid_after = 1797000000 - 30,
                                         .valid_before = 1797000600,
                                         .permit_pty = true};
    struct buf cert;
    buf_init(&cert, alloc_heap());
    CHECK_EQ(auth_sshca_sign(ca, &r, &cert, &err), status_ok);
    CHECK(str_starts_with(buf_str(&cert), STR("ssh-ed25519-cert-v01@openssh.com ")));

    // Go's ParseAuthorizedKey takes it as an ed25519 certificate, for the user's key; ssh-world
    // takes it as one for that key, to sign in with.
    uint8_t key[32];
    str rest = {};
    CHECK_EQ(auth_parse_authorized_key(buf_str(&cert), key, &rest), auth_key_ed25519_cert);
    struct buf wire;
    buf_init(&wire, alloc_heap());
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(ssh_world_cert_read(buf_str(&cert), &user, &wire, &why), status_ok);

    // Its fields, and the CA's signature over everything before the signature's own string
    // (string("ssh-ed25519") string(64 bytes): 4 + 4 + 11 + 4 + 64).
    struct buf der;
    buf_init(&der, alloc_heap());
    CHECK(auth_base64_decode(str_slice(buf_str(&cert), strlen("ssh-ed25519-cert-v01@openssh.com "), SIZE_MAX), false,
                             &der));
    str d = buf_str(&der);
    CHECK(str_find(d, r.key_id) < d.len);
    CHECK(str_find(d, r.principal) < d.len);
    CHECK(str_find(d, STR("permit-pty")) < d.len);
    CHECK(str_find(d, STR("permit-port-forwarding")) == d.len);
    CHECK(str_find(d, STR("force-command")) == d.len);
    size_t signed_len = der.len - 87;
    CHECK_EQ(crypto_ed25519_check((const uint8_t *)&der.ptr[der.len - 64], rfc8410_public, (const uint8_t *)der.ptr,
                                  signed_len),
             0);
    // A byte changed, and it doesn't verify.
    der.ptr[signed_len - 1] ^= 1;
    CHECK(crypto_ed25519_check((const uint8_t *)&der.ptr[der.len - 64], rfc8410_public, (const uint8_t *)der.ptr,
                               signed_len) != 0);

    // A request without a principal or a window is refused.
    struct auth_sshca_request none = r;
    none.principal = STR("");
    CHECK_EQ(auth_sshca_sign(ca, &none, &cert, &err), status_failed);
    none = r;
    none.valid_before = none.valid_after;
    CHECK_EQ(auth_sshca_sign(ca, &none, &cert, &err), status_failed);

    buf_drop(&der);
    buf_drop(&why);
    buf_drop(&wire);
    buf_drop(&cert);
    ssh_world_key_wipe(&user);
    auth_sshca_free(ca);
}

// Monocypher's own EdDSA hashes with BLAKE2b; OpenSSH's ed25519 is RFC 8032's, with SHA-512, which
// is monocypher-ed25519.h's, the CA's. A signature openssl made with RFC 8410's key (pkeyutl
// -sign -rawin over the message below) is the known answer: Ed25519 is deterministic, so the
// CA's sign makes exactly it, and its check takes it.
TEST(the_signature_is_rfc_8032s_ed25519_with_sha_512) {
    static const uint8_t seed[32] = {0xd4, 0xee, 0x72, 0xdb, 0xf9, 0x13, 0x58, 0x4a, 0xd5, 0xb6, 0xd8,
                                     0xf1, 0xf7, 0x69, 0xf8, 0xad, 0x3a, 0xfe, 0x7c, 0x28, 0xcb, 0xf1,
                                     0xd4, 0xfb, 0xe0, 0x97, 0xa8, 0x8f, 0x44, 0x75, 0x58, 0x42};
    static const uint8_t openssl_sig[64] = {
        0x3a, 0x29, 0x07, 0x68, 0xd4, 0xe8, 0xf7, 0x1b, 0x65, 0xc9, 0xec, 0xff, 0xff, 0x5e, 0x47, 0x7a,
        0x01, 0x18, 0x5c, 0x1d, 0xcd, 0x73, 0x66, 0xeb, 0x00, 0x19, 0x4b, 0xc2, 0x09, 0x45, 0xd3, 0xc8,
        0x73, 0x47, 0xa6, 0xd9, 0x41, 0xfb, 0x6f, 0x0f, 0x22, 0x23, 0xdb, 0xee, 0xab, 0x86, 0x93, 0x79,
        0xbb, 0xde, 0x49, 0x9a, 0xf8, 0x08, 0x29, 0xa3, 0x66, 0x87, 0x59, 0x7b, 0x78, 0x2e, 0x86, 0x0d};
    static const char msg[] = "auth sshca known answer";
    uint8_t s[32];
    memcpy(s, seed, sizeof s);
    uint8_t secret[64];
    uint8_t pub[32];
    crypto_ed25519_key_pair(secret, pub, s);
    CHECK(memcmp(pub, rfc8410_public, sizeof pub) == 0);
    uint8_t sig[64];
    crypto_ed25519_sign(sig, secret, (const uint8_t *)msg, strlen(msg));
    CHECK(memcmp(sig, openssl_sig, sizeof sig) == 0);
    CHECK_EQ(crypto_ed25519_check(openssl_sig, rfc8410_public, (const uint8_t *)msg, strlen(msg)), 0);
    crypto_wipe(secret, sizeof secret);
}

// A release job's certificate: the one command it may run, as a critical option, and no extension
// (no pty). A command that isn't one line with something on it is refused.
TEST(a_release_certificate_carries_its_force_command_and_no_pty) {
    struct auth_sshca *ca = nullptr;
    struct error err;
    CHECK_EQ(auth_sshca_read(str_from(rfc8410_pem), &ca, &err), status_ok);
    struct ssh_world_key user;
    CHECK_EQ(ssh_world_key_generate(&user, &err), status_ok);
    struct auth_sshca_request r = {.user_key = user.public_key,
                                   .key_id = STR("forgejo:ix/at-home:42"),
                                   .principal = STR("forgejo-release:nas-wake"),
                                   .valid_after = 1797000000 - 30,
                                   .valid_before = 1797000600,
                                   .force_command = STR("sudo /usr/syno/sbin/synonet --wake E8:FF:1E:D8:9B:FB eth0")};
    struct buf cert;
    buf_init(&cert, alloc_heap());
    CHECK_EQ(auth_sshca_sign(ca, &r, &cert, &err), status_ok);
    struct buf wire;
    buf_init(&wire, alloc_heap());
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(ssh_world_cert_read(buf_str(&cert), &user, &wire, &why), status_ok);
    struct buf der;
    buf_init(&der, alloc_heap());
    CHECK(auth_base64_decode(str_slice(buf_str(&cert), strlen("ssh-ed25519-cert-v01@openssh.com "), SIZE_MAX), false,
                             &der));
    str d = buf_str(&der);
    // string("force-command") string(string(command)): the name, then the command's own string
    // inside the option's data (4 + 4 bytes of lengths).
    size_t at = str_find(d, STR("force-command"));
    CHECK(at < d.len);
    CHECK(str_eq(str_slice(d, at + strlen("force-command") + 8, r.force_command.len), r.force_command));
    CHECK(str_find(d, STR("permit-pty")) == d.len);
    size_t signed_len = der.len - 87;
    CHECK_EQ(crypto_ed25519_check((const uint8_t *)&der.ptr[der.len - 64], rfc8410_public, (const uint8_t *)der.ptr,
                                  signed_len),
             0);

    static const char *const bad[] = {"   ", "one\ntwo", "one\rtwo"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        r.force_command = str_from(bad[i]);
        buf_clear(&cert);
        CHECK_EQ(auth_sshca_sign(ca, &r, &cert, &err), status_failed);
    }
    static const char nul[] = {'o', 'n', 'e', '\0', 't', 'w', 'o'};
    r.force_command = (str){nul, sizeof nul};
    CHECK_EQ(auth_sshca_sign(ca, &r, &cert, &err), status_failed);

    buf_drop(&der);
    buf_drop(&why);
    buf_drop(&wire);
    buf_drop(&cert);
    ssh_world_key_wipe(&user);
    auth_sshca_free(ca);
}
