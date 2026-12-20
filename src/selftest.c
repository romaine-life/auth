// `romaine-auth --self-test` (ORD-1174): what the image check runs before an image is kept, on a
// read-only filesystem with no network. It proves the binary does what auth's serving rests on, in
// memory: a key made, a token signed with it and checked by the token library, a forged one
// refused, the JWKS written, and a config read and checked.
#include <string.h>

#include "auth_internal.h"

STATUS static enum status self_test_fail(struct error *err, const char *step, const struct error *why) {
    error_set(err, "self-test: %s: %s", step, why != nullptr ? why->text : "");
    return status_failed;
}

STATUS enum status auth_cmd_self_test(struct error *err) {
    struct error why = {};
    struct auth_signer *signer = nullptr;
    if (auth_signer_generate(STR("https://auth.self-test"), 2048, &signer, &why) != status_ok) {
        return self_test_fail(err, "a key made", &why);
    }
    enum status st = status_ok;
    const char *step = nullptr;

    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    const struct auth_pair claims[] = {{STR("role"), STR("admin")}};
    if (auth_signer_sign(signer, STR("user-1"), STR("self-test"), 60, claims, 1, &jwt, &why) != status_ok) {
        step = "a token signed";
        st = status_failed;
    }

    struct auth_trust *trust = auth_trust_new(nullptr, nullptr);
    auth_trust_signer(trust, signer, STR("self-test"));
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    str sub = {};
    str role = {};
    if (st == status_ok && auth_trust_check(trust, buf_str(&jwt), &token, &why) != status_ok) {
        step = "the token checked";
        st = status_failed;
    } else if (st == status_ok && (!auth_token_claim(&token, STR("sub"), &sub) || !str_eq(sub, STR("user-1")) ||
                                   !auth_token_claim(&token, STR("role"), &role) || !str_eq(role, STR("admin")))) {
        step = "the token's claims";
        error_set(&why, "sub or role isn't as signed");
        st = status_failed;
    }

    // One byte of the signature changed: refused.
    if (st == status_ok) {
        jwt.ptr[jwt.len - 2] = jwt.ptr[jwt.len - 2] == 'A' ? 'B' : 'A';
        if (auth_trust_check(trust, buf_str(&jwt), &token, &why) == status_ok) {
            step = "a forged token refused";
            error_set(&why, "it was accepted");
            st = status_failed;
        }
    }

    struct buf jwks;
    buf_init(&jwks, alloc_heap());
    if (st == status_ok) {
        auth_signer_jwks(signer, &jwks);
        if (str_find(buf_str(&jwks), auth_signer_kid(signer)) >= jwks.len) {
            step = "the JWKS written";
            error_set(&why, "it doesn't name the key's kid");
            st = status_failed;
        }
    }

    struct auth_server_config config;
    if (st == status_ok &&
        auth_server_config_read(STR("{\"issuer\":\"https://auth.self-test\",\"signer_key\":\"/k.pem\",\"store\":\"/s\"}"),
                                &config, &why) != status_ok) {
        step = "a config read";
        st = status_failed;
    } else if (st == status_ok) {
        auth_server_config_drop(&config);
    }

    auth_token_drop(&token);
    auth_trust_free(trust);
    buf_drop(&jwks);
    buf_drop(&jwt);
    auth_signer_free(signer);
    if (st != status_ok) {
        return self_test_fail(err, step, &why);
    }
    platform_stdout_line(STR("self-test: ok"));
    return status_ok;
}
