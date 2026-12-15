// make-key (src/keyvault.c, ORD-1174): signs in as the workload identity, refuses a secret already
// in the vault, and otherwise writes one new key there, saying only its kid. A serve_fake stands in
// for Entra ID and the vault, answering in turn.
#include <test_harness.h>
#include <string.h>

#include <serve.h>

#include "../src/auth_internal.h"

static void token_file(struct buf *path) {
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-make-key-token-%u", (unsigned)platform_process_id());
    buf_init(path, alloc_heap());
    platform_path_join(path, buf_str(&temp), buf_str(&leaf));
    struct error err;
    CHECK_EQ(platform_file_write(buf_str(path), STR("eyJhbGciOiJSUzI1NiJ9.e30.sig\n"), &err), status_ok);
    buf_drop(&leaf);
    buf_drop(&temp);
}

static struct auth_make_key_options options(const struct serve_fake *f, str token) {
    return (struct auth_make_key_options){
        .authority = buf_str(&f->url),
        .tenant = STR("tenant-1"),
        .client = STR("client-1"),
        .token_file = token,
        .vault = buf_str(&f->url),
        .secret = STR("auth-jwt-signing-key"),
    };
}

static const str signed_in = STR("{\"token_type\":\"Bearer\",\"expires_in\":3599,\"access_token\":\"vault-token\"}");

TEST(a_new_key_is_written_to_the_vault_and_only_its_kid_said) {
    struct buf token;
    token_file(&token);
    struct serve_fake f;
    serve_fake_init(&f);
    serve_fake_answer(&f, 200, STR("application/json"), signed_in);
    serve_fake_answer(&f, 404, STR("application/json"), STR("{\"error\":{\"code\":\"SecretNotFound\"}}"));
    serve_fake_answer(&f, 200, STR("application/json"), STR("{\"id\":\"x\"}"));
    struct error err;
    CHECK_EQ(serve_fake_start(&f, &err), status_ok);

    struct auth_make_key_options o = options(&f, buf_str(&token));
    struct buf kid;
    buf_init(&kid, alloc_heap());
    CHECK_EQ(auth_make_key(&o, &kid, &err), status_ok);
    CHECK(kid.len > 0U);
    serve_fake_stop(&f);
    CHECK_EQ(f.asked_count, (size_t)3);

    // Signed in by the client-credentials grant, the pod's token as the assertion.
    CHECK_STR_EQ(buf_str(&f.asked[0].method), STR("POST"));
    CHECK_STR_EQ(buf_str(&f.asked[0].target), STR("/tenant-1/oauth2/v2.0/token"));
    str form = buf_str(&f.asked[0].body);
    CHECK(str_find(form, STR("grant_type=client_credentials")) < form.len);
    CHECK(str_find(form, STR("client_id=client-1")) < form.len);
    CHECK(str_find(form, STR("scope=https%3A%2F%2Fvault.azure.net%2F.default")) < form.len);
    CHECK(str_find(form, STR("client_assertion=eyJhbGciOiJSUzI1NiJ9.e30.sig")) < form.len);
    CHECK(str_find(form, STR("%0A")) == form.len);

    // Asked first whether it's there, then written once, with the vault's token.
    CHECK_STR_EQ(buf_str(&f.asked[1].method), STR("GET"));
    CHECK_STR_EQ(buf_str(&f.asked[1].target), STR("/secrets/auth-jwt-signing-key?api-version=7.4"));
    str bearer;
    CHECK(serve_fake_header(&f, 1, STR("authorization"), &bearer));
    CHECK_STR_EQ(bearer, STR("Bearer vault-token"));
    CHECK_STR_EQ(buf_str(&f.asked[2].method), STR("PUT"));
    CHECK_STR_EQ(buf_str(&f.asked[2].target), STR("/secrets/auth-jwt-signing-key?api-version=7.4"));
    CHECK(serve_fake_header(&f, 2, STR("authorization"), &bearer));
    CHECK_STR_EQ(bearer, STR("Bearer vault-token"));

    // What was written is a key the server can load, with the kid said.
    str put = buf_str(&f.asked[2].body);
    CHECK(str_starts_with(put, STR("{\"value\":\"-----BEGIN ")));
    CHECK(str_find(put, STR("\"contentType\":\"application/x-pem-file\"")) < put.len);
    struct authclient_fields fields = {0};
    CHECK_EQ(auth_json_string_map(put, &fields, &err), status_ok);
    str pem = {};
    CHECK(authclient_fields_get(&fields, STR("value"), &pem));
    struct auth_signer *s = nullptr;
    CHECK_EQ(auth_signer_load(STR("https://auth.example"), pem, &s, &err), status_ok);
    CHECK_STR_EQ(auth_signer_kid(s), buf_str(&kid));
    auth_signer_free(s);
    authclient_fields_drop(&fields);

    serve_fake_drop(&f);
    (void)platform_file_remove(buf_str(&token), &err);
    buf_drop(&kid);
    buf_drop(&token);
}

TEST(a_key_already_in_the_vault_is_never_replaced) {
    struct buf token;
    token_file(&token);
    struct serve_fake f;
    serve_fake_init(&f);
    serve_fake_answer(&f, 200, STR("application/json"), signed_in);
    serve_fake_answer(&f, 200, STR("application/json"), STR("{\"value\":\"an existing key\"}"));
    struct error err;
    CHECK_EQ(serve_fake_start(&f, &err), status_ok);
    struct auth_make_key_options o = options(&f, buf_str(&token));
    struct buf kid;
    buf_init(&kid, alloc_heap());
    CHECK_EQ(auth_make_key(&o, &kid, &err), status_failed);
    CHECK(str_find(str_from(err.text), STR("already in the vault, and make-key never replaces a key")) <
          strlen(err.text));
    CHECK(str_find(str_from(err.text), STR("an existing key")) == strlen(err.text));
    CHECK_EQ(kid.len, (size_t)0);
    serve_fake_stop(&f);
    CHECK_EQ(f.asked_count, (size_t)2);

    serve_fake_drop(&f);
    (void)platform_file_remove(buf_str(&token), &err);
    buf_drop(&kid);
    buf_drop(&token);
}

TEST(a_refused_sign_in_or_a_deleted_secret_stops_it) {
    struct buf token;
    token_file(&token);
    struct error err;
    struct buf kid;
    buf_init(&kid, alloc_heap());

    struct serve_fake f;
    serve_fake_init(&f);
    serve_fake_answer(&f, 401, STR("application/json"), STR("{\"error\":\"invalid_client\"}"));
    CHECK_EQ(serve_fake_start(&f, &err), status_ok);
    struct auth_make_key_options o = options(&f, buf_str(&token));
    CHECK_EQ(auth_make_key(&o, &kid, &err), status_failed);
    CHECK(str_find(str_from(err.text), STR("Entra ID refused the workload identity: HTTP 401")) < strlen(err.text));
    serve_fake_stop(&f);
    CHECK_EQ(f.asked_count, (size_t)1);
    serve_fake_drop(&f);

    serve_fake_init(&f);
    serve_fake_answer(&f, 200, STR("application/json"), signed_in);
    serve_fake_answer(&f, 404, STR("application/json"), STR("{}"));
    serve_fake_answer(&f, 409, STR("application/json"), STR("{\"error\":{\"code\":\"Conflict\"}}"));
    CHECK_EQ(serve_fake_start(&f, &err), status_ok);
    o = options(&f, buf_str(&token));
    CHECK_EQ(auth_make_key(&o, &kid, &err), status_failed);
    CHECK(str_find(str_from(err.text), STR("deleted but recoverable")) < strlen(err.text));
    CHECK_EQ(kid.len, (size_t)0);
    serve_fake_stop(&f);
    serve_fake_drop(&f);

    // No token file: nothing asked.
    o.token_file = STR("no-such-token-file");
    CHECK_EQ(auth_make_key(&o, &kid, &err), status_failed);
    CHECK(str_find(str_from(err.text), STR("the workload identity's token no-such-token-file")) < strlen(err.text));

    (void)platform_file_remove(buf_str(&token), &err);
    buf_drop(&kid);
    buf_drop(&token);
}

TEST(the_command_needs_every_flag) {
    struct error err;
    const str args[] = {STR("--vault"), STR("https://v.example"), STR("--secret"), STR("s")};
    CHECK_EQ(auth_cmd_make_key(args, 4, &err), status_failed);
    CHECK(str_starts_with(str_from(err.text), STR("make-key --vault URL")));
    CHECK_EQ(auth_cmd_make_key(args, 3, &err), status_failed);
}
