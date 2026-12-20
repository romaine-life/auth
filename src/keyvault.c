// `romaine-auth make-key` (ORD-1174): the cloud server's signing key, made once inside a pod and
// written straight to Key Vault, so no session, person or file outside the pod ever holds it. A
// one-shot Job in the deploy runs it as a workload identity allowed to set secrets in the vault
// (taken away again once the key exists); the server then reads the key through the vault's
// ExternalSecret, mounted at its signer_key.
//
// It never replaces a key: one already in the vault (or deleted there but still recoverable) stops
// it, since a new key would leave every app holding tokens it can no longer check. It says only
// the new key's kid (its public thumbprint), never anything of the key itself.
#include <string.h>

#include <logline.h>
#include <platform.h>

#include "auth_internal.h"

// Key Vault's REST API version, and the scope a token for it is asked for.
#define KV_API "api-version=7.4"
#define KV_SCOPE "https://vault.azure.net/.default"

// The signing key's size, as the server makes one (server.c).
enum : size_t { MAKE_KEY_BITS = 2048 };

#define AUTH_KV_TOKEN(X) X(string, access_token, "access_token")
DECL_RECORD(auth_kv_token, AUTH_KV_TOKEN);
DECL_DESCRIBE(auth_kv_token, AUTH_KV_TOKEN, .defaulted = true);

// Empties a buffer that held key material before giving it back.
static void kv_wipe(struct buf *b) {
    if (b->cap > 0) {
        memset(b->ptr, 0, b->cap);
    }
    buf_drop(b);
}

// One request; *code is its status and answer its body (up to 64 KiB). Fails only when the
// server can't be reached or read.
STATUS static enum status kv_send(struct netclient_client *client, str method, str url, str bearer, str content_type,
                                  const str *body, uint16_t *code, struct buf *answer, struct error *err) {
    struct buf authorization;
    buf_init(&authorization, alloc_heap());
    struct netclient_header headers[2];
    size_t count = 0;
    if (body != nullptr) {
        headers[count++] = (struct netclient_header){STR("Content-Type"), content_type};
    }
    if (bearer.len > 0) {
        buf_put(&authorization, STR("Bearer "));
        buf_put(&authorization, bearer);
        headers[count++] = (struct netclient_header){STR("Authorization"), buf_str(&authorization)};
    }
    struct netclient_request req = {
        .method = method,
        .url = url,
        .headers = headers,
        .header_count = count,
        .has_body = body != nullptr,
        .body = body != nullptr ? *body : STR(""),
    };
    struct netclient_response *res = nullptr;
    struct netclient_error nerr;
    enum status st = auth_out_send(client, &req, &res, &nerr);
    kv_wipe(&authorization);
    if (st != status_ok) {
        str detail = netclient_error_detail(&nerr);
        error_set(err, "cannot reach %.*s: %.*s", (int)url.len, url.ptr, (int)detail.len, detail.ptr);
        return status_failed;
    }
    *code = netclient_response_status(res);
    st = auth_read_up_to(res, (size_t)64 << 10, answer, err);
    netclient_response_free(res);
    return st;
}

// A refusal's words for an error: the start of what the server answered, on one line.
static void kv_refused(struct error *err, const char *what, uint16_t code, str answer) {
    size_t n = answer.len < 300 ? answer.len : 300;
    char text[301];
    for (size_t i = 0; i < n; i++) {
        char c = answer.ptr[i];
        text[i] = c == '\n' || c == '\r' ? ' ' : c;
    }
    error_set(err, "%s: HTTP %u: %.*s", what, (unsigned)code, (int)n, text);
}

// A token for the vault, from the pod's projected service account token (workload identity's
// federated credential), by the client-credentials grant with a client assertion.
STATUS static enum status kv_sign_in(struct netclient_client *client, const struct auth_make_key_options *o,
                                     struct buf *token, struct error *err) {
    struct buf assertion;
    buf_init(&assertion, alloc_heap());
    if (platform_file_read(o->token_file, &assertion, err) != status_ok) {
        struct buf why;
        buf_init(&why, alloc_heap());
        buf_put(&why, str_from(err->text));
        error_set(err, "the workload identity's token %.*s: %.*s", (int)o->token_file.len, o->token_file.ptr,
                  (int)why.len, why.ptr);
        buf_drop(&why);
        buf_drop(&assertion);
        return status_failed;
    }
    str a = auth_trim_space(buf_str(&assertion));
    struct buf form;
    buf_init(&form, alloc_heap());
    buf_put(&form, STR("grant_type=client_credentials&client_id="));
    auth_query_escape(&form, o->client);
    buf_put(&form, STR("&scope="));
    auth_query_escape(&form, STR(KV_SCOPE));
    buf_put(&form, STR("&client_assertion_type="));
    auth_query_escape(&form, STR("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"));
    buf_put(&form, STR("&client_assertion="));
    auth_query_escape(&form, a);
    struct buf url;
    buf_init(&url, alloc_heap());
    buf_put(&url, o->authority);
    buf_put_byte(&url, '/');
    auth_path_escape(&url, o->tenant);
    buf_put(&url, STR("/oauth2/v2.0/token"));
    uint16_t code = 0;
    struct buf answer;
    buf_init(&answer, alloc_heap());
    str body = buf_str(&form);
    enum status st = kv_send(client, STR("POST"), buf_str(&url), STR(""), STR("application/x-www-form-urlencoded"),
                             &body, &code, &answer, err);
    kv_wipe(&form);
    kv_wipe(&assertion);
    struct auth_kv_token t = {};
    if (st == status_ok && code != 200) {
        kv_refused(err, "Entra ID refused the workload identity", code, buf_str(&answer));
        st = status_failed;
    } else if (st == status_ok && auth_json_read(&auth_kv_token_decl, buf_str(&answer), &t, err) != status_ok) {
        st = status_failed;
    } else if (st == status_ok && t.access_token.len == 0) {
        error_set(err, "Entra ID answered without an access_token");
        st = status_failed;
    }
    if (st == status_ok) {
        buf_put(token, buf_str(&t.access_token));
    }
    if (t.access_token.cap > 0) {
        memset(t.access_token.ptr, 0, t.access_token.cap);
    }
    decl_drop(&auth_kv_token_decl, &t);
    kv_wipe(&answer);
    buf_drop(&url);
    return st;
}

STATUS enum status auth_make_key(const struct auth_make_key_options *o, struct buf *kid, struct error *err) {
    // Its own client, given back when it ends: a one-shot command keeps nothing for later.
    struct netclient_client *client =
        netclient_client_new(&(struct netclient_options){.redirects = netclient_redirects_never});
    struct buf token;
    buf_init(&token, alloc_heap());
    if (kv_sign_in(client, o, &token, err) != status_ok) {
        buf_drop(&token);
        netclient_client_free(client);
        return status_failed;
    }
    struct buf url;
    buf_init(&url, alloc_heap());
    buf_put(&url, o->vault);
    buf_put(&url, STR("/secrets/"));
    auth_path_escape(&url, o->secret);
    buf_put(&url, STR("?" KV_API));
    struct buf answer;
    buf_init(&answer, alloc_heap());
    uint16_t code = 0;

    // Already there: never replaced.
    enum status st = kv_send(client, STR("GET"), buf_str(&url), buf_str(&token), STR(""), nullptr, &code, &answer, err);
    if (st == status_ok && code == 200) {
        error_set(err, "%.*s is already in the vault, and make-key never replaces a key", (int)o->secret.len,
                  o->secret.ptr);
        st = status_failed;
    } else if (st == status_ok && code != 404) {
        kv_refused(err, "the vault refused to say whether the secret exists", code, buf_str(&answer));
        st = status_failed;
    }
    kv_wipe(&answer);
    buf_init(&answer, alloc_heap());

    // Made here, in memory, and written once.
    struct auth_signer *signer = nullptr;
    struct buf pem;
    buf_init(&pem, alloc_heap());
    struct buf body;
    buf_init(&body, alloc_heap());
    if (st == status_ok) {
        st = auth_signer_generate(STR("make-key"), MAKE_KEY_BITS, &signer, err);
    }
    if (st == status_ok) {
        st = auth_signer_pem(signer, &pem, err);
    }
    if (st == status_ok) {
        buf_put(&body, STR("{\"value\":"));
        auth_json_string(&body, buf_str(&pem));
        buf_put(&body, STR(",\"contentType\":\"application/x-pem-file\"}"));
        str b = buf_str(&body);
        st = kv_send(client, STR("PUT"), buf_str(&url), buf_str(&token), STR("application/json"), &b, &code, &answer,
                     err);
    }
    if (st == status_ok && code == 409) {
        // Key Vault keeps a deleted secret's name until it is purged or recovered.
        kv_refused(err, "the vault refused the secret (deleted but recoverable? recover it, or purge it on purpose)",
                   code, buf_str(&answer));
        st = status_failed;
    } else if (st == status_ok && code != 200) {
        kv_refused(err, "the vault refused the secret", code, buf_str(&answer));
        st = status_failed;
    }
    if (st == status_ok) {
        buf_put(kid, auth_signer_kid(signer));
    }
    kv_wipe(&body);
    kv_wipe(&pem);
    auth_signer_free(signer);
    kv_wipe(&answer);
    buf_drop(&url);
    kv_wipe(&token);
    netclient_client_free(client);
    return st;
}

STATUS enum status auth_cmd_make_key(const str *args, size_t count, struct error *err) {
    struct auth_make_key_options o = {.authority = STR("https://login.microsoftonline.com")};
    static const char usage[] = "make-key --vault URL --secret NAME --tenant ID --client ID --token-file PATH "
                                "[--authority URL]";
    for (size_t i = 0; i < count; i += 2) {
        if (i + 1 >= count) {
            error_set(err, "%s", usage);
            return status_failed;
        }
        str flag = args[i];
        str value = args[i + 1];
        if (str_eq(flag, STR("--vault"))) {
            o.vault = value;
        } else if (str_eq(flag, STR("--secret"))) {
            o.secret = value;
        } else if (str_eq(flag, STR("--tenant"))) {
            o.tenant = value;
        } else if (str_eq(flag, STR("--client"))) {
            o.client = value;
        } else if (str_eq(flag, STR("--token-file"))) {
            o.token_file = value;
        } else if (str_eq(flag, STR("--authority"))) {
            o.authority = value;
        } else {
            error_set(err, "%s", usage);
            return status_failed;
        }
    }
    if (o.vault.len == 0 || o.secret.len == 0 || o.tenant.len == 0 || o.client.len == 0 || o.token_file.len == 0) {
        error_set(err, "%s", usage);
        return status_failed;
    }
    struct buf kid;
    buf_init(&kid, alloc_heap());
    enum status st = auth_make_key(&o, &kid, err);
    if (st == status_ok) {
        // A pod's log: the kid alone, which the JWKS publishes anyway.
        const struct logline_field fields[] = {{STR("secret"), o.secret}, {STR("kid"), buf_str(&kid)}};
        struct buf line;
        buf_init(&line, alloc_heap());
        logline_format(&line, logline_now(), platform_process_id(), logline_level_info, STR("signing key made"),
                       fields, sizeof fields / sizeof fields[0]);
        platform_stdout_line(buf_str(&line));
        buf_drop(&line);
    }
    buf_drop(&kid);
    return st;
}
