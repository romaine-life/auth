// auth's server (src/server.c, ORD-1174): its config read and checked, the signer's key made once
// and read back after, what it answers each path, and a request over HTTP that it counts and logs.
#include <test_harness.h>

#include "../src/auth_internal.h"
#include "auth.h"

#include <netclient.h>
#include <platform.h>
#include <stdlib.h>
#include <string.h>

// This run's folder under the temp folder: the keys and stores the tests make go in it, never where the
// tests run, which is the checkout.
static void test_folder(struct buf *dir) {
    struct buf temp, name;
    buf_init(&temp, alloc_heap());
    buf_init(&name, alloc_heap());
    platform_temp_dir(&temp);
    buf_format(&name, "auth-server-test-%u", (unsigned)platform_process_id());
    platform_path_join(dir, buf_str(&temp), buf_str(&name));
    buf_drop(&name);
    buf_drop(&temp);
}

// At the run's end, whether its tests passed or not.
static void test_folder_remove(void) {
    struct buf dir;
    buf_init(&dir, alloc_heap());
    test_folder(&dir);
    struct error err;
    if (platform_dir_remove_all(buf_str(&dir), &err) != status_ok) {
        (void)fprintf(stderr, "the test's folder wasn't removed: %s\n", err.text);
    }
    buf_drop(&dir);
}

// A file in it, the folder made at the first.
static void test_file(const char *leaf, struct buf *path) {
    static bool made;
    struct buf dir;
    buf_init(&dir, alloc_heap());
    test_folder(&dir);
    if (!made) {
        struct error err;
        CHECK_EQ(platform_dir_create_all(buf_str(&dir), &err), status_ok);
        CHECK_EQ(atexit(test_folder_remove), 0);
        made = true;
    }
    buf_init(path, alloc_heap());
    platform_path_join(path, buf_str(&dir), str_from(leaf));
    buf_drop(&dir);
}

// json read as a config: status_ok, or the refusal's text in why.
STATUS static enum status read_config_text(str json, struct buf *why) {
    struct auth_server_config c;
    struct error err;
    buf_clear(why);
    if (auth_server_config_read(json, &c, &err) != status_ok) {
        buf_put(why, str_from(err.text));
        return status_failed;
    }
    auth_server_config_drop(&c);
    return status_ok;
}

STATUS static enum status read_config(const char *json, struct buf *why) {
    return read_config_text(str_from(json), why);
}

TEST(the_config_is_read_and_checked) {
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\",\"store\":\"s\"}", &why),
             status_ok);
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"bind\":\"0.0.0.0\",\"port\":8081,"
                         "\"signer_key\":\"k.pem\",\"store\":\"s\",\"log\":\"\"}",
                         &why),
             status_ok);

    CHECK_EQ(read_config("{\"signer_key\":\"k.pem\"}", &why), status_failed);
    CHECK_STR_EQ(buf_str(&why), STR("the config's issuer isn't an http(s) URL"));
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example/auth\",\"public_url\":\"http://pc:9420/auth\","
                         "\"signer_key\":\"k.pem\",\"store\":\"s\"}",
                         &why),
             status_failed);
    CHECK_STR_EQ(buf_str(&why), STR("the config's public_url isn't scheme://host[:port], http or https: auth is "
                                    "served at its listener's root"));
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"port\":70000,\"signer_key\":\"k.pem\"}", &why),
             status_failed);
    CHECK_STR_EQ(buf_str(&why), STR("the config's port isn't 0 to 65535"));
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\"}", &why), status_failed);
    CHECK_STR_EQ(buf_str(&why), STR("the config's signer_key names no file"));
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\"}", &why), status_failed);
    CHECK_STR_EQ(buf_str(&why), STR("the config's store names no folder"));
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\",\"store\":\"s\","
                         "\"previous_keys\":[{\"kty\":\"EC\",\"kid\":\"a\",\"n\":\"b\",\"e\":\"c\"}]}",
                         &why),
             status_failed);
    CHECK_STR_EQ(buf_str(&why), STR("the config's previous_keys holds a key that isn't RSA"));
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\",\"store\":\"s\","
                         "\"previous_keys\":[{\"kty\":\"RSA\",\"kid\":\"a\",\"e\":\"c\"}]}",
                         &why),
             status_failed);
    CHECK_STR_EQ(buf_str(&why), STR("missing field `n`"));
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\",\"store\":\"s\","
                         "\"previous_keys\":[{\"kty\":\"RSA\",\"kid\":\"a\",\"n\":\"\",\"e\":\"c\"}]}",
                         &why),
             status_failed);
    CHECK_STR_EQ(buf_str(&why), STR("the config's previous_keys holds a key without its kid, n or e"));
    // A misspelled key is refused rather than left at its default.
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\",\"prot\":1}", &why),
             status_failed);
    buf_drop(&why);
}

// The store a server over key keeps, beside it (new_server), removed.
static void remove_store(str key) {
    struct buf dir;
    buf_init(&dir, alloc_heap());
    buf_put(&dir, key);
    buf_put(&dir, STR(".store"));
    struct error err;
    (void)platform_dir_remove_all(buf_str(&dir), &err);
    buf_drop(&dir);
}

// A server over key and log, or nullptr with the reason on stderr. (CHECK returns from the function
// it is in, so the callers check what this gives.)
static struct auth_server *new_server(str key, str log) {
    struct buf json;
    buf_init(&json, alloc_heap());
    struct buf k;
    buf_init(&k, alloc_heap());
    auth_json_string(&k, key);
    struct buf l;
    buf_init(&l, alloc_heap());
    auth_json_string(&l, log);
    struct buf dir;
    buf_init(&dir, alloc_heap());
    buf_put(&dir, key);
    buf_put(&dir, STR(".store"));
    struct buf d;
    buf_init(&d, alloc_heap());
    auth_json_string(&d, buf_str(&dir));
    buf_format(&json,
               "{\"issuer\":\"https://auth.example\",\"signer_key\":%.*s,\"signer_key_generate\":true,\"store\":%.*s,"
               "\"log\":%.*s}",
               (int)k.len, k.ptr, (int)d.len, d.ptr, (int)l.len, l.ptr);
    struct auth_server_config c;
    struct error err;
    struct auth_server *s = nullptr;
    if (auth_server_config_read(buf_str(&json), &c, &err) != status_ok || auth_server_new(&c, &s, &err) != status_ok) {
        (void)fprintf(stderr, "no server: %s\n", err.text);
    }
    buf_drop(&l);
    buf_drop(&d);
    buf_drop(&dir);
    buf_drop(&k);
    buf_drop(&json);
    return s;
}

static void answer(struct auth_server *s, const char *method, const char *path, struct auth_server_answer *a) {
    auth_server_answer(s, &(struct auth_server_request){.method = str_from(method), .path = str_from(path)}, a);
}

TEST(the_server_makes_its_key_once_and_answers_its_paths) {
    struct buf key;
    test_file("auth-server-key.pem", &key);
    struct buf log;
    test_file("auth-server.log", &log);
    struct error err;
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    (void)platform_file_remove(buf_str(&log), &err);

    struct auth_server *s = new_server(buf_str(&key), buf_str(&log));
    CHECK(s != nullptr);
    CHECK(platform_file_exists(buf_str(&key)));
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());

    answer(s, "GET", "/health", &a);
    CHECK_EQ(a.status, (uint16_t)200);
    CHECK_STR_EQ(buf_str(&a.body), STR("ok"));
    answer(s, "GET", "/ready", &a);
    CHECK_EQ(a.status, (uint16_t)200);

    answer(s, "GET", "/.well-known/openid-configuration", &a);
    CHECK_EQ(a.status, (uint16_t)200);
    CHECK_STR_EQ(a.content_type, STR("application/json"));
    CHECK(str_find(buf_str(&a.body), STR("\"issuer\":\"https://auth.example\"")) < a.body.len);

    // The keys at both of the TypeScript service's paths, so a client of either keeps working.
    answer(s, "GET", "/.well-known/jwks.json", &a);
    CHECK_EQ(a.status, (uint16_t)200);
    struct buf jwks;
    buf_init(&jwks, alloc_heap());
    buf_put(&jwks, buf_str(&a.body));
    answer(s, "GET", "/api/auth/jwks", &a);
    CHECK_STR_EQ(buf_str(&a.body), buf_str(&jwks));

    answer(s, "GET", "/metrics", &a);
    CHECK(str_find(buf_str(&a.body), STR("# TYPE auth_http_responses_total counter\n")) < a.body.len);
    CHECK(str_find(buf_str(&a.body), STR("auth_http_responses_total{code=\"2xx\"} 0\n")) < a.body.len);

    answer(s, "GET", "/nowhere", &a);
    CHECK_EQ(a.status, (uint16_t)404);
    answer(s, "POST", "/health", &a);
    CHECK_EQ(a.status, (uint16_t)405);
    answer(s, "HEAD", "/health", &a);
    CHECK_EQ(a.status, (uint16_t)200);

    // Started again over the same file, it reads the key it made: the same keys published.
    auth_server_free(s);
    s = new_server(buf_str(&key), buf_str(&log));
    CHECK(s != nullptr);
    answer(s, "GET", "/.well-known/jwks.json", &a);
    CHECK_STR_EQ(buf_str(&a.body), buf_str(&jwks));
    auth_server_free(s);

    // A key file that isn't a key stops it, naming the file.
    CHECK_EQ(platform_file_write(buf_str(&key), STR("not a key"), &err), status_ok);
    struct buf json;
    buf_init(&json, alloc_heap());
    struct buf k;
    buf_init(&k, alloc_heap());
    auth_json_string(&k, buf_str(&key));
    buf_format(&json, "{\"issuer\":\"https://auth.example\",\"signer_key\":%.*s,\"store\":\"unused\"}", (int)k.len,
               k.ptr);
    struct auth_server_config c;
    CHECK_EQ(auth_server_config_read(buf_str(&json), &c, &err), status_ok);
    struct auth_server *bad = nullptr;
    CHECK_EQ(auth_server_new(&c, &bad, &err), status_failed);
    CHECK(bad == nullptr);
    CHECK(str_starts_with(str_from(err.text), STR("the signer's key ")));
    auth_server_config_drop(&c);

    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    (void)platform_file_remove(buf_str(&log), &err);
    buf_drop(&k);
    buf_drop(&json);
    buf_drop(&jwks);
    auth_server_answer_drop(&a);
    buf_drop(&log);
    buf_drop(&key);
}

// A server over key with a store beside it and extra config fields ("" for none), or nullptr and why.
static struct auth_server *server_with(str key, str extra, struct error *err) {
    struct buf k;
    buf_init(&k, alloc_heap());
    auth_json_string(&k, key);
    struct buf dir;
    buf_init(&dir, alloc_heap());
    buf_put(&dir, key);
    buf_put(&dir, STR(".store"));
    struct buf d;
    buf_init(&d, alloc_heap());
    auth_json_string(&d, buf_str(&dir));
    struct buf json;
    buf_init(&json, alloc_heap());
    buf_format(&json, "{\"issuer\":\"https://auth.example\",\"signer_key\":%.*s,\"store\":%.*s,\"log\":\"\"%.*s}",
               (int)k.len, k.ptr, (int)d.len, d.ptr, (int)extra.len, extra.ptr);
    struct auth_server_config c;
    struct auth_server *s = nullptr;
    if (auth_server_config_read(buf_str(&json), &c, err) == status_ok) {
        (void)auth_server_new(&c, &s, err);
    }
    buf_drop(&json);
    buf_drop(&d);
    buf_drop(&dir);
    buf_drop(&k);
    return s;
}

TEST(a_missing_key_is_made_only_when_the_config_says_to) {
    struct buf key;
    test_file("auth-server-nokey.pem", &key);
    struct error err;
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));

    // In the cloud the key is Key Vault's, mounted: missing, the server stops, and makes none.
    struct auth_server *s = server_with(buf_str(&key), STR(""), &err);
    CHECK(s == nullptr);
    CHECK(str_find(str_from(err.text), STR("isn't there, and the config's signer_key_generate isn't set")) <
          strlen(err.text));
    CHECK(!platform_file_exists(buf_str(&key)));
    s = server_with(buf_str(&key), STR(",\"signer_key_generate\":false"), &err);
    CHECK(s == nullptr);
    CHECK(!platform_file_exists(buf_str(&key)));

    s = server_with(buf_str(&key), STR(",\"signer_key_generate\":true"), &err);
    CHECK(s != nullptr);
    CHECK(platform_file_exists(buf_str(&key)));
    auth_server_free(s);
    // Once there, it's read without the setting.
    s = server_with(buf_str(&key), STR(""), &err);
    CHECK(s != nullptr);
    auth_server_free(s);

    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    buf_drop(&key);
}

TEST(previous_keys_are_published_after_the_signers_own) {
    struct buf key;
    test_file("auth-server-previous.pem", &key);
    struct error err;
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));

    struct auth_server *s = server_with(buf_str(&key), STR(",\"signer_key_generate\":true"), &err);
    CHECK(s != nullptr);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    answer(s, "GET", "/.well-known/jwks.json", &a);
    struct buf own;
    buf_init(&own, alloc_heap());
    buf_put(&own, str_slice(buf_str(&a.body), 0, a.body.len - 2)); // without its closing "]}"
    auth_server_free(s);

    s = server_with(
        buf_str(&key),
        STR(",\"previous_keys\":[{\"kty\":\"RSA\",\"kid\":\"old-1\",\"n\":\"AQAB-n\",\"e\":\"AQAB\",\"alg\":\"RS256\"}]"),
        &err);
    CHECK(s != nullptr);
    answer(s, "GET", "/.well-known/jwks.json", &a);
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_put(&want, buf_str(&own));
    buf_put(&want, STR(",{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\"old-1\",\"n\":\"AQAB-n\",\"e\":\"AQAB\"}]}"));
    CHECK_STR_EQ(buf_str(&a.body), buf_str(&want));
    answer(s, "GET", "/api/auth/jwks", &a);
    CHECK_STR_EQ(buf_str(&a.body), buf_str(&want));
    auth_server_free(s);
    // The signer's kid, from what it published.
    str rest = buf_str(&own);
    size_t at = str_find(rest, STR("\"kid\":\"")) + 7;
    CHECK(at < rest.len);
    rest = str_slice(rest, at, SIZE_MAX);
    struct buf kid;
    buf_init(&kid, alloc_heap());
    buf_put(&kid, str_slice(rest, 0, str_find(rest, STR("\""))));

    // The signer's own key named as a previous one is a config gone wrong: refused.
    struct buf extra;
    buf_init(&extra, alloc_heap());
    buf_format(&extra, ",\"previous_keys\":[{\"kty\":\"RSA\",\"kid\":\"%.*s\",\"n\":\"x\",\"e\":\"AQAB\"}]", (int)kid.len,
               kid.ptr);
    s = server_with(buf_str(&key), buf_str(&extra), &err);
    CHECK(s == nullptr);
    CHECK(str_find(str_from(err.text), STR("previous_keys holds the signer's own key")) < strlen(err.text));

    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    buf_drop(&extra);
    buf_drop(&kid);
    buf_drop(&want);
    buf_drop(&own);
    auth_server_answer_drop(&a);
    buf_drop(&key);
}

TEST(a_request_over_http_is_answered_counted_and_logged) {
    struct buf key;
    test_file("auth-server-http.pem", &key);
    struct buf log;
    test_file("auth-server-http.log", &log);
    struct error err;
    (void)platform_file_remove(buf_str(&log), &err);
    remove_store(buf_str(&key));

    struct auth_server *s = new_server(buf_str(&key), buf_str(&log));
    CHECK(s != nullptr);
    CHECK_EQ(auth_server_start(s, &err), status_ok);
    struct buf url;
    buf_init(&url, alloc_heap());
    auth_server_url(s, &url);
    buf_put(&url, STR("/health?code=secret"));

    struct netclient_client *client = netclient_client_new(&(struct netclient_options){});
    struct netclient_response *r = nullptr;
    struct netclient_error e;
    CHECK_EQ(netclient_get(client, buf_str(&url), &r, &e), status_ok);
    CHECK_EQ(netclient_response_status(r), (uint16_t)200);
    struct buf body;
    buf_init(&body, alloc_heap());
    CHECK_EQ(netclient_response_read_all(r, &body, &e), status_ok);
    CHECK_STR_EQ(buf_str(&body), STR("ok"));
    netclient_response_free(r);

    // A bearer that isn't a token: 401, and RFC 6750's challenge on the wire.
    struct buf grants_url;
    buf_init(&grants_url, alloc_heap());
    auth_server_url(s, &grants_url);
    buf_put(&grants_url, STR("/api/admin/machines/grants"));
    const struct netclient_header bearer[] = {{STR("Authorization"), STR("Bearer x")},
                                              {STR("Content-Type"), STR("application/json")}};
    const struct netclient_request post = {.method = STR("POST"),
                                           .url = buf_str(&grants_url),
                                           .headers = bearer,
                                           .header_count = 2,
                                           .has_body = true,
                                           .body = STR("{}")};
    CHECK_EQ(netclient_send(client, &post, &r, &e), status_ok);
    CHECK_EQ(netclient_response_status(r), (uint16_t)401);
    str challenge = {};
    CHECK(netclient_response_header(r, STR("WWW-Authenticate"), &challenge));
    CHECK_STR_EQ(challenge, STR("Bearer error=\"invalid_token\""));
    netclient_response_free(r);
    buf_drop(&grants_url);

    // A browser's session routes: CORS's headers, and a cookie no session has cleared, on the wire.
    struct buf session_url;
    buf_init(&session_url, alloc_heap());
    auth_server_url(s, &session_url);
    buf_put(&session_url, STR("/api/auth/token"));
    const struct netclient_header preflight_headers[] = {{STR("Origin"), STR("https://auth.example")},
                                                         {STR("Access-Control-Request-Method"), STR("GET")}};
    const struct netclient_request preflight = {
        .method = STR("OPTIONS"), .url = buf_str(&session_url), .headers = preflight_headers, .header_count = 2};
    CHECK_EQ(netclient_send(client, &preflight, &r, &e), status_ok);
    CHECK_EQ(netclient_response_status(r), (uint16_t)204);
    str v = {};
    CHECK(netclient_response_header(r, STR("Access-Control-Allow-Origin"), &v));
    CHECK_STR_EQ(v, STR("https://auth.example"));
    CHECK(netclient_response_header(r, STR("Access-Control-Allow-Credentials"), &v));
    CHECK_STR_EQ(v, STR("true"));
    CHECK(netclient_response_header(r, STR("Access-Control-Allow-Methods"), &v));
    CHECK_STR_EQ(v, STR("GET, POST, OPTIONS"));
    CHECK(netclient_response_header(r, STR("Vary"), &v));
    CHECK_STR_EQ(v, STR("Origin"));
    netclient_response_free(r);

    buf_clear(&session_url);
    auth_server_url(s, &session_url);
    buf_put(&session_url, STR("/api/auth/get-session"));
    const struct netclient_header session_headers[] = {
        {STR("Origin"), STR("https://evil.example")},
        {STR("Cookie"), STR("__Secure-better-auth.session_token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")}};
    const struct netclient_request get_session = {
        .method = STR("GET"), .url = buf_str(&session_url), .headers = session_headers, .header_count = 2};
    CHECK_EQ(netclient_send(client, &get_session, &r, &e), status_ok);
    CHECK_EQ(netclient_response_status(r), (uint16_t)200);
    CHECK(netclient_response_header(r, STR("Set-Cookie"), &v));
    CHECK_STR_EQ(v, STR("__Secure-better-auth.session_token=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax"));
    CHECK(netclient_response_header(r, STR("Cache-Control"), &v));
    CHECK_STR_EQ(v, STR("no-store"));
    CHECK(netclient_response_header(r, STR("Vary"), &v));
    CHECK(!netclient_response_header(r, STR("Access-Control-Allow-Origin"), &v));
    buf_clear(&body);
    CHECK_EQ(netclient_response_read_all(r, &body, &e), status_ok);
    CHECK_STR_EQ(buf_str(&body), STR("null"));
    netclient_response_free(r);
    const struct netclient_request post_session = {.method = STR("POST"), .url = buf_str(&session_url)};
    CHECK_EQ(netclient_send(client, &post_session, &r, &e), status_ok);
    CHECK_EQ(netclient_response_status(r), (uint16_t)405);
    CHECK(netclient_response_header(r, STR("Allow"), &v));
    CHECK_STR_EQ(v, STR("GET, HEAD"));
    netclient_response_free(r);
    buf_drop(&session_url);

    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    answer(s, "GET", "/metrics", &a);
    // /health, the preflight and get-session; the grants 401 and get-session's 405.
    CHECK(str_find(buf_str(&a.body), STR("auth_http_responses_total{code=\"2xx\"} 3\n")) < a.body.len);
    CHECK(str_find(buf_str(&a.body), STR("auth_http_responses_total{code=\"4xx\"} 2\n")) < a.body.len);

    // One line for the start and one for the request: its path, without the query.
    struct buf lines;
    buf_init(&lines, alloc_heap());
    CHECK_EQ(platform_file_read(buf_str(&log), &lines, &err), status_ok);
    CHECK(str_find(buf_str(&lines), STR(" serving issuer=https://auth.example ")) < lines.len);
    // Where clients are told to reach it, beside where it listens: this config names no public_url.
    CHECK(str_find(buf_str(&lines), STR(" public_url=https://auth.example ")) < lines.len);
    CHECK(str_find(buf_str(&lines), STR(" request method=GET path=/health status=200 ms=")) < lines.len);
    CHECK(str_find(buf_str(&lines), STR("secret")) == lines.len);

    netclient_client_free(client);
    auth_server_free(s);
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    (void)platform_file_remove(buf_str(&log), &err);
    buf_drop(&lines);
    auth_server_answer_drop(&a);
    buf_drop(&body);
    buf_drop(&url);
    buf_drop(&log);
    buf_drop(&key);
}

TEST(the_ssh_ca_is_published_when_configured_and_a_missing_key_stops_the_server) {
    struct buf key;
    test_file("auth-server-sshca.pem", &key);
    struct buf ca;
    test_file("auth-server-sshca-ca.pem", &ca);
    struct error err;
    (void)platform_file_remove(buf_str(&ca), &err);
    remove_store(buf_str(&key));

    // Without the setting, there's no CA: 404, so a deploy missing it is loud.
    struct auth_server *s = server_with(buf_str(&key), STR(",\"signer_key_generate\":true"), &err);
    CHECK(s != nullptr);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    answer(s, "GET", "/api/ssh/ca", &a);
    CHECK_EQ(a.status, 404U);
    answer(s, "POST", "/api/ssh/ca", &a);
    CHECK_EQ(a.status, 405U);
    auth_server_free(s);

    // Named and missing: the server stops, and makes no CA.
    struct buf extra;
    buf_init(&extra, alloc_heap());
    buf_put(&extra, STR(",\"ssh_ca_key\":"));
    auth_json_string(&extra, buf_str(&ca));
    s = server_with(buf_str(&key), buf_str(&extra), &err);
    CHECK(s == nullptr);
    CHECK(str_find(str_from(err.text), STR("the SSH CA's key")) < strlen(err.text));
    CHECK(!platform_file_exists(buf_str(&ca)));

    // There: its public line, for a host's TrustedUserCAKeys (RFC 8410's example key's).
    CHECK_EQ(platform_file_write(buf_str(&ca),
                                 STR("-----BEGIN PRIVATE KEY-----\n"
                                     "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
                                     "-----END PRIVATE KEY-----\n"),
                                 &err),
             status_ok);
    s = server_with(buf_str(&key), buf_str(&extra), &err);
    CHECK(s != nullptr);
    answer(s, "GET", "/api/ssh/ca", &a);
    CHECK_EQ(a.status, 200U);
    CHECK_STR_EQ(buf_str(&a.body),
                 STR("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBm/RAlphM3+hUG6wWfcO5bIUIaqMLa2ywxcOK1wMWbh "
                     "auth.example-ssh-ca\n"));
    auth_server_free(s);

    auth_server_answer_drop(&a);
    buf_drop(&extra);
    (void)platform_file_remove(buf_str(&ca), &err);
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    buf_drop(&ca);
    buf_drop(&key);
}

// A release job's certificate route: POST only; without forgejo_actions in the config it says the
// exchange isn't set up (503) rather than reading anything; with it, its rules are checked when
// the config is read, so a rule that can't be what it says stops the server.
TEST(the_release_certificate_route_and_its_config) {
    struct buf why;
    buf_init(&why, alloc_heap());
    static const char base[] = "{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\",\"store\":\"s\",";
    struct buf json;
    buf_init(&json, alloc_heap());
    buf_format(&json,
               "%s\"forgejo_actions\":{\"issuer\":\"https://forgejo.romaine.life/api/actions\","
               "\"audience\":\"https://auth.romaine.life/ssh-cert\",\"rules\":[{\"owners\":[\"ix\"],"
               "\"repositories\":[\"romaine-life/pipeline-templates\"],\"refs\":[\"refs/heads/main\"],"
               "\"events\":[\"push\"],\"workflows\":[\"release/ci.yml\"]}]}}",
               base);
    CHECK_EQ(read_config_text(buf_str(&json), &why), status_ok);
    buf_clear(&json);
    buf_format(&json,
               "%s\"forgejo_actions\":{\"issuer\":\"https://forgejo.romaine.life/api/actions\","
               "\"audience\":\"a\",\"rules\":[{\"owners\":[\"ix\"],\"refs\":[\"refs/heads/main\"],"
               "\"events\":[\"pull_request\"],\"workflows\":[\"release/ci.yml\"]}]}}",
               base);
    CHECK_EQ(read_config_text(buf_str(&json), &why), status_failed);
    CHECK(str_starts_with(buf_str(&why), STR("the config's forgejo_actions has a rule allowing a pull request")));
    buf_clear(&json);
    buf_format(&json,
               "%s\"forgejo_actions\":{\"issuer\":\"https://forgejo.romaine.life/api/actions\","
               "\"audience\":\"a\",\"rules\":[{\"owners\":[\"ix\"],\"refs\":[\"refs/heads/main\"],"
               "\"events\":[\"push\"],\"workflows\":[\"release/ci.yml\"],\"workflowRefs\":[\".*\"]}]}}",
               base);
    CHECK_EQ(read_config_text(buf_str(&json), &why), status_failed);
    buf_drop(&json);
    buf_drop(&why);

    struct buf key;
    test_file("auth-server-forgejo.pem", &key);
    remove_store(buf_str(&key));
    struct error err;
    struct auth_server *s = server_with(buf_str(&key), STR(",\"signer_key_generate\":true"), &err);
    CHECK(s != nullptr);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    answer(s, "GET", "/api/auth/exchange/ssh-cert/forgejo", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("POST"));
    auth_server_answer(s,
                       &(struct auth_server_request){.method = STR("POST"),
                                                     .path = STR("/api/auth/exchange/ssh-cert/forgejo"),
                                                     .authorization = STR("Bearer x"),
                                                     .body = STR("{\"purpose\":\"treadmill-wake\",\"public_key\":"
                                                                 "\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBm/RAlphM3+"
                                                                 "hUG6wWfcO5bIUIaqMLa2ywxcOK1wMWbh\"}")},
                       &a);
    CHECK_EQ(a.status, 503U);
    CHECK(str_find(buf_str(&a.body), STR("\"reason\":\"error_rules\"")) < a.body.len);
    auth_server_free(s);
    auth_server_answer_drop(&a);
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    buf_drop(&key);
}

// Signing in with a provider: without one in the config its routes say so (503); a provider's
// secret file must be there and hold something, or the server stops; with one, its start sends the
// browser to the provider.
TEST(the_sign_in_routes_and_the_providers_config) {
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\",\"store\":\"s\","
                         "\"microsoft\":{\"client_id\":\"c\",\"client_secret_file\":\"f\",\"tenant\":\"common\"}}",
                         &why),
             status_failed);
    buf_drop(&why);

    struct buf key;
    test_file("auth-server-signin.pem", &key);
    struct buf secret;
    test_file("auth-server-signin-secret", &secret);
    remove_store(buf_str(&key));
    struct error err;
    (void)platform_file_remove(buf_str(&secret), &err);
    struct auth_server *s = server_with(buf_str(&key), STR(",\"signer_key_generate\":true"), &err);
    CHECK(s != nullptr);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    answer(s, "GET", "/sign-in/microsoft", &a);
    CHECK_EQ(a.status, 503U);
    answer(s, "POST", "/sign-in/google", &a);
    CHECK_EQ(a.status, 503U);
    answer(s, "GET", "/api/auth/callback/microsoft", &a);
    CHECK_EQ(a.status, 503U);
    answer(s, "GET", "/api/auth/error", &a);
    CHECK_EQ(a.status, 200U);
    answer(s, "PUT", "/sign-in/google", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("GET, HEAD, POST"));
    answer(s, "POST", "/api/auth/callback/google", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("GET, HEAD"));
    auth_server_free(s);

    // Named, and its secret's file missing or blank: the server stops.
    struct buf extra;
    buf_init(&extra, alloc_heap());
    buf_put(&extra, STR(",\"microsoft\":{\"client_id\":\"ms-client\",\"client_secret_file\":"));
    auth_json_string(&extra, buf_str(&secret));
    buf_put(&extra, STR("}"));
    s = server_with(buf_str(&key), buf_str(&extra), &err);
    CHECK(s == nullptr);
    CHECK_EQ(platform_file_write(buf_str(&secret), STR(" \n"), &err), status_ok);
    s = server_with(buf_str(&key), buf_str(&extra), &err);
    CHECK(s == nullptr);
    CHECK(str_find(str_from(err.text), STR("client secret file is empty")) < strlen(err.text));

    // There: Microsoft's start sends the browser on; Google, not named, isn't set up.
    CHECK_EQ(platform_file_write(buf_str(&secret), STR("the-secret\n"), &err), status_ok);
    s = server_with(buf_str(&key), buf_str(&extra), &err);
    CHECK(s != nullptr);
    answer(s, "GET", "/sign-in/microsoft", &a);
    CHECK_EQ(a.status, 302U);
    CHECK(str_find(buf_str(&a.fields),
                   STR("Location: https://login.microsoftonline.com/common/oauth2/v2.0/authorize?response_type=code"
                       "&client_id=ms-client&")) < a.fields.len);
    CHECK(str_find(buf_str(&a.fields), STR("redirect_uri=https%3A%2F%2Fauth.example%2Fapi%2Fauth%2Fcallback%2Fmicrosoft")) <
          a.fields.len);
    CHECK(str_find(buf_str(&a.fields), STR("the-secret")) == a.fields.len);
    answer(s, "GET", "/sign-in/google", &a);
    CHECK_EQ(a.status, 503U);
    auth_server_free(s);

    auth_server_answer_drop(&a);
    buf_drop(&extra);
    (void)platform_file_remove(buf_str(&secret), &err);
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    buf_drop(&secret);
    buf_drop(&key);
}

// PC sign-in: the code is served on the PC port alone, and nothing else is; the main port never
// serves it, whatever the method. Redeeming is the main port's, by POST.
TEST(pc_sign_in_answers_the_code_on_its_own_port_alone) {
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\",\"store\":\"s\","
                         "\"pc_sign_in\":{\"port\":70000}}",
                         &why),
             status_failed);
    CHECK_EQ(read_config("{\"issuer\":\"https://auth.example\",\"signer_key\":\"k.pem\",\"store\":\"s\","
                         "\"pc_sign_in\":{\"port\":8081,\"host\":\"pc\"}}",
                         &why),
             status_failed);
    buf_drop(&why);

    struct buf key;
    test_file("auth-server-pc.pem", &key);
    remove_store(buf_str(&key));
    struct error err;
    struct auth_server *s =
        server_with(buf_str(&key), STR(",\"signer_key_generate\":true,\"pc_sign_in\":{\"port\":0}"), &err);
    CHECK(s != nullptr);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    const char *methods[] = {"GET", "OPTIONS", "POST"};
    for (size_t i = 0; i < 3; i++) {
        answer(s, methods[i], "/api/auth/pc/code", &a);
        CHECK_EQ(a.status, 404U);
    }
    answer(s, "GET", "/api/auth/pc/redeem", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("POST"));
    auth_server_answer(s,
                       &(struct auth_server_request){.method = STR("POST"),
                                                     .path = STR("/api/auth/pc/redeem"),
                                                     .origin = STR("https://auth.example"),
                                                     .body = STR("{\"code\":\"x\"}")},
                       &a);
    CHECK_EQ(a.status, 401U);

    // On the wire: the PC port answers the code (here refused: no Origin) and 404 to all else.
    CHECK_EQ(auth_server_start(s, &err), status_ok);
    struct buf url;
    buf_init(&url, alloc_heap());
    auth_server_pc_url(s, &url);
    CHECK(url.len > 0);
    size_t base = url.len;
    struct netclient_client *client = netclient_client_new(&(struct netclient_options){});
    struct netclient_response *r = nullptr;
    struct netclient_error e;
    buf_put(&url, STR("/api/auth/pc/code"));
    CHECK_EQ(netclient_get(client, buf_str(&url), &r, &e), status_ok);
    CHECK_EQ(netclient_response_status(r), (uint16_t)403);
    netclient_response_free(r);
    const char *others[] = {"/health", "/api/auth/get-session", "/api/auth/pc/redeem"};
    for (size_t i = 0; i < 3; i++) {
        url.len = base;
        buf_put(&url, str_from(others[i]));
        CHECK_EQ(netclient_get(client, buf_str(&url), &r, &e), status_ok);
        CHECK_EQ(netclient_response_status(r), (uint16_t)404);
        netclient_response_free(r);
    }
    netclient_client_free(client);
    buf_drop(&url);
    auth_server_free(s);
    auth_server_answer_drop(&a);
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    buf_drop(&key);
}

// The CLI's personal sign-in: user-login by GET (a browser not signed in goes to PC sign-in first),
// user-token by POST.
TEST(the_user_login_routes) {
    struct buf key;
    test_file("auth-server-ul.pem", &key);
    remove_store(buf_str(&key));
    struct error err;
    struct auth_server *s = server_with(buf_str(&key), STR(",\"signer_key_generate\":true"), &err);
    CHECK(s != nullptr);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    auth_server_answer(s,
                       &(struct auth_server_request){.method = STR("GET"),
                                                     .path = STR("/api/auth/cli/user-login"),
                                                     .query = STR("redirect_uri=http%3A%2F%2F127.0.0.1%3A8723%2F&"
                                                                  "code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbu"
                                                                  "GJSstw-cM")},
                       &a);
    CHECK_EQ(a.status, 302U);
    CHECK(str_find(buf_str(&a.fields), STR("Location: /pc-sign-in?callbackURL=https%3A%2F%2Fauth.example%2Fapi%2F")) <
          a.fields.len);
    answer(s, "POST", "/api/auth/cli/user-login", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("GET, HEAD"));
    answer(s, "GET", "/api/auth/cli/user-token", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("POST"));
    auth_server_answer(s,
                       &(struct auth_server_request){.method = STR("POST"),
                                                     .path = STR("/api/auth/cli/user-token"),
                                                     .body = STR("{\"grant_type\":\"authorization_code\",\"code\":"
                                                                 "\"x\",\"code_verifier\":\"y\",\"redirect_uri\":\"z\"}")},
                       &a);
    CHECK_EQ(a.status, 400U);
    CHECK_STR_EQ(buf_str(&a.body), STR("{\"error\":\"invalid_grant\"}"));
    auth_server_free(s);
    auth_server_answer_drop(&a);
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    buf_drop(&key);
}

TEST(the_oidc_provider_s_routes) {
    struct buf key;
    test_file("auth-server-oidc.pem", &key);
    remove_store(buf_str(&key));
    struct error err;
    struct auth_server *s = server_with(buf_str(&key), STR(",\"signer_key_generate\":true"), &err);
    CHECK(s != nullptr);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    // The issuer's discovery document, at the root and under /api/auth as the plugin served it.
    answer(s, "GET", "/.well-known/openid-configuration", &a);
    CHECK_EQ(a.status, 200U);
    CHECK(str_find(buf_str(&a.body),
                   STR("\"authorization_endpoint\":\"https://auth.example/api/auth/oauth2/authorize\"")) < a.body.len);
    struct buf doc;
    buf_init(&doc, alloc_heap());
    buf_put(&doc, buf_str(&a.body));
    answer(s, "GET", "/api/auth/.well-known/openid-configuration", &a);
    CHECK_STR_EQ(buf_str(&a.body), buf_str(&doc));
    buf_drop(&doc);
    auth_server_answer(s,
                       &(struct auth_server_request){.method = STR("GET"),
                                                     .path = STR("/api/auth/oauth2/authorize"),
                                                     .query = STR("client_id=nobody&response_type=code")},
                       &a);
    CHECK_EQ(a.status, 302U);
    CHECK(str_find(buf_str(&a.fields), STR("Location: https://auth.example/api/auth/error?error=invalid_client&")) <
          a.fields.len);
    answer(s, "POST", "/api/auth/oauth2/authorize", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("GET, HEAD"));
    answer(s, "GET", "/api/auth/oauth2/token", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("POST"));
    answer(s, "POST", "/api/auth/oauth2/userinfo", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("GET, HEAD"));
    auth_server_answer(s,
                       &(struct auth_server_request){.method = STR("POST"),
                                                     .path = STR("/api/auth/oauth2/token"),
                                                     .content_type = STR("application/x-www-form-urlencoded"),
                                                     .body = STR("grant_type=authorization_code&code=x&client_id=y&"
                                                                 "redirect_uri=z&code_verifier=v")},
                       &a);
    CHECK_EQ(a.status, 400U);
    CHECK_STR_EQ(buf_str(&a.body), STR("{\"error\":\"invalid_grant\",\"error_description\":\"invalid code\"}"));
    answer(s, "GET", "/api/auth/oauth2/userinfo", &a);
    CHECK_EQ(a.status, 401U);
    answer(s, "GET", "/api/auth/oauth2/revoke", &a);
    CHECK_EQ(a.status, 405U);
    CHECK_STR_EQ(a.allow, STR("POST"));
    auth_server_answer(s,
                       &(struct auth_server_request){.method = STR("POST"),
                                                     .path = STR("/api/auth/oauth2/revoke"),
                                                     .content_type = STR("application/x-www-form-urlencoded"),
                                                     .body = STR("token=x")},
                       &a);
    CHECK_EQ(a.status, 401U);
    CHECK(str_find(buf_str(&a.body), STR("\"invalid_client\"")) < a.body.len);
    auth_server_free(s);

    // With a public_url (at home), the addresses are its and the issuer is only the tokens' iss.
    remove_store(buf_str(&key));
    s = server_with(buf_str(&key), STR(",\"public_url\":\"http://upstairspc:9420\""), &err);
    CHECK(s != nullptr);
    answer(s, "GET", "/.well-known/openid-configuration", &a);
    CHECK(str_find(buf_str(&a.body), STR("\"issuer\":\"https://auth.example\"")) < a.body.len);
    CHECK(str_find(buf_str(&a.body),
                   STR("\"authorization_endpoint\":\"http://upstairspc:9420/api/auth/oauth2/authorize\"")) <
          a.body.len);
    auth_server_answer(s,
                       &(struct auth_server_request){.method = STR("GET"),
                                                     .path = STR("/api/auth/oauth2/authorize"),
                                                     .query = STR("client_id=nobody&response_type=code")},
                       &a);
    CHECK(str_find(buf_str(&a.fields), STR("Location: http://upstairspc:9420/api/auth/error?error=invalid_client&")) <
          a.fields.len);
    auth_server_free(s);
    auth_server_answer_drop(&a);
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    buf_drop(&key);
}

// In the house program (auth_role_start) every line goes to the program's log: a config that names
// a log file is refused, and one that doesn't starts, serves and stops.
TEST(the_role_refuses_a_config_log_and_runs_without_one) {
    struct buf key, file, k, d, json;
    test_file("role.pem", &key);
    test_file("role.json", &file);
    buf_init(&k, alloc_heap());
    buf_init(&d, alloc_heap());
    buf_init(&json, alloc_heap());
    auth_json_string(&k, buf_str(&key));
    struct buf dir;
    buf_init(&dir, alloc_heap());
    buf_format(&dir, "%.*s.store", (int)key.len, key.ptr);
    auth_json_string(&d, buf_str(&dir));
    struct error err;
    const char *base = "{\"issuer\":\"https://auth.example\",\"bind\":\"127.0.0.1\",\"port\":0,\"signer_key\":%.*s,"
                       "\"signer_key_generate\":true,\"store\":%.*s%s}";

    buf_format(&json, base, (int)k.len, k.ptr, (int)d.len, d.ptr, ",\"log\":\"role.log\"");
    CHECK_EQ(platform_file_write(buf_str(&file), buf_str(&json), &err), status_ok);
    const str args[] = {STR("--config"), buf_str(&file)};
    struct auth_role *r = nullptr;
    CHECK_EQ(auth_role_start(args, 2, &r, &err), status_failed);
    CHECK(r == nullptr);
    CHECK(str_find(str_from(err.text), STR("leave \"log\" out")) < strlen(err.text));

    buf_clear(&json);
    buf_format(&json, base, (int)k.len, k.ptr, (int)d.len, d.ptr, "");
    CHECK_EQ(platform_file_write(buf_str(&file), buf_str(&json), &err), status_ok);
    CHECK_EQ(auth_role_start(args, 2, &r, &err), status_ok);
    auth_role_stop(r);
    CHECK_EQ(auth_role_wait(r), 0);
    auth_role_free(r);

    (void)platform_file_remove(buf_str(&file), &err);
    (void)platform_file_remove(buf_str(&key), &err);
    remove_store(buf_str(&key));
    buf_drop(&dir);
    buf_drop(&json);
    buf_drop(&d);
    buf_drop(&k);
    buf_drop(&file);
    buf_drop(&key);
}
