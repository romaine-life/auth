// romaine-auth's own calls to auth (the Rust's client/mod.rs, admin.rs, login.rs and browser.rs):
// they sign as the machine through auth-client, which holds the machine key, its assertions and the
// calls to auth's token endpoint; and the person's sign-in by the browser.
#include <stdatomic.h>
#include <string.h>

#include <language.h>
#include <platform.h>
#include <psa/crypto.h>

#include "auth_internal.h"

DECL_DESCRIBE(auth_registration, AUTH_REGISTRATION, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_creds, AUTH_CREDS, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_refusal, AUTH_REFUSAL, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_azure_request, AUTH_AZURE_REQUEST, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_azure_token, AUTH_AZURE_TOKEN, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_bg_request, AUTH_BG_REQUEST, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_grant, AUTH_GRANT, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_cluster_token, AUTH_CLUSTER_TOKEN, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_given, AUTH_GIVEN, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_decision, AUTH_DECISION, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_agent_request, AUTH_AGENT_REQUEST, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_ts_token, AUTH_TS_TOKEN, .defaulted = true, .null_empty = true);
DECL_DESCRIBE(auth_ts_answer, AUTH_TS_ANSWER, .defaulted = true, .null_empty = true);

// --- The command's context -----------------------------------------------------------------------

static struct netclient_cancel *client_run_cancel;

static void client_on_signal(void *context, int32_t sig) {
    (void)sig;
    netclient_cancel_cancel(context);
}

struct netclient_cancel *auth_cancel(void) {
    if (client_run_cancel == nullptr) {
        client_run_cancel = netclient_cancel_new();
        static const int32_t sigs[] = {PLATFORM_SIGINT, PLATFORM_SIGTERM};
        platform_signal_start_callback(client_on_signal, client_run_cancel, sigs, sizeof sigs / sizeof sigs[0]);
    }
    return client_run_cancel;
}

bool auth_ended(struct netclient_cancel *c, struct error *err) {
    enum netclient_ended why = netclient_cancel_ended(c);
    if (why == netclient_ended_not) {
        return false;
    }
    str text = netclient_ended_text(why);
    error_set(err, "%.*s", (int)text.len, text.ptr);
    return true;
}

// --- auth's client ---------------------------------------------------------------------------------

struct netclient_client *auth_request_client(void) {
    static struct netclient_client *client;
    if (client == nullptr) {
        client = netclient_client_new(&(struct netclient_options){.redirects = netclient_redirects_never});
    }
    return client;
}

void auth_registration_to_client(const struct auth_registration *r, struct authclient_registration *out) {
    authclient_registration_init(out);
    buf_put(&out->device_id, buf_str(&r->device_id));
    buf_put(&out->name, buf_str(&r->name));
    buf_put(&out->token_url, buf_str(&r->token_url));
    buf_put(&out->subject, buf_str(&r->subject));
}

enum status auth_post(str url, str body, str bearer, const struct decl_type *type, void *value, struct error *err) {
    struct buf answer;
    buf_init(&answer, alloc_heap());
    struct authclient_error e;
    enum status st = authclient_post(auth_cancel(), url, body, bearer, &answer, &e);
    if (st != status_ok) {
        (void)auth_from_client(&e, err);
    } else if (type != nullptr) {
        st = auth_json_read(type, buf_str(&answer), value, err);
    }
    buf_drop(&answer);
    return st;
}

enum status auth_exchange_with(const struct authclient_registration *reg, const struct authclient_fields *fields,
                               const struct decl_type *type, void *value, struct error *err) {
    struct authclient_key *key = nullptr;
    struct authclient_error e;
    if (authclient_open_key(false, &key, &e) != status_ok) {
        error_set(err, "machine sign-in: the machine key is unavailable or locked");
        return status_failed;
    }
    struct buf answer;
    buf_init(&answer, alloc_heap());
    enum status st = authclient_exchange_with(auth_cancel(), reg, key, fields, &answer, &e);
    authclient_key_close(key);
    if (st != status_ok) {
        (void)auth_from_client(&e, err);
    } else {
        st = auth_json_read(type, buf_str(&answer), value, err);
    }
    buf_drop(&answer);
    return st;
}

enum status auth_exchange_into(const struct authclient_fields *fields, const struct decl_type *type, void *value,
                               struct error *err) {
    struct authclient_registration reg;
    struct authclient_error e;
    if (authclient_read_registration(&reg, &e) != status_ok) {
        return auth_from_client(&e, err);
    }
    enum status st = auth_exchange_with(&reg, fields, type, value, err);
    authclient_registration_drop(&reg);
    return st;
}

// --- Enroll and grant ---------------------------------------------------------------------------------

enum status auth_enroll(str name, struct authclient_registration *reg, struct error *err) {
    struct authclient_key *key = nullptr;
    struct authclient_error e;
    if (authclient_open_key(true, &key, &e) != status_ok) {
        return auth_from_client(&e, err);
    }
    authclient_key_close(key);
    struct authclient_fields jwk = {0};
    if (authclient_public_jwk(&jwk, &e) != status_ok) {
        return auth_from_client(&e, err);
    }
    struct authclient_credentials human;
    if (auth_human_login(&human, err) != status_ok) {
        authclient_fields_drop(&jwk);
        return status_failed;
    }
    struct buf body;
    buf_init(&body, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &body);
    auth_json_str(&j, "name", name);
    struct buf key_json;
    buf_init(&key_json, alloc_heap());
    authclient_fields_json(&jwk, &key_json);
    auth_json_raw(&j, "public_key_jwk", buf_str(&key_json));
    auth_json_end(&j);
    buf_drop(&key_json);
    authclient_fields_drop(&jwk);
    struct auth_registration got = {0};
    enum status st = auth_post(STR(AUTHCLIENT_BASE_URL "/api/auth/device/enroll"), buf_str(&body),
                               buf_str(&human.token), &auth_registration_decl, &got, err);
    buf_drop(&body);
    authclient_credentials_drop(&human);
    if (st != status_ok) {
        return status_failed;
    }
    auth_registration_to_client(&got, reg);
    decl_drop(&auth_registration_decl, &got);
    if (!str_eq(buf_str(&reg->token_url), STR(AUTHCLIENT_TOKEN_URL)) || reg->device_id.len == 0) {
        authclient_registration_drop(reg);
        error_set(err, "invalid enrollment response");
        return status_failed;
    }
    struct buf json;
    buf_init(&json, alloc_heap());
    authclient_registration_json(reg, &json);
    struct buf path;
    buf_init(&path, alloc_heap());
    authclient_registration_path(&path);
    st = authclient_save(buf_str(&path), buf_str(&json), &e);
    buf_drop(&path);
    buf_drop(&json);
    if (st != status_ok) {
        authclient_registration_drop(reg);
        return auth_from_client(&e, err);
    }
    return status_ok;
}

enum status auth_set_machine_grants(str subject, str apps, struct error *err) {
    struct buf canonical;
    buf_init(&canonical, alloc_heap());
    if (!auth_json_canonical(apps, &canonical)) {
        buf_drop(&canonical);
        error_set(err, "grants must be JSON");
        return status_failed;
    }
    struct buf dir;
    buf_init(&dir, alloc_heap());
    authclient_config_dir(&dir);
    struct buf token;
    buf_init(&token, alloc_heap());
    struct authclient_error e;
    enum status st = authclient_read_human_token(buf_str(&dir), &token, &e);
    buf_drop(&dir);
    if (st != status_ok) {
        buf_drop(&token);
        buf_drop(&canonical);
        return auth_from_client(&e, err);
    }
    struct buf body;
    buf_init(&body, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &body);
    auth_json_raw(&j, "apps", buf_str(&canonical));
    auth_json_str(&j, "subject", subject);
    auth_json_end(&j);
    // Go decoded the answer into `any`: any JSON value is taken.
    st = auth_post(STR(AUTHCLIENT_BASE_URL "/api/admin/machines/grants"), buf_str(&body), buf_str(&token), nullptr,
                   nullptr, err);
    buf_drop(&body);
    buf_drop(&token);
    buf_drop(&canonical);
    return st;
}

// --- The sign-in page ---------------------------------------------------------------------------------

// Go's openBrowser: the sign-in page handed to the PC by the world romaine-auth runs in
// (OutsideOpen), outside every job the world holds, so the browser outlives the pane that asked (kb
// ordos-windows-apps-handed-to-windows). A romaine-auth in no world can't open it (ORD-369).
STATUS static enum status client_open_browser(str target, struct error *err) {
    struct allocator *a = alloc_heap();
    struct platform_caller_facts f;
    platform_caller_facts(a, &f);
    struct lang_caller_facts facts = {
        .tty = buf_str(&f.tty),
        .working_directory = buf_str(&f.working_directory),
        .parent_pids = {f.parent_pids.items, f.parent_pids.len},
        .pid = f.pid,
    };
    struct lang_mine mine;
    struct lang_world_error werr;
    enum status st = lang_world_connect_caller(a, buf_str(&f.ix), &facts, &mine, &werr);
    platform_caller_facts_drop(&f);
    if (st != status_ok) {
        error_set(err, "%s", werr.text.text);
        return status_failed;
    }
    str argv[] = {target};
    struct lang_program program = {.argv = {argv, 1}};
    struct lang_outside_open open = {.program = &program};
    st = lang_world_outside_open(mine.world, &open, &werr);
    if (st != status_ok) {
        error_set(err, "%s", werr.text.text);
    }
    lang_world_free(mine.world);
    lang_mine_drop(&mine);
    return st;
}

// --- The callback ---------------------------------------------------------------------------------------

// Go's `r.URL.Query().Get(key)`: the first value under the key; a pair with a semicolon or a bad
// escape is dropped, as Go's ParseQuery drops it. Appended to out.
static void client_query_get(str query, str key, struct buf *out) {
    str rest = query;
    while (true) {
        size_t amp = str_find(rest, STR("&"));
        str pair = str_slice(rest, 0, amp);
        bool last = amp == rest.len;
        rest = last ? STR("") : str_slice(rest, amp + 1, rest.len - amp - 1);
        if (pair.len > 0 && str_find(pair, STR(";")) == pair.len) {
            size_t eq = str_find(pair, STR("="));
            str k = str_slice(pair, 0, eq);
            str v = eq == pair.len ? STR("") : str_slice(pair, eq + 1, pair.len - eq - 1);
            struct buf kb;
            struct buf vb;
            buf_init(&kb, alloc_heap());
            buf_init(&vb, alloc_heap());
            bool ok = auth_query_unescape(k, &kb) && auth_query_unescape(v, &vb);
            bool hit = ok && str_eq(buf_str(&kb), key);
            if (hit) {
                buf_put(out, buf_str(&vb));
            }
            buf_drop(&kb);
            buf_drop(&vb);
            if (hit) {
                return;
            }
        }
        if (last) {
            return;
        }
    }
}

uint16_t auth_callback_answer(str request_line, str state, bool code_free, struct buf *code, str *reason, str *body) {
    // The method, then the target, split at single spaces.
    str line = request_line;
    while (line.len > 0 && (line.ptr[line.len - 1] == '\r' || line.ptr[line.len - 1] == '\n' ||
                            line.ptr[line.len - 1] == ' ' || line.ptr[line.len - 1] == '\t')) {
        line.len--;
    }
    size_t sp = str_find(line, STR(" "));
    str method = str_slice(line, 0, sp);
    str after = sp == line.len ? STR("") : str_slice(line, sp + 1, line.len - sp - 1);
    str target = str_slice(after, 0, str_find(after, STR(" ")));
    // An absolute target names its path after the host.
    size_t scheme = str_find(target, STR("://"));
    if (scheme < target.len) {
        str host = str_slice(target, scheme + 3, target.len - scheme - 3);
        size_t slash = str_find(host, STR("/"));
        target = slash == host.len ? STR("/") : str_slice(host, slash, host.len - slash);
    }
    size_t q = str_find(target, STR("?"));
    str path = str_slice(target, 0, q);
    str query = q == target.len ? STR("") : str_slice(target, q + 1, target.len - q - 1);
    if (!str_eq(path, STR("/callback"))) {
        *reason = STR("Not Found");
        *body = STR("404 page not found\n");
        return 404;
    }
    struct buf got_state;
    buf_init(&got_state, alloc_heap());
    client_query_get(query, STR("state"), &got_state);
    size_t mark = code->len;
    client_query_get(query, STR("code"), code);
    bool good = str_eq(method, STR("GET")) && str_eq(buf_str(&got_state), state) && code->len > mark;
    buf_drop(&got_state);
    if (!good) {
        code->len = mark;
        *reason = STR("Bad Request");
        *body = STR("Invalid sign-in callback\n");
        return 400;
    }
    if (!code_free) {
        code->len = mark;
        *reason = STR("Conflict");
        *body = STR("Already used\n");
        return 409;
    }
    *reason = STR("OK");
    *body = STR("Signed in. You can return to the terminal.");
    return 200;
}

struct client_callback {
    struct platform_tcp_listener listener;
    struct buf state;
    struct platform_mutex lock;
    struct buf code; // under lock
    atomic_bool have_code;
};

// One request to the callback server, as Go's mux and handler answered it.
static void client_serve(struct client_callback *cb, struct platform_stream s) {
    // The request's head, within Go's ReadHeaderTimeout of five seconds.
    struct buf head;
    buf_init(&head, alloc_heap());
    uint64_t deadline = platform_timer_ms() + 5000;
    while (str_find(buf_str(&head), STR("\r\n\r\n")) == head.len && str_find(buf_str(&head), STR("\n\n")) == head.len &&
           head.len < 65536) {
        uint64_t now = platform_timer_ms();
        if (now >= deadline) {
            buf_drop(&head);
            return;
        }
        char chunk[2048];
        size_t got = 0;
        enum platform_stream_failure why;
        struct error err;
        if (platform_stream_read_within(s, chunk, sizeof chunk, deadline - now, &got, &why, &err) != status_ok ||
            got == 0) {
            buf_drop(&head);
            return;
        }
        buf_put(&head, (str){chunk, got});
    }
    str text = buf_str(&head);
    str first = str_slice(text, 0, str_find(text, STR("\n")));
    struct buf code;
    buf_init(&code, alloc_heap());
    str reason = STR("");
    str body = STR("");
    platform_mutex_lock(&cb->lock);
    bool free_now = !atomic_load(&cb->have_code);
    uint16_t status = auth_callback_answer(first, buf_str(&cb->state), free_now, &code, &reason, &body);
    if (status == 200) {
        buf_put(&cb->code, buf_str(&code));
        atomic_store(&cb->have_code, true);
    }
    platform_mutex_unlock(&cb->lock);
    buf_drop(&code);
    buf_drop(&head);
    struct buf answer;
    buf_init(&answer, alloc_heap());
    buf_format(&answer, "HTTP/1.1 %u %.*s\r\n", (unsigned)status, (int)reason.len, reason.ptr);
    buf_put(&answer, STR("Content-Type: text/plain; charset=utf-8\r\n"));
    if (status != 200) {
        buf_put(&answer, STR("X-Content-Type-Options: nosniff\r\n"));
    }
    buf_format(&answer, "Content-Length: %zu\r\nConnection: close\r\n\r\n", body.len);
    buf_put(&answer, body);
    size_t sent = 0;
    enum platform_stream_failure why;
    struct error err;
    (void)platform_stream_write_within(s, buf_str(&answer), 5000, &sent, &why, &err);
    buf_drop(&answer);
}

static void client_accept_loop(void *arg) {
    struct client_callback *cb = arg;
    for (;;) {
        struct platform_stream s;
        struct error err;
        if (platform_tcp_accept(&cb->listener, &s, &err) != status_ok) {
            return;
        }
        client_serve(cb, s);
        platform_stream_close(&s);
    }
}

// Go's randomText: 32 bytes from the system's generator, base64url.
STATUS static enum status client_random_text(struct buf *out, struct error *err) {
    uint8_t b[32];
    if (platform_random(b, sizeof b, err) != status_ok) {
        return status_failed;
    }
    auth_base64(out, b, sizeof b, true);
    return status_ok;
}

enum status auth_human_login(struct authclient_credentials *c, struct error *err) {
    authclient_credentials_init(c);
    struct netclient_cancel *ctx = netclient_cancel_child_with_timeout(auth_cancel(), 180'000);
    struct buf verifier;
    struct buf challenge;
    struct buf redirect;
    struct buf target;
    buf_init(&verifier, alloc_heap());
    buf_init(&challenge, alloc_heap());
    buf_init(&redirect, alloc_heap());
    buf_init(&target, alloc_heap());
    struct client_callback *cb = ALLOC(alloc_heap(), struct client_callback, 1);
    memset(cb, 0, sizeof *cb);
    buf_init(&cb->state, alloc_heap());
    buf_init(&cb->code, alloc_heap());
    platform_mutex_init(&cb->lock);
    atomic_init(&cb->have_code, false);
    struct platform_thread *thread = nullptr;
    bool listening = false;
    enum status st = status_failed;
    if (client_random_text(&verifier, err) != status_ok || client_random_text(&cb->state, err) != status_ok) {
        goto done;
    }
    struct error crypto_err;
    if (netclient_crypto_start(&crypto_err) != status_ok) {
        error_set(err, "%s", crypto_err.text);
        goto done;
    }
    uint8_t digest[32];
    size_t digest_len = 0;
    if (psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)verifier.ptr, verifier.len, digest, sizeof digest,
                         &digest_len) != PSA_SUCCESS) {
        error_set(err, "hashing the sign-in verifier failed");
        goto done;
    }
    auth_base64(&challenge, digest, sizeof digest, true);
    uint16_t bound = 0;
    for (uint16_t port = 8723; port < 8783 && !listening; port++) {
        bool in_use = false;
        struct error lerr;
        listening = platform_tcp_listen(port, &cb->listener, &bound, &in_use, &lerr) == status_ok;
    }
    if (!listening) {
        error_set(err, "cannot bind a personal sign-in callback");
        goto done;
    }
    buf_format(&redirect, "http://127.0.0.1:%u/callback", (unsigned)bound);
    if (platform_thread_start(client_accept_loop, cb, 0, "auth-callback", &thread, err) != status_ok) {
        goto done;
    }
    // url.Values.Encode: keys sorted.
    buf_put(&target, STR(AUTHCLIENT_BASE_URL "/api/auth/cli/user-login?code_challenge="));
    auth_query_escape(&target, buf_str(&challenge));
    buf_put(&target, STR("&code_challenge_method=S256&redirect_uri="));
    auth_query_escape(&target, buf_str(&redirect));
    buf_put(&target, STR("&state="));
    auth_query_escape(&target, buf_str(&cb->state));
    struct error open_err;
    if (client_open_browser(buf_str(&target), &open_err) != status_ok) {
        error_set(err, "cannot open the personal sign-in browser");
        goto done;
    }
    while (!atomic_load(&cb->have_code)) {
        if (netclient_cancel_ended(ctx) != netclient_ended_not) {
            error_set(err, "personal sign-in timed out");
            goto done;
        }
        (void)netclient_cancel_sleep(ctx, 50);
    }
    struct buf body;
    buf_init(&body, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &body);
    platform_mutex_lock(&cb->lock);
    auth_json_str(&j, "code", buf_str(&cb->code));
    platform_mutex_unlock(&cb->lock);
    auth_json_str(&j, "code_verifier", buf_str(&verifier));
    auth_json_str(&j, "grant_type", STR("authorization_code"));
    auth_json_str(&j, "redirect_uri", buf_str(&redirect));
    auth_json_end(&j);
    struct buf answer;
    buf_init(&answer, alloc_heap());
    struct authclient_error e;
    st = authclient_post(ctx, STR(AUTHCLIENT_BASE_URL "/api/auth/cli/user-token"), buf_str(&body), STR(""), &answer,
                         &e);
    buf_drop(&body);
    if (st != status_ok) {
        (void)auth_from_client(&e, err);
        buf_drop(&answer);
        goto done;
    }
    struct auth_creds got = {0};
    st = auth_json_read(&auth_creds_decl, buf_str(&answer), &got, err);
    buf_drop(&answer);
    if (st != status_ok) {
        goto done;
    }
    buf_put(&c->token, buf_str(&got.token));
    buf_put(&c->subject, buf_str(&got.subject));
    buf_put(&c->certificate, buf_str(&got.certificate));
    buf_put(&c->principal, buf_str(&got.principal));
    decl_drop(&auth_creds_decl, &got);
    struct authclient_claims claims;
    struct error cerr;
    bool human = authclient_parse_claims(buf_str(&c->token), &claims, &cerr) == status_ok &&
                 authclient_claims_is_human(&claims);
    c->expires_at = claims.exp;
    authclient_claims_drop(&claims);
    if (!human) {
        error_set(err, "personal flow returned a non-human token");
        st = status_failed;
    }
done:
    if (listening) {
        platform_tcp_listener_stop(&cb->listener);
    }
    if (thread != nullptr) {
        platform_thread_join(thread);
    }
    if (listening) {
        platform_tcp_listener_close(&cb->listener);
    }
    if (st != status_ok) {
        authclient_credentials_drop(c);
        authclient_credentials_init(c);
    }
    platform_mutex_finish(&cb->lock);
    buf_drop(&cb->state);
    buf_drop(&cb->code);
    ALLOC_DROP(alloc_heap(), cb, 1);
    buf_drop(&verifier);
    buf_drop(&challenge);
    buf_drop(&redirect);
    buf_drop(&target);
    netclient_cancel_unref(ctx);
    return st;
}

enum status auth_user_login(struct error *err) {
    struct authclient_credentials token;
    if (auth_human_login(&token, err) != status_ok) {
        return status_failed;
    }
    struct buf dir;
    buf_init(&dir, alloc_heap());
    authclient_config_dir(&dir);
    struct buf path;
    buf_init(&path, alloc_heap());
    platform_path_join(&path, buf_str(&dir), STR(AUTHCLIENT_HUMAN_TOKEN_FILE));
    struct authclient_error e;
    enum status st = authclient_save_credentials(buf_str(&path), &token, &e);
    buf_drop(&path);
    buf_drop(&dir);
    authclient_credentials_drop(&token);
    return st == status_ok ? status_ok : auth_from_client(&e, err);
}
