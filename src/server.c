// auth's server (ORD-1174, piece 2 of the plan): `romaine-auth serve --config FILE`. One program
// at both of auth's places: at home in the world, and in the cloud as the same component built
// alone. It answers the probes, the metrics, and the issuer's discovery document and keys (the
// token library's signer), and a home machine's enroll and tokens (device.c). Each answered
// request is one logline `request` line: on standard output (a pod's log) or in the file the
// config names.
#include <stdatomic.h>
#include <string.h>

#include <logline.h>
#include <serve.h>

#include "auth_internal.h"

DECL_DESCRIBE(auth_public_jwk, AUTH_PUBLIC_JWK);
DECL_DESCRIBE(auth_forgejo_rule, AUTH_FORGEJO_RULE, .deny_unknown = true);
DECL_DESCRIBE(auth_forgejo_config, AUTH_FORGEJO_CONFIG, .deny_unknown = true);
DECL_DESCRIBE(auth_server_config, AUTH_SERVER_CONFIG, .deny_unknown = true, .defaulted = true);

// A signer's key made when the config's file isn't there yet and it says to make one
// (signer_key_generate), so the issuer's key stays the same across restarts.
enum : size_t { SERVER_KEY_BITS = 2048 };

// The answers counted for /metrics, by status class (1xx..5xx).
enum : size_t { SERVER_CLASSES = 5 };

// The headers an answer may carry beyond serve's own.
enum : size_t { SERVER_HEADERS = 24 };

// How often expired sessions are swept.
enum : uint64_t { SERVER_SWEEP_MS = 60 * 60 * 1000 };

struct auth_server {
    struct auth_server_config config;
    struct auth_signer *signer;
    struct auth_store *store;
    struct auth_trust *users;     // its own tokens: what a signed-in person presents
    struct auth_devices *devices; // the device routes (device.c)
    struct auth_sshca *ssh_ca;    // the SSH CA, when the config names its key
    struct auth_forgejo *forgejo; // a release job's SSH certificate (forgejo.c)
    struct auth_sessions *sessions; // a browser's sign-in (session.c)
    struct netclient_client *client; // what server_fetch reads issuers' documents with
    struct buf jwks; // the signer's key and the config's previous_keys, made once
    struct serve_server http;
    bool serving;
    struct logline_logger log; // the config's log file, when it names one
    atomic_uint_fast64_t answered[SERVER_CLASSES];
};

STATUS enum status auth_server_config_read(str json, struct auth_server_config *out, struct error *err) {
    *out = (struct auth_server_config){};
    if (auth_json_read(&auth_server_config_decl, json, out, err) != status_ok) {
        return status_failed;
    }
    str issuer = buf_str(&out->issuer);
    const char *why = nullptr;
    if (!str_starts_with(issuer, STR("https://")) && !str_starts_with(issuer, STR("http://"))) {
        why = "issuer isn't an http(s) URL";
    } else if (out->port < 0 || out->port > 65535) {
        why = "port isn't 0 to 65535";
    } else if (out->signer_key.len == 0) {
        why = "signer_key names no file";
    } else if (out->tailscale_audience.len > 0 &&
               (!str_starts_with(buf_str(&out->tailscale_audience), STR("api.tailscale.com/")) ||
                str_find(buf_str(&out->tailscale_audience), STR("*")) < out->tailscale_audience.len)) {
        why = "tailscale_audience isn't one exact api.tailscale.com/ audience";
    } else if (out->store.len == 0) {
        why = "store names no folder";
    } else if (out->forgejo_actions.some) {
        why = auth_forgejo_config_problem(&out->forgejo_actions.value);
    } else if (auth_sessions_domain_problem(buf_str(&out->cookie_domain)) != nullptr) {
        why = "cookie_domain isn't lowercase labels";
    }
    for (size_t i = 0; why == nullptr && i < out->trusted_origins.len; i++) {
        if (auth_sessions_origin_problem(buf_str(&out->trusted_origins.items[i])) != nullptr) {
            why = "trusted_origins holds one that isn't scheme://host[:port], http or https, with a lowercase host";
        }
    }
    for (size_t i = 0; why == nullptr && i < out->previous_keys.len; i++) {
        const struct auth_public_jwk *k = &out->previous_keys.items[i];
        if (!str_eq(buf_str(&k->kty), STR("RSA"))) {
            why = "previous_keys holds a key that isn't RSA";
        } else if (k->kid.len == 0 || k->n.len == 0 || k->e.len == 0) {
            why = "previous_keys holds a key without its kid, n or e";
        }
    }
    if (why != nullptr) {
        error_set(err, "the config's %s", why);
        decl_drop(&auth_server_config_decl, out);
        return status_failed;
    }
    return status_ok;
}

void auth_server_config_drop(struct auth_server_config *c) {
    decl_drop(&auth_server_config_decl, c);
}

// The signer over the key at path, made there first when the file isn't there and generate says
// to. In the cloud the file is Key Vault's, mounted: missing, it's a mount gone wrong, and a new key
// would leave every app holding tokens it can no longer check, so it stops the server instead.
STATUS static enum status server_signer(str issuer, str path, bool generate, struct auth_signer **out,
                                        struct error *err) {
    struct buf pem;
    buf_init(&pem, alloc_heap());
    *out = nullptr;
    enum status st = status_ok;
    if (platform_file_read(path, &pem, err) == status_ok) {
        st = auth_signer_load(issuer, buf_str(&pem), out, err);
    } else if (!platform_file_exists(path) && !generate) {
        error_set(err, "isn't there, and the config's signer_key_generate isn't set");
        st = status_failed;
    } else if (!platform_file_exists(path)) {
        st = auth_signer_generate(issuer, SERVER_KEY_BITS, out, err);
        buf_clear(&pem);
        if (st == status_ok) {
            st = auth_signer_pem(*out, &pem, err);
        }
        if (st == status_ok) {
            st = platform_file_write(path, buf_str(&pem), err);
        }
        if (st != status_ok) {
            auth_signer_free(*out);
            *out = nullptr;
        }
    } else {
        st = status_failed;
    }
    if (st != status_ok) {
        struct buf why;
        buf_init(&why, alloc_heap());
        buf_put(&why, str_from(err->text));
        error_set(err, "the signer's key %.*s: %.*s", (int)path.len, path.ptr, (int)why.len, why.ptr);
        buf_drop(&why);
    }
    // The key's text doesn't outlive its use here.
    if (pem.cap > 0) {
        memset(pem.ptr, 0, pem.cap);
    }
    buf_drop(&pem);
    return st;
}

// The keys the server publishes: its signer's, then each of the config's previous_keys, so a token
// signed with one of those still checks until it expires. One with the signer's own kid is refused.
STATUS static enum status server_jwks(struct auth_server *s, struct error *err) {
    str kid = auth_signer_kid(s->signer);
    buf_put(&s->jwks, STR("{\"keys\":["));
    auth_signer_jwk(s->signer, &s->jwks);
    for (size_t i = 0; i < s->config.previous_keys.len; i++) {
        const struct auth_public_jwk *k = &s->config.previous_keys.items[i];
        if (str_eq(buf_str(&k->kid), kid)) {
            error_set(err, "the config's previous_keys holds the signer's own key (kid %.*s)", (int)kid.len, kid.ptr);
            return status_failed;
        }
        buf_put(&s->jwks, STR(",{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":"));
        auth_json_string(&s->jwks, buf_str(&k->kid));
        buf_put(&s->jwks, STR(",\"n\":"));
        auth_json_string(&s->jwks, buf_str(&k->n));
        buf_put(&s->jwks, STR(",\"e\":"));
        auth_json_string(&s->jwks, buf_str(&k->e));
        buf_put(&s->jwks, STR("}"));
    }
    buf_put(&s->jwks, STR("]}"));
    return status_ok;
}

static void server_log_for(void *ctx, enum logline_level level, str msg, const struct logline_field *fields,
                           size_t count);

// The SSH CA from the file path names; none when path is empty. A named file that isn't there, or
// isn't an ed25519 key, stops the server: the CA is never made here (a new one is a new trust
// anchor on every host).
STATUS static enum status server_ssh_ca(str path, struct auth_sshca **out, struct error *err) {
    *out = nullptr;
    if (path.len == 0) {
        return status_ok;
    }
    struct buf pem;
    buf_init(&pem, alloc_heap());
    enum status st = platform_file_read(path, &pem, err);
    if (st == status_ok) {
        st = auth_sshca_read(buf_str(&pem), out, err);
    }
    if (st != status_ok) {
        struct buf why;
        buf_init(&why, alloc_heap());
        buf_put(&why, str_from(err->text));
        error_set(err, "the SSH CA's key %.*s: %.*s", (int)path.len, path.ptr, (int)why.len, why.ptr);
        buf_drop(&why);
    }
    // The key's text doesn't outlive its use here.
    if (pem.cap > 0) {
        memset(pem.ptr, 0, pem.cap);
    }
    buf_drop(&pem);
    return st;
}

// The issuers' documents the server reads (Forgejo Actions' discovery and keys): an HTTPS GET,
// each phase bounded, retried as netclient retries a GET. Anything but 200 is a failure.
STATUS static enum status server_fetch(void *ctx, str url, struct buf *out, struct error *err) {
    struct auth_server *s = ctx;
    struct netclient_response *r = nullptr;
    struct netclient_error nerr;
    if (netclient_get(s->client, url, &r, &nerr) != status_ok) {
        str why = netclient_error_text(&nerr);
        error_set(err, "%.*s", (int)why.len, why.ptr);
        return status_failed;
    }
    enum status st = status_ok;
    uint16_t code = netclient_response_status(r);
    if (code != 200) {
        error_set(err, "%.*s answered HTTP %u", (int)url.len, url.ptr, (unsigned)code);
        st = status_failed;
    } else if (netclient_response_read_all(r, out, &nerr) != status_ok) {
        str why = netclient_error_text(&nerr);
        error_set(err, "%.*s: %.*s", (int)url.len, url.ptr, (int)why.len, why.ptr);
        st = status_failed;
    }
    netclient_response_free(r);
    return st;
}

STATUS enum status auth_server_new(struct auth_server_config *config, struct auth_server **out, struct error *err) {
    *out = nullptr;
    struct auth_server *s = ALLOC(alloc_heap(), struct auth_server, 1);
    *s = (struct auth_server){.config = *config};
    *config = (struct auth_server_config){};
    logline_logger_open(&s->log, buf_str(&s->config.log));
    buf_init(&s->jwks, alloc_heap());
    if (server_signer(buf_str(&s->config.issuer), buf_str(&s->config.signer_key), s->config.signer_key_generate,
                      &s->signer, err) != status_ok ||
        server_jwks(s, err) != status_ok ||
        auth_store_open(alloc_heap(), buf_str(&s->config.store), &s->store, err) != status_ok ||
        server_ssh_ca(buf_str(&s->config.ssh_ca_key), &s->ssh_ca, err) != status_ok) {
        auth_server_free(s);
        return status_failed;
    }
    // A person's token is one this server signed for itself: aud is the issuer, as every
    // auth.romaine.life token's is.
    s->users = auth_trust_new(nullptr, nullptr);
    auth_trust_signer(s->users, s->signer, buf_str(&s->config.issuer));
    // TypeScript checked these with jose's jwtVerify and no clockTolerance (enroll, machine grants).
    auth_trust_set_jose_time(s->users, 0);
    s->devices = auth_devices_new(&(struct auth_devices_options){.store = s->store,
                                                                 .signer = s->signer,
                                                                 .users = s->users,
                                                                 .ssh_ca = s->ssh_ca,
                                                                 .tailscale_audience =
                                                                     buf_str(&s->config.tailscale_audience),
                                                                 .log = server_log_for,
                                                                 .log_ctx = s});
    // Forgejo is read only when a job's token names a key not read yet: a few seconds a phase, so a
    // job waiting on a Forgejo that's down hears so in about as long as TypeScript's 5 s.
    if (s->config.forgejo_actions.some) {
        s->client = netclient_client_new(&(struct netclient_options){
            .dial_ms = 5'000, .headers_ms = 5'000, .idle_ms = 5'000, .give_up_ms = 10'000});
    }
    s->sessions = auth_sessions_new(&(struct auth_sessions_options){.store = s->store,
                                                                    .signer = s->signer,
                                                                    .trusted = s->config.trusted_origins.items,
                                                                    .trusted_count = s->config.trusted_origins.len,
                                                                    .cookie_domain = buf_str(&s->config.cookie_domain),
                                                                    .log = server_log_for,
                                                                    .log_ctx = s});
    s->forgejo = auth_forgejo_new(&(struct auth_forgejo_options){
        .config = s->config.forgejo_actions.some ? &s->config.forgejo_actions.value : nullptr,
        .ssh_ca = s->ssh_ca,
        .fetch = server_fetch,
        .fetch_ctx = s,
        .log = server_log_for,
        .log_ctx = s});
    *out = s;
    return status_ok;
}

void auth_server_set_clock(struct auth_server *s, auth_clock_fn *now, void *ctx) {
    auth_signer_set_clock(s->signer, now, ctx);
    auth_trust_set_clock(s->users, now, ctx);
    auth_devices_set_clock(s->devices, now, ctx);
    auth_forgejo_set_clock(s->forgejo, now, ctx);
    auth_sessions_set_clock(s->sessions, now, ctx);
}

void auth_server_free(struct auth_server *s) {
    if (s == nullptr) {
        return;
    }
    if (s->serving) {
        serve_stop(&s->http);
    }
    auth_forgejo_free(s->forgejo);
    auth_sessions_free(s->sessions);
    if (s->client != nullptr) {
        netclient_client_free(s->client);
    }
    auth_devices_free(s->devices);
    auth_trust_free(s->users);
    auth_sshca_free(s->ssh_ca);
    logline_close(&s->log);
    auth_store_close(s->store);
    auth_signer_free(s->signer);
    buf_drop(&s->jwks);
    decl_drop(&auth_server_config_decl, &s->config);
    ALLOC_DROP(alloc_heap(), s, 1);
}

// One logline line: to the config's file, or standard output.
static void server_log(struct auth_server *s, enum logline_level level, str msg, const struct logline_field *fields,
                       size_t count) {
    if (logline_path(&s->log).len > 0) {
        logline_log(&s->log, level, msg, fields, count);
        return;
    }
    struct buf line;
    buf_init(&line, alloc_heap());
    logline_format(&line, logline_now(), platform_process_id(), level, msg, fields, count);
    auth_println(buf_str(&line));
    buf_drop(&line);
}

static void server_log_for(void *ctx, enum logline_level level, str msg, const struct logline_field *fields,
                           size_t count) {
    server_log(ctx, level, msg, fields, count);
}

static void server_metrics(struct auth_server *s, struct buf *out) {
    buf_put(out, STR("# HELP auth_http_responses_total Requests answered, by status class.\n"
                     "# TYPE auth_http_responses_total counter\n"));
    for (size_t i = 0; i < SERVER_CLASSES; i++) {
        buf_format(out, "auth_http_responses_total{code=\"%zuxx\"} %llu\n", i + 1,
                   (unsigned long long)atomic_load(&s->answered[i]));
    }
}

static void server_route(struct auth_server *s, const struct auth_server_request *req, struct auth_server_answer *out);

void auth_server_answer(struct auth_server *s, const struct auth_server_request *req, struct auth_server_answer *out) {
    out->status = 200;
    out->content_type = STR("application/json");
    out->allow = STR("GET, HEAD");
    out->www_authenticate = (str){};
    buf_clear(&out->body);
    buf_clear(&out->fields);
    server_route(s, req, out);
    // Every /api/auth/* answer carries CORS's headers, as TypeScript's cors() on /api/auth/* gave.
    if (str_starts_with(req->path, STR("/api/auth/"))) {
        auth_sessions_cors(s->sessions, req, out);
    }
}

void auth_answer_field(struct auth_server_answer *out, str name, str value) {
    for (size_t i = 0; i < value.len; i++) {
        if (value.ptr[i] == '\r' || value.ptr[i] == '\n' || value.ptr[i] == '\0') {
            fault("auth: a %.*s header's value holds a CR, LF or NUL", (int)name.len, name.ptr);
        }
    }
    if (out->fields.a == nullptr) {
        buf_init(&out->fields, alloc_heap());
    }
    buf_put(&out->fields, name);
    buf_put(&out->fields, STR(": "));
    buf_put(&out->fields, value);
    buf_put_byte(&out->fields, '\n');
}

static void server_route(struct auth_server *s, const struct auth_server_request *req, struct auth_server_answer *out) {
    static const str text = STR("text/plain; charset=utf-8");
    str method = req->method;
    str path = req->path;
    bool get = str_eq(method, STR("GET")) || str_eq(method, STR("HEAD"));
    bool known = true;
    // The device routes, and the grants route that sets what a machine may log in as.
    static const struct {
        const char *path;
        enum auth_device_route route;
    } device_routes[] = {{"/api/auth/device/enroll", auth_device_enroll},
                         {"/api/auth/device/token", auth_device_token},
                         {"/api/admin/machines/grants", auth_device_grants}};
    size_t device_route = sizeof device_routes / sizeof device_routes[0];
    for (size_t i = 0; i < sizeof device_routes / sizeof device_routes[0]; i++) {
        if (str_eq(path, str_from(device_routes[i].path))) {
            device_route = i;
        }
    }
    // A browser's session: get-session and token by GET, the sign-outs by POST.
    static const struct {
        const char *path;
        enum auth_session_route route;
        bool post;
    } session_routes[] = {{"/api/auth/get-session", auth_session_get, false},
                          {"/api/auth/token", auth_session_token, false},
                          {"/api/auth/sign-out", auth_session_sign_out, true},
                          {"/sign-out", auth_session_sign_out_form, true}};
    size_t session_route = sizeof session_routes / sizeof session_routes[0];
    for (size_t i = 0; i < sizeof session_routes / sizeof session_routes[0]; i++) {
        if (str_eq(path, str_from(session_routes[i].path))) {
            session_route = i;
        }
    }
    if (str_eq(method, STR("OPTIONS")) && str_starts_with(path, STR("/api/auth/"))) {
        // A preflight, answered for any /api/auth/* path as cors() answered it; its headers are
        // auth_sessions_cors's.
        out->status = 204;
        out->content_type = STR("");
        return;
    }
    if (session_route < sizeof session_routes / sizeof session_routes[0]) {
        bool post = session_routes[session_route].post;
        out->allow = post ? STR("POST") : STR("GET, HEAD");
        if (post ? str_eq(method, STR("POST")) : get) {
            auth_sessions_answer(s->sessions, session_routes[session_route].route, req, out);
            return;
        }
        get = false;
    } else if (str_eq(path, STR("/api/auth/exchange/ssh-cert/forgejo"))) {
        out->allow = STR("POST");
        if (str_eq(method, STR("POST"))) {
            auth_forgejo_answer(s->forgejo, req, out);
            return;
        }
        get = false;
    } else if (device_route < sizeof device_routes / sizeof device_routes[0]) {
        out->allow = STR("POST");
        if (str_eq(method, STR("POST"))) {
            auth_devices_answer(s->devices, device_routes[device_route].route, req, out);
            return;
        }
        get = false;
    } else if (str_eq(path, STR("/health")) || str_eq(path, STR("/ready"))) {
        out->content_type = text;
        buf_put(&out->body, STR("ok"));
    } else if (str_eq(path, STR("/metrics"))) {
        out->content_type = STR("text/plain; version=0.0.4; charset=utf-8");
        server_metrics(s, &out->body);
    } else if (str_eq(path, STR("/.well-known/openid-configuration"))) {
        auth_signer_discovery(s->signer, &out->body);
    } else if (str_eq(path, STR("/.well-known/jwks.json")) || str_eq(path, STR("/api/auth/jwks"))) {
        buf_put(&out->body, buf_str(&s->jwks));
    } else if (str_eq(path, STR("/api/ssh/ca"))) {
        // What a host's TrustedUserCAKeys holds, for `curl …/api/ssh/ca >> trusted-ca.pub`; 404
        // with no CA, so a deploy missing its key is loud rather than an empty trust anchor.
        out->content_type = text;
        if (s->ssh_ca == nullptr) {
            out->status = 404;
            buf_put(&out->body, STR("SSH CA not configured"));
        } else {
            auth_sshca_public_line(s->ssh_ca, &out->body);
            buf_put_byte(&out->body, '\n');
        }
    } else {
        known = false;
    }
    if (!known || !get) {
        out->status = known ? 405 : 404;
        out->content_type = text;
        buf_clear(&out->body);
        buf_put(&out->body, known ? STR("method not allowed") : STR("not found"));
    }
}

static void server_handle(void *ctx, struct serve_request *req) {
    struct auth_server *s = ctx;
    int64_t started = platform_unix_ms();
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct auth_server_request r = {.method = req->method, .path = req->path, .query = req->query, .body = req->body};
    (void)serve_header(req, STR("Authorization"), &r.authorization);
    (void)serve_header(req, STR("Cookie"), &r.cookie);
    (void)serve_header(req, STR("Origin"), &r.origin);
    (void)serve_header(req, STR("Referer"), &r.referer);
    (void)serve_header(req, STR("Content-Type"), &r.content_type);
    auth_server_answer(s, &r, &a);
    // Counted and logged before it is sent, so whoever has the answer finds both already there;
    // ms is the time the answer took to make.
    size_t class = a.status / 100;
    if (class >= 1 && class <= SERVER_CLASSES) {
        atomic_fetch_add(&s->answered[class - 1], 1);
    }
    struct buf status;
    buf_init(&status, alloc_heap());
    buf_format(&status, "%u", (unsigned)a.status);
    struct buf ms;
    buf_init(&ms, alloc_heap());
    buf_format(&ms, "%lld", (long long)(platform_unix_ms() - started));
    // The path alone: a query can carry a code or a token.
    const struct logline_field fields[] = {
        {STR("method"), req->method}, {STR("path"), req->path}, {STR("status"), buf_str(&status)},
        {STR("ms"), buf_str(&ms)}};
    server_log(s, logline_level_info, STR("request"), fields, sizeof fields / sizeof fields[0]);
    buf_drop(&ms);
    buf_drop(&status);
    struct serve_field headers[SERVER_HEADERS];
    size_t header_count = 0;
    if (a.status == 405) {
        headers[header_count++] = (struct serve_field){STR("Allow"), a.allow};
    }
    if (a.www_authenticate.len > 0) {
        headers[header_count++] = (struct serve_field){STR("WWW-Authenticate"), a.www_authenticate};
    }
    // The answer's own, each "Name: value\n" (auth_answer_field).
    str rest = buf_str(&a.fields);
    while (rest.len > 0) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        rest = nl < rest.len ? str_slice(rest, nl + 1, rest.len) : (str){};
        size_t colon = str_find(line, STR(": "));
        if (header_count == SERVER_HEADERS) {
            fault("auth: an answer of more than %zu headers", (size_t)SERVER_HEADERS);
        }
        headers[header_count++] =
            (struct serve_field){str_slice(line, 0, colon), str_slice(line, colon + 2, line.len)};
    }
    bool head = str_eq(req->method, STR("HEAD"));
    serve_reply(req, a.status, a.content_type, head ? STR("") : buf_str(&a.body), header_count > 0 ? headers : nullptr,
                header_count);
    auth_server_answer_drop(&a);
}

void auth_server_answer_drop(struct auth_server_answer *a) {
    if (a->fields.a != nullptr) {
        buf_drop(&a->fields);
    }
    buf_drop(&a->body);
}

STATUS enum status auth_server_start(struct auth_server *s, struct error *err) {
    struct serve_options o = {
        .port = (uint16_t)s->config.port,
        .port_last = (uint16_t)s->config.port,
        .bind = buf_str(&s->config.bind),
        .head_ms = 30'000,
        .write_ms = 30'000,
        .max_body = 1 << 20,
        .thread = "auth-serve",
    };
    if (serve_start(&s->http, &o, server_handle, s, err) != status_ok) {
        return status_failed;
    }
    s->serving = true;
    struct buf url;
    buf_init(&url, alloc_heap());
    serve_url(&s->http, &url);
    const struct logline_field fields[] = {{STR("issuer"), auth_signer_issuer(s->signer)},
                                           {STR("url"), buf_str(&url)},
                                           {STR("kid"), auth_signer_kid(s->signer)}};
    server_log(s, logline_level_info, STR("serving"), fields, sizeof fields / sizeof fields[0]);
    buf_drop(&url);
    return status_ok;
}

void auth_server_url(const struct auth_server *s, struct buf *out) {
    serve_url(&s->http, out);
}

// Deletes the expired sessions, saying how many when there were any; a store that fails is logged and
// tried again at the next sweep.
static void server_sweep(struct auth_server *s) {
    uint32_t removed = 0;
    struct error err;
    if (auth_sessions_sweep(s->sessions, &removed, &err) != status_ok) {
        const struct logline_field fields[] = {{STR("error"), str_from(err.text)}};
        server_log(s, logline_level_error, STR("session sweep failed"), fields, 1);
    } else if (removed > 0) {
        struct buf n;
        buf_init(&n, alloc_heap());
        buf_format(&n, "%u", removed);
        const struct logline_field fields[] = {{STR("removed"), buf_str(&n)}};
        server_log(s, logline_level_info, STR("expired sessions removed"), fields, 1);
        buf_drop(&n);
    }
}

STATUS enum status auth_cmd_serve(const str *args, size_t count, struct error *err) {
    if (count != 2 || !str_eq(args[0], STR("--config"))) {
        error_set(err, "serve --config FILE");
        return status_failed;
    }
    struct buf json;
    buf_init(&json, alloc_heap());
    struct auth_server_config config;
    enum status st = platform_file_read(args[1], &json, err);
    if (st == status_ok) {
        st = auth_server_config_read(buf_str(&json), &config, err);
    }
    buf_drop(&json);
    if (st != status_ok) {
        return status_failed;
    }
    struct auth_server *s = nullptr;
    st = auth_server_new(&config, &s, err);
    if (st == status_ok) {
        st = auth_server_start(s, err);
    }
    if (st == status_ok) {
        // Until SIGINT or SIGTERM (a pod's stop), then the open requests are finished; meanwhile
        // expired sessions are swept, now and hourly.
        do {
            server_sweep(s);
        } while (netclient_cancel_sleep(auth_cancel(), SERVER_SWEEP_MS) == netclient_ended_not);
        server_log(s, logline_level_info, STR("stopping"), nullptr, 0);
    }
    auth_server_free(s);
    return st;
}
