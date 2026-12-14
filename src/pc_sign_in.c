// PC sign-in (ORD-1174 piece 5; auth-service's src/pc-sign-in.ts, AUT-13): a home PC its owner is
// signed in to signs that owner's browser in to auth, with no prompt.
//
// An enrolled PC (an auth.device record) holds a TPM key, and a self-signed client certificate
// over that same key in the Windows user's store (pc_cert.c). The browser presents it to the PC
// host (pc.auth.romaine.life), whose gateway listener asks for a client certificate, checks no
// chain, and forwards it in X-Forwarded-Client-Cert, which only the gateway can set. The TLS
// handshake proves the browser holds the key; the certificate's own signature and dates are
// deliberately not checked. Its key must be a live device's, and that device's sponsor (its
// user, an approved person) is who signs in.
//
//   1. A sign-in page on auth's own host fetches GET /api/auth/pc/code on the PC host, with
//      credentials, and gets a one-time code good for a minute.
//   2. It POSTs the code to /api/auth/pc/redeem on the main host, which starts a session for the
//      sponsor (session.c) and answers where the browser goes.
//
// The forwarded certificate is trusted only because of where a request arrives: the PC port,
// which only the gateway's PC listener reaches and which serves the code and nothing else. The main
// port never serves the code, whatever the Host (server.c), so a header written by anything else
// that reaches the Service is never read.
//
// A code is an auth.pc-code record keyed by the code's SHA-256, taken (deleted) at its first
// presenting, valid or not; expired ones are swept with the sessions. An agent's device (agent-*)
// never signs a browser in: that would make the agents' sponsor the browser's person.
#include <string.h>

#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"

enum : int64_t { PC_CODE_LIFE_S = 60 };
enum : size_t { PC_CODE_BYTES = 32 };

struct auth_pc {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct buf origin; // auth's own: the one page origin that may take a code and redeem it
    auth_clock_fn *now;
    void *now_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

static int64_t pc_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

struct auth_pc *auth_pc_new(const struct auth_pc_options *o) {
    struct auth_pc *p = ALLOC(alloc_heap(), struct auth_pc, 1);
    *p = (struct auth_pc){.store = o->store,
                          .sessions = o->sessions,
                          .now = pc_system_now,
                          .log = o->log,
                          .log_ctx = o->log_ctx};
    buf_init(&p->origin, alloc_heap());
    buf_put(&p->origin, auth_origin_of(o->public_url));
    return p;
}

void auth_pc_free(struct auth_pc *p) {
    if (p == nullptr) {
        return;
    }
    buf_drop(&p->origin);
    ALLOC_DROP(alloc_heap(), p, 1);
}

void auth_pc_set_clock(struct auth_pc *p, auth_clock_fn *now, void *ctx) {
    p->now = now;
    p->now_ctx = ctx;
}

static void pc_log(struct auth_pc *p, enum logline_level level, const char *msg, const char *name, str value,
                   const char *name2, str value2) {
    if (p->log == nullptr) {
        return;
    }
    const struct logline_field fields[] = {{str_from(name), value}, {str_from(name2 == nullptr ? "" : name2), value2}};
    p->log(p->log_ctx, level, str_from(msg), fields, name2 == nullptr ? 1 : 2);
}

static bool pc_agent(str name) {
    return str_starts_with(name, STR("agent-"));
}

static bool pc_approved(str role) {
    return str_eq(role, STR("admin")) || str_eq(role, STR("user"));
}

// ---- the forwarded certificate

// The parts of text between seps outside double quotes (a backslash escaping the next character in
// quotes), as Envoy writes X-Forwarded-Client-Cert: each part's start and length, into starts and
// lens (at most max); false when there are more.
static bool pc_split(str text, char sep, size_t *starts, size_t *lens, size_t max, size_t *count) {
    *count = 0;
    bool quoted = false;
    size_t start = 0;
    for (size_t i = 0; i <= text.len; i++) {
        if (i < text.len && quoted && text.ptr[i] == '\\' && i + 1 < text.len) {
            i++;
            continue;
        }
        if (i < text.len && text.ptr[i] == '"') {
            quoted = !quoted;
        }
        if (i == text.len || (text.ptr[i] == sep && !quoted)) {
            if (*count == max) {
                return false;
            }
            starts[*count] = start;
            lens[*count] = i - start;
            (*count)++;
            start = i + 1;
        }
    }
    return true;
}

static int pc_hex(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

// s with its %XX escapes decoded (JavaScript's decodeURIComponent: '+' stays '+'), appended to
// out; false for a broken escape or a byte that isn't printable ASCII or a line break.
static bool pc_percent_decode(str s, struct buf *out) {
    for (size_t i = 0; i < s.len; i++) {
        int ch = (unsigned char)s.ptr[i];
        if (ch == '%') {
            int hi = i + 2 < s.len ? pc_hex(s.ptr[i + 1]) : -1;
            int lo = i + 2 < s.len ? pc_hex(s.ptr[i + 2]) : -1;
            if (hi < 0 || lo < 0) {
                return false;
            }
            ch = hi * 16 + lo;
            i += 2;
        }
        if (!(ch == '\n' || ch == '\r' || (ch >= 0x20 && ch < 0x7f))) {
            return false;
        }
        buf_put_byte(out, (uint8_t)ch);
    }
    return true;
}

enum : size_t { PC_XFCC_PARTS = 16 };

// The client certificate's PEM in an X-Forwarded-Client-Cert header, appended to pem; false when
// there isn't exactly one element with exactly one Cert (the gateway writes the connection's
// element alone, replacing whatever the client sent).
bool auth_pc_xfcc_certificate(str header, struct buf *pem) {
    size_t starts[PC_XFCC_PARTS];
    size_t lens[PC_XFCC_PARTS];
    size_t count = 0;
    if (header.len == 0 || !pc_split(header, ',', starts, lens, 1, &count) || count != 1) {
        return false;
    }
    if (!pc_split(header, ';', starts, lens, PC_XFCC_PARTS, &count)) {
        return false;
    }
    bool found = false;
    for (size_t i = 0; i < count; i++) {
        str pair = str_slice(header, starts[i], lens[i]);
        size_t eq = str_find(pair, STR("="));
        if (eq == 0 || eq == pair.len) {
            return false;
        }
        str key = auth_trim_space(str_slice(pair, 0, eq));
        str value = auth_trim_space(str_slice(pair, eq + 1, pair.len));
        if (value.len > 0 && value.ptr[0] == '"') {
            if (value.len < 2 || value.ptr[value.len - 1] != '"') {
                return false;
            }
            value = str_slice(value, 1, value.len - 2);
        }
        if (!auth_equal_fold_ascii(key, STR("cert"))) {
            continue;
        }
        if (found || !pc_percent_decode(value, pem)) {
            return false;
        }
        found = true;
    }
    return found && str_find(buf_str(pem), STR("-----BEGIN CERTIFICATE-----")) < pem->len;
}

// The P-256 key of the first certificate in pem, into key; false when it has none.
static bool pc_certificate_key(str pem, struct authclient_p256 *key) {
    static const str begin = STR("-----BEGIN CERTIFICATE-----");
    static const str end = STR("-----END CERTIFICATE-----");
    size_t at = str_find(pem, begin);
    if (at == pem.len) {
        return false;
    }
    str rest = str_slice(pem, at + begin.len, pem.len);
    size_t stop = str_find(rest, end);
    if (stop == rest.len) {
        return false;
    }
    struct buf b64;
    buf_init(&b64, alloc_heap());
    for (size_t i = 0; i < stop; i++) {
        char ch = rest.ptr[i];
        if (ch != '\r' && ch != '\n' && ch != ' ' && ch != '\t') {
            buf_put_byte(&b64, (uint8_t)ch);
        }
    }
    struct buf der;
    buf_init(&der, alloc_heap());
    bool ok = auth_base64_decode(buf_str(&b64), false, &der);
    if (ok) {
        // authclient_pc_cert_parse starts its out whatever it finds.
        struct authclient_pc_cert_read cert;
        ok = authclient_pc_cert_parse(buf_str(&der), &cert) && cert.has_key;
        if (ok) {
            *key = cert.key;
        }
        authclient_pc_cert_read_drop(&cert);
    }
    buf_drop(&der);
    buf_drop(&b64);
    return ok;
}

// A JWK coordinate as its 32 big-endian bytes, whatever padding or leading zero bytes the encoder
// used; false when it isn't one.
static bool pc_coordinate(yyjson_val *v, uint8_t out[32]) {
    if (!yyjson_is_str(v)) {
        return false;
    }
    str s = {yyjson_get_str(v), yyjson_get_len(v)};
    while (s.len > 0 && s.ptr[s.len - 1] == '=') {
        s.len--;
    }
    struct buf bytes;
    buf_init(&bytes, alloc_heap());
    bool ok = s.len > 0 && auth_base64_decode(s, true, &bytes);
    size_t skip = 0;
    while (ok && bytes.len - skip > 32 && bytes.ptr[skip] == 0) {
        skip++;
    }
    ok = ok && bytes.len - skip <= 32;
    if (ok) {
        memset(out, 0, 32);
        for (size_t i = skip; i < bytes.len; i++) {
            out[32 - (bytes.len - i)] = bytes.ptr[i];
        }
    }
    buf_drop(&bytes);
    return ok;
}

// The P-256 key of a device's JWK, into key; false for any other key.
static bool pc_device_key(str jwk, struct authclient_p256 *key) {
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)jwk.ptr, jwk.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *root = yyjson_doc_get_root(doc);
    bool ok = yyjson_equals_str(yyjson_obj_get(root, "kty"), "EC") &&
              yyjson_equals_str(yyjson_obj_get(root, "crv"), "P-256") &&
              pc_coordinate(yyjson_obj_get(root, "x"), key->x) && pc_coordinate(yyjson_obj_get(root, "y"), key->y);
    yyjson_doc_free(doc);
    return ok;
}

// ---- the PC port: a code

struct pc_device_find {
    struct authclient_p256 key;
    struct buf id;
    struct buf user;
    struct buf name;
    bool found;
};

static bool pc_device_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)version;
    struct pc_device_find *f = ctx;
    const struct auth_rec_device *d = msg;
    struct authclient_p256 k;
    if (d->revoked_ms == 0 && !pc_agent(d->name) && pc_device_key(d->public_key_jwk, &k) &&
        memcmp(k.x, f->key.x, 32) == 0 && memcmp(k.y, f->key.y, 32) == 0) {
        buf_put(&f->id, key);
        buf_put(&f->user, d->user);
        buf_put(&f->name, d->name);
        f->found = true;
    }
    return !f->found;
}

// The CORS headers the code's answers carry: auth's own origin alone, with credentials.
static void pc_cors(struct auth_pc *p, struct auth_server_answer *out) {
    auth_answer_field(out, STR("Access-Control-Allow-Origin"), buf_str(&p->origin));
    auth_answer_field(out, STR("Access-Control-Allow-Credentials"), STR("true"));
    auth_answer_field(out, STR("Vary"), STR("Origin"));
    auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
}

static void pc_code_refuse(struct auth_pc *p, struct auth_server_answer *out, uint16_t status, const char *reason) {
    pc_log(p, logline_level_warn, "pc sign-in refused", "reason", str_from(reason), nullptr, STR(""));
    pc_cors(p, out);
    out->status = status;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "error", STR("PC sign-in unavailable"));
    auth_json_str(&j, "reason", str_from(reason));
    auth_json_end(&j);
}

static void pc_internal(struct auth_pc *p, struct auth_server_answer *out, const struct error *err) {
    pc_log(p, logline_level_error, "pc sign-in failed", "error", str_from(err->text), nullptr, STR(""));
    out->status = 500;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    buf_put(&out->body, STR("{\"code\":\"INTERNAL_SERVER_ERROR\",\"message\":\"PC sign-in failed\"}"));
}

// The user's role, "" when there's no such user.
STATUS static enum status pc_role(struct auth_pc *p, str user, struct buf *role, struct error *err) {
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    enum status st = auth_store_get(p->store, auth_record_user, user, &u, &version, &found, err);
    if (st == status_ok && found) {
        buf_put(role, u.role);
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    return st;
}

// When the device was last used: now. A device changed meanwhile is left as it is.
STATUS static enum status pc_touch(struct auth_pc *p, str id, struct error *err) {
    struct auth_rec_device d = {};
    uint64_t version = 0;
    bool found = false;
    enum status st = auth_store_get(p->store, auth_record_device, id, &d, &version, &found, err);
    if (st == status_ok && found) {
        d.last_used_ms = p->now(p->now_ctx) * 1000;
        const struct auth_store_put put = {.record = auth_record_device, .key = id, .version = version, .msg = &d};
        enum house_result result = HOUSE_DONE;
        struct buf why;
        buf_init(&why, alloc_heap());
        st = auth_store_change(p->store, &put, 1, &result, &why, err);
        buf_drop(&why);
    }
    lang_clear(alloc_heap(), &auth_rec_device_desc, &d);
    return st;
}

static void pc_code(struct auth_pc *p, const struct auth_server_request *req, struct auth_server_answer *out) {
    // A cross-origin fetch always carries Origin; nothing else may take a code.
    if (!str_eq(req->origin, buf_str(&p->origin))) {
        pc_code_refuse(p, out, 403, "origin_not_allowed");
        return;
    }
    struct buf pem;
    buf_init(&pem, alloc_heap());
    struct pc_device_find f = {};
    buf_init(&f.id, alloc_heap());
    buf_init(&f.user, alloc_heap());
    buf_init(&f.name, alloc_heap());
    struct buf role, code, key;
    buf_init(&role, alloc_heap());
    buf_init(&code, alloc_heap());
    buf_init(&key, alloc_heap());
    struct error err;
    if (!auth_pc_xfcc_certificate(req->client_cert, &pem)) {
        pc_code_refuse(p, out, 401, "no_certificate");
    } else if (!pc_certificate_key(buf_str(&pem), &f.key)) {
        pc_code_refuse(p, out, 401, "unsupported_certificate");
    } else if (auth_store_each(p->store, auth_record_device, STR(""), pc_device_each, &f, &err) != status_ok) {
        pc_internal(p, out, &err);
    } else if (!f.found) {
        pc_code_refuse(p, out, 401, "device_not_registered");
    } else if (pc_role(p, buf_str(&f.user), &role, &err) != status_ok) {
        pc_internal(p, out, &err);
    } else if (!pc_approved(buf_str(&role))) {
        // As the native-desktop sign-in does: a pending account gets nothing to sign in with.
        pc_code_refuse(p, out, 403, "account_not_approved");
    } else {
        uint8_t bytes[PC_CODE_BYTES];
        int64_t now = p->now(p->now_ctx);
        enum status st = pc_touch(p, buf_str(&f.id), &err);
        if (st == status_ok) {
            st = auth_random(bytes, sizeof bytes, &err);
        }
        if (st == status_ok) {
            auth_base64(&code, bytes, sizeof bytes, true);
            memset(bytes, 0, sizeof bytes);
            st = auth_hash_key(buf_str(&code), &key, &err);
        }
        if (st == status_ok) {
            const struct auth_rec_pc_code rec = {.device = buf_str(&f.id),
                                                 .user = buf_str(&f.user),
                                                 .created_ms = now * 1000,
                                                 .expires_ms = (now + PC_CODE_LIFE_S) * 1000};
            const struct auth_store_put put = {.record = auth_record_pc_code, .key = buf_str(&key), .msg = &rec};
            enum house_result result = HOUSE_DONE;
            struct buf why;
            buf_init(&why, alloc_heap());
            st = auth_store_change(p->store, &put, 1, &result, &why, &err);
            if (st == status_ok && result != HOUSE_DONE) {
                error_set(&err, "a PC sign-in code wasn't kept: %.*s", (int)why.len, why.ptr);
                st = status_failed;
            }
            buf_drop(&why);
        }
        if (st != status_ok) {
            pc_internal(p, out, &err);
        } else {
            pc_log(p, logline_level_info, "pc sign-in code given", "device", buf_str(&f.name), "user", buf_str(&f.user));
            pc_cors(p, out);
            out->status = 200;
            out->content_type = STR("application/json");
            buf_clear(&out->body);
            struct auth_json j;
            auth_json_begin(&j, &out->body);
            auth_json_str(&j, "code", buf_str(&code));
            auth_json_i64(&j, "expires_in", PC_CODE_LIFE_S);
            auth_json_end(&j);
        }
    }
    if (code.cap > 0) {
        memset(code.ptr, 0, code.cap);
    }
    buf_drop(&key);
    buf_drop(&code);
    buf_drop(&role);
    buf_drop(&f.name);
    buf_drop(&f.user);
    buf_drop(&f.id);
    buf_drop(&pem);
}

// The code's preflight: auth's own origin alone.
static void pc_preflight(struct auth_pc *p, const struct auth_server_request *req, struct auth_server_answer *out) {
    buf_clear(&out->body);
    out->content_type = STR("");
    if (!str_eq(req->origin, buf_str(&p->origin))) {
        out->status = 403;
        return;
    }
    pc_cors(p, out);
    auth_answer_field(out, STR("Access-Control-Allow-Methods"), STR("GET"));
    auth_answer_field(out, STR("Access-Control-Max-Age"), STR("600"));
    out->status = 204;
}

// ---- the main port: redeeming it

static void pc_redeem_refuse(struct auth_pc *p, struct auth_server_answer *out, uint16_t status, const char *reason) {
    pc_log(p, logline_level_warn, "pc sign-in refused", "reason", str_from(reason), nullptr, STR(""));
    out->status = status;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "code", str_from(reason));
    auth_json_str(&j, "message", STR("PC sign-in unavailable"));
    auth_json_end(&j);
}

// The code's grant, taken: its record read and deleted, whatever comes of it. *found is false
// when there's none, another redeem took it first, or it has expired.
STATUS static enum status pc_take(struct auth_pc *p, str code, struct auth_rec_pc_code *rec, bool *found,
                                  struct error *err) {
    *found = false;
    if (code.len == 0) {
        return status_ok;
    }
    struct buf key;
    buf_init(&key, alloc_heap());
    uint64_t version = 0;
    enum status st = auth_hash_key(code, &key, err);
    if (st == status_ok) {
        st = auth_store_get(p->store, auth_record_pc_code, buf_str(&key), rec, &version, found, err);
    }
    if (st == status_ok && *found) {
        const struct auth_store_put put = {.record = auth_record_pc_code, .key = buf_str(&key), .version = version};
        enum house_result result = HOUSE_DONE;
        struct buf why;
        buf_init(&why, alloc_heap());
        st = auth_store_change(p->store, &put, 1, &result, &why, err);
        buf_drop(&why);
        *found = st == status_ok && result == HOUSE_DONE && rec->expires_ms > p->now(p->now_ctx) * 1000;
    }
    buf_drop(&key);
    return st;
}

static void pc_redeem(struct auth_pc *p, const struct auth_server_request *req, struct auth_server_answer *out) {
    // Only auth's own pages redeem a code.
    if (!str_eq(req->origin, buf_str(&p->origin))) {
        pc_redeem_refuse(p, out, 403, "origin_not_allowed");
        return;
    }
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)req->body.ptr, req->body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *code_v = yyjson_obj_get(root, "code");
    yyjson_val *callback_v = yyjson_obj_get(root, "callbackURL");
    str code = yyjson_is_str(code_v) ? (str){yyjson_get_str(code_v), yyjson_get_len(code_v)} : STR("");
    str callback = yyjson_is_str(callback_v) && yyjson_get_len(callback_v) > 0
                       ? (str){yyjson_get_str(callback_v), yyjson_get_len(callback_v)}
                       : STR("/");
    struct auth_rec_pc_code grant = {};
    struct auth_rec_device dev = {};
    struct buf role;
    buf_init(&role, alloc_heap());
    bool found = false;
    uint64_t version = 0;
    struct error err;
    if (callback_v != nullptr && !yyjson_is_null(callback_v) && !yyjson_is_str(callback_v)) {
        out->status = 400;
        out->content_type = STR("application/json");
        buf_clear(&out->body);
        buf_put(&out->body, STR("{\"code\":\"BAD_REQUEST\",\"message\":\"callbackURL must be a string\"}"));
    } else if (!auth_sessions_callback_ok(p->sessions, callback)) {
        // Better Auth's origin check, before the code is taken.
        out->status = 403;
        out->content_type = STR("application/json");
        buf_clear(&out->body);
        buf_put(&out->body, STR("{\"code\":\"INVALID_CALLBACK_URL\",\"message\":\"Invalid callbackURL\"}"));
    } else if (pc_take(p, code, &grant, &found, &err) != status_ok) {
        pc_internal(p, out, &err);
    } else if (!found) {
        pc_redeem_refuse(p, out, 401, "invalid_code");
    } else if (auth_store_get(p->store, auth_record_device, grant.device, &dev, &version, &found, &err) != status_ok) {
        pc_internal(p, out, &err);
    } else if (!found || dev.revoked_ms != 0 || !str_eq(dev.user, grant.user) || pc_agent(dev.name)) {
        pc_redeem_refuse(p, out, 401, "device_revoked");
    } else if (pc_role(p, grant.user, &role, &err) != status_ok) {
        pc_internal(p, out, &err);
    } else if (!pc_approved(buf_str(&role))) {
        pc_redeem_refuse(p, out, 403, "account_not_approved");
    } else if (auth_sessions_start(p->sessions, grant.user, out, &err) != status_ok) {
        pc_internal(p, out, &err);
    } else {
        pc_log(p, logline_level_info, "pc sign-in", "device", dev.name, "user", grant.user);
        out->status = 200;
        out->content_type = STR("application/json");
        buf_clear(&out->body);
        struct auth_json j;
        auth_json_begin(&j, &out->body);
        auth_json_bool(&j, "redirect", true);
        auth_json_str(&j, "url", callback);
        auth_json_end(&j);
    }
    buf_drop(&role);
    lang_clear(alloc_heap(), &auth_rec_device_desc, &dev);
    lang_clear(alloc_heap(), &auth_rec_pc_code_desc, &grant);
    yyjson_doc_free(doc);
}

void auth_pc_answer(struct auth_pc *p, enum auth_pc_route route, const struct auth_server_request *req,
                    struct auth_server_answer *out) {
    switch (route) {
    case auth_pc_code:
        if (str_eq(req->method, STR("OPTIONS"))) {
            pc_preflight(p, req, out);
        } else {
            pc_code(p, req, out);
        }
        return;
    case auth_pc_redeem:
        pc_redeem(p, req, out);
        return;
    }
}

static int64_t pc_expires_ms(const void *msg) {
    return ((const struct auth_rec_pc_code *)msg)->expires_ms;
}

STATUS enum status auth_pc_sweep(struct auth_pc *p, uint32_t *removed, struct error *err) {
    return auth_store_sweep(p->store, auth_record_pc_code, p->now(p->now_ctx) * 1000, pc_expires_ms, removed, err);
}
