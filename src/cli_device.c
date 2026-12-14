// The CLI's bot-token device flow (ORD-1174 piece 7b; auth-service's /api/cli/*, /cli/approve and
// cli-device-flow.ts): an agent or a CLI asks for a 24-hour admin bot token, and an admin approves it
// in a browser, as RFC 8628's device flow has a person approve a device.
//
//   1. The requester reads GET /api/cli/requester-guidance (what to say about itself, and the misc
//      identifiers already used), then POSTs /api/cli/device with where_happening, intended_use and
//      misc_identifier, and optionally approval_inputs, a loopback redirect_uri, a state and an
//      S256 code_challenge. It gets a device_code, a user_code (VK-XXXX-XXXX) and where to approve.
//   2. An admin, signed in (or presenting an admin token), POSTs /cli/approve with the user_code and
//      approve or deny, and the values approval_inputs asked for. An approval gives a one-time
//      exchange code, sent back to the redirect_uri when there is one.
//   3. The requester polls POST /api/cli/token with its device_code (RFC 8628 3.4), or exchanges the
//      code with its code_verifier, and gets the approving admin's bot token once: role admin,
//      purpose bot, a day long.
//
// A request is an auth.cli-grant record keyed by its id, its codes kept only as hashes. Records are
// kept after use, as the TypeScript service kept them: the guidance's misc identifiers come from
// them. GET /cli is the page an admin reviews a request on, and /cli/approve answers with it.
#include <serve.h>
#include <stdlib.h>
#include <string.h>
#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"
#include "auth_token.h"

enum : int64_t {
    CLI_EXPIRES_S = 10 * 60,
    CLI_POLL_INTERVAL_S = 5,
};
enum : size_t {
    CLI_WHERE_MAX = 500,
    CLI_INTENDED_MAX = 500,
    CLI_MISC_MAX = 80,
    CLI_PREVIOUS_LIMIT = 50,
    CLI_PREVIOUS_READ = 250,
    CLI_ENVIRONMENT_MAX = 63,
    CLI_STATE_MAX = 500,
    CLI_CODE_BYTES = 32,
    CLI_ID_BYTES = 16,
    CLI_TRIES = 3,
};

#define CLI_USER_CODE_ALPHABET "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
#define CLI_EXPIRED_MESSAGE "That request expired. Ask the requester to start a new bot-token request."

struct auth_cli_device {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_signer *signer;
    struct auth_trust *users;
    struct buf public_url; // where the approver goes: <public_url>/cli
    auth_clock_fn *now;
    void *now_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

static int64_t cli_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

struct auth_cli_device *auth_cli_device_new(const struct auth_cli_device_options *o) {
    struct auth_cli_device *d = ALLOC(alloc_heap(), struct auth_cli_device, 1);
    *d = (struct auth_cli_device){.store = o->store,
                                  .sessions = o->sessions,
                                  .signer = o->signer,
                                  .users = o->users,
                                  .now = cli_system_now,
                                  .log = o->log,
                                  .log_ctx = o->log_ctx};
    buf_init(&d->public_url, alloc_heap());
    str public_url = o->public_url;
    while (public_url.len > 0 && public_url.ptr[public_url.len - 1] == '/') {
        public_url.len--;
    }
    buf_put(&d->public_url, public_url);
    return d;
}

void auth_cli_device_free(struct auth_cli_device *d) {
    if (d == nullptr) {
        return;
    }
    buf_drop(&d->public_url);
    ALLOC_DROP(alloc_heap(), d, 1);
}

void auth_cli_device_set_clock(struct auth_cli_device *d, auth_clock_fn *now, void *ctx) {
    d->now = now;
    d->now_ctx = ctx;
}

static void cli_log(struct auth_cli_device *d, enum logline_level level, const char *msg, const char *name, str value,
                    const char *name2, str value2) {
    if (d->log == nullptr) {
        return;
    }
    const struct logline_field fields[] = {{str_from(name), value}, {str_from(name2 == nullptr ? "" : name2), value2}};
    d->log(d->log_ctx, level, str_from(msg), fields, name2 == nullptr ? 1 : 2);
}

// ---- text as JavaScript treats it

// JavaScript's \s, which String.prototype.trim also takes away.
static bool cli_js_space(uint32_t r) {
    return r == ' ' || (r >= '\t' && r <= '\r') || r == 0xA0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A) ||
           r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000 || r == 0xFEFF;
}

// value.replace(/\s+/g, " ").trim(), appended to out.
static void cli_squeeze(str value, struct buf *out) {
    size_t start = out->len;
    bool space = false;
    for (size_t i = 0; i < value.len;) {
        size_t w = 1;
        uint32_t r = auth_decode_rune(value, i, &w);
        if (cli_js_space(r)) {
            space = true;
        } else {
            if (space && out->len > start) {
                buf_put_byte(out, ' ');
            }
            space = false;
            buf_put(out, str_slice(value, i, w));
        }
        i += w;
    }
}

// value.trim(), JavaScript's.
static str cli_trim(str value) {
    size_t start = value.len;
    size_t end = 0;
    for (size_t i = 0; i < value.len;) {
        size_t w = 1;
        if (!cli_js_space(auth_decode_rune(value, i, &w))) {
            start = start < i ? start : i;
            end = i + w;
        }
        i += w;
    }
    return start < end ? str_slice(value, start, end - start) : (str){};
}

// How much of s String.prototype.slice(0, max) keeps: max UTF-16 units, never half of a pair.
size_t auth_js_cut(str s, size_t max) {
    size_t units = 0;
    size_t i = 0;
    while (i < s.len) {
        size_t w = 1;
        uint32_t r = auth_decode_rune(s, i, &w);
        size_t u = r > 0xFFFF ? 2 : 1;
        if (units + u > max) {
            break;
        }
        units += u;
        i += w;
    }
    return i;
}

static void cli_put_cut(struct buf *out, str s, size_t max) {
    buf_put(out, str_slice(s, 0, auth_js_cut(s, max)));
}

// ---- what the requester says about itself, and what the approver gives

// A request's versioned JSON (the TypeScript service's client_name column): who asked, and, once
// approved, the values asked for. env_asked when approval_inputs named environment_name; has_env
// when an approval gave it.
struct cli_meta {
    struct buf where;
    struct buf intended;
    struct buf misc;
    bool env_asked;
    bool has_values;
    struct buf env;
};

static void cli_meta_init(struct cli_meta *m) {
    *m = (struct cli_meta){};
    buf_init(&m->where, alloc_heap());
    buf_init(&m->intended, alloc_heap());
    buf_init(&m->misc, alloc_heap());
    buf_init(&m->env, alloc_heap());
}

static void cli_meta_drop(struct cli_meta *m) {
    buf_drop(&m->where);
    buf_drop(&m->intended);
    buf_drop(&m->misc);
    buf_drop(&m->env);
}

// requireRequestField: a string, its whitespace squeezed and trimmed, not empty, cut to max.
static bool cli_request_field(yyjson_val *root, const char *field, size_t max, struct buf *out, struct error *err) {
    yyjson_val *v = yyjson_obj_get(root, field);
    struct buf squeezed;
    buf_init(&squeezed, alloc_heap());
    if (yyjson_is_str(v)) {
        cli_squeeze((str){yyjson_get_str(v), yyjson_get_len(v)}, &squeezed);
    }
    bool ok = squeezed.len > 0;
    if (ok) {
        buf_clear(out);
        cli_put_cut(out, buf_str(&squeezed), max);
    } else {
        error_set(err, "%s is required", field);
    }
    buf_drop(&squeezed);
    return ok;
}

static bool cli_requester(yyjson_val *root, struct cli_meta *m, struct error *err) {
    return cli_request_field(root, "where_happening", CLI_WHERE_MAX, &m->where, err) &&
           cli_request_field(root, "intended_use", CLI_INTENDED_MAX, &m->intended, err) &&
           cli_request_field(root, "misc_identifier", CLI_MISC_MAX, &m->misc, err);
}

// String(item) for a value that isn't a supported input's name.
static void cli_js_string(yyjson_val *v, struct buf *out) {
    if (yyjson_is_str(v)) {
        buf_put(out, (str){yyjson_get_str(v), yyjson_get_len(v)});
    } else if (yyjson_is_obj(v)) {
        buf_put(out, STR("[object Object]"));
    } else if (yyjson_is_arr(v)) {
        size_t i = 0;
        size_t max = 0;
        yyjson_val *item = nullptr;
        yyjson_arr_foreach(v, i, max, item) {
            if (i > 0) {
                buf_put_byte(out, ',');
            }
            if (!yyjson_is_null(item)) {
                cli_js_string(item, out);
            }
        }
    } else {
        auth_json_write_value(out, v);
    }
}

// parseApprovalInputs: absent or null is none; else an array of supported names, each once.
static bool cli_approval_inputs(yyjson_val *v, bool *env_asked, struct error *err) {
    *env_asked = false;
    if (v == nullptr || yyjson_is_null(v)) {
        return true;
    }
    if (!yyjson_is_arr(v)) {
        error_set(err, "approval_inputs must be an array");
        return false;
    }
    size_t i = 0;
    size_t max = 0;
    yyjson_val *item = nullptr;
    yyjson_arr_foreach(v, i, max, item) {
        if (!yyjson_is_str(item) || !str_eq((str){yyjson_get_str(item), yyjson_get_len(item)},
                                            STR("environment_name"))) {
            struct buf text;
            buf_init(&text, alloc_heap());
            cli_js_string(item, &text);
            error_set(err, "unsupported approval input: %.*s", (int)text.len, text.ptr);
            buf_drop(&text);
            return false;
        }
        if (*env_asked) {
            error_set(err, "duplicate approval input: environment_name");
            return false;
        }
        *env_asked = true;
    }
    return true;
}

// normalizeEnvironmentName: a DNS-safe name, lower case, runs of anything else made one '-', no '-'
// at either end, 63 characters at most.
static bool cli_environment_name(yyjson_val *v, struct buf *out, struct error *err) {
    if (!yyjson_is_str(v)) {
        error_set(err, "environment_name is required");
        return false;
    }
    str value = cli_trim((str){yyjson_get_str(v), yyjson_get_len(v)});
    struct buf name;
    buf_init(&name, alloc_heap());
    for (size_t i = 0; i < value.len; i++) {
        char ch = value.ptr[i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = (char)(ch - 'A' + 'a');
        }
        bool keep = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
        if (!keep && (name.len == 0 || name.ptr[name.len - 1] != '-')) {
            buf_put_byte(&name, '-');
        } else if (keep) {
            buf_put_byte(&name, ch);
        }
    }
    str n = buf_str(&name);
    while (n.len > 0 && n.ptr[0] == '-') {
        n = str_slice(n, 1, n.len - 1);
    }
    if (n.len > CLI_ENVIRONMENT_MAX) {
        n.len = CLI_ENVIRONMENT_MAX;
    }
    while (n.len > 0 && n.ptr[n.len - 1] == '-') {
        n.len--;
    }
    bool ok = n.len > 0;
    if (ok) {
        buf_clear(out);
        buf_put(out, n);
    } else {
        error_set(err, "environment_name must contain at least one letter or number");
    }
    buf_drop(&name);
    return ok;
}

// requireApprovalValues: the values the request asked for, from values (an object), into m.
static bool cli_approval_values(struct cli_meta *m, yyjson_val *values, struct error *err) {
    if (!yyjson_is_obj(values)) {
        if (!m->env_asked) {
            m->has_values = true;
            return true;
        }
        error_set(err, "approval values are required");
        return false;
    }
    if (m->env_asked && !cli_environment_name(yyjson_obj_get(values, "environment_name"), &m->env, err)) {
        return false;
    }
    m->has_values = true;
    return true;
}

// decodeCliGrantMetadata: the requester (or a legacy request's plain text), the inputs asked and the
// values given. False, saying why, when the inputs or values don't hold.
static bool cli_meta_read(str text, struct cli_meta *m, struct error *err) {
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)text.ptr, text.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *root = yyjson_doc_get_root(doc);
    struct error ignored;
    if (!yyjson_is_obj(root) || !cli_requester(root, m, &ignored)) {
        buf_clear(&m->where);
        buf_put(&m->where, text);
        buf_clear(&m->intended);
        buf_put(&m->intended, STR("legacy request"));
        buf_clear(&m->misc);
        buf_put(&m->misc, STR("legacy"));
    }
    bool ok = true;
    if (yyjson_is_obj(root)) {
        ok = cli_approval_inputs(yyjson_obj_get(root, "approval_inputs"), &m->env_asked, err);
        yyjson_val *values = yyjson_obj_get(root, "approval_values");
        if (ok && values != nullptr && !yyjson_is_null(values)) {
            ok = cli_approval_values(m, values, err);
        }
    }
    yyjson_doc_free(doc);
    return ok;
}

// The values given, as the token's answer names them: {} or {"environment_name": ...}.
static void cli_values_json(const struct cli_meta *m, struct buf *out) {
    struct auth_json j;
    auth_json_begin(&j, out);
    if (m->env_asked) {
        auth_json_str(&j, "environment_name", buf_str(&m->env));
    }
    auth_json_end(&j);
}

// encodeCliGrantMetadata (version 2), into out.
static void cli_meta_write(const struct cli_meta *m, struct buf *out) {
    struct auth_json j;
    auth_json_begin(&j, out);
    auth_json_i64(&j, "v", 2);
    auth_json_str(&j, "where_happening", buf_str(&m->where));
    auth_json_str(&j, "intended_use", buf_str(&m->intended));
    auth_json_str(&j, "misc_identifier", buf_str(&m->misc));
    auth_json_raw(&j, "approval_inputs", m->env_asked ? STR("[\"environment_name\"]") : STR("[]"));
    if (m->has_values) {
        struct buf values;
        buf_init(&values, alloc_heap());
        cli_values_json(m, &values);
        auth_json_raw(&j, "approval_values", buf_str(&values));
        buf_drop(&values);
    }
    auth_json_end(&j);
}

// ---- answers

static void cli_text(struct auth_server_answer *out, uint16_t status, str text) {
    out->status = status;
    out->content_type = STR("text/plain; charset=utf-8");
    buf_clear(&out->body);
    buf_put(&out->body, text);
}

// {"error": why}, as the request routes answer a bad body.
static void cli_json_error(struct auth_server_answer *out, uint16_t status, str why) {
    out->status = status;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "error", why);
    auth_json_end(&j);
}

// An OAuth error (RFC 6749 5.2, RFC 8628 3.5), with its description or its interval when given.
static void cli_oauth_error(struct auth_server_answer *out, uint16_t status, const char *error,
                            const char *description, bool interval) {
    out->status = status;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "error", str_from(error));
    if (description != nullptr) {
        auth_json_str(&j, "error_description", str_from(description));
    }
    if (interval) {
        auth_json_i64(&j, "interval", CLI_POLL_INTERVAL_S);
    }
    auth_json_end(&j);
}

// readJsonObject: an empty body is {}; else a JSON object. nullptr, with *bad saying why, when not.
static yyjson_doc *cli_body(str body, const char **bad) {
    *bad = nullptr;
    str text = auth_trim_space(body);
    if (text.len == 0) {
        text = STR("{}");
    }
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)text.ptr, text.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    if (doc == nullptr) {
        *bad = "invalid JSON body";
    } else if (!yyjson_is_obj(yyjson_doc_get_root(doc))) {
        yyjson_doc_free(doc);
        doc = nullptr;
        *bad = "JSON body must be an object";
    }
    return doc;
}

static str cli_field(yyjson_val *root, const char *name) {
    yyjson_val *v = yyjson_obj_get(root, name);
    return yyjson_is_str(v) ? (str){yyjson_get_str(v), yyjson_get_len(v)} : (str){};
}

// ---- the store

// A request's record, read with its version.
struct cli_found {
    struct buf key;
    struct auth_rec_cli_grant rec;
    uint64_t version;
    bool found;
};

static void cli_found_init(struct cli_found *f) {
    *f = (struct cli_found){};
    buf_init(&f->key, alloc_heap());
}

static void cli_found_drop(struct cli_found *f) {
    lang_clear(alloc_heap(), &auth_rec_cli_grant_desc, &f->rec);
    buf_drop(&f->key);
}

enum cli_code_kind : uint8_t { cli_by_device, cli_by_user, cli_by_exchange };

struct cli_scan {
    enum cli_code_kind by;
    str hash;
    struct buf *key;
};

static bool cli_scan_one(void *ctx, str key, uint64_t version, const void *msg) {
    (void)version;
    struct cli_scan *s = ctx;
    const struct auth_rec_cli_grant *g = msg;
    str h = s->by == cli_by_device ? g->device_code_hash
            : s->by == cli_by_user ? g->user_code_hash
                                   : g->exchange_code_hash;
    if (h.len > 0 && str_eq(h, s->hash)) {
        buf_put(s->key, key);
        return false;
    }
    return true;
}

// The request whose code (by: which of its codes) hashes to hash, read into f.
STATUS static enum status cli_find(struct auth_cli_device *d, enum cli_code_kind by, str hash, struct cli_found *f,
                                   struct error *err) {
    lang_clear(alloc_heap(), &auth_rec_cli_grant_desc, &f->rec);
    f->found = false;
    f->version = 0;
    buf_clear(&f->key);
    struct cli_scan scan = {.by = by, .hash = hash, .key = &f->key};
    if (auth_store_each(d->store, auth_record_cli_grant, STR(""), cli_scan_one, &scan, err) != status_ok) {
        return status_failed;
    }
    if (f->key.len == 0) {
        return status_ok;
    }
    return auth_store_get(d->store, auth_record_cli_grant, buf_str(&f->key), &f->rec, &f->version, &f->found, err);
}

// Puts rec at key over version; *stale when the record changed since it was read.
STATUS static enum status cli_put(struct auth_cli_device *d, str key, uint64_t version,
                                  const struct auth_rec_cli_grant *rec, bool *stale, struct error *err) {
    const struct auth_store_put put = {.record = auth_record_cli_grant, .key = key, .version = version, .msg = rec};
    enum house_result result = HOUSE_DONE;
    struct buf why;
    buf_init(&why, alloc_heap());
    enum status st = auth_store_change(d->store, &put, 1, &result, &why, err);
    *stale = st == status_ok && result == HOUSE_STALE;
    if (st == status_ok && result == HOUSE_REFUSED) {
        error_set(err, "a CLI request wasn't kept: %.*s", (int)why.len, why.ptr);
        st = status_failed;
    }
    buf_drop(&why);
    return st;
}

static bool cli_expired(struct auth_cli_device *d, const struct auth_rec_cli_grant *g) {
    return g->expires_ms <= d->now(d->now_ctx) * 1000;
}

// markCliGrantExpired: a pending or approved request past its time is expired from now on. A write
// that loses to another is let be: whoever won changed the request first.
STATUS static enum status cli_mark_expired(struct auth_cli_device *d, struct cli_found *f, struct error *err) {
    if (!str_eq(f->rec.status, STR("pending")) && !str_eq(f->rec.status, STR("approved"))) {
        return status_ok;
    }
    struct auth_rec_cli_grant g = f->rec;
    g.status = STR("expired");
    bool stale = false;
    return cli_put(d, buf_str(&f->key), f->version, &g, &stale, err);
}

// A code's hash, the record's form of it.
STATUS static enum status cli_hash(str code, struct buf *out, struct error *err) {
    buf_clear(out);
    return auth_hash_key(code, out, err);
}

// normalizeUserCode: trimmed, upper case, no whitespace or '-'.
static void cli_user_code_normal(str code, struct buf *out) {
    str t = cli_trim(code);
    for (size_t i = 0; i < t.len;) {
        size_t w = 1;
        uint32_t r = auth_decode_rune(t, i, &w);
        if (!cli_js_space(r) && r != '-') {
            char ch = t.ptr[i];
            buf_put(out, w == 1 && ch >= 'a' && ch <= 'z' ? (str){&(char){(char)(ch - 'a' + 'A')}, 1}
                                                          : str_slice(t, i, w));
        }
        i += w;
    }
}

STATUS static enum status cli_user_code_hash(str code, struct buf *out, struct error *err) {
    struct buf normal;
    buf_init(&normal, alloc_heap());
    cli_user_code_normal(code, &normal);
    enum status st = cli_hash(buf_str(&normal), out, err);
    buf_drop(&normal);
    return st;
}

// A random token, base64url, appended to out.
STATUS static enum status cli_token(size_t bytes, struct buf *out, struct error *err) {
    uint8_t random[CLI_CODE_BYTES];
    if (auth_random(random, bytes, err) != status_ok) {
        return status_failed;
    }
    auth_base64(out, random, bytes, true);
    memset(random, 0, sizeof random);
    return status_ok;
}

// generateUserCode: VK-XXXX-XXXX from an alphabet without 0, 1, I or O.
STATUS static enum status cli_user_code(struct buf *out, struct error *err) {
    static const char alphabet[] = CLI_USER_CODE_ALPHABET;
    const size_t n = sizeof alphabet - 1;
    char code[8];
    for (size_t i = 0; i < sizeof code; i++) {
        uint8_t b = 0;
        // Rejection sampling, so each letter is as likely as any other.
        do {
            if (auth_random(&b, 1, err) != status_ok) {
                return status_failed;
            }
        } while (b >= 256 - 256 % n);
        code[i] = alphabet[b % n];
    }
    buf_format(out, "VK-%.4s-%.4s", code, &code[4]);
    return status_ok;
}

// ---- GET /api/cli/requester-guidance

struct cli_seen {
    int64_t created_ms;
    struct buf client_name;
};

struct cli_seen_list {
    struct cli_seen *items;
    size_t len;
    size_t cap;
};

static bool cli_seen_one(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    struct cli_seen_list *l = ctx;
    const struct auth_rec_cli_grant *g = msg;
    if (l->len == l->cap) {
        size_t cap = l->cap == 0 ? 16 : l->cap * 2;
        l->items = l->items == nullptr ? ALLOC(alloc_heap(), struct cli_seen, cap)
                                       : ALLOC_RESIZE(alloc_heap(), l->items, l->cap, cap);
        l->cap = cap;
    }
    struct cli_seen *s = &l->items[l->len++];
    s->created_ms = g->created_ms;
    buf_init(&s->client_name, alloc_heap());
    buf_put(&s->client_name, g->client_name);
    return true;
}

static int cli_seen_newest_first(const void *a, const void *b) {
    const struct cli_seen *x = a;
    const struct cli_seen *y = b;
    return x->created_ms < y->created_ms ? 1 : x->created_ms > y->created_ms ? -1 : 0;
}

// previousMiscIdentifiersFromClientNames over the newest 250 requests: each misc identifier once
// (case aside), a legacy request's none, 50 at most, as a JSON array appended to out.
STATUS static enum status cli_previous(struct auth_cli_device *d, struct buf *out, struct error *err) {
    struct cli_seen_list l = {};
    enum status st = auth_store_each(d->store, auth_record_cli_grant, STR(""), cli_seen_one, &l, err);
    if (st == status_ok && l.len > 1) {
        qsort(l.items, l.len, sizeof l.items[0], cli_seen_newest_first);
    }
    size_t count = 0;
    struct buf seen; // each one's lower case, '\n' after each
    buf_init(&seen, alloc_heap());
    buf_put_byte(out, '[');
    for (size_t i = 0; st == status_ok && i < l.len && i < CLI_PREVIOUS_READ && count < CLI_PREVIOUS_LIMIT; i++) {
        struct cli_meta m;
        cli_meta_init(&m);
        struct error ignored;
        (void)cli_meta_read(buf_str(&l.items[i].client_name), &m, &ignored);
        bool legacy = str_eq(buf_str(&m.intended), STR("legacy request")) && str_eq(buf_str(&m.misc), STR("legacy"));
        struct buf misc, lower;
        buf_init(&misc, alloc_heap());
        buf_init(&lower, alloc_heap());
        cli_squeeze(buf_str(&m.misc), &misc);
        auth_to_lower(&lower, buf_str(&misc));
        buf_put_byte(&lower, '\n');
        bool again = false;
        str rest = buf_str(&seen);
        while (!again && rest.len > 0) {
            size_t nl = str_find(rest, STR("\n"));
            again = str_eq(str_slice(rest, 0, nl + 1), buf_str(&lower));
            rest = str_slice(rest, nl + 1, rest.len - nl - 1);
        }
        if (!legacy && misc.len > 0 && !again) {
            buf_put(&seen, buf_str(&lower));
            if (count > 0) {
                buf_put_byte(out, ',');
            }
            struct buf cut;
            buf_init(&cut, alloc_heap());
            cli_put_cut(&cut, buf_str(&misc), CLI_MISC_MAX);
            auth_json_string(out, buf_str(&cut));
            buf_drop(&cut);
            count++;
        }
        buf_drop(&lower);
        buf_drop(&misc);
        cli_meta_drop(&m);
    }
    buf_put_byte(out, ']');
    buf_drop(&seen);
    for (size_t i = 0; i < l.len; i++) {
        buf_drop(&l.items[i].client_name);
    }
    ALLOC_DROP(alloc_heap(), l.items, l.cap);
    return st;
}

static void cli_guidance(struct auth_cli_device *d, struct auth_server_answer *out) {
    struct buf previous;
    buf_init(&previous, alloc_heap());
    struct error err;
    if (cli_previous(d, &previous, &err) != status_ok) {
        cli_log(d, logline_level_error, "cli guidance failed", "error", str_from(err.text), nullptr, STR(""));
        cli_json_error(out, 500, STR("failed to read previous requests"));
        buf_drop(&previous);
        return;
    }
    out->status = 200;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "instructions",
                  STR("Choose requester fields before calling POST /api/cli/device. The misc identifier is "
                      "intentionally chosen by the requester; choose a fresh common concrete singular noun that is "
                      "not listed in previous_misc_identifiers."));
    struct buf part;
    buf_init(&part, alloc_heap());
    struct auth_json f;
    auth_json_begin(&f, &part);
    auth_json_str(&f, "where_happening",
                  STR("Describe where this request is happening, such as the current session, workspace, host, or "
                      "tool context."));
    auth_json_str(&f, "intended_use", STR("Describe what the bot token will be used for in this immediate request."));
    auth_json_str(&f, "misc_identifier",
                  STR("Choose one common concrete singular noun for human recognition. Avoid auth, software, "
                      "repository, and computer words. Do not reuse any noun listed in previous_misc_identifiers."));
    auth_json_end(&f);
    auth_json_raw(&j, "fields", buf_str(&part));
    buf_clear(&part);
    auth_json_begin(&f, &part);
    auth_json_i64(&f, "where_happening_max_length", CLI_WHERE_MAX);
    auth_json_i64(&f, "intended_use_max_length", CLI_INTENDED_MAX);
    auth_json_i64(&f, "misc_identifier_max_length", CLI_MISC_MAX);
    auth_json_i64(&f, "previous_misc_identifiers_limit", CLI_PREVIOUS_LIMIT);
    auth_json_end(&f);
    auth_json_raw(&j, "constraints", buf_str(&part));
    buf_clear(&part);
    struct buf env;
    buf_init(&env, alloc_heap());
    struct auth_json e;
    auth_json_begin(&e, &env);
    auth_json_str(&e, "label", STR("Environment name"));
    auth_json_str(&e, "description",
                  STR("Choose the non-secret DNS-safe name the requesting development environment will use."));
    auth_json_str(&e, "placeholder", STR("loading-feature"));
    auth_json_i64(&e, "max_length", CLI_ENVIRONMENT_MAX);
    auth_json_end(&e);
    auth_json_begin(&f, &part);
    auth_json_raw(&f, "environment_name", buf_str(&env));
    auth_json_end(&f);
    auth_json_raw(&j, "supported_approval_inputs", buf_str(&part));
    auth_json_raw(&j, "previous_misc_identifiers", buf_str(&previous));
    auth_json_end(&j);
    buf_drop(&env);
    buf_drop(&part);
    buf_drop(&previous);
}

// ---- POST /api/cli/device

// The request's code_challenge (validatePkceInput), into challenge; why not, or nullptr.
static const char *cli_pkce(yyjson_val *root, bool redirect, struct buf *challenge) {
    yyjson_val *v = yyjson_obj_get(root, "code_challenge");
    if (v == nullptr || yyjson_is_null(v) || (yyjson_is_str(v) && yyjson_get_len(v) == 0)) {
        return redirect ? "code_challenge is required when redirect_uri is set" : nullptr;
    }
    if (!yyjson_is_str(v)) {
        return "code_challenge must be a string";
    }
    str c = {yyjson_get_str(v), yyjson_get_len(v)};
    if (!auth_pkce_text(c, false)) {
        return "code_challenge must be base64url text, 43-128 characters";
    }
    yyjson_val *m = yyjson_obj_get(root, "code_challenge_method");
    bool unsaid = m == nullptr || yyjson_is_null(m) || (yyjson_is_str(m) && yyjson_get_len(m) == 0);
    if (!unsaid && !(yyjson_is_str(m) && str_eq((str){yyjson_get_str(m), yyjson_get_len(m)}, STR("S256")))) {
        return "only code_challenge_method=S256 is supported";
    }
    buf_put(challenge, c);
    return nullptr;
}

static void cli_device(struct auth_cli_device *d, const struct auth_server_request *req,
                       struct auth_server_answer *out) {
    const char *bad = nullptr;
    yyjson_doc *doc = cli_body(req->body, &bad);
    if (doc == nullptr) {
        cli_json_error(out, 400, str_from(bad));
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    struct buf redirect, challenge, state, device_code, user_code, id, meta, device_hash, user_hash;
    struct buf *bufs[] = {&redirect, &challenge, &state, &device_code, &user_code,
                          &id, &meta, &device_hash, &user_hash};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    struct cli_meta m;
    cli_meta_init(&m);
    struct error err;
    yyjson_val *r = yyjson_obj_get(root, "redirect_uri");
    if (r != nullptr && !yyjson_is_null(r) && !(yyjson_is_str(r) && yyjson_get_len(r) == 0)) {
        if (!yyjson_is_str(r)) {
            bad = "redirect_uri must be a string";
        } else {
            buf_put(&redirect, (str){yyjson_get_str(r), yyjson_get_len(r)});
            bad = auth_user_login_redirect_problem(buf_str(&redirect));
        }
    }
    if (bad == nullptr) {
        bad = cli_pkce(root, redirect.len > 0, &challenge);
    }
    if (bad == nullptr && (!cli_requester(root, &m, &err) ||
                           !cli_approval_inputs(yyjson_obj_get(root, "approval_inputs"), &m.env_asked, &err))) {
        bad = err.text;
    }
    if (bad != nullptr) {
        cli_json_error(out, 400, str_from(bad));
    } else {
        int64_t now = d->now(d->now_ctx);
        str s = cli_field(root, "state");
        cli_put_cut(&state, s, CLI_STATE_MAX);
        cli_meta_write(&m, &meta);
        bool stale = false;
        enum status st = cli_token(CLI_CODE_BYTES, &device_code, &err);
        if (st == status_ok) {
            st = cli_user_code(&user_code, &err);
        }
        if (st == status_ok) {
            buf_put(&id, STR("cli_"));
            st = cli_token(CLI_ID_BYTES, &id, &err);
        }
        if (st == status_ok) {
            st = cli_hash(buf_str(&device_code), &device_hash, &err);
        }
        if (st == status_ok) {
            st = cli_user_code_hash(buf_str(&user_code), &user_hash, &err);
        }
        if (st == status_ok) {
            const struct auth_rec_cli_grant g = {.device_code_hash = buf_str(&device_hash),
                                                 .user_code_hash = buf_str(&user_hash),
                                                 .client_name = buf_str(&meta),
                                                 .redirect_uri = buf_str(&redirect),
                                                 .state = buf_str(&state),
                                                 .code_challenge = buf_str(&challenge),
                                                 .code_challenge_method = challenge.len > 0 ? STR("S256") : STR(""),
                                                 .status = STR("pending"),
                                                 .created_ms = now * 1000,
                                                 .expires_ms = (now + CLI_EXPIRES_S) * 1000};
            st = cli_put(d, buf_str(&id), 0, &g, &stale, &err);
            if (st == status_ok && stale) {
                error_set(&err, "a new CLI request's id was taken");
                st = status_failed;
            }
        }
        if (st != status_ok) {
            cli_log(d, logline_level_error, "cli request failed", "error", str_from(err.text), nullptr, STR(""));
            cli_json_error(out, 500, STR("failed to start the request"));
        } else {
            cli_log(d, logline_level_info, "cli request started", "id", buf_str(&id), "misc_identifier",
                    buf_str(&m.misc));
            struct buf uri;
            buf_init(&uri, alloc_heap());
            buf_put(&uri, buf_str(&d->public_url));
            buf_put(&uri, STR("/cli"));
            struct buf complete;
            buf_init(&complete, alloc_heap());
            buf_put(&complete, buf_str(&uri));
            buf_put(&complete, STR("?user_code="));
            auth_query_escape(&complete, buf_str(&user_code));
            out->status = 200;
            out->content_type = STR("application/json");
            buf_clear(&out->body);
            auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
            struct auth_json j;
            auth_json_begin(&j, &out->body);
            auth_json_str(&j, "device_code", buf_str(&device_code));
            auth_json_str(&j, "user_code", buf_str(&user_code));
            auth_json_str(&j, "verification_uri", buf_str(&uri));
            auth_json_str(&j, "verification_uri_complete", buf_str(&complete));
            auth_json_i64(&j, "expires_in", CLI_EXPIRES_S);
            auth_json_i64(&j, "interval", CLI_POLL_INTERVAL_S);
            auth_json_end(&j);
            buf_drop(&complete);
            buf_drop(&uri);
        }
    }
    if (device_code.cap > 0) {
        memset(device_code.ptr, 0, device_code.cap);
    }
    cli_meta_drop(&m);
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
    yyjson_doc_free(doc);
}

// ---- POST /cli/approve, from an admin's browser

// cliStatusMessage.
static str cli_status_message(struct auth_cli_device *d, const struct cli_found *f) {
    if (!f->found) {
        return STR("No pending request matches that code.");
    }
    str s = f->rec.status;
    if (cli_expired(d, &f->rec)) {
        return STR(CLI_EXPIRED_MESSAGE);
    }
    if (str_eq(s, STR("pending"))) {
        return STR("Review the request below before approving.");
    }
    if (str_eq(s, STR("approved"))) {
        return STR("That request was already approved.");
    }
    if (str_eq(s, STR("consumed"))) {
        return STR("That request has already been exchanged for a bot token.");
    }
    if (str_eq(s, STR("denied"))) {
        return STR("That request was denied.");
    }
    return STR(CLI_EXPIRED_MESSAGE);
}

// The form's value for name, trimmed when trim, appended to out.
static void cli_form(str body, const char *name, struct buf *out) {
    struct buf v;
    buf_init(&v, alloc_heap());
    (void)serve_query_get(body, str_from(name), &v);
    buf_put(out, buf_str(&v));
    buf_drop(&v);
}

// ---- The /cli page (piece 8e; server.ts's cliApprovalPage)

// What the page shows: the code asked about, the request (nullptr or not found: none), the message,
// and after an approval its one-time code and the way back to the requester.
struct cli_page {
    uint16_t status;
    str user_code;
    const struct cli_found *f;
    str message;
    str code;
    str callback;
};

static void cli_page_row(struct buf *out, const char *label, str value, bool area) {
    buf_format(out, "\n              <label>%s</label>\n              ", label);
    buf_put(out, area ? STR("<textarea readonly rows=\"5\">") : STR("<input readonly value=\""));
    auth_pages_escape(out, value);
    buf_put(out, area ? STR("</textarea>") : STR("\" />"));
}

static void cli_page(struct auth_cli_device *d, const struct cli_page *p, struct auth_server_answer *out) {
    bool grant = p->f != nullptr && p->f->found;
    struct cli_meta m;
    cli_meta_init(&m);
    struct error err;
    if (grant && !cli_meta_read(p->f->rec.client_name, &m, &err)) {
        cli_meta_drop(&m);
        cli_meta_init(&m);
    }
    struct buf body, actions;
    buf_init(&body, alloc_heap());
    buf_init(&actions, alloc_heap());
    if (!grant && p->code.len == 0) {
        buf_put(&body, STR("<form class=\"admin-card\" method=\"GET\" action=\"/cli\">\n"
                           "          <div class=\"admin-grid\">\n            <label>Code</label>\n"
                           "            <input name=\"user_code\" value=\""));
        auth_pages_escape(&body, p->user_code);
        buf_put(&body, STR("\" placeholder=\"VK-ABCD-1234\" />\n          </div>\n"
                           "          <div class=\"admin-actions\">\n"
                           "            <button class=\"admin-btn\" type=\"submit\">Review request</button>\n"
                           "          </div>\n        </form>"));
    }
    if (grant) {
        const struct auth_rec_cli_grant *g = &p->f->rec;
        int64_t year = 0;
        int month = 0, day = 0, hour = 0, minute = 0, second = 0;
        auth_civil(g->expires_ms / 1000, &year, &month, &day, &hour, &minute, &second);
        buf_format(&body, "<div class=\"admin-card\">\n          <div class=\"admin-head\">\n"
                          "            <span class=\"email\">Requester</span>\n"
                          "            <span class=\"since\">%02d:%02d UTC</span>\n          </div>\n"
                          "          <div class=\"admin-grid\">", hour, minute);
        cli_page_row(&body, "Where", buf_str(&m.where), true);
        cli_page_row(&body, "Intended use", buf_str(&m.intended), true);
        cli_page_row(&body, "Misc identifier", buf_str(&m.misc), false);
        cli_page_row(&body, "User code", p->user_code, false);
        cli_page_row(&body, "Status", g->status, false);
        cli_page_row(&body, "Return URL", g->redirect_uri.len > 0 ? g->redirect_uri : STR("none"), false);
        if (m.env_asked && m.env.len > 0) {
            cli_page_row(&body, "Environment name", buf_str(&m.env), false);
        }
        buf_put(&body, STR("\n          </div>\n        </div>"));
        if (str_eq(g->status, STR("pending")) && !cli_expired(d, g)) {
            buf_put(&actions, STR("<form class=\"signin-stack\" method=\"POST\" action=\"/cli/approve\">\n"
                                  "          <input type=\"hidden\" name=\"user_code\" value=\""));
            auth_pages_escape(&actions, p->user_code);
            buf_put(&actions, STR("\" />"));
            if (m.env_asked) {
                buf_format(&actions,
                           "\n          <div class=\"admin-card\">\n            <div class=\"admin-head\">\n"
                           "              <span class=\"email\">Approval details</span>\n"
                           "              <span class=\"since\">non-secret values only</span>\n            </div>\n"
                           "            <div class=\"admin-grid\">\n"
                           "              <label for=\"approval-environment_name\">Environment name</label>\n"
                           "              <input id=\"approval-environment_name\" name=\"environment_name\" required "
                           "maxlength=\"%d\" placeholder=\"loading-feature\" autocomplete=\"off\" autofocus />\n"
                           "              <label></label>\n"
                           "              <span class=\"field-help\">Choose the non-secret DNS-safe name the "
                           "requesting development environment will use.</span>\n            </div>\n"
                           "            <p class=\"vk-footnote\">These values are returned to the requesting CLI. Do "
                           "not enter passwords, tokens, or other secrets.</p>\n          </div>",
                           (int)CLI_ENVIRONMENT_MAX);
            }
            buf_put(&actions, STR("\n          <button class=\"signin-btn\" type=\"submit\" name=\"decision\" "
                                  "value=\"approve\">\n"
                                  "            <span class=\"signin-label\">Approve bot token</span>\n"
                                  "            <span class=\"signin-meta\">24h</span>\n          </button>\n"
                                  "          <button class=\"signin-btn\" type=\"submit\" name=\"decision\" "
                                  "value=\"deny\" formnovalidate>\n"
                                  "            <span class=\"signin-label\">Deny request</span>\n"
                                  "            <span class=\"signin-meta\">cancel</span>\n          </button>\n"
                                  "        </form>"));
        }
    }
    if (p->code.len > 0) {
        buf_put(&actions, STR("\n        <div class=\"bot-token-result\" style=\"display:block\">\n"
                              "          <div class=\"bot-token-meta\">One-time fallback code</div>\n"
                              "          <textarea class=\"bot-token-jwt\" readonly rows=\"3\">"));
        auth_pages_escape(&actions, p->code);
        buf_put(&actions, STR("</textarea>\n        </div>"));
    }
    if (p->callback.len > 0) {
        buf_put(&actions, STR("\n        <p class=\"vk-footnote\">\n"
                              "          The requester should finish through device polling. If it does not,\n"
                              "          paste the fallback code into the requesting app or use the return link.\n"
                              "        </p>\n        <p class=\"vk-footnote\"><a href=\""));
        auth_pages_escape(&actions, p->callback);
        buf_put(&actions, STR("\">Return to application</a></p>"));
    }
    auth_pages_decision(out, p->status,
                        &(struct auth_page_decision){.title = STR("Approve CLI token - auth.romaine.life"),
                                                     .heading = STR("CLI token approval"),
                                                     .subtitle = STR("Bot token request"),
                                                     .message = p->message,
                                                     .grid = buf_str(&body),
                                                     .actions = buf_str(&actions)});
    buf_drop(&actions);
    buf_drop(&body);
    cli_meta_drop(&m);
}

// GET /cli: with ?user_code=, the request it names shown to an admin; without, the form that asks
// for one.
static void cli_review(struct auth_cli_device *d, const struct auth_server_request *req,
                       struct auth_server_answer *out) {
    struct buf raw, user, email, hash, back;
    struct buf *bufs[] = {&raw, &user, &email, &hash, &back};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    struct cli_found f;
    cli_found_init(&f);
    struct error err;
    (void)serve_query_get(req->query, STR("user_code"), &raw);
    str code = cli_trim(buf_str(&raw));
    uint16_t gate = code.len == 0 ? 0 : auth_admin_gate(d->store, d->sessions, d->users, req, out, &user, &email, &err);
    enum status st = gate == 500 ? status_failed : status_ok;
    if (code.len == 0) {
        cli_page(d,
                 &(struct cli_page){.status = 200,
                                    .message = STR("Enter the code shown by the requester to approve a bot-token "
                                                   "request.")},
                 out);
    } else if (gate == 302) {
        // pcSignInPath(`/cli?user_code=${userCode}`).
        struct buf path;
        buf_init(&path, alloc_heap());
        buf_put(&path, STR("/cli?user_code="));
        buf_put(&path, code);
        buf_put(&back, STR("/pc-sign-in?callbackURL="));
        auth_query_escape(&back, buf_str(&path));
        buf_drop(&path);
        out->status = 302;
        out->content_type = STR("");
        buf_clear(&out->body);
        auth_answer_field(out, STR("Location"), buf_str(&back));
    } else if (gate == 403) {
        cli_text(out, 403, STR("forbidden"));
    } else if (gate == 0 && (st = cli_user_code_hash(code, &hash, &err)) == status_ok &&
               (st = cli_find(d, cli_by_user, buf_str(&hash), &f, &err)) == status_ok) {
        if (f.found && cli_expired(d, &f.rec)) {
            st = cli_mark_expired(d, &f, &err);
            if (st == status_ok) {
                st = cli_find(d, cli_by_user, buf_str(&hash), &f, &err);
            }
        }
        if (st == status_ok) {
            cli_page(d,
                     &(struct cli_page){
                         .status = 200, .user_code = code, .f = &f, .message = cli_status_message(d, &f)},
                     out);
        }
    }
    if (st != status_ok) {
        cli_log(d, logline_level_error, "cli review failed", "error", str_from(err.text), nullptr, STR(""));
        cli_text(out, 500, STR("internal error"));
    }
    cli_found_drop(&f);
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
}

// The approval itself, once the request is found pending: its values checked, its exchange code
// made and kept. The page shows the message, the code, and the way back to the requester.
static void cli_approve_pending(struct auth_cli_device *d, const struct auth_server_request *req, str approver,
                                str approver_email, str user_code, str user_code_hash, struct cli_found *f,
                                struct auth_server_answer *out) {
    struct cli_meta m;
    cli_meta_init(&m);
    struct error err;
    // The form's fields, as the object approval values are read from.
    struct buf env;
    buf_init(&env, alloc_heap());
    bool has_env = serve_query_get(req->body, STR("environment_name"), &env);
    struct buf form;
    buf_init(&form, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &form);
    if (has_env) {
        auth_json_str(&j, "environment_name", buf_str(&env));
    }
    auth_json_end(&j);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)form.ptr, form.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    bool ok = cli_meta_read(f->rec.client_name, &m, &err) && cli_approval_values(&m, yyjson_doc_get_root(doc), &err);
    yyjson_doc_free(doc);
    buf_drop(&form);
    buf_drop(&env);
    struct buf text, code, hash, meta, callback;
    buf_init(&text, alloc_heap());
    buf_init(&code, alloc_heap());
    buf_init(&hash, alloc_heap());
    buf_init(&meta, alloc_heap());
    buf_init(&callback, alloc_heap());
    if (!ok) {
        buf_format(&text, "Cannot approve this request: %s.", err.text);
        cli_page(d, &(struct cli_page){.status = 400, .user_code = user_code, .f = f, .message = buf_str(&text)}, out);
    } else {
        cli_meta_write(&m, &meta);
        bool stale = false;
        enum status st = cli_token(CLI_CODE_BYTES, &code, &err);
        if (st == status_ok) {
            st = cli_hash(buf_str(&code), &hash, &err);
        }
        if (st == status_ok) {
            struct auth_rec_cli_grant g = f->rec;
            g.status = STR("approved");
            g.exchange_code_hash = buf_str(&hash);
            g.client_name = buf_str(&meta);
            g.approved_by_user = approver;
            g.approved_by_email = approver_email;
            g.approved_ms = d->now(d->now_ctx) * 1000;
            st = cli_put(d, buf_str(&f->key), f->version, &g, &stale, &err);
        }
        if (st == status_ok && !stale) {
            cli_log(d, logline_level_info, "cli request approved", "id", buf_str(&f->key), "approver", approver);
            // cliApprovedMessage, and appendCallbackParams: the redirect_uri, which has no query of
            // its own, with the code and any state.
            buf_format(&text, "Approved. The requester identified as \"%.*s\" can now exchange this request for a bot "
                              "token.", (int)m.misc.len, m.misc.ptr);
            if (m.env_asked) {
                buf_format(&text, " Environment name: \"%.*s\".", (int)m.env.len, m.env.ptr);
            }
            if (f->rec.redirect_uri.len > 0) {
                buf_put(&callback, f->rec.redirect_uri);
                buf_put(&callback, STR("?code="));
                auth_query_escape(&callback, buf_str(&code));
                if (f->rec.state.len > 0) {
                    buf_put(&callback, STR("&state="));
                    auth_query_escape(&callback, f->rec.state);
                }
            }
        }
        // The request as it is now: approved, or as whoever changed it first left it.
        if (st == status_ok) {
            st = cli_find(d, cli_by_user, user_code_hash, f, &err);
        }
        if (st == status_ok && stale) {
            cli_page(d,
                     &(struct cli_page){
                         .status = 409, .user_code = user_code, .f = f, .message = cli_status_message(d, f)},
                     out);
        } else if (st == status_ok) {
            cli_page(d,
                     &(struct cli_page){.status = 200,
                                        .user_code = user_code,
                                        .f = f,
                                        .message = buf_str(&text),
                                        .code = buf_str(&code),
                                        .callback = buf_str(&callback)},
                     out);
            auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
        }
        if (st != status_ok) {
            cli_log(d, logline_level_error, "cli approval failed", "error", str_from(err.text), nullptr, STR(""));
            cli_text(out, 500, STR("approval failed"));
        }
    }
    if (code.cap > 0) {
        memset(code.ptr, 0, code.cap);
    }
    if (callback.cap > 0) {
        memset(callback.ptr, 0, callback.cap);
    }
    buf_drop(&callback);
    buf_drop(&meta);
    buf_drop(&hash);
    buf_drop(&code);
    buf_drop(&text);
    cli_meta_drop(&m);
}

static void cli_approve(struct auth_cli_device *d, const struct auth_server_request *req,
                        struct auth_server_answer *out) {
    struct buf user, email, user_code, decision, hash;
    struct buf *bufs[] = {&user, &email, &user_code, &decision, &hash};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    struct cli_found f;
    cli_found_init(&f);
    struct error err;
    uint16_t gate = auth_admin_gate(d->store, d->sessions, d->users, req, out, &user, &email, &err);
    if (gate == 500) {
        cli_log(d, logline_level_error, "cli approval failed", "error", str_from(err.text), nullptr, STR(""));
    }
    struct buf raw;
    buf_init(&raw, alloc_heap());
    cli_form(req->body, "user_code", &raw);
    buf_put(&user_code, cli_trim(buf_str(&raw)));
    buf_drop(&raw);
    cli_form(req->body, "decision", &decision);
    bool approve = str_eq(buf_str(&decision), STR("approve"));
    enum status st = status_ok;
    if (gate == 500) {
        cli_text(out, 500, STR("approval failed"));
    } else if (gate != 0) {
        cli_text(out, gate == 302 ? 401 : 403, STR("forbidden"));
    } else if (user_code.len == 0) {
        cli_text(out, 400, STR("missing user_code"));
    } else if (!approve && !str_eq(buf_str(&decision), STR("deny"))) {
        cli_text(out, 400, STR("invalid decision"));
    } else if ((st = cli_user_code_hash(buf_str(&user_code), &hash, &err)) != status_ok ||
               (st = cli_find(d, cli_by_user, buf_str(&hash), &f, &err)) != status_ok) {
        // answered below
    } else if (!f.found) {
        cli_page(d,
                 &(struct cli_page){.status = 404,
                                    .user_code = buf_str(&user_code),
                                    .message = STR("No pending request matches that code.")},
                 out);
    } else if (cli_expired(d, &f.rec)) {
        st = cli_mark_expired(d, &f, &err);
        if (st == status_ok) {
            st = cli_find(d, cli_by_user, buf_str(&hash), &f, &err);
        }
        if (st == status_ok) {
            cli_page(d,
                     &(struct cli_page){
                         .status = 400, .user_code = buf_str(&user_code), .f = &f, .message = STR(CLI_EXPIRED_MESSAGE)},
                     out);
        }
    } else if (!str_eq(f.rec.status, STR("pending"))) {
        cli_page(d,
                 &(struct cli_page){
                     .status = 409, .user_code = buf_str(&user_code), .f = &f, .message = cli_status_message(d, &f)},
                 out);
    } else if (!approve) {
        struct auth_rec_cli_grant g = f.rec;
        g.status = STR("denied");
        bool stale = false;
        st = cli_put(d, buf_str(&f.key), f.version, &g, &stale, &err);
        if (st == status_ok && !stale) {
            cli_log(d, logline_level_info, "cli request denied", "id", buf_str(&f.key), "approver", buf_str(&user));
        }
        // The request as it is now: denied, or as whoever changed it first left it.
        if (st == status_ok) {
            st = cli_find(d, cli_by_user, buf_str(&hash), &f, &err);
        }
        if (st == status_ok) {
            cli_page(d,
                     &(struct cli_page){.status = stale ? 409 : 200,
                                        .user_code = buf_str(&user_code),
                                        .f = &f,
                                        .message = stale ? cli_status_message(d, &f) : STR("Request denied.")},
                     out);
        }
    } else {
        cli_approve_pending(d, req, buf_str(&user), buf_str(&email), buf_str(&user_code), buf_str(&hash), &f, out);
    }
    if (st != status_ok) {
        cli_log(d, logline_level_error, "cli approval failed", "error", str_from(err.text), nullptr, STR(""));
        cli_text(out, 500, STR("approval failed"));
    }
    cli_found_drop(&f);
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
}

// ---- POST /api/cli/token, from the requester

// consumeApprovedCliGrant: an approved request's token, once; else why not, as RFC 8628 3.5 says.
static void cli_consume(struct auth_cli_device *d, struct cli_found *f, struct auth_server_answer *out) {
    struct error err;
    enum status st = status_ok;
    str s = f->rec.status;
    struct cli_meta m;
    cli_meta_init(&m);
    struct auth_rec_user approver = {};
    struct buf token, values;
    buf_init(&token, alloc_heap());
    buf_init(&values, alloc_heap());
    uint64_t version = 0;
    bool found = false;
    bool stale = false;
    int64_t exp = 0;
    if (cli_expired(d, &f->rec)) {
        st = cli_mark_expired(d, f, &err);
        if (st == status_ok) {
            cli_oauth_error(out, 400, "expired_token", nullptr, false);
        }
    } else if (str_eq(s, STR("pending"))) {
        cli_oauth_error(out, 400, "authorization_pending", nullptr, true);
    } else if (str_eq(s, STR("denied"))) {
        cli_oauth_error(out, 400, "access_denied", nullptr, false);
    } else if (str_eq(s, STR("consumed"))) {
        cli_oauth_error(out, 400, "invalid_grant", nullptr, false);
    } else if (!str_eq(s, STR("approved"))) {
        cli_oauth_error(out, 400, "expired_token", nullptr, false);
    } else if (f->rec.approved_by_user.len == 0) {
        cli_oauth_error(out, 400, "invalid_grant", nullptr, false);
    } else if (!cli_meta_read(f->rec.client_name, &m, &err) ||
               (!m.has_values && !cli_approval_values(&m, nullptr, &err))) {
        cli_log(d, logline_level_error, "cli token approval values invalid", "error", str_from(err.text), nullptr,
                STR(""));
        cli_oauth_error(out, 400, "invalid_grant", nullptr, false);
    } else if ((st = auth_store_get(d->store, auth_record_user, f->rec.approved_by_user, &approver, &version, &found,
                                    &err)) != status_ok) {
        // answered below
    } else if (!found || !str_eq(approver.role, STR("admin"))) {
        cli_oauth_error(out, 403, "access_denied", nullptr, false);
    } else {
        struct auth_rec_cli_grant g = f->rec;
        g.status = STR("consumed");
        g.consumed_ms = d->now(d->now_ctx) * 1000;
        st = cli_put(d, buf_str(&f->key), f->version, &g, &stale, &err);
        if (st == status_ok && stale) {
            cli_oauth_error(out, 400, "invalid_grant", nullptr, false);
        } else if (st == status_ok &&
                   (st = auth_admin_token(d->signer, f->rec.approved_by_user, &approver, false, STR("bot"), &token,
                                          &exp, &err)) == status_ok) {
            cli_log(d, logline_level_info, "bot token minted", "user", f->rec.approved_by_user, "source",
                    STR("cli-device"));
            cli_values_json(&m, &values);
            out->status = 200;
            out->content_type = STR("application/json");
            buf_clear(&out->body);
            auth_answer_field(out, STR("Cache-Control"), STR("no-store"));
            struct auth_json j;
            auth_json_begin(&j, &out->body);
            auth_json_str(&j, "token", buf_str(&token));
            auth_json_i64(&j, "expires_at", exp);
            auth_json_i64(&j, "expires_in_hours", AUTH_ADMIN_TOKEN_TTL_S / 3600);
            auth_json_str(&j, "purpose", STR("bot"));
            auth_json_raw(&j, "approval_values", buf_str(&values));
            auth_json_end(&j);
        }
    }
    if (st != status_ok) {
        cli_log(d, logline_level_error, "bot token mint failed", "source", STR("cli-device"), "error",
                str_from(err.text));
        cli_json_error(out, 500, STR("failed to mint token"));
    }
    if (token.cap > 0) {
        memset(token.ptr, 0, token.cap);
    }
    buf_drop(&values);
    buf_drop(&token);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &approver);
    cli_meta_drop(&m);
}

static void cli_token_route(struct auth_cli_device *d, const struct auth_server_request *req,
                            struct auth_server_answer *out) {
    const char *bad = nullptr;
    yyjson_doc *doc = cli_body(req->body, &bad);
    if (doc == nullptr) {
        cli_json_error(out, 400, str_from(bad));
        return;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *gt = yyjson_obj_get(root, "grant_type");
    yyjson_val *dc = yyjson_obj_get(root, "device_code");
    // String(body.grant_type ?? (body.device_code ? device_code : authorization_code)).
    bool truthy = dc != nullptr && !yyjson_is_null(dc) && !(yyjson_is_str(dc) && yyjson_get_len(dc) == 0) &&
                  !yyjson_is_false(dc) && !(yyjson_is_num(dc) && yyjson_get_num(dc) == 0);
    struct buf grant_type;
    buf_init(&grant_type, alloc_heap());
    if (gt != nullptr && !yyjson_is_null(gt)) {
        cli_js_string(gt, &grant_type);
    } else {
        buf_put(&grant_type, truthy ? STR("urn:ietf:params:oauth:grant-type:device_code") : STR("authorization_code"));
    }
    struct cli_found f;
    cli_found_init(&f);
    struct buf hash;
    buf_init(&hash, alloc_heap());
    struct error err;
    enum status st = status_ok;
    if (str_eq(buf_str(&grant_type), STR("urn:ietf:params:oauth:grant-type:device_code"))) {
        str code = cli_field(root, "device_code");
        if (code.len == 0) {
            cli_oauth_error(out, 400, "invalid_request", "device_code is required", false);
        } else if ((st = cli_hash(code, &hash, &err)) == status_ok &&
                   (st = cli_find(d, cli_by_device, buf_str(&hash), &f, &err)) == status_ok) {
            if (!f.found) {
                cli_oauth_error(out, 400, "invalid_grant", nullptr, false);
            } else {
                cli_consume(d, &f, out);
            }
        }
    } else if (str_eq(buf_str(&grant_type), STR("authorization_code"))) {
        str code = cli_field(root, "code");
        bool pkce = false;
        if (code.len == 0) {
            cli_oauth_error(out, 400, "invalid_request", "code is required", false);
        } else if ((st = cli_hash(code, &hash, &err)) == status_ok &&
                   (st = cli_find(d, cli_by_exchange, buf_str(&hash), &f, &err)) == status_ok) {
            if (!f.found) {
                cli_oauth_error(out, 400, "invalid_grant", nullptr, false);
            } else if (f.rec.code_challenge.len > 0 &&
                       (st = auth_pkce_ok(cli_field(root, "code_verifier"), f.rec.code_challenge, &pkce, &err)) !=
                           status_ok) {
                // answered below
            } else if (f.rec.code_challenge.len > 0 && !pkce) {
                cli_oauth_error(out, 400, "invalid_grant", "PKCE verification failed", false);
            } else {
                cli_consume(d, &f, out);
            }
        }
    } else {
        cli_oauth_error(out, 400, "unsupported_grant_type", nullptr, false);
    }
    if (st != status_ok) {
        cli_log(d, logline_level_error, "bot token mint failed", "source", STR("cli-device"), "error",
                str_from(err.text));
        cli_json_error(out, 500, STR("failed to mint token"));
    }
    buf_drop(&hash);
    cli_found_drop(&f);
    buf_drop(&grant_type);
    yyjson_doc_free(doc);
}

void auth_cli_device_answer(struct auth_cli_device *d, enum auth_cli_device_route route,
                            const struct auth_server_request *req, struct auth_server_answer *out) {
    switch (route) {
    case auth_cli_guidance:
        cli_guidance(d, out);
        return;
    case auth_cli_request:
        cli_device(d, req, out);
        return;
    case auth_cli_review:
        cli_review(d, req, out);
        return;
    case auth_cli_approve:
        cli_approve(d, req, out);
        return;
    case auth_cli_token:
        cli_token_route(d, req, out);
        return;
    }
}
