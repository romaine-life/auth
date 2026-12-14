// Approvals (ORD-1174 piece 7a; auth-service src/azure-access.ts, break-glass.ts, agent-device.ts,
// approvals.ts and server.ts's routes for them).
//
// A home machine, with its own machine token as the bearer, files a request: Azure access, a
// session's scoped break-glass, or an agent device for its agents' account. Each waits for an
// administrator's decision: on its approval page (piece 8), or from an approver device, one of
// Nelson's PCs, whose assertion decides it (POST /api/approvals/decide) as the device's sponsor.
// The machine reads its request back, held open up to APPROVAL_WAIT_MAX_S with ?wait=N until it is
// decided, and reads its live grants from GET /api/break-glass/active. Full break-glass isn't a
// session's to ask: Nelson gives it from the session's window (POST /api/approvals/give).
//
// Every request and decision is kept as the audit record (auth.azure-grant,
// auth.break-glass-grant, auth.agent-device-request). Refusals are { error, reason } with
// TypeScript's reasons and statuses; a decision on a request no longer pending is a 409 that also
// says the request's status.
#include <stdlib.h>
#include <string.h>

#include <authclient.h>
#include <netclient.h>
#include <psa/crypto.h>
#include <serve.h>
#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"
#include "device_internal.h"

enum : int64_t {
    APPROVAL_PENDING_S = 30 * 60,      // an Azure or break-glass request waits this long
    APPROVAL_AGENT_PENDING_S = 60 * 60, // an agent device request waits this long
    APPROVAL_MIN_MINUTES = 15,
    APPROVAL_MAX_MINUTES = 8 * 60,
    APPROVAL_DEFAULT_MINUTES = 60,
    // The longest a status request is held open: the gateway ends one past Envoy's 15 s.
    APPROVAL_WAIT_MAX_S = 10,
    APPROVAL_REASON_MAX = 500, // in UTF-16 units, as JavaScript's length counts
};
enum : size_t { APPROVAL_ID_BYTES = 12, APPROVAL_DEVICE_ID_BYTES = 16 };

const struct auth_approver auth_approver_devices[] = {
    {"dev_n3y-a-e_RUGAGOLG0HxwVA", "nelsonpc"},
    {"dev_6SMv6mpBwVu18HO0pwOkZQ", "upstairspc"},
    {"dev_ZaVH4OZEADazfSYRQzQZDw", "treadmill"},
    {"dev_1th9vDD7dVDOd8gUzAPlwQ", "nelsonlaptop"},
};
const size_t auth_approver_device_count = sizeof auth_approver_devices / sizeof auth_approver_devices[0];

// A scope's groups, mirroring owner-guard's service clients, and whether each takes a target.
static const struct {
    const char *group;
    bool target;
} approval_scope_groups[] = {
    {"ssh", true},      {"web", true},     {"gh", true},    {"tea", true}, {"cluster", false},
    {"openproject", false}, {"argocd", false}, {"tofu", false}, {"adb", false},
};

static const char approval_scope_required[] =
    "scope is required: break-glass is Nelson's to give, not a session's to ask; ask for the scope owner-guard's "
    "refusal names, with strip-owner approval --kind scoped --scope \"<scope>\" --reason TEXT";

// ---- what a machine's token and a body say

static bool approval_space(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v';
}

// text without the whitespace it starts and ends with, as JavaScript's trim (ASCII's).
static str approval_trim(str text) {
    while (text.len > 0 && approval_space(text.ptr[0])) {
        text = str_slice(text, 1, SIZE_MAX);
    }
    while (text.len > 0 && approval_space(text.ptr[text.len - 1])) {
        text.len--;
    }
    return text;
}

struct approval_machine {
    struct buf subject; // device:<owner>/<name>
    struct buf device;  // its name
};

static void approval_log(struct auth_device_call *c, enum logline_level level, const char *msg,
                         const struct logline_field *fields, size_t count) {
    c->d->log(c->d->log_ctx, level, str_from(msg), fields, count);
}

// The caller's machine, from its own machine token: this server's, role service and purpose
// machine, and its account still enabled (role service), as the device token exchange requires.
STATUS static enum status approval_machine(struct auth_device_call *c, struct approval_machine *m) {
    str header = c->req->authorization;
    if (!str_starts_with(header, STR("Bearer "))) {
        error_set(&c->err, "a home machine's token is required");
        return auth_device_refuse(c, 401, "not_machine");
    }
    str bearer = approval_trim(str_slice(header, 7, SIZE_MAX));
    struct auth_token t;
    auth_token_init(&t, alloc_heap());
    struct error why;
    enum status st = status_ok;
    if (auth_trust_check(c->d->users, bearer, &t, &why) != status_ok) {
        error_set(&c->err, "token rejected: %s", why.text);
        st = auth_device_refuse(c, 401, "not_machine");
    }
    str role = {};
    str purpose = {};
    str sub = {};
    str device = {};
    if (st == status_ok &&
        (!auth_token_claim(&t, STR("role"), &role) || !str_eq(role, STR("service")) ||
         !auth_token_claim(&t, STR("purpose"), &purpose) || !str_eq(purpose, STR("machine")) ||
         !auth_token_claim(&t, STR("sub"), &sub) || !str_starts_with(sub, STR("device:")) ||
         !auth_token_claim(&t, STR("device"), &device) || device.len == 0)) {
        error_set(&c->err, "a home machine's token is required");
        st = auth_device_refuse(c, 403, "not_machine");
    }
    if (st == status_ok) {
        buf_put(&m->subject, sub);
        buf_put(&m->device, device);
        buf_put(&c->device, device);
    }
    auth_token_drop(&t);
    if (st != status_ok) {
        return st;
    }
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    if (auth_store_get(c->d->store, auth_record_user, buf_str(&m->subject), &u, &version, &found, &c->err) !=
        status_ok) {
        return auth_device_internal(c);
    }
    if (!found || !str_eq(u.role, STR("service"))) {
        error_set(&c->err, "the machine account is disabled");
        st = auth_device_refuse(c, 403, "not_machine");
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    return st;
}

static bool approval_is_agent(str device) {
    return str_starts_with(device, STR("agent-"));
}

// Azure access and break-glass are Nelson's PCs' to file: an agent device can't.
STATUS static enum status approval_not_agent(struct auth_device_call *c, const struct approval_machine *m,
                                             const char *what) {
    if (approval_is_agent(buf_str(&m->device))) {
        error_set(&c->err, "an agent device can't request %s", what);
        return auth_device_refuse(c, 403, "not_machine");
    }
    return status_ok;
}

// A Claude session id: [A-Za-z0-9][A-Za-z0-9._:-]{0,127}.
static bool approval_session_ok(str s) {
    if (s.len == 0 || s.len > 128) {
        return false;
    }
    for (size_t i = 0; i < s.len; i++) {
        char ch = s.ptr[i];
        bool alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
        if (!alnum && (i == 0 || (ch != '.' && ch != '_' && ch != ':' && ch != '-'))) {
            return false;
        }
    }
    return true;
}

// The length JavaScript gives text: UTF-16 units, a character past U+FFFF two.
static size_t approval_js_length(str text) {
    size_t n = 0;
    for (size_t i = 0; i < text.len; i++) {
        unsigned char ch = (unsigned char)text.ptr[i];
        if ((ch & 0xC0) != 0x80) {
            n += ch >= 0xF0 ? 2 : 1;
        }
    }
    return n;
}

// A whole number from a JSON value, as JavaScript's Number.isInteger takes one (5 and 5.0 alike).
static bool approval_whole(yyjson_val *v, int64_t *out) {
    if (yyjson_is_int(v)) {
        if (yyjson_is_uint(v) && yyjson_get_uint(v) > (uint64_t)INT64_MAX) {
            *out = INT64_MAX;
        } else {
            *out = yyjson_get_sint(v);
        }
        return true;
    }
    if (yyjson_is_real(v)) {
        double d = yyjson_get_real(v);
        if (d == (double)(int64_t)d && d > -9e18 && d < 9e18) {
            *out = (int64_t)d;
            return true;
        }
    }
    return false;
}

// A session from the body, required.
STATUS static enum status approval_session(struct auth_device_call *c, yyjson_val *v, struct buf *out) {
    str s = yyjson_is_str(v) ? approval_trim(auth_device_json_str(v)) : (str){};
    if (s.len == 0) {
        error_set(&c->err, "session is required: the Claude session id the grant is for");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    if (!approval_session_ok(s)) {
        error_set(&c->err, "session isn't a Claude session id");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    buf_put(out, s);
    return status_ok;
}

// A request's reason, its whitespace runs made one space, and its minutes (60 when absent).
STATUS static enum status approval_reason_minutes(struct auth_device_call *c, yyjson_val *body, struct buf *reason,
                                                  int64_t *minutes) {
    yyjson_val *r = yyjson_obj_get(body, "reason");
    if (yyjson_is_str(r)) {
        str text = auth_device_json_str(r);
        bool gap = false;
        for (size_t i = 0; i < text.len; i++) {
            if (approval_space(text.ptr[i])) {
                gap = reason->len > 0;
                continue;
            }
            if (gap) {
                buf_put_byte(reason, ' ');
                gap = false;
            }
            buf_put_byte(reason, text.ptr[i]);
        }
    }
    if (reason->len == 0) {
        error_set(&c->err, "reason is required: say what the access is for");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    if (approval_js_length(buf_str(reason)) > APPROVAL_REASON_MAX) {
        error_set(&c->err, "reason is longer than %lld characters", (long long)APPROVAL_REASON_MAX);
        return auth_device_refuse(c, 400, "invalid_request");
    }
    *minutes = APPROVAL_DEFAULT_MINUTES;
    yyjson_val *m = yyjson_obj_get(body, "minutes");
    if (m != nullptr && !approval_whole(m, minutes)) {
        error_set(&c->err, "minutes must be a whole number");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    if (*minutes < APPROVAL_MIN_MINUTES || *minutes > APPROVAL_MAX_MINUTES) {
        error_set(&c->err, "minutes must be %lld to %lld", (long long)APPROVAL_MIN_MINUTES,
                  (long long)APPROVAL_MAX_MINUTES);
        return auth_device_refuse(c, 400, "invalid_request");
    }
    return status_ok;
}

// A target: 1 to 200 of letters, digits and . _ * : / @ -.
static bool approval_target_ok(str t) {
    if (t.len == 0 || t.len > 200) {
        return false;
    }
    for (size_t i = 0; i < t.len; i++) {
        char ch = t.ptr[i];
        bool alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
        if (!alnum && strchr("._*:/@-", ch) == nullptr) {
            return false;
        }
    }
    return true;
}

// A scope, "<group>" or "<group> <target>", written with one space between.
STATUS static enum status approval_scope(struct auth_device_call *c, yyjson_val *v, struct buf *out) {
    str words[3] = {};
    size_t count = 0;
    str rest = yyjson_is_str(v) ? auth_device_json_str(v) : (str){};
    while (rest.len > 0) {
        while (rest.len > 0 && approval_space(rest.ptr[0])) {
            rest = str_slice(rest, 1, SIZE_MAX);
        }
        size_t end = 0;
        while (end < rest.len && !approval_space(rest.ptr[end])) {
            end++;
        }
        if (end > 0 && count < 3) {
            words[count] = str_slice(rest, 0, end);
        }
        count += end > 0;
        rest = str_slice(rest, end, SIZE_MAX);
    }
    size_t g = sizeof approval_scope_groups / sizeof approval_scope_groups[0];
    for (size_t i = 0; count > 0 && i < sizeof approval_scope_groups / sizeof approval_scope_groups[0]; i++) {
        if (str_eq(words[0], str_from(approval_scope_groups[i].group))) {
            g = i;
        }
    }
    if (g == sizeof approval_scope_groups / sizeof approval_scope_groups[0] || count > 2) {
        error_set(&c->err,
                  "scope must be \"<group>\" or \"<group> <target>\", the group one of ssh, web, gh, tea, cluster, "
                  "openproject, argocd, tofu, adb");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    const char *group = approval_scope_groups[g].group;
    if (approval_scope_groups[g].target && count == 1) {
        error_set(&c->err, "scope \"%s\" needs a target: \"%s <target>\"", group, group);
        return auth_device_refuse(c, 400, "invalid_request");
    }
    if (!approval_scope_groups[g].target && count == 2) {
        error_set(&c->err, "scope \"%s\" takes no target", group);
        return auth_device_refuse(c, 400, "invalid_request");
    }
    if (count == 2 && !approval_target_ok(words[1])) {
        error_set(&c->err, "a scope's target is 1 to 200 characters of letters, digits and . _ * : / @ -");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    buf_put(out, words[0]);
    if (count == 2) {
        buf_put_byte(out, ' ');
        buf_put(out, words[1]);
    }
    return status_ok;
}

// An id: prefix and a URL-safe random token.
STATUS static enum status approval_new_id(struct auth_device_call *c, const char *prefix, size_t bytes,
                                          struct buf *out) {
    uint8_t random[APPROVAL_DEVICE_ID_BYTES];
    if (auth_random(random, bytes, &c->err) != status_ok) {
        return auth_device_internal(c);
    }
    buf_put(out, str_from(prefix));
    auth_base64_put(out, (str){(const char *)random, bytes}, true);
    return status_ok;
}

// An id as auth issues them: prefix and 1 to 64 of [A-Za-z0-9_-].
static bool approval_id_ok(str id, const char *prefix) {
    str p = str_from(prefix);
    if (!str_starts_with(id, p) || id.len == p.len || id.len > p.len + 64) {
        return false;
    }
    for (size_t i = p.len; i < id.len; i++) {
        char ch = id.ptr[i];
        bool alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
        if (!alnum && ch != '_' && ch != '-') {
            return false;
        }
    }
    return true;
}

// The id a status route's path ends in.
static str approval_path_id(const struct auth_device_call *c) {
    str path = c->req->path;
    size_t at = path.len;
    while (at > 0 && path.ptr[at - 1] != '/') {
        at--;
    }
    return str_slice(path, at, SIZE_MAX);
}

// The value of a query's parameter, "" when it has none (the routes' values need no decoding).
static str approval_query(const struct auth_device_call *c, str name) {
    str rest = c->req->query;
    while (rest.len > 0) {
        size_t amp = str_find(rest, STR("&"));
        str pair = str_slice(rest, 0, amp);
        rest = amp < rest.len ? str_slice(rest, amp + 1, SIZE_MAX) : (str){};
        size_t eq = str_find(pair, STR("="));
        if (str_eq(str_slice(pair, 0, eq), name)) {
            return eq < pair.len ? str_slice(pair, eq + 1, SIZE_MAX) : (str){};
        }
    }
    return (str){};
}

// ?wait=N in milliseconds: JavaScript's Number(N) || 0, kept to 0 to APPROVAL_WAIT_MAX_S seconds.
static uint64_t approval_wait_ms(const struct auth_device_call *c) {
    str w = approval_query(c, STR("wait"));
    char text[32];
    if (w.len == 0 || w.len >= sizeof text) {
        return 0;
    }
    memcpy(text, w.ptr, w.len);
    text[w.len] = '\0';
    char *end = nullptr;
    double s = strtod(text, &end);
    if (end != &text[w.len] || !(s > 0)) {
        return 0;
    }
    return s >= (double)APPROVAL_WAIT_MAX_S ? (uint64_t)APPROVAL_WAIT_MAX_S * 1000 : (uint64_t)(s * 1000);
}

// Waits for any decision, at most ms; how many have been made goes in *seen and is waited past.
static void approval_wait_decision(struct auth_devices *d, uint64_t *seen, uint64_t ms) {
    platform_mutex_lock(&d->decided_lock);
    if (d->decisions == *seen) {
        (void)platform_cond_wait_ms(&d->decided, &d->decided_lock, ms);
    }
    *seen = d->decisions;
    platform_mutex_unlock(&d->decided_lock);
}

static uint64_t approval_decisions(struct auth_devices *d) {
    platform_mutex_lock(&d->decided_lock);
    uint64_t n = d->decisions;
    platform_mutex_unlock(&d->decided_lock);
    return n;
}

// Wakes every status request held open: one of theirs may be the one decided.
static void approval_notify(struct auth_devices *d) {
    platform_mutex_lock(&d->decided_lock);
    d->decisions++;
    platform_cond_broadcast(&d->decided);
    platform_mutex_unlock(&d->decided_lock);
}

// ---- Azure access and break-glass grants

// A grant's status as of now: a pending request past its wait, or an approved grant past its end,
// has expired whether or not the record says so yet.
static str approval_status(const struct auth_rec_access_grant *g, int64_t now) {
    int64_t now_ms = now * 1000;
    if (str_eq(g->status, STR("pending")) && now_ms >= g->request_expires_ms) {
        return STR("expired");
    }
    if (str_eq(g->status, STR("approved")) && (g->grant_expires_ms == 0 || now_ms >= g->grant_expires_ms)) {
        return STR("expired");
    }
    return g->status;
}

static void approval_json_or_null(struct auth_json *j, const char *key, str value) {
    if (value.len == 0) {
        auth_json_raw(j, key, STR("null"));
    } else {
        auth_json_str(j, key, value);
    }
}

static void approval_json_time(struct auth_json *j, const char *key, int64_t ms) {
    if (ms == 0) {
        auth_json_raw(j, key, STR("null"));
    } else {
        auth_json_i64(j, key, ms / 1000);
    }
}

// A grant as its status route answers it: Azure's in snake case, break-glass's in camel case.
static void approval_grant_json(struct auth_device_call *c, enum auth_record r, str id,
                                const struct auth_rec_access_grant *g, struct buf *out) {
    struct auth_json j;
    auth_json_begin(&j, out);
    auth_json_str(&j, "id", id);
    auth_json_str(&j, "status", approval_status(g, c->now));
    auth_json_str(&j, "device", g->device_name);
    if (r == auth_record_azure_grant) {
        approval_json_or_null(&j, "session", g->session);
        auth_json_str(&j, "reason", g->reason);
        auth_json_i64(&j, "minutes", g->minutes);
        approval_json_time(&j, "request_expires_at", g->request_expires_ms);
        approval_json_time(&j, "grant_expires_at", g->grant_expires_ms);
        approval_json_or_null(&j, "decided_by", g->decided_by_email);
    } else {
        auth_json_str(&j, "session", g->session);
        auth_json_str(&j, "reason", g->reason);
        auth_json_i64(&j, "minutes", g->minutes);
        approval_json_or_null(&j, "scope", g->scope);
        approval_json_time(&j, "requestExpiresAt", g->request_expires_ms);
        approval_json_time(&j, "grantExpiresAt", g->grant_expires_ms);
        approval_json_or_null(&j, "decidedBy", g->decided_by_email);
    }
    auth_json_end(&j);
}

static void approval_put_one(struct auth_device_call *c, enum auth_record r, str key, uint64_t version, const void *msg,
                             enum status *st, bool *stale) {
    struct auth_store_put put = {.record = r, .key = key, .version = version, .msg = msg};
    *st = auth_device_change(c, &put, 1, stale);
}

// POST /api/azure-access/requests and /api/break-glass/requests.
STATUS static enum status approval_grant_request(struct auth_device_call *c, enum auth_record r) {
    bool azure = r == auth_record_azure_grant;
    c->refused = azure ? "azure access refused" : "[break-glass] refused";
    c->failed = azure ? "azure access failed" : "[break-glass] failed";
    struct approval_machine m;
    buf_init(&m.subject, alloc_heap());
    buf_init(&m.device, alloc_heap());
    struct buf reason, session, scope, id;
    buf_init(&reason, alloc_heap());
    buf_init(&session, alloc_heap());
    buf_init(&scope, alloc_heap());
    buf_init(&id, alloc_heap());
    yyjson_doc *doc = nullptr;
    enum status st = approval_machine(c, &m);
    if (st == status_ok) {
        st = approval_not_agent(c, &m, azure ? "Azure access" : "break-glass");
    }
    if (st == status_ok) {
        st = auth_device_body(c, &doc);
    }
    yyjson_val *body = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    int64_t minutes = 0;
    if (st == status_ok) {
        st = approval_reason_minutes(c, body, &reason, &minutes);
    }
    yyjson_val *s = st == status_ok ? yyjson_obj_get(body, "session") : nullptr;
    if (st == status_ok && azure && s != nullptr) {
        str text = yyjson_is_str(s) ? approval_trim(auth_device_json_str(s)) : (str){};
        if (!approval_session_ok(text)) {
            error_set(&c->err, "session isn't a Claude session id");
            st = auth_device_refuse(c, 400, "invalid_request");
        } else {
            buf_put(&session, text);
        }
    } else if (st == status_ok && !azure) {
        st = approval_session(c, s, &session);
        yyjson_val *sc = st == status_ok ? yyjson_obj_get(body, "scope") : nullptr;
        if (st == status_ok && (sc == nullptr || yyjson_is_null(sc) ||
                                (yyjson_is_str(sc) && approval_trim(auth_device_json_str(sc)).len == 0))) {
            error_set(&c->err, "%s", approval_scope_required);
            st = auth_device_refuse(c, 400, "scope_required");
        } else if (st == status_ok) {
            st = approval_scope(c, sc, &scope);
        }
    }
    if (st == status_ok) {
        st = approval_new_id(c, azure ? "aza_" : "bg_", APPROVAL_ID_BYTES, &id);
    }
    int64_t expires_ms = (c->now + APPROVAL_PENDING_S) * 1000;
    if (st == status_ok) {
        struct auth_rec_access_grant g = {.machine_subject = buf_str(&m.subject),
                                          .device_name = buf_str(&m.device),
                                          .session = buf_str(&session),
                                          .reason = buf_str(&reason),
                                          .minutes = (int32_t)minutes,
                                          .status = STR("pending"),
                                          .created_ms = c->now * 1000,
                                          .request_expires_ms = expires_ms,
                                          .scope = buf_str(&scope)};
        bool stale = false;
        approval_put_one(c, r, buf_str(&id), 0, &g, &st, &stale);
        if (st == status_ok && stale) {
            error_set(&c->err, "a new request's id was taken");
            st = auth_device_internal(c);
        }
    }
    if (st == status_ok) {
        struct buf redacted;
        buf_init(&redacted, alloc_heap());
        logline_redact(buf_str(&reason), &redacted);
        struct buf mins;
        buf_init(&mins, alloc_heap());
        buf_format(&mins, "%lld", (long long)minutes);
        // Azure's has no scope: its reason takes the scope's place.
        struct logline_field fields[] = {
            {STR("id"), buf_str(&id)},           {STR("device"), buf_str(&m.device)},
            {STR("session"), buf_str(&session)}, {STR("minutes"), buf_str(&mins)},
            {STR("scope"), buf_str(&scope)},     {STR("reason"), buf_str(&redacted)},
        };
        if (azure) {
            fields[4] = fields[5];
        }
        approval_log(c, logline_level_info, azure ? "azure access requested" : "[break-glass] requested", fields,
                     azure ? 5 : 6);
        buf_drop(&mins);
        buf_drop(&redacted);
        struct buf url;
        buf_init(&url, alloc_heap());
        buf_put(&url, buf_str(&c->d->public_url));
        buf_put(&url, azure ? STR("/azure-access/") : STR("/break-glass/"));
        buf_put(&url, buf_str(&id));
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "id", buf_str(&id));
        auth_json_str(&j, "status", STR("pending"));
        if (azure) {
            approval_json_or_null(&j, "session", buf_str(&session));
        } else {
            auth_json_str(&j, "session", buf_str(&session));
        }
        auth_json_i64(&j, "minutes", minutes);
        auth_json_str(&j, "reason", buf_str(&reason));
        if (azure) {
            auth_json_str(&j, "approve_url", buf_str(&url));
            auth_json_i64(&j, "request_expires_at", expires_ms / 1000);
        } else {
            auth_json_str(&j, "scope", buf_str(&scope));
            auth_json_str(&j, "approveUrl", buf_str(&url));
            auth_json_i64(&j, "requestExpiresAt", expires_ms / 1000);
        }
        auth_json_end(&j);
        buf_drop(&url);
    }
    yyjson_doc_free(doc);
    buf_drop(&id);
    buf_drop(&scope);
    buf_drop(&session);
    buf_drop(&reason);
    buf_drop(&m.device);
    buf_drop(&m.subject);
    return st;
}

// GET /api/azure-access/requests/<id> and /api/break-glass/requests/<id>, held open with ?wait=N
// while it is pending, until it is decided or the wait ends.
STATUS static enum status approval_grant_status(struct auth_device_call *c, enum auth_record r) {
    bool azure = r == auth_record_azure_grant;
    c->refused = azure ? "azure access refused" : "[break-glass] refused";
    c->failed = azure ? "azure access failed" : "[break-glass] failed";
    struct approval_machine m;
    buf_init(&m.subject, alloc_heap());
    buf_init(&m.device, alloc_heap());
    str id = approval_path_id(c);
    uint64_t wait_ms = approval_wait_ms(c);
    uint64_t deadline = platform_timer_ms() + wait_ms;
    uint64_t seen = approval_decisions(c->d);
    struct auth_rec_access_grant g = {};
    enum status st = approval_machine(c, &m);
    for (bool first = true; st == status_ok; first = false) {
        lang_clear(alloc_heap(), &auth_rec_access_grant_desc, &g);
        uint64_t version = 0;
        bool found = false;
        if (auth_store_get(c->d->store, r, id, &g, &version, &found, &c->err) != status_ok) {
            st = auth_device_internal(c);
            break;
        }
        if (first && (!found || !str_eq(g.machine_subject, buf_str(&m.subject)))) {
            error_set(&c->err, "no such request from this machine");
            st = auth_device_refuse(c, 404, "not_found");
            break;
        }
        uint64_t now = platform_timer_ms();
        if (!str_eq(approval_status(&g, c->now), STR("pending")) || now >= deadline) {
            break;
        }
        approval_wait_decision(c->d, &seen, deadline - now);
    }
    if (st == status_ok) {
        approval_grant_json(c, r, id, &g, &c->out->body);
    }
    lang_clear(alloc_heap(), &auth_rec_access_grant_desc, &g);
    buf_drop(&m.device);
    buf_drop(&m.subject);
    return st;
}

struct approval_active {
    str subject;
    int64_t now_ms;
    bool sessions_only; // Azure's: only those naming a session
    struct buf keys;    // each grant's key, then a NUL
};

static bool approval_find_active(void *ctx, str key, uint64_t version, const void *msg) {
    (void)version;
    struct approval_active *a = ctx;
    const struct auth_rec_access_grant *g = msg;
    if (str_eq(g->machine_subject, a->subject) && str_eq(g->status, STR("approved")) && g->revoked_ms == 0 &&
        g->grant_expires_ms > a->now_ms && (!a->sessions_only || g->session.len > 0)) {
        buf_put(&a->keys, key);
        buf_put_byte(&a->keys, '\0');
    }
    return true;
}

struct approval_listed {
    struct buf id;
    struct buf session;
    struct buf scope;
    int64_t grant_expires_ms;
};

static int approval_later_first(const void *a, const void *b) {
    const struct approval_listed *x = a;
    const struct approval_listed *y = b;
    return x->grant_expires_ms < y->grant_expires_ms ? 1 : x->grant_expires_ms > y->grant_expires_ms ? -1 : 0;
}

// The machine's active grants of record r, the longest-lasting first, appended to the answer's
// array; *comma says whether one is written already.
STATUS static enum status approval_list_active(struct auth_device_call *c, enum auth_record r, str subject,
                                               bool *comma) {
    bool azure = r == auth_record_azure_grant;
    struct approval_active a = {.subject = subject, .now_ms = c->now * 1000, .sessions_only = azure};
    buf_init(&a.keys, alloc_heap());
    if (auth_store_each(c->d->store, r, STR(""), approval_find_active, &a, &c->err) != status_ok) {
        buf_drop(&a.keys);
        return auth_device_internal(c);
    }
    size_t count = 0;
    for (size_t i = 0; i < a.keys.len; i++) {
        count += a.keys.ptr[i] == '\0';
    }
    struct approval_listed *list = count > 0 ? ALLOC(alloc_heap(), struct approval_listed, count) : nullptr;
    size_t n = 0;
    enum status st = status_ok;
    str keys = buf_str(&a.keys);
    for (size_t i = 0; i < count && st == status_ok; i++) {
        size_t end = str_find(keys, STR("\0"));
        str key = str_slice(keys, 0, end);
        keys = str_slice(keys, end + 1, SIZE_MAX);
        struct auth_rec_access_grant g = {};
        uint64_t version = 0;
        bool found = false;
        if (auth_store_get(c->d->store, r, key, &g, &version, &found, &c->err) != status_ok) {
            st = auth_device_internal(c);
        } else if (found) {
            struct approval_listed *l = &list[n++];
            buf_init(&l->id, alloc_heap());
            buf_init(&l->session, alloc_heap());
            buf_init(&l->scope, alloc_heap());
            buf_put(&l->id, key);
            buf_put(&l->session, g.session);
            buf_put(&l->scope, g.scope);
            l->grant_expires_ms = g.grant_expires_ms;
        }
        lang_clear(alloc_heap(), &auth_rec_access_grant_desc, &g);
    }
    if (n > 1) {
        qsort(list, n, sizeof *list, approval_later_first);
    }
    for (size_t i = 0; i < n; i++) {
        if (st == status_ok) {
            if (*comma) {
                buf_put_byte(&c->out->body, ',');
            }
            *comma = true;
            struct auth_json j;
            auth_json_begin(&j, &c->out->body);
            auth_json_str(&j, "id", buf_str(&list[i].id));
            str kind = azure ? STR("azure") : list[i].scope.len == 0 ? STR("break-glass") : STR("scoped");
            auth_json_str(&j, "kind", kind);
            auth_json_str(&j, "session", buf_str(&list[i].session));
            auth_json_i64(&j, "grantExpiresAt", list[i].grant_expires_ms / 1000);
            if (!azure && list[i].scope.len > 0) {
                auth_json_str(&j, "scope", buf_str(&list[i].scope));
            }
            auth_json_end(&j);
        }
        buf_drop(&list[i].id);
        buf_drop(&list[i].session);
        buf_drop(&list[i].scope);
    }
    if (count > 0) {
        ALLOC_DROP(alloc_heap(), list, count);
    }
    buf_drop(&a.keys);
    return st;
}

// GET /api/break-glass/active[?include=azure]: the machine's approved, unexpired, unrevoked grants,
// a full one kind "break-glass" and a scoped one "scoped" with its scope; with include=azure, its
// Azure grants that name a session, kind "azure", after them.
STATUS static enum status approval_active(struct auth_device_call *c) {
    c->refused = "[break-glass] refused";
    c->failed = "[break-glass] failed";
    struct approval_machine m;
    buf_init(&m.subject, alloc_heap());
    buf_init(&m.device, alloc_heap());
    enum status st = approval_machine(c, &m);
    bool comma = false;
    if (st == status_ok) {
        buf_put_byte(&c->out->body, '[');
        st = approval_list_active(c, auth_record_break_glass_grant, buf_str(&m.subject), &comma);
    }
    if (st == status_ok && str_eq(approval_query(c, STR("include")), STR("azure"))) {
        st = approval_list_active(c, auth_record_azure_grant, buf_str(&m.subject), &comma);
    }
    if (st == status_ok) {
        buf_put_byte(&c->out->body, ']');
    }
    buf_drop(&m.device);
    buf_drop(&m.subject);
    return st;
}

// ---- agent devices

static str approval_agent_status(const struct auth_rec_agent_device_request *q, int64_t now) {
    if (str_eq(q->status, STR("pending")) && q->request_expires_ms <= now * 1000) {
        return STR("expired");
    }
    return q->status;
}

// The sponsor a machine subject (device:<owner>/<name>) names, or "" for one that isn't one.
static str approval_subject_owner(str subject) {
    if (!str_starts_with(subject, STR("device:"))) {
        return (str){};
    }
    str rest = str_slice(subject, 7, SIZE_MAX);
    size_t slash = str_find(rest, STR("/"));
    str name = slash < rest.len ? str_slice(rest, slash + 1, SIZE_MAX) : (str){};
    if (slash == 0 || slash >= rest.len || name.len == 0 || str_find(name, STR("/")) < name.len) {
        return (str){};
    }
    return str_slice(rest, 0, slash);
}

struct approval_same_key {
    str x;
    str y;
    bool found;
};

static bool approval_find_same_key(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    struct approval_same_key *f = ctx;
    const struct auth_rec_device *dev = msg;
    if (dev->revoked_ms != 0) {
        return true;
    }
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)dev->public_key_jwk.ptr, dev->public_key_jwk.len, YYJSON_READ_NOFLAG,
                                       &alc, nullptr);
    yyjson_val *k = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    yyjson_val *x = yyjson_obj_get(k, "x");
    yyjson_val *y = yyjson_obj_get(k, "y");
    f->found = f->found || (yyjson_is_str(x) && yyjson_is_str(y) && str_eq(auth_device_json_str(x), f->x) &&
                            str_eq(auth_device_json_str(y), f->y));
    yyjson_doc_free(doc);
    return !f->found;
}

// POST /api/agent-devices/requests: the PC asks for its agents' device, agent-<the PC>, with the
// public half of the agents' account's key.
STATUS static enum status approval_agent_request(struct auth_device_call *c) {
    c->refused = "agent device request refused";
    c->failed = "agent device request failed";
    struct approval_machine m;
    buf_init(&m.subject, alloc_heap());
    buf_init(&m.device, alloc_heap());
    struct buf name, jwk, id;
    buf_init(&name, alloc_heap());
    buf_init(&jwk, alloc_heap());
    buf_init(&id, alloc_heap());
    yyjson_doc *doc = nullptr;
    enum status st = approval_machine(c, &m);
    // The body is read before the name is checked, as TypeScript evaluated its arguments.
    if (st == status_ok) {
        st = auth_device_body(c, &doc);
    }
    if (st == status_ok && approval_is_agent(buf_str(&m.device))) {
        error_set(&c->err, "an agent device can't enroll another");
        st = auth_device_refuse(c, 403, "not_machine");
    }
    if (st == status_ok) {
        buf_put(&name, STR("agent-"));
        buf_put(&name, buf_str(&m.device));
        bool ok = name.len <= 63;
        for (size_t i = 0; ok && i < name.len; i++) {
            char ch = name.ptr[i];
            ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
        }
        if (!ok) {
            error_set(&c->err, "the PC's name is too long for an agent device");
            st = auth_device_refuse(c, 400, "invalid_request");
        }
    }
    yyjson_val *key = st == status_ok ? yyjson_obj_get(yyjson_doc_get_root(doc), "public_key_jwk") : nullptr;
    if (st == status_ok) {
        st = auth_device_enroll_key(c, key, &jwk);
    }
    if (st == status_ok) {
        struct approval_same_key same = {.x = auth_device_json_str(yyjson_obj_get(key, "x")),
                                         .y = auth_device_json_str(yyjson_obj_get(key, "y"))};
        if (auth_store_each(c->d->store, auth_record_device, STR(""), approval_find_same_key, &same, &c->err) !=
            status_ok) {
            st = auth_device_internal(c);
        } else if (same.found) {
            error_set(&c->err, "that key is already a device's: file the agents' account's own key (romaine-auth "
                               "agent-device key, run as that account)");
            st = auth_device_refuse(c, 400, "invalid_request");
        }
    }
    if (st == status_ok) {
        st = approval_new_id(c, "adr_", APPROVAL_ID_BYTES, &id);
    }
    int64_t expires_ms = (c->now + APPROVAL_AGENT_PENDING_S) * 1000;
    if (st == status_ok) {
        struct auth_rec_agent_device_request q = {.machine_subject = buf_str(&m.subject),
                                                  .pc_device = buf_str(&m.device),
                                                  .agent_name = buf_str(&name),
                                                  .public_key_jwk = buf_str(&jwk),
                                                  .status = STR("pending"),
                                                  .created_ms = c->now * 1000,
                                                  .request_expires_ms = expires_ms};
        bool stale = false;
        approval_put_one(c, auth_record_agent_device_request, buf_str(&id), 0, &q, &st, &stale);
        if (st == status_ok && stale) {
            error_set(&c->err, "a new request's id was taken");
            st = auth_device_internal(c);
        }
    }
    if (st == status_ok) {
        const struct logline_field fields[] = {
            {STR("id"), buf_str(&id)}, {STR("pc"), buf_str(&m.device)}, {STR("name"), buf_str(&name)}};
        approval_log(c, logline_level_info, "agent device requested", fields, sizeof fields / sizeof fields[0]);
        struct buf url;
        buf_init(&url, alloc_heap());
        buf_put(&url, buf_str(&c->d->public_url));
        buf_put(&url, STR("/agent-device/"));
        buf_put(&url, buf_str(&id));
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "id", buf_str(&id));
        auth_json_str(&j, "status", STR("pending"));
        auth_json_str(&j, "pc", buf_str(&m.device));
        auth_json_str(&j, "name", buf_str(&name));
        auth_json_str(&j, "approve_url", buf_str(&url));
        auth_json_i64(&j, "request_expires_at", expires_ms / 1000);
        auth_json_end(&j);
        buf_drop(&url);
    }
    yyjson_doc_free(doc);
    buf_drop(&id);
    buf_drop(&jwk);
    buf_drop(&name);
    buf_drop(&m.device);
    buf_drop(&m.subject);
    return st;
}

// An agent device request as the filing PC reads it; approved, with the registration the agents'
// account saves.
static void approval_agent_json(struct auth_device_call *c, str id, const struct auth_rec_agent_device_request *q,
                                struct buf *out) {
    str status = approval_agent_status(q, c->now);
    struct auth_json j;
    auth_json_begin(&j, out);
    auth_json_str(&j, "id", id);
    auth_json_str(&j, "status", status);
    auth_json_str(&j, "pc", q->pc_device);
    auth_json_str(&j, "name", q->agent_name);
    auth_json_i64(&j, "request_expires_at", q->request_expires_ms / 1000);
    approval_json_or_null(&j, "decided_by", q->decided_by_email);
    if (str_eq(status, STR("approved")) && q->device.len > 0) {
        str owner = approval_subject_owner(q->machine_subject);
        struct buf registration, subject;
        buf_init(&registration, alloc_heap());
        buf_init(&subject, alloc_heap());
        buf_format(&subject, "device:%.*s/%.*s", (int)owner.len, owner.ptr, (int)q->agent_name.len, q->agent_name.ptr);
        struct auth_json r;
        auth_json_begin(&r, &registration);
        auth_json_str(&r, "device_id", q->device);
        auth_json_str(&r, "name", q->agent_name);
        auth_json_str(&r, "token_url", buf_str(&c->d->token_url));
        auth_json_str(&r, "machine_subject", buf_str(&subject));
        auth_json_end(&r);
        auth_json_raw(&j, "registration", buf_str(&registration));
        buf_drop(&subject);
        buf_drop(&registration);
    }
    auth_json_end(&j);
}

// GET /api/agent-devices/requests/<id>, held open as a grant's is.
STATUS static enum status approval_agent_status_route(struct auth_device_call *c) {
    c->refused = "agent device request refused";
    c->failed = "agent device request failed";
    struct approval_machine m;
    buf_init(&m.subject, alloc_heap());
    buf_init(&m.device, alloc_heap());
    str id = approval_path_id(c);
    uint64_t wait_ms = approval_wait_ms(c);
    uint64_t deadline = platform_timer_ms() + wait_ms;
    uint64_t seen = approval_decisions(c->d);
    struct auth_rec_agent_device_request q = {};
    enum status st = approval_machine(c, &m);
    for (bool first = true; st == status_ok; first = false) {
        lang_clear(alloc_heap(), &auth_rec_agent_device_request_desc, &q);
        uint64_t version = 0;
        bool found = false;
        if (approval_id_ok(id, "adr_") &&
            auth_store_get(c->d->store, auth_record_agent_device_request, id, &q, &version, &found, &c->err) !=
                status_ok) {
            st = auth_device_internal(c);
            break;
        }
        if (first && (!found || !str_eq(q.machine_subject, buf_str(&m.subject)))) {
            error_set(&c->err, "no such request from this machine");
            st = auth_device_refuse(c, 404, "not_found");
            break;
        }
        uint64_t now = platform_timer_ms();
        if (!str_eq(approval_agent_status(&q, c->now), STR("pending")) || now >= deadline) {
            break;
        }
        approval_wait_decision(c->d, &seen, deadline - now);
    }
    if (st == status_ok) {
        approval_agent_json(c, id, &q, &c->out->body);
    }
    lang_clear(alloc_heap(), &auth_rec_agent_device_request_desc, &q);
    buf_drop(&m.device);
    buf_drop(&m.subject);
    return st;
}

// ---- decisions

// The hex SHA-256 of a request's fields as Go marshals a map of strings (sorted keys): what an
// approver's assertion carries as request_hash, written by the client's own code.
STATUS static enum status approval_hash(struct auth_device_call *c, const struct authclient_fields *fields,
                                        struct buf *out) {
    struct buf json;
    buf_init(&json, alloc_heap());
    authclient_fields_json(fields, &json);
    uint8_t digest[32];
    size_t len = 0;
    enum status st = status_ok;
    if (netclient_crypto_start(&c->err) != status_ok ||
        psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)json.ptr, json.len, digest, sizeof digest, &len) !=
            PSA_SUCCESS) {
        error_set(&c->err, "the request couldn't be hashed");
        st = auth_device_internal(c);
    }
    for (size_t i = 0; st == status_ok && i < len; i++) {
        buf_format(out, "%02x", digest[i]);
    }
    buf_drop(&json);
    return st;
}

// The approver: the assertion's device, one on the approver list under its own name, whose sponsor
// is an administrator now; the sponsor into *sponsor and the device's name into c->device.
STATUS static enum status approval_approver(struct auth_device_call *c, yyjson_val *assertion, str audience, str hash,
                                            struct auth_rec_device *dev, struct auth_rec_user *sponsor) {
    struct buf dev_id;
    buf_init(&dev_id, alloc_heap());
    enum status st = auth_device_check_assertion(c, assertion, audience, hash, dev, &dev_id);
    bool listed = false;
    str list = buf_str(&c->d->approvers);
    while (st == status_ok && list.len > 0 && !listed) {
        size_t a = str_find(list, STR("\0"));
        str id = str_slice(list, 0, a);
        list = str_slice(list, a + 1, SIZE_MAX);
        size_t b = str_find(list, STR("\0"));
        str name = str_slice(list, 0, b);
        list = str_slice(list, b + 1, SIZE_MAX);
        listed = str_eq(id, buf_str(&dev_id)) && str_eq(name, dev->name);
    }
    if (st == status_ok && !listed) {
        error_set(&c->err, "%.*s isn't a device that may decide approval requests", (int)dev->name.len,
                  dev->name.ptr);
        st = auth_device_refuse(c, 403, "not_approver");
    }
    uint64_t version = 0;
    bool found = false;
    if (st == status_ok &&
        auth_store_get(c->d->store, auth_record_user, dev->user, sponsor, &version, &found, &c->err) != status_ok) {
        st = auth_device_internal(c);
    }
    if (st == status_ok && (!found || !str_eq(sponsor->role, STR("admin")))) {
        error_set(&c->err, "%.*s's sponsor isn't an administrator", (int)dev->name.len, dev->name.ptr);
        st = auth_device_refuse(c, 403, "not_approver");
    }
    buf_drop(&dev_id);
    return st;
}

// Nothing changed: the request was no longer pending. 409, with its status.
static void approval_not_pending(struct auth_device_call *c, str status) {
    c->out->status = 409;
    buf_clear(&c->out->body);
    struct buf words;
    buf_init(&words, alloc_heap());
    buf_format(&words, "nothing changed: the request is %.*s", (int)status.len, status.ptr);
    struct auth_json j;
    auth_json_begin(&j, &c->out->body);
    auth_json_str(&j, "error", buf_str(&words));
    auth_json_str(&j, "reason", STR("not_pending"));
    auth_json_str(&j, "status", status);
    auth_json_end(&j);
    const struct logline_field fields[] = {{STR("action"), STR("decide")}, {STR("status"), status}};
    approval_log(c, logline_level_warn, "approval decision refused", fields, 2);
    buf_drop(&words);
}

// What a decision left: whether it changed the request (false: it was no longer pending), the
// status the answer gives (the record's, or as of now when unchanged) and the grant's end.
struct approval_outcome {
    bool changed;
    str status;
    int64_t grant_expires_ms;
};

// Decides an Azure or break-glass request still pending; *g is the request as it was read.
STATUS static enum status approval_decide_grant(struct auth_device_call *c, enum auth_record r, str id, bool approve,
                                                str email, struct auth_rec_access_grant *g,
                                                struct approval_outcome *o) {
    for (size_t attempt = 0; attempt < AUTH_DEVICE_TRIES; attempt++) {
        lang_clear(alloc_heap(), &auth_rec_access_grant_desc, g);
        *g = (struct auth_rec_access_grant){};
        uint64_t version = 0;
        bool found = false;
        if (auth_store_get(c->d->store, r, id, g, &version, &found, &c->err) != status_ok) {
            return auth_device_internal(c);
        }
        if (!found) {
            error_set(&c->err, r == auth_record_azure_grant ? "no Azure access request has that id"
                                                            : "no break-glass request has that id");
            return auth_device_refuse(c, 404, "not_found");
        }
        if (!str_eq(approval_status(g, c->now), STR("pending"))) {
            *o = (struct approval_outcome){.status = approval_status(g, c->now),
                                           .grant_expires_ms = g->grant_expires_ms};
            return status_ok;
        }
        // The record owns what it read; the decision's words are lent for the write.
        struct auth_rec_access_grant next = *g;
        next.status = approve ? STR("approved") : STR("denied");
        next.decided_ms = c->now * 1000;
        next.decided_by_email = email;
        next.grant_expires_ms = approve ? (c->now + (int64_t)g->minutes * 60) * 1000 : g->grant_expires_ms;
        bool stale = false;
        enum status st = status_ok;
        approval_put_one(c, r, id, version, &next, &st, &stale);
        if (st != status_ok) {
            return st;
        }
        if (!stale) {
            *o = (struct approval_outcome){.changed = true, .status = next.status,
                                           .grant_expires_ms = next.grant_expires_ms};
            return status_ok;
        }
    }
    error_set(&c->err, "the request's record kept changing");
    return auth_device_internal(c);
}

// Decides an agent device request still pending. Approving it makes the agent's device from the
// request's key under the PC's sponsor (whose account must still be approved), revokes any live
// device of that name of the sponsor's, and makes its machine account, in the one change that
// marks the request. *q is the request as it was read; the new device's id goes in device_id.
STATUS static enum status approval_decide_agent(struct auth_device_call *c, str id, bool approve, str email,
                                                struct auth_rec_agent_device_request *q, struct buf *device_id,
                                                struct approval_outcome *o) {
    for (size_t attempt = 0; attempt < AUTH_DEVICE_TRIES; attempt++) {
        lang_clear(alloc_heap(), &auth_rec_agent_device_request_desc, q);
        *q = (struct auth_rec_agent_device_request){};
        uint64_t version = 0;
        bool found = false;
        if (auth_store_get(c->d->store, auth_record_agent_device_request, id, q, &version, &found, &c->err) !=
            status_ok) {
            return auth_device_internal(c);
        }
        if (!found) {
            error_set(&c->err, "no agent device request has that id");
            return auth_device_refuse(c, 404, "not_found");
        }
        if (!str_eq(approval_agent_status(q, c->now), STR("pending"))) {
            *o = (struct approval_outcome){.status = approval_agent_status(q, c->now)};
            return status_ok;
        }
        struct auth_rec_agent_device_request next = *q;
        next.status = approve ? STR("approved") : STR("denied");
        next.decided_ms = c->now * 1000;
        next.decided_by_email = email;
        struct auth_store_put put = {
            .record = auth_record_agent_device_request, .key = id, .version = version, .msg = &next};
        bool stale = false;
        enum status st = status_ok;
        if (!approve) {
            st = auth_device_change(c, &put, 1, &stale);
        } else {
            str owner = approval_subject_owner(q->machine_subject);
            if (owner.len == 0) {
                error_set(&c->err, "a home machine's token is required");
                return auth_device_refuse(c, 403, "not_machine");
            }
            struct auth_rec_user sponsor = {};
            st = auth_device_approved_user(c, owner, &sponsor);
            lang_clear(alloc_heap(), &auth_rec_user_desc, &sponsor);
            buf_clear(device_id);
            if (st == status_ok) {
                st = approval_new_id(c, "dev_", APPROVAL_DEVICE_ID_BYTES, device_id);
            }
            struct auth_device_identity m = {};
            if (st == status_ok) {
                st = auth_device_identity_of(c, owner, q->agent_name, &m);
            }
            if (st == status_ok) {
                next.device = buf_str(device_id);
                st = auth_device_enroll_try(c, owner, q->agent_name, buf_str(device_id), q->public_key_jwk, &m, &put,
                                       &stale);
            }
            auth_device_identity_drop(&m);
        }
        if (st != status_ok) {
            return st;
        }
        if (!stale) {
            *o = (struct approval_outcome){.changed = true, .status = next.status};
            return status_ok;
        }
    }
    error_set(&c->err, "the request's record kept changing");
    return auth_device_internal(c);
}

static const struct {
    const char *kind;
    const char *prefix;
    enum auth_record record;
} approval_kinds[] = {
    {"break-glass", "bg_", auth_record_break_glass_grant},
    {"azure-access", "aza_", auth_record_azure_grant},
    {"agent-device", "adr_", auth_record_agent_device_request},
};

// POST /api/approvals/decide: { kind, id, decision, assertion } from an approver device, decided
// as its sponsor; answered { kind, id, status, decidedBy, grantExpiresAt }.
STATUS static enum status approval_decide(struct auth_device_call *c) {
    c->refused = "approval decision refused";
    c->failed = "approval decision failed";
    yyjson_doc *doc = nullptr;
    enum status st = auth_device_body(c, &doc);
    yyjson_val *body = st == status_ok ? yyjson_doc_get_root(doc) : nullptr;
    size_t k = sizeof approval_kinds / sizeof approval_kinds[0];
    str kind = auth_device_json_str(yyjson_obj_get(body, "kind"));
    for (size_t i = 0; st == status_ok && i < sizeof approval_kinds / sizeof approval_kinds[0]; i++) {
        if (str_eq(kind, str_from(approval_kinds[i].kind))) {
            k = i;
        }
    }
    str decision = auth_device_json_str(yyjson_obj_get(body, "decision"));
    str id = auth_device_json_str(yyjson_obj_get(body, "id"));
    if (st == status_ok && k == sizeof approval_kinds / sizeof approval_kinds[0]) {
        error_set(&c->err, "kind must be \"break-glass\", \"azure-access\" or \"agent-device\"");
        st = auth_device_refuse(c, 400, "invalid_request");
    } else if (st == status_ok && !str_eq(decision, STR("approve")) && !str_eq(decision, STR("deny"))) {
        error_set(&c->err, "decision must be \"approve\" or \"deny\"");
        st = auth_device_refuse(c, 400, "invalid_request");
    } else if (st == status_ok && !approval_id_ok(id, approval_kinds[k].prefix)) {
        error_set(&c->err, "id isn't a %s request id", approval_kinds[k].kind);
        st = auth_device_refuse(c, 400, "invalid_request");
    }
    struct buf hash;
    buf_init(&hash, alloc_heap());
    if (st == status_ok) {
        struct authclient_fields fields = {};
        authclient_fields_set(&fields, STR("decision"), decision);
        authclient_fields_set(&fields, STR("id"), id);
        authclient_fields_set(&fields, STR("kind"), kind);
        st = approval_hash(c, &fields, &hash);
        authclient_fields_drop(&fields);
    }
    struct auth_rec_device dev = {};
    struct auth_rec_user sponsor = {};
    if (st == status_ok) {
        st = approval_approver(c, yyjson_obj_get(body, "assertion"), buf_str(&c->d->decide_url), buf_str(&hash), &dev,
                               &sponsor);
    }
    bool approve = str_eq(decision, STR("approve"));
    struct approval_outcome o = {};
    struct auth_rec_access_grant g = {};
    struct auth_rec_agent_device_request q = {};
    struct buf device_id;
    buf_init(&device_id, alloc_heap());
    bool agent = st == status_ok && approval_kinds[k].record == auth_record_agent_device_request;
    if (st == status_ok) {
        st = agent ? approval_decide_agent(c, id, approve, sponsor.email, &q, &device_id, &o)
                   : approval_decide_grant(c, approval_kinds[k].record, id, approve, sponsor.email, &g, &o);
    }
    if (st == status_ok && !o.changed) {
        approval_not_pending(c, o.status);
    } else if (st == status_ok) {
        approval_notify(c->d);
        if (agent) {
            const struct logline_field fields[] = {
                {STR("id"), id},           {STR("pc"), q.pc_device},          {STR("name"), q.agent_name},
                {STR("device_id"), buf_str(&device_id)}, {STR("administrator"), sponsor.email},
                {STR("approver"), dev.name},
            };
            approval_log(c, logline_level_info, approve ? "agent device approved" : "agent device denied", fields,
                         sizeof fields / sizeof fields[0]);
        } else {
            bool bg = approval_kinds[k].record == auth_record_break_glass_grant;
            const struct logline_field fields[] = {
                {STR("id"), id},
                {STR("decision"), decision},
                {STR("device"), g.device_name},
                {STR("session"), g.session},
                {STR("administrator"), sponsor.email},
                {STR("approver"), dev.name},
                {STR("scope"), g.scope.len > 0 ? g.scope : STR("full")},
            };
            approval_log(c, logline_level_info,
                         !bg ? "azure access decided" : approve ? "[break-glass] approved" : "[break-glass] denied",
                         fields, bg ? 7 : 6);
        }
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "kind", kind);
        auth_json_str(&j, "id", id);
        auth_json_str(&j, "status", o.status);
        auth_json_str(&j, "decidedBy", sponsor.email);
        approval_json_time(&j, "grantExpiresAt", agent ? 0 : o.grant_expires_ms);
        auth_json_end(&j);
    }
    buf_drop(&device_id);
    lang_clear(alloc_heap(), &auth_rec_agent_device_request_desc, &q);
    lang_clear(alloc_heap(), &auth_rec_access_grant_desc, &g);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &sponsor);
    lang_clear(alloc_heap(), &auth_rec_device_desc, &dev);
    buf_drop(&hash);
    yyjson_doc_free(doc);
    return st;
}

// POST /api/approvals/give: { kind: "break-glass", session, minutes, assertion } from an approver
// device; an approved full grant for that session on the device's own machine, at once, decided
// by its sponsor. Answered { kind, id, status, session, grantExpiresAt }.
STATUS static enum status approval_give(struct auth_device_call *c) {
    c->refused = "[break-glass] give refused";
    c->failed = "[break-glass] give failed";
    yyjson_doc *doc = nullptr;
    enum status st = auth_device_body(c, &doc);
    yyjson_val *body = st == status_ok ? yyjson_doc_get_root(doc) : nullptr;
    struct buf session;
    buf_init(&session, alloc_heap());
    if (st == status_ok && !str_eq(auth_device_json_str(yyjson_obj_get(body, "kind")), STR("break-glass"))) {
        error_set(&c->err, "kind must be \"break-glass\"");
        st = auth_device_refuse(c, 400, "invalid_request");
    }
    if (st == status_ok) {
        st = approval_session(c, yyjson_obj_get(body, "session"), &session);
    }
    int64_t minutes = 0;
    yyjson_val *mv = st == status_ok ? yyjson_obj_get(body, "minutes") : nullptr;
    if (st == status_ok && (!yyjson_is_num(mv) || !approval_whole(mv, &minutes) ||
                            minutes < APPROVAL_MIN_MINUTES || minutes > APPROVAL_MAX_MINUTES)) {
        error_set(&c->err, "minutes must be a whole number from %lld to %lld", (long long)APPROVAL_MIN_MINUTES,
                  (long long)APPROVAL_MAX_MINUTES);
        st = auth_device_refuse(c, 400, "invalid_request");
    }
    struct buf hash, mins;
    buf_init(&hash, alloc_heap());
    buf_init(&mins, alloc_heap());
    if (st == status_ok) {
        buf_format(&mins, "%lld", (long long)minutes);
        struct authclient_fields fields = {};
        authclient_fields_set(&fields, STR("kind"), STR("break-glass"));
        authclient_fields_set(&fields, STR("minutes"), buf_str(&mins));
        authclient_fields_set(&fields, STR("session"), buf_str(&session));
        st = approval_hash(c, &fields, &hash);
        authclient_fields_drop(&fields);
    }
    struct auth_rec_device dev = {};
    struct auth_rec_user sponsor = {};
    if (st == status_ok) {
        st = approval_approver(c, yyjson_obj_get(body, "assertion"), buf_str(&c->d->give_url), buf_str(&hash), &dev,
                               &sponsor);
    }
    struct buf id, subject;
    buf_init(&id, alloc_heap());
    buf_init(&subject, alloc_heap());
    if (st == status_ok) {
        st = approval_new_id(c, "bg_", APPROVAL_ID_BYTES, &id);
    }
    int64_t now_ms = c->now * 1000;
    int64_t ends_ms = now_ms + minutes * 60 * 1000;
    if (st == status_ok) {
        buf_format(&subject, "device:%.*s/%.*s", (int)dev.user.len, dev.user.ptr, (int)dev.name.len, dev.name.ptr);
        struct auth_rec_access_grant g = {.machine_subject = buf_str(&subject),
                                          .device_name = dev.name,
                                          .session = buf_str(&session),
                                          .reason = STR("given by Nelson"),
                                          .minutes = (int32_t)minutes,
                                          .status = STR("approved"),
                                          .created_ms = now_ms,
                                          .request_expires_ms = now_ms,
                                          .decided_ms = now_ms,
                                          .decided_by_email = sponsor.email,
                                          .grant_expires_ms = ends_ms};
        bool stale = false;
        approval_put_one(c, auth_record_break_glass_grant, buf_str(&id), 0, &g, &st, &stale);
        if (st == status_ok && stale) {
            error_set(&c->err, "a new grant's id was taken");
            st = auth_device_internal(c);
        }
    }
    if (st == status_ok) {
        const struct logline_field fields[] = {
            {STR("id"), buf_str(&id)},      {STR("device"), dev.name},
            {STR("session"), buf_str(&session)}, {STR("minutes"), buf_str(&mins)},
            {STR("administrator"), sponsor.email}, {STR("approver"), dev.name},
        };
        approval_log(c, logline_level_info, "[break-glass] given", fields, sizeof fields / sizeof fields[0]);
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "kind", STR("break-glass"));
        auth_json_str(&j, "id", buf_str(&id));
        auth_json_str(&j, "status", STR("approved"));
        auth_json_str(&j, "session", buf_str(&session));
        auth_json_i64(&j, "grantExpiresAt", ends_ms / 1000);
        auth_json_end(&j);
    }
    buf_drop(&subject);
    buf_drop(&id);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &sponsor);
    lang_clear(alloc_heap(), &auth_rec_device_desc, &dev);
    buf_drop(&mins);
    buf_drop(&hash);
    buf_drop(&session);
    yyjson_doc_free(doc);
    return st;
}


// ---- The approval pages (piece 8d; server.ts's /azure-access/:id, /break-glass/:id and
// /agent-device/:id): an administrator reviews a request in the browser and decides it there.

// The page's admin, by session (or, but for the agent device page, by an admin's token), into
// email: true when there is one; otherwise answered as server.ts did: a GET is sent to sign in and
// back, a POST refused 401, anyone else's 403.
static bool approval_page_gate(struct auth_device_call *c, bool session_only, struct buf *email, enum status *st) {
    struct buf user, back;
    buf_init(&user, alloc_heap());
    buf_init(&back, alloc_heap());
    uint16_t gate = auth_admin_gate(c->d->store, c->d->sessions, session_only ? nullptr : c->d->users, c->req, c->out,
                                    &user, email, &c->err);
    bool post = str_eq(c->req->method, STR("POST"));
    if (gate == 500) {
        *st = auth_device_internal(c);
    } else if (gate == 302 && !post) {
        // pcSignInPath: PC sign-in first, then back to this same page.
        buf_put(&back, STR("/pc-sign-in?callbackURL="));
        auth_query_escape(&back, c->req->path);
        c->out->status = 302;
        c->out->content_type = STR("");
        buf_clear(&c->out->body);
        auth_answer_field(c->out, STR("Location"), buf_str(&back));
    } else if (gate != 0) {
        c->out->status = gate == 302 ? 401 : 403;
        c->out->content_type = STR("text/plain; charset=utf-8");
        buf_clear(&c->out->body);
        buf_put(&c->out->body, STR("forbidden"));
    }
    buf_drop(&back);
    buf_drop(&user);
    return gate == 0;
}

static void approval_page_text(struct auth_device_call *c, uint16_t status, str text) {
    c->out->status = status;
    c->out->content_type = STR("text/plain; charset=utf-8");
    buf_clear(&c->out->body);
    buf_put(&c->out->body, text);
}

// A time as "HH:MM UTC".
static void approval_hhmm(struct buf *out, int64_t ms) {
    int64_t year = 0;
    int month = 0, day = 0, hour = 0, minute = 0, second = 0;
    auth_civil(ms / 1000, &year, &month, &day, &hour, &minute, &second);
    buf_format(out, "%02d:%02d UTC", hour, minute);
}

static void approval_row(struct buf *grid, const char *label, str value) {
    buf_format(grid, "\n              <label>%s</label>\n              <input readonly value=\"", label);
    auth_pages_escape(grid, value);
    buf_put(grid, STR("\" />"));
}

static void approval_button(struct buf *actions, const char *decision, str label, str meta) {
    buf_format(actions, "\n            <button class=\"signin-btn\" type=\"submit\" name=\"decision\" value=\"%s\">\n"
                        "              <span class=\"signin-label\">", decision);
    auth_pages_escape(actions, label);
    buf_put(actions, STR("</span>\n              <span class=\"signin-meta\">"));
    auth_pages_escape(actions, meta);
    buf_put(actions, STR("</span>\n            </button>"));
}

static void approval_form_open(struct buf *actions, const char *base, str id) {
    buf_format(actions, "<form class=\"signin-stack\" method=\"POST\" action=\"/%s/", base);
    auth_pages_escape(actions, id);
    buf_put(actions, STR("\">"));
}

// What a break-glass grant lets its session do (breakGlassAccess): a scoped one only its scope, and
// the cluster token only when that scope is "cluster".
static void approval_bg_access(const struct auth_rec_access_grant *g, struct buf *out) {
    if (g->scope.len == 0) {
        buf_put(out, STR("past owner-guard for every service, and cluster-admin on the home cluster"));
    } else if (str_eq(g->scope, STR("cluster"))) {
        buf_put(out, STR("kubectl and helm on the home cluster past owner-guard, as cluster-admin"));
    } else {
        buf_put(out, g->scope);
        buf_put(out, STR(" past owner-guard, and nothing else"));
    }
}

// What an Azure or break-glass page says of its grant (azureAccessMessage, breakGlassMessage).
static void approval_grant_message(const struct auth_rec_access_grant *g, bool bg, str status, struct buf *out) {
    struct buf until;
    buf_init(&until, alloc_heap());
    if (g->grant_expires_ms != 0) {
        approval_hhmm(&until, g->grant_expires_ms);
    }
    str device = g->device_name, by = g->decided_by_email, scope = g->scope;
    int minutes = (int)g->minutes;
    if (str_eq(status, STR("pending")) && !bg) {
        if (g->session.len > 0) {
            buf_format(out, "A Claude session on %.*s is asking for Azure access for %d minutes, and to run az "
                            "and kubectl itself while it lasts.",(int)device.len, device.ptr, minutes);
        } else {
            buf_format(out, "%.*s is asking for Azure access for %d minutes.", (int)device.len, device.ptr, minutes);
        }
    } else if (str_eq(status, STR("pending"))) {
        if (scope.len == 0) {
            buf_format(out, "A Claude session on %.*s is asking for full break-glass, cluster-admin on the home "
                            "cluster included, for %d minutes.",(int)device.len, device.ptr, minutes);
        } else {
            buf_format(out, "A Claude session on %.*s is asking for %.*s for %d minutes.", (int)device.len, device.ptr,
                       (int)scope.len, scope.ptr, minutes);
        }
    } else if (str_eq(status, STR("approved")) && !bg) {
        buf_format(out, "Approved by %.*s: %.*s has Azure access until %.*s.", (int)by.len, by.ptr, (int)device.len,
                   device.ptr, (int)until.len, (const char *)until.ptr);
    } else if (str_eq(status, STR("approved"))) {
        buf_format(out, "Approved by %.*s: the session on %.*s has ", (int)by.len, by.ptr, (int)device.len, device.ptr);
        approval_bg_access(g, out);
        buf_format(out, ", until %.*s.", (int)until.len, (const char *)until.ptr);
    } else if (str_eq(status, STR("denied"))) {
        buf_format(out, "Denied by %.*s.", (int)by.len, by.ptr);
    } else if (str_eq(status, STR("revoked")) && !bg) {
        buf_format(out, "Revoked by %.*s: no new Azure sign-ins. One already made lasts until its token ends, within "
                        "the hour.", (int)by.len, by.ptr);
    } else if (str_eq(status, STR("revoked")) && (scope.len == 0 || str_eq(scope, STR("cluster")))) {
        buf_format(out, "Revoked by %.*s: owner-guard is back and no new cluster tokens are signed. One already signed "
                        "lasts until it ends, within 10 minutes.", (int)by.len, by.ptr);
    } else if (str_eq(status, STR("revoked"))) {
        buf_format(out, "Revoked by %.*s: owner-guard refuses %.*s again.", (int)by.len, by.ptr, (int)scope.len,
                   scope.ptr);
    } else if (g->grant_expires_ms != 0) {
        buf_format(out, "This grant ended at %.*s.", (int)until.len, (const char *)until.ptr);
    } else {
        buf_put(out, STR("This request expired without a decision."));
    }
    buf_drop(&until);
}

// The Azure or break-glass page: the grant g (nullptr: none has that link), with words before the
// message ("Nothing changed: ") or the message alone.
static void approval_grant_page(struct auth_device_call *c, uint16_t status, bool bg, str id,
                                const struct auth_rec_access_grant *g, const char *lead) {
    struct buf message, grid, actions, access, minutes, heading;
    struct buf *bufs[] = {&message, &grid, &actions, &access, &minutes, &heading};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    str now_status = g != nullptr ? approval_status(g, c->now) : STR("");
    if (g == nullptr) {
        buf_put(&message, bg ? STR("No break-glass request has that link.")
                              : STR("No Azure access request has that link."));
    } else {
        buf_put(&message, str_from(lead));
        approval_grant_message(g, bg, now_status, &message);
        buf_format(&minutes, "%d minutes", (int)g->minutes);
        if (bg) {
            approval_bg_access(g, &access);
        } else {
            buf_put(&access, STR("the azure-access identity: Contributor, Key Vault secrets, Cosmos data and AKS"));
            if (g->session.len > 0) {
                buf_put(&access, STR("; az and kubectl past owner-guard for this session"));
            }
        }
        buf_put(&grid, STR("<div class=\"admin-card\">\n            <div class=\"admin-grid\">"));
        if (bg) {
            approval_row(&grid, "Scope", g->scope.len > 0 ? g->scope : STR("full break-glass"));
        }
        approval_row(&grid, "Machine", g->device_name);
        if (bg || g->session.len > 0) {
            approval_row(&grid, "Session", g->session);
        }
        buf_put(&grid, STR("\n              <label>Reason</label>\n              <textarea readonly rows=\"4\">"));
        auth_pages_escape(&grid, g->reason);
        buf_put(&grid, STR("</textarea>"));
        approval_row(&grid, "Duration", buf_str(&minutes));
        approval_row(&grid, "Status", now_status);
        approval_row(&grid, "Access", buf_str(&access));
        buf_put(&grid, STR("\n            </div>\n          </div>"));
        buf_clear(&minutes);
        buf_format(&minutes, "%d min", (int)g->minutes);
        if (str_eq(now_status, STR("pending"))) {
            approval_form_open(&actions, bg ? "break-glass" : "azure-access", id);
            if (!bg) {
                buf_put(&heading, STR("Approve Azure access"));
            } else if (g->scope.len > 0) {
                buf_put(&heading, STR("Approve "));
                buf_put(&heading, g->scope);
            } else {
                buf_put(&heading, STR("Approve break-glass"));
            }
            approval_button(&actions, "approve", buf_str(&heading), buf_str(&minutes));
            approval_button(&actions, "deny", STR("Deny request"), STR("cancel"));
            buf_put(&actions, STR("\n          </form>"));
        } else if (str_eq(now_status, STR("approved"))) {
            approval_form_open(&actions, bg ? "break-glass" : "azure-access", id);
            approval_button(&actions, "revoke", STR("Revoke now"),
                            bg ? STR("ends the grant") : STR("ends new sign-ins"));
            buf_put(&actions, STR("\n          </form>"));
        }
    }
    bool scoped = bg && g != nullptr && g->scope.len > 0;
    auth_pages_decision(c->out, status,
                        &(struct auth_page_decision){
                            .title = bg ? STR("Break-glass - auth.romaine.life")
                                        : STR("Azure access - auth.romaine.life"),
                            .heading = !bg ? STR("Azure access") : scoped ? g->scope : STR("Break-glass"),
                            .subtitle = !bg      ? STR("A home machine's request")
                                        : scoped ? STR("A Claude session's scoped request")
                                                 : STR("A Claude session's request"),
                            .message = buf_str(&message),
                            .grid = buf_str(&grid),
                            .actions = buf_str(&actions),
                        });
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
}

// Revokes an approved grant still approved (revoke on the page); *g is the grant as it was read.
STATUS static enum status approval_revoke(struct auth_device_call *c, enum auth_record r, str id, str email,
                                          struct auth_rec_access_grant *g, bool *changed) {
    *changed = false;
    for (size_t attempt = 0; attempt < AUTH_DEVICE_TRIES; attempt++) {
        lang_clear(alloc_heap(), &auth_rec_access_grant_desc, g);
        *g = (struct auth_rec_access_grant){};
        uint64_t version = 0;
        bool found = false;
        if (auth_store_get(c->d->store, r, id, g, &version, &found, &c->err) != status_ok) {
            return auth_device_internal(c);
        }
        if (!found || !str_eq(g->status, STR("approved"))) {
            return status_ok;
        }
        struct auth_rec_access_grant next = *g;
        next.status = STR("revoked");
        next.revoked_ms = c->now * 1000;
        next.decided_by_email = email;
        bool stale = false;
        enum status st = status_ok;
        approval_put_one(c, r, id, version, &next, &st, &stale);
        if (st != status_ok) {
            return st;
        }
        if (!stale) {
            *changed = true;
            return status_ok;
        }
    }
    error_set(&c->err, "the request's record kept changing");
    return auth_device_internal(c);
}

// GET and POST /azure-access/<id> and /break-glass/<id>.
STATUS static enum status approval_grant_page_route(struct auth_device_call *c, enum auth_record r) {
    bool bg = r == auth_record_break_glass_grant;
    struct buf email, decision;
    buf_init(&email, alloc_heap());
    buf_init(&decision, alloc_heap());
    enum status st = status_ok;
    str id = approval_path_id(c);
    bool post = str_eq(c->req->method, STR("POST"));
    struct auth_rec_access_grant g = {};
    struct auth_rec_access_grant latest = {};
    bool found = false;
    uint64_t version = 0;
    if (!approval_page_gate(c, false, &email, &st)) {
        // answered
    } else if (post && (!serve_query_get(c->req->body, STR("decision"), &decision) ||
                        (!str_eq(buf_str(&decision), STR("approve")) && !str_eq(buf_str(&decision), STR("deny")) &&
                         !str_eq(buf_str(&decision), STR("revoke"))))) {
        approval_page_text(c, 400, STR("invalid decision"));
    } else if (approval_id_ok(id, bg ? "bg_" : "aza_") &&
               auth_store_get(c->d->store, r, id, &g, &version, &found, &c->err) != status_ok) {
        st = auth_device_internal(c);
    } else if (!found) {
        approval_grant_page(c, 404, bg, id, nullptr, "");
    } else if (!post) {
        approval_grant_page(c, 200, bg, id, &g, "");
    } else {
        str d = buf_str(&decision);
        bool changed = false;
        struct approval_outcome o = {};
        if (str_eq(d, STR("revoke"))) {
            if (str_eq(approval_status(&g, c->now), STR("approved"))) {
                st = approval_revoke(c, r, id, buf_str(&email), &latest, &changed);
            }
        } else {
            st = approval_decide_grant(c, r, id, str_eq(d, STR("approve")), buf_str(&email), &latest, &o);
            changed = o.changed;
        }
        if (st == status_ok && changed) {
            approval_notify(c->d);
            const struct logline_field fields[] = {
                {STR("id"), id},
                {STR("decision"), d},
                {STR("device"), g.device_name},
                {STR("administrator"), buf_str(&email)},
                {STR("session"), g.session},
                {STR("scope"), g.scope.len > 0 ? g.scope : STR("full")},
            };
            const char *msg = !bg                         ? "azure access decided"
                              : str_eq(d, STR("approve")) ? "[break-glass] approved"
                              : str_eq(d, STR("deny"))    ? "[break-glass] denied"
                                                          : "[break-glass] revoked";
            approval_log(c, logline_level_info, msg, fields, bg ? 6 : 4);
        }
        // The record as it is now, or the one first read when it has gone.
        bool there = false;
        lang_clear(alloc_heap(), &auth_rec_access_grant_desc, &latest);
        latest = (struct auth_rec_access_grant){};
        if (st == status_ok && auth_store_get(c->d->store, r, id, &latest, &version, &there, &c->err) != status_ok) {
            st = auth_device_internal(c);
        }
        if (st == status_ok) {
            approval_grant_page(c, changed ? 200 : 409, bg, id, there ? &latest : &g,
                                changed ? "" : "Nothing changed: ");
        }
    }
    lang_clear(alloc_heap(), &auth_rec_access_grant_desc, &latest);
    lang_clear(alloc_heap(), &auth_rec_access_grant_desc, &g);
    buf_drop(&decision);
    buf_drop(&email);
    return st;
}

// The JWK thumbprint (RFC 7638) of an agent's EC key, as the page shows it: SHA-256 of its
// required members in order, base64url. "" when the key doesn't parse.
static void approval_thumbprint(str jwk, struct buf *out) {
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)jwk.ptr, jwk.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *root = yyjson_doc_get_root(doc);
    struct buf json;
    buf_init(&json, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &json);
    static const char *const members[] = {"crv", "kty", "x", "y"};
    for (size_t i = 0; i < sizeof members / sizeof members[0]; i++) {
        auth_json_str(&j, members[i], auth_device_json_str(yyjson_obj_get(root, members[i])));
    }
    auth_json_end(&j);
    uint8_t digest[32];
    size_t len = 0;
    if (yyjson_is_obj(root) && psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)json.ptr, json.len, digest,
                                                sizeof digest, &len) == PSA_SUCCESS) {
        auth_base64(out, digest, len, true);
    }
    buf_drop(&json);
    yyjson_doc_free(doc);
}

// What the agent device page says of its request (agentDeviceMessage).
static void approval_agent_message(const struct auth_rec_agent_device_request *q, str status, struct buf *out) {
    str pc = q->pc_device, name = q->agent_name, by = q->decided_by_email;
    if (str_eq(status, STR("pending"))) {
        buf_format(out, "%.*s is asking to enroll %.*s: the Claude agents' own account on %.*s (ROMAINE\\claude), "
                        "with a key of its own. Approving replaces any earlier %.*s.",
                   (int)pc.len, pc.ptr, (int)name.len, name.ptr, (int)pc.len, pc.ptr, (int)name.len, name.ptr);
    } else if (str_eq(status, STR("approved"))) {
        buf_format(out, "Approved by %.*s: %.*s is enrolled. It signs in as itself, and its SSH certificates log "
                        "in only "
                        "as " AUTH_AGENT_SSH_LOGIN ", where a grant names one.", (int)by.len, by.ptr, (int)name.len,
                   name.ptr);
    } else if (str_eq(status, STR("denied"))) {
        buf_format(out, "Denied by %.*s.", (int)by.len, by.ptr);
    } else {
        buf_put(out, STR("This request expired without a decision."));
    }
}

static void approval_agent_page(struct auth_device_call *c, uint16_t status, str id,
                                const struct auth_rec_agent_device_request *q, str lead, bool lead_only) {
    struct buf message, grid, actions, thumbprint, label;
    struct buf *bufs[] = {&message, &grid, &actions, &thumbprint, &label};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    if (q == nullptr) {
        buf_put(&message, STR("No agent device request has that link."));
    } else {
        str now_status = approval_agent_status(q, c->now);
        buf_put(&message, lead);
        if (!lead_only) {
            approval_agent_message(q, now_status, &message);
        }
        approval_thumbprint(q->public_key_jwk, &thumbprint);
        buf_put(&grid, STR("<div class=\"admin-card\">\n            <div class=\"admin-grid\">"));
        approval_row(&grid, "PC", q->pc_device);
        approval_row(&grid, "Device", q->agent_name);
        approval_row(&grid, "Key", buf_str(&thumbprint));
        approval_row(&grid, "Status", now_status);
        approval_row(&grid, "Access",
                     STR("a machine token, and SSH as " AUTH_AGENT_SSH_LOGIN " where a grant names one; no Azure, "
                         "break-glass, Tailscale or PC sign-in"));
        buf_put(&grid, STR("\n            </div>\n          </div>"));
        if (str_eq(now_status, STR("pending"))) {
            approval_form_open(&actions, "agent-device", id);
            buf_put(&label, STR("Approve "));
            buf_put(&label, q->agent_name);
            approval_button(&actions, "approve", buf_str(&label), STR("enroll"));
            approval_button(&actions, "deny", STR("Deny request"), STR("cancel"));
            buf_put(&actions, STR("\n          </form>"));
        }
    }
    auth_pages_decision(c->out, status,
                        &(struct auth_page_decision){.title = STR("Agent device - auth.romaine.life"),
                                                     .heading = STR("Agent device"),
                                                     .subtitle = STR("A home PC's request"),
                                                     .message = buf_str(&message),
                                                     .grid = buf_str(&grid),
                                                     .actions = buf_str(&actions)});
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
}

// GET and POST /agent-device/<id>: by a browser's session only.
STATUS static enum status approval_agent_page_route(struct auth_device_call *c) {
    struct buf email, decision, device_id;
    buf_init(&email, alloc_heap());
    buf_init(&decision, alloc_heap());
    buf_init(&device_id, alloc_heap());
    enum status st = status_ok;
    str id = approval_path_id(c);
    bool post = str_eq(c->req->method, STR("POST"));
    struct auth_rec_agent_device_request q = {};
    struct auth_rec_agent_device_request latest = {};
    bool found = false;
    uint64_t version = 0;
    if (!approval_page_gate(c, true, &email, &st)) {
        // answered
    } else if (post && (!serve_query_get(c->req->body, STR("decision"), &decision) ||
                        (!str_eq(buf_str(&decision), STR("approve")) && !str_eq(buf_str(&decision), STR("deny"))))) {
        approval_page_text(c, 400, STR("invalid decision"));
    } else if (approval_id_ok(id, "adr_") &&
               auth_store_get(c->d->store, auth_record_agent_device_request, id, &q, &version, &found, &c->err) !=
                   status_ok) {
        st = auth_device_internal(c);
    } else if (!found) {
        approval_agent_page(c, 404, id, nullptr, STR(""), false);
    } else if (!post) {
        approval_agent_page(c, 200, id, &q, STR(""), false);
    } else {
        bool approve = str_eq(buf_str(&decision), STR("approve"));
        struct approval_outcome o = {};
        st = approval_decide_agent(c, id, approve, buf_str(&email), &latest, &device_id, &o);
        if (st != status_ok && c->status == 403) {
            // A DeviceError: the sponsor can't have devices. Said on the page, not as JSON.
            struct buf lead;
            buf_init(&lead, alloc_heap());
            buf_format(&lead, "Not approved: %s.", c->err.text);
            approval_agent_page(c, 403, id, &q, buf_str(&lead), true);
            buf_drop(&lead);
            c->status = 0;
            st = status_ok;
        } else if (st == status_ok) {
            if (o.changed) {
                approval_notify(c->d);
                struct buf thumbprint;
                buf_init(&thumbprint, alloc_heap());
                approval_thumbprint(q.public_key_jwk, &thumbprint);
                const struct logline_field fields[] = {
                    {STR("id"), id},          {STR("pc"), q.pc_device},
                    {STR("name"), q.agent_name}, {STR("device_id"), buf_str(&device_id)},
                    {STR("key"), buf_str(&thumbprint)}, {STR("administrator"), buf_str(&email)},
                };
                approval_log(c, logline_level_info, approve ? "agent device approved" : "agent device denied", fields,
                             sizeof fields / sizeof fields[0]);
                buf_drop(&thumbprint);
            }
            bool there = false;
            lang_clear(alloc_heap(), &auth_rec_agent_device_request_desc, &latest);
            latest = (struct auth_rec_agent_device_request){};
            if (auth_store_get(c->d->store, auth_record_agent_device_request, id, &latest, &version, &there,
                               &c->err) != status_ok) {
                st = auth_device_internal(c);
            } else {
                approval_agent_page(c, o.changed ? 200 : 409, id, there ? &latest : &q,
                                    o.changed ? STR("") : STR("Nothing changed: "), false);
            }
        }
    }
    lang_clear(alloc_heap(), &auth_rec_agent_device_request_desc, &latest);
    lang_clear(alloc_heap(), &auth_rec_agent_device_request_desc, &q);
    buf_drop(&device_id);
    buf_drop(&decision);
    buf_drop(&email);
    return st;
}

STATUS enum status auth_device_approval(struct auth_device_call *c, enum auth_device_route route) {
    switch (route) {
    case auth_device_azure_request:
        return approval_grant_request(c, auth_record_azure_grant);
    case auth_device_azure_status:
        return approval_grant_status(c, auth_record_azure_grant);
    case auth_device_break_glass_request:
        return approval_grant_request(c, auth_record_break_glass_grant);
    case auth_device_break_glass_status:
        return approval_grant_status(c, auth_record_break_glass_grant);
    case auth_device_break_glass_active:
        return approval_active(c);
    case auth_device_agent_request:
        return approval_agent_request(c);
    case auth_device_agent_status:
        return approval_agent_status_route(c);
    case auth_device_decide:
        return approval_decide(c);
    case auth_device_give:
        return approval_give(c);
    case auth_device_azure_page:
        return approval_grant_page_route(c, auth_record_azure_grant);
    case auth_device_break_glass_page:
        return approval_grant_page_route(c, auth_record_break_glass_grant);
    case auth_device_agent_page:
        return approval_agent_page_route(c);
    case auth_device_enroll:
    case auth_device_token:
    case auth_device_grants:
    case auth_device_adopt:
    case auth_device_user_adopt:
    case auth_device_grants_mirror:
        break;
    }
    error_set(&c->err, "no such approval route");
    return auth_device_internal(c);
}
