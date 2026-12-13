// An admin's actions (ORD-1174 piece 7c; auth-service's /admin/* POST routes): a day-long bot or
// service token for themself, enrolling a person, changing an account's name, role and apps, and
// revoking a device. Each is the admin console's form or button; the console page itself is piece
// 8's, so the form routes still answer by sending the browser to /admin?ok=..., as before.
//
// Who may: requireAdmin, auth_admin_gate here, which the CLI's /cli/approve (cli_device.c) uses too.
// The test-slot model approval (/admin/test-slot-model-approvals/grants), which calls Tank, is
// piece 7c's second part.
#include <serve.h>
#include <string.h>
#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"
#include "auth_token.h"

struct auth_admin {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_signer *signer;
    struct auth_trust *users;
    auth_tank_post_fn *tank;
    void *tank_ctx;
    auth_clock_fn *now;
    void *now_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

static int64_t admin_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

struct auth_admin *auth_admin_new(const struct auth_admin_options *o) {
    struct auth_admin *a = ALLOC(alloc_heap(), struct auth_admin, 1);
    *a = (struct auth_admin){.store = o->store,
                             .sessions = o->sessions,
                             .signer = o->signer,
                             .users = o->users,
                             .tank = o->tank,
                             .tank_ctx = o->tank_ctx,
                             .now = admin_system_now,
                             .log = o->log,
                             .log_ctx = o->log_ctx};
    return a;
}

void auth_admin_free(struct auth_admin *a) {
    if (a != nullptr) {
        ALLOC_DROP(alloc_heap(), a, 1);
    }
}

void auth_admin_set_clock(struct auth_admin *a, auth_clock_fn *now, void *ctx) {
    a->now = now;
    a->now_ctx = ctx;
}

static void admin_log(struct auth_admin *a, enum logline_level level, const char *msg, const char *name, str value,
                      const char *name2, str value2) {
    if (a->log == nullptr) {
        return;
    }
    const struct logline_field fields[] = {{str_from(name), value}, {str_from(name2 == nullptr ? "" : name2), value2}};
    a->log(a->log_ctx, level, str_from(msg), fields, name2 == nullptr ? 1 : 2);
}

uint16_t auth_admin_gate(struct auth_store *store, struct auth_sessions *sessions, struct auth_trust *users,
                         const struct auth_server_request *req, struct auth_server_answer *out, struct buf *user,
                         struct buf *email, struct error *err) {
    struct buf role;
    buf_init(&role, alloc_heap());
    bool found = false;
    uint16_t gate = 0;
    if (auth_sessions_user(sessions, req, out, user, &role, &found, err) != status_ok) {
        gate = 500;
    } else if (found) {
        gate = str_eq(buf_str(&role), STR("admin")) ? 0 : 403;
        struct auth_rec_user u = {};
        uint64_t version = 0;
        bool there = false;
        if (gate == 0 &&
            auth_store_get(store, auth_record_user, buf_str(user), &u, &version, &there, err) != status_ok) {
            gate = 500;
        } else if (gate == 0) {
            buf_put(email, u.email);
        }
        lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    } else if (str_starts_with(req->authorization, STR("Bearer "))) {
        struct auth_token t;
        auth_token_init(&t, alloc_heap());
        str bearer = auth_trim_space(str_slice(req->authorization, 7, req->authorization.len - 7));
        str claim = {};
        struct error refused;
        gate = 403;
        if (auth_trust_check(users, bearer, &t, &refused) == status_ok && auth_token_claim(&t, STR("role"), &claim) &&
            str_eq(claim, STR("admin"))) {
            gate = 0;
            if (auth_token_claim(&t, STR("sub"), &claim)) {
                buf_put(user, claim);
            }
            if (auth_token_claim(&t, STR("email"), &claim)) {
                buf_put(email, claim);
            }
        }
        auth_token_drop(&t);
    } else {
        gate = 302;
    }
    buf_drop(&role);
    return gate;
}

STATUS enum status auth_admin_token(const struct auth_signer *signer, str id, const struct auth_rec_user *u,
                                    bool service, str purpose, struct buf *token, int64_t *exp, struct error *err) {
    struct buf apps;
    buf_init(&apps, alloc_heap());
    if (service) {
        buf_put(&apps, STR("{}"));
    } else {
        auth_user_apps(u->apps, &apps);
    }
    const struct auth_pair bot[] = {
        {STR("email"), u->email}, {STR("name"), u->name}, {STR("role"), STR("admin")}, {STR("purpose"), purpose}};
    const struct auth_pair svc[] = {{STR("email"), u->email},
                                    {STR("name"), u->name},
                                    {STR("role"), STR("service")},
                                    {STR("actor_email"), u->email},
                                    {STR("purpose"), purpose}};
    const struct auth_pair json_claims[] = {{STR("apps"), buf_str(&apps)}};
    enum status st = auth_signer_sign_json(signer, id, auth_signer_issuer(signer), AUTH_ADMIN_TOKEN_TTL_S,
                                           service ? svc : bot, service ? sizeof svc / sizeof svc[0]
                                                                        : sizeof bot / sizeof bot[0],
                                           json_claims, 1, token, exp, err);
    buf_drop(&apps);
    return st;
}

// ---- answers

static void admin_text(struct auth_server_answer *out, uint16_t status, str text) {
    out->status = status;
    out->content_type = STR("text/plain; charset=utf-8");
    buf_clear(&out->body);
    buf_put(&out->body, text);
}

static void admin_json_error(struct auth_server_answer *out, uint16_t status, str why) {
    out->status = status;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    struct auth_json j;
    auth_json_begin(&j, &out->body);
    auth_json_str(&j, "error", why);
    auth_json_end(&j);
}

// Back to the console with ok set to message, escaped as a path segment is (a space is %20, as
// encodeURIComponent writes it).
static void admin_back(struct auth_server_answer *out, str message) {
    struct buf location;
    buf_init(&location, alloc_heap());
    buf_put(&location, STR("/admin?ok="));
    auth_path_escape(&location, message);
    out->status = 302;
    buf_clear(&out->body);
    auth_answer_field(out, STR("Location"), buf_str(&location));
    buf_drop(&location);
}

// A form's value for name ("" when it hasn't one), appended to out.
static void admin_form(str body, const char *name, struct buf *out) {
    (void)serve_query_get(body, str_from(name), out);
}

// ---- POST /admin/bot-tokens and /admin/service-tokens, and (when grant) Tank's grant

static void admin_tank_grant(struct auth_admin *a, str admin, const struct auth_rec_user *u,
                             const struct auth_server_request *req, struct auth_server_answer *out);

// The JSON routes: requireAdmin, then the admin's record, then the route.
static void admin_token(struct auth_admin *a, bool service, bool grant, const struct auth_server_request *req,
                        struct auth_server_answer *out) {
    struct buf user, email, token;
    buf_init(&user, alloc_heap());
    buf_init(&email, alloc_heap());
    buf_init(&token, alloc_heap());
    struct auth_rec_user u = {};
    struct error err;
    uint64_t version = 0;
    bool found = false;
    int64_t exp = 0;
    const char *what = grant     ? "test-slot model approval failed"
                       : service ? "service token mint failed"
                                 : "bot token mint failed";
    uint16_t gate = auth_admin_gate(a->store, a->sessions, a->users, req, out, &user, &email, &err);
    if (gate == 500) {
        admin_log(a, logline_level_error, what, "error", str_from(err.text), nullptr, STR(""));
        admin_json_error(out, 500, STR("failed to mint token"));
    } else if (gate != 0) {
        admin_json_error(out, gate == 302 ? 401 : 403, STR("admin only"));
    } else if (auth_store_get(a->store, auth_record_user, buf_str(&user), &u, &version, &found, &err) != status_ok ||
               (found && !grant &&
                auth_admin_token(a->signer, buf_str(&user), &u, service, STR("bot"), &token, &exp, &err) !=
                    status_ok)) {
        admin_log(a, logline_level_error, what, "error", str_from(err.text), nullptr, STR(""));
        admin_json_error(out, 500, STR("failed to mint token"));
    } else if (!found) {
        // An admin token whose person is gone.
        admin_json_error(out, 403, STR("admin only"));
    } else if (grant) {
        admin_tank_grant(a, buf_str(&user), &u, req, out);
    } else {
        admin_log(a, logline_level_info, service ? "service token minted" : "bot token minted", "email", u.email,
                  "source", STR("admin-console"));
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
        if (service) {
            auth_json_str(&j, "role", STR("service"));
            auth_json_str(&j, "actor_email", u.email);
        }
        auth_json_end(&j);
    }
    if (token.cap > 0) {
        memset(token.ptr, 0, token.cap);
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    buf_drop(&token);
    buf_drop(&email);
    buf_drop(&user);
}

// ---- POST /admin/users: enrolling a person before they first sign in

struct admin_email_find {
    str email;
    bool found;
};

static bool admin_email_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    struct admin_email_find *f = ctx;
    const struct auth_rec_user *u = msg;
    f->found = auth_equal_fold_ascii(u->email, f->email);
    return !f->found;
}

static void admin_enroll(struct auth_admin *a, const struct auth_server_request *req, struct auth_server_answer *out) {
    struct buf raw, email, name, role, id, why;
    struct buf *bufs[] = {&raw, &email, &name, &role, &id, &why};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    admin_form(req->body, "email", &raw);
    auth_to_lower(&email, auth_trim_space(buf_str(&raw)));
    buf_clear(&raw);
    admin_form(req->body, "name", &raw);
    buf_put(&name, auth_trim_space(buf_str(&raw)));
    if (name.len == 0) {
        buf_put(&name, buf_str(&email));
    }
    if (!serve_query_get(req->body, STR("role"), &role)) {
        buf_put(&role, STR("user"));
    }
    struct error err;
    struct admin_email_find find = {.email = buf_str(&email)};
    enum status st = status_ok;
    enum house_result result = HOUSE_DONE;
    if (email.len == 0 || str_find(buf_str(&email), STR("@")) == email.len) {
        admin_text(out, 400, STR("invalid email"));
    } else if (!str_eq(buf_str(&role), STR("admin")) && !str_eq(buf_str(&role), STR("user"))) {
        admin_text(out, 400, STR("invalid role"));
    } else if (auth_sessions_service_email(buf_str(&email))) {
        // Service principals come only from the k8s exchange: an enrolled person under their
        // domains would share a row with one.
        admin_text(out, 400, STR("email is in a reserved service-principal domain"));
    } else if ((st = auth_store_each(a->store, auth_record_user, STR(""), admin_email_each, &find, &err)) !=
                   status_ok ||
               (!find.found && (st = auth_record_id(&id, &err)) != status_ok)) {
        // answered below
    } else if (find.found) {
        admin_text(out, 400, STR("insert failed (email likely already exists)"));
    } else {
        int64_t now_ms = a->now(a->now_ctx) * 1000;
        // Signing in with Microsoft finds this row by its email and links the account then.
        const struct auth_rec_user u = {.email = buf_str(&email),
                                        .name = buf_str(&name),
                                        .role = buf_str(&role),
                                        .created_ms = now_ms,
                                        .updated_ms = now_ms};
        const struct auth_store_put put = {.record = auth_record_user, .key = buf_str(&id), .msg = &u};
        st = auth_store_change(a->store, &put, 1, &result, &why, &err);
        if (st == status_ok && result != HOUSE_DONE) {
            admin_text(out, 400, STR("insert failed (email likely already exists)"));
        } else if (st == status_ok) {
            admin_log(a, logline_level_info, "user enrolled", "user", buf_str(&id), "email", buf_str(&email));
            buf_clear(&raw);
            buf_put(&raw, STR("enrolled "));
            buf_put(&raw, buf_str(&email));
            admin_back(out, buf_str(&raw));
        }
    }
    if (st != status_ok) {
        admin_log(a, logline_level_error, "user insert failed", "error", str_from(err.text), nullptr, STR(""));
        admin_text(out, 400, STR("insert failed (email likely already exists)"));
    }
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
}

// ---- POST /admin/users/<id>: an account's name, role and apps

static void admin_user(struct auth_admin *a, str id, const struct auth_server_request *req,
                       struct auth_server_answer *out) {
    struct buf raw, name, role, apps, canonical, why;
    struct buf *bufs[] = {&raw, &name, &role, &apps, &canonical, &why};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    admin_form(req->body, "name", &raw);
    buf_put(&name, auth_trim_space(buf_str(&raw)));
    if (!serve_query_get(req->body, STR("role"), &role)) {
        buf_put(&role, STR("user"));
    }
    if (!serve_query_get(req->body, STR("apps"), &apps)) {
        buf_put(&apps, STR("{}"));
    }
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    enum status st = status_ok;
    enum house_result result = HOUSE_DONE;
    str r = buf_str(&role);
    if (name.len == 0) {
        admin_text(out, 400, STR("name required"));
    } else if ((st = auth_store_get(a->store, auth_record_user, id, &u, &version, &found, &err)) != status_ok) {
        // answered below
    } else if (!found) {
        admin_text(out, 404, STR("no such account"));
    } else if (auth_sessions_service_email(u.email) && !str_eq(r, STR("service")) && !str_eq(r, STR("pending"))) {
        admin_text(out, 400, STR("machine/service accounts cannot become human accounts"));
    } else if (!auth_sessions_service_email(u.email) && !str_eq(r, STR("admin")) && !str_eq(r, STR("user"))) {
        admin_text(out, 400, STR("invalid role"));
    } else if (!auth_json_canonical(buf_str(&apps), &canonical)) {
        admin_text(out, 400, STR("apps must be valid JSON"));
    } else {
        // Kept as given, as the TypeScript service kept it: only checked to be JSON.
        struct auth_rec_user changed = u;
        changed.name = buf_str(&name);
        changed.role = r;
        changed.apps = buf_str(&apps);
        changed.updated_ms = a->now(a->now_ctx) * 1000;
        const struct auth_store_put put = {.record = auth_record_user, .key = id, .version = version, .msg = &changed};
        st = auth_store_change(a->store, &put, 1, &result, &why, &err);
        if (st == status_ok && result != HOUSE_DONE) {
            error_set(&err, "the account changed meanwhile: %.*s", (int)why.len, why.ptr);
            st = status_failed;
        } else if (st == status_ok) {
            admin_log(a, logline_level_info, "user updated", "user", id, "role", r);
            admin_back(out, STR("updated"));
        }
    }
    if (st != status_ok) {
        admin_log(a, logline_level_error, "user update failed", "error", str_from(err.text), nullptr, STR(""));
        admin_text(out, 500, STR("update failed"));
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
}

// ---- POST /admin/devices/<id>/revoke

// Its next token exchange answers device_revoked; tokens it holds already run out on their own.
static void admin_revoke(struct auth_admin *a, str id, struct auth_server_answer *out) {
    struct auth_rec_device dev = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    struct buf why, message;
    buf_init(&why, alloc_heap());
    buf_init(&message, alloc_heap());
    enum house_result result = HOUSE_DONE;
    enum status st = auth_store_get(a->store, auth_record_device, id, &dev, &version, &found, &err);
    if (st == status_ok && (!found || dev.revoked_ms != 0)) {
        admin_text(out, 404, STR("no such device"));
    } else if (st == status_ok) {
        struct auth_rec_device revoked = dev;
        revoked.revoked_ms = a->now(a->now_ctx) * 1000;
        const struct auth_store_put put = {
            .record = auth_record_device, .key = id, .version = version, .msg = &revoked};
        st = auth_store_change(a->store, &put, 1, &result, &why, &err);
        if (st == status_ok && result != HOUSE_DONE) {
            error_set(&err, "the device changed meanwhile: %.*s", (int)why.len, why.ptr);
            st = status_failed;
        } else if (st == status_ok) {
            admin_log(a, logline_level_info, "device revoked", "id", id, "device", dev.name);
            buf_put(&message, STR("revoked "));
            buf_put(&message, dev.name);
            admin_back(out, buf_str(&message));
        }
    }
    if (st != status_ok) {
        admin_log(a, logline_level_error, "device revoke failed", "error", str_from(err.text), nullptr, STR(""));
        admin_text(out, 500, STR("revoke failed"));
    }
    lang_clear(alloc_heap(), &auth_rec_device_desc, &dev);
    buf_drop(&message);
    buf_drop(&why);
}

// ---- POST /admin/test-slot-model-approvals/grants (test-slot-model-approval.ts)

enum : int64_t {
    ADMIN_TANK_TTL_S = 3600,     // a grant's length when the request names none
    ADMIN_TANK_TTL_MAX_S = 86400,
};
enum : size_t { ADMIN_TANK_REASON_MAX = 500 };

// Whether s is 1 (or min) to max characters, each a letter, digit or one of others.
static bool admin_chars(str s, size_t min, size_t max, const char *others) {
    if (s.len < min || s.len > max) {
        return false;
    }
    for (size_t i = 0; i < s.len; i++) {
        char ch = s.ptr[i];
        bool alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
        if (!alnum && (ch == 0 || strchr(others, ch) == nullptr)) {
            return false;
        }
    }
    return true;
}

// tank-operator-slot-N, N from 1 without a leading 0.
static bool admin_slot_scope(str s) {
    const str prefix = STR("tank-operator-slot-");
    if (!str_starts_with(s, prefix) || s.len == prefix.len || s.ptr[prefix.len] == '0') {
        return false;
    }
    for (size_t i = prefix.len; i < s.len; i++) {
        if (s.ptr[i] < '0' || s.ptr[i] > '9') {
            return false;
        }
    }
    return true;
}

// stringField: the first of the names that holds a string, trimmed; "" for none.
static str admin_field(yyjson_val *root, const char *name, const char *alias) {
    yyjson_val *v = yyjson_obj_get(root, name);
    if (!yyjson_is_str(v) && alias != nullptr) {
        v = yyjson_obj_get(root, alias);
    }
    return yyjson_is_str(v) ? auth_trim_space((str){yyjson_get_str(v), yyjson_get_len(v)}) : (str){};
}

// parseTTLSeconds: absent, null or "" is an hour; an integer, or a string of digits, as it is; -1
// for anything else.
static int64_t admin_ttl(yyjson_val *root) {
    yyjson_val *v = yyjson_obj_get(root, "ttl_seconds");
    if (v == nullptr) {
        v = yyjson_obj_get(root, "ttlSeconds");
    }
    if (v == nullptr || yyjson_is_null(v) || (yyjson_is_str(v) && yyjson_get_len(v) == 0)) {
        return ADMIN_TANK_TTL_S;
    }
    if (yyjson_is_int(v)) {
        return yyjson_get_sint(v);
    }
    if (yyjson_is_real(v)) {
        double d = yyjson_get_real(v);
        return d == (double)(int64_t)d ? (int64_t)d : -1;
    }
    if (!yyjson_is_str(v)) {
        return -1;
    }
    str digits = auth_trim_space((str){yyjson_get_str(v), yyjson_get_len(v)});
    int64_t n = 0;
    for (size_t i = 0; i < digits.len; i++) {
        if (digits.ptr[i] < '0' || digits.ptr[i] > '9') {
            return -1;
        }
        if (n <= ADMIN_TANK_TTL_MAX_S) { // past it, it's too long whatever follows
            n = n * 10 + (digits.ptr[i] - '0');
        }
    }
    return digits.len == 0 ? -1 : n;
}

// A grant request (parseTestSlotModelApprovalGrantRequest).
struct admin_grant {
    str session_id, scope, mode, provider, model, effort, low_model, low_effort, reason, event;
    int64_t ttl;
};

// The request in root, into g; why not, or nullptr.
static const char *admin_grant_read(yyjson_val *root, struct admin_grant *g) {
    if (!yyjson_is_obj(root)) {
        return "request body must be an object";
    }
    g->session_id = admin_field(root, "session_id", "sessionId");
    g->scope = admin_field(root, "session_scope", "sessionScope");
    g->mode = admin_field(root, "mode", nullptr);
    g->provider = admin_field(root, "provider", nullptr);
    g->model = admin_field(root, "model", nullptr);
    g->effort = admin_field(root, "effort", nullptr);
    g->low_model = admin_field(root, "low_model", "lowModel");
    g->low_effort = admin_field(root, "low_effort", "lowEffort");
    g->event = admin_field(root, "request_event_id", "requestEventId");
    g->reason = admin_field(root, "reason", nullptr);
    g->reason = str_slice(g->reason, 0, auth_js_cut(g->reason, ADMIN_TANK_REASON_MAX));
    g->ttl = admin_ttl(root);
    if (!admin_chars(g->session_id, 1, 160, "._:-")) {
        return "session_id is required";
    }
    if (!admin_slot_scope(g->scope)) {
        return "session_scope must be a tank-operator-slot-N test slot";
    }
    if (!admin_chars(g->mode, 1, 80, "_:-")) {
        return "mode is required";
    }
    if (!admin_chars(g->model, 1, 128, "._:-")) {
        return "model is required";
    }
    if (!admin_chars(g->effort, 1, 32, "_:-")) {
        return "effort is required";
    }
    if (!admin_chars(g->low_model, 1, 128, "._:-")) {
        return "low_model is required";
    }
    if (!admin_chars(g->low_effort, 1, 32, "_:-")) {
        return "low_effort is required";
    }
    if (str_eq(g->model, g->low_model) && str_eq(g->effort, g->low_effort)) {
        return "requested model and effort already match the low-cost test-slot baseline";
    }
    if (!admin_chars(g->event, 0, 200, "._:-")) {
        return "request_event_id is invalid";
    }
    if (g->ttl <= 0 || g->ttl > ADMIN_TANK_TTL_MAX_S) {
        return "ttl_seconds must be between 1 and 86400";
    }
    return nullptr;
}

// The slot's tank-operator grant URL: http://tank-operator.<slot>.svc.cluster.local/api/internal/
// sessions/<session_id, as encodeURIComponent writes it>/test-slot-model-approvals/grants.
static void admin_grant_url(const struct admin_grant *g, struct buf *out) {
    buf_put(out, STR("http://tank-operator."));
    buf_put(out, g->scope);
    buf_put(out, STR(".svc.cluster.local/api/internal/sessions/"));
    for (size_t i = 0; i < g->session_id.len; i++) {
        // Of a session id's characters only ':' is escaped.
        if (g->session_id.ptr[i] == ':') {
            buf_put(out, STR("%3A"));
        } else {
            buf_put_byte(out, (uint8_t)g->session_id.ptr[i]);
        }
    }
    buf_put(out, STR("/test-slot-model-approvals/grants"));
}

// Tank's answer as the TypeScript service read it (responseBody): its JSON when it says it's JSON
// (null when that doesn't parse), else its text as a JSON string; appended to out.
static void admin_upstream(str content_type, str body, struct buf *out) {
    if (str_find(content_type, STR("application/json")) < content_type.len) {
        if (!auth_json_canonical(body, out)) {
            buf_put(out, STR("null"));
        }
    } else {
        struct buf lossy;
        buf_init(&lossy, alloc_heap());
        auth_lossy_utf8(body, &lossy);
        auth_json_string(out, buf_str(&lossy));
        buf_drop(&lossy);
    }
}

static void admin_tank_grant(struct auth_admin *a, str admin, const struct auth_rec_user *u,
                             const struct auth_server_request *req, struct auth_server_answer *out) {
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)req->body.ptr, req->body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    if (doc == nullptr) {
        admin_json_error(out, 400, STR("invalid JSON body"));
        return;
    }
    struct admin_grant g = {};
    const char *bad = admin_grant_read(yyjson_doc_get_root(doc), &g);
    if (bad != nullptr) {
        admin_json_error(out, 400, str_from(bad));
        yyjson_doc_free(doc);
        return;
    }
    struct buf token, url, json, content_type, body, upstream;
    struct buf *bufs[] = {&token, &url, &json, &content_type, &body, &upstream};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    struct error err;
    int64_t exp = 0;
    uint16_t status = 0;
    // Its sub is the admin's id, or their email for a token that named none.
    if (auth_admin_token(a->signer, admin.len > 0 ? admin : u->email, u, true, STR("tank_test_slot_model_approval"),
                         &token, &exp, &err) != status_ok) {
        admin_log(a, logline_level_error, "test-slot model approval token mint failed", "error", str_from(err.text),
                  nullptr, STR(""));
        admin_json_error(out, 500, STR("failed to mint service token"));
    } else {
        admin_grant_url(&g, &url);
        struct auth_json j;
        auth_json_begin(&j, &json);
        auth_json_str(&j, "mode", g.mode);
        auth_json_str(&j, "model", g.model);
        auth_json_str(&j, "effort", g.effort);
        auth_json_str(&j, "request_event_id", g.event);
        auth_json_str(&j, "reason", g.reason);
        auth_json_i64(&j, "ttl_seconds", g.ttl);
        auth_json_end(&j);
        if (a->tank == nullptr ||
            a->tank(a->tank_ctx, buf_str(&url), buf_str(&token), buf_str(&json), &status, &content_type, &body,
                    &err) != status_ok) {
            admin_log(a, logline_level_error, "test-slot model approval tank grant failed", "error",
                      a->tank == nullptr ? STR("no way to reach Tank") : str_from(err.text), nullptr, STR(""));
            admin_json_error(out, 502, STR("tank grant failed"));
        } else {
            admin_upstream(buf_str(&content_type), buf_str(&body), &upstream);
            out->status = status >= 200 && status < 300 ? 200 : 502;
            out->content_type = STR("application/json");
            buf_clear(&out->body);
            struct auth_json o;
            auth_json_begin(&o, &out->body);
            if (out->status == 200) {
                admin_log(a, logline_level_info, "test-slot model approved", "email", u->email, "session_id",
                          g.session_id);
                auth_json_str(&o, "status", STR("approved"));
                auth_json_raw(&o, "tank", buf_str(&upstream));
            } else {
                struct buf code;
                buf_init(&code, alloc_heap());
                buf_format(&code, "%u", (unsigned)status);
                admin_log(a, logline_level_error, "test-slot model approval tank grant failed", "session_id",
                          g.session_id, "status", buf_str(&code));
                buf_drop(&code);
                auth_json_str(&o, "error", STR("tank grant failed"));
                auth_json_i64(&o, "upstream_status", status);
                auth_json_raw(&o, "upstream_body", buf_str(&upstream));
            }
            auth_json_end(&o);
        }
    }
    if (token.cap > 0) {
        memset(token.ptr, 0, token.cap);
    }
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
    yyjson_doc_free(doc);
}

void auth_admin_answer(struct auth_admin *a, enum auth_admin_route route, str id,
                       const struct auth_server_request *req, struct auth_server_answer *out) {
    if (route == auth_admin_bot_tokens || route == auth_admin_service_tokens || route == auth_admin_tank_grant) {
        admin_token(a, route == auth_admin_service_tokens, route == auth_admin_tank_grant, req, out);
        return;
    }
    // The console's forms answer text: forbidden, as requireAdmin's failure there.
    struct buf user, email;
    buf_init(&user, alloc_heap());
    buf_init(&email, alloc_heap());
    struct error err;
    uint16_t gate = auth_admin_gate(a->store, a->sessions, a->users, req, out, &user, &email, &err);
    buf_drop(&email);
    buf_drop(&user);
    if (gate == 500) {
        admin_log(a, logline_level_error, "admin action failed", "error", str_from(err.text), nullptr, STR(""));
        admin_text(out, 500, STR("admin action failed"));
        return;
    }
    if (gate != 0) {
        admin_text(out, gate == 302 ? 401 : 403, STR("forbidden"));
        return;
    }
    switch (route) {
    case auth_admin_enroll:
        admin_enroll(a, req, out);
        return;
    case auth_admin_user:
        admin_user(a, id, req, out);
        return;
    case auth_admin_revoke:
        admin_revoke(a, id, out);
        return;
    case auth_admin_bot_tokens:
    case auth_admin_service_tokens:
    case auth_admin_tank_grant:
        return;
    }
}
