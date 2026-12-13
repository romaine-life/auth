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

#include "auth/records.h"
#include "auth_internal.h"
#include "auth_token.h"

struct auth_admin {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_signer *signer;
    struct auth_trust *users;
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
                                    bool service, struct buf *token, int64_t *exp, struct error *err) {
    struct buf apps;
    buf_init(&apps, alloc_heap());
    if (service) {
        buf_put(&apps, STR("{}"));
    } else {
        auth_user_apps(u->apps, &apps);
    }
    const struct auth_pair bot[] = {
        {STR("email"), u->email}, {STR("name"), u->name}, {STR("role"), STR("admin")}, {STR("purpose"), STR("bot")}};
    const struct auth_pair svc[] = {{STR("email"), u->email},
                                    {STR("name"), u->name},
                                    {STR("role"), STR("service")},
                                    {STR("actor_email"), u->email},
                                    {STR("purpose"), STR("bot")}};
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

// ---- POST /admin/bot-tokens and /admin/service-tokens

static void admin_token(struct auth_admin *a, bool service, const struct auth_server_request *req,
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
    const char *what = service ? "service token mint failed" : "bot token mint failed";
    uint16_t gate = auth_admin_gate(a->store, a->sessions, a->users, req, out, &user, &email, &err);
    if (gate == 500) {
        admin_log(a, logline_level_error, what, "error", str_from(err.text), nullptr, STR(""));
        admin_json_error(out, 500, STR("failed to mint token"));
    } else if (gate != 0) {
        admin_json_error(out, gate == 302 ? 401 : 403, STR("admin only"));
    } else if (auth_store_get(a->store, auth_record_user, buf_str(&user), &u, &version, &found, &err) != status_ok ||
               (found && auth_admin_token(a->signer, buf_str(&user), &u, service, &token, &exp, &err) != status_ok)) {
        admin_log(a, logline_level_error, what, "error", str_from(err.text), nullptr, STR(""));
        admin_json_error(out, 500, STR("failed to mint token"));
    } else if (!found) {
        // An admin token whose person is gone.
        admin_json_error(out, 403, STR("admin only"));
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

void auth_admin_answer(struct auth_admin *a, enum auth_admin_route route, str id,
                       const struct auth_server_request *req, struct auth_server_answer *out) {
    if (route == auth_admin_bot_tokens || route == auth_admin_service_tokens) {
        admin_token(a, route == auth_admin_service_tokens, req, out);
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
        return;
    }
}
