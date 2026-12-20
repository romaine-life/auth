// A release job's SSH certificate (ORD-1174 piece 4; auth-service src/forgejo-actions-auth.ts,
// AHT-231): POST /api/auth/exchange/ssh-cert/forgejo.
//
// A release job holds no key. It makes an ed25519 key for one connection, asks Forgejo for its own
// job token (OIDC, RS256, Forgejo Actions' issuer) with the config's audience, and trades the two
// here for a ten-minute certificate. The caller picks only the public key and a purpose; the
// principal and the one command the certificate may run are fixed here per purpose, so a job that
// is let in can do nothing else with it.
//
// The token is checked by the token library's trust: the issuer's keys are found through its
// discovery document, and only its RSA keys are kept, so only RS256 is taken (TypeScript's
// algorithms: ["RS256"]); its time is checked as jose checked it there (no clock tolerance), and
// keys that can't be read are Forgejo's outage (503), not the job's bad token. Then the config's
// rules decide, and a token no rule takes is refused.
// The rules match exactly: a repository is split at its one '/', and its owner must equal an
// owner a rule names, its name be one or more of [A-Za-z0-9._-], or the whole value equal a
// repository a rule names.
#include <string.h>

#include <yyjson.h>

#include "auth_internal.h"

enum : int64_t {
    FORGEJO_TTL_S = 600, // every certificate from here; a caller can't ask for another length
    FORGEJO_SKEW_S = 30, // valid_after backdated, for a host's clock a little behind
};

// What each purpose's certificate is: the principal a host lists and the only command a login
// with it runs. A host's own line for the principal carries the same command, and sshd refuses the
// login unless the two are identical, so these strings change together with the hosts' lines.
struct forgejo_purpose {
    const char *name;
    const char *principal;
    const char *force_command;
};
static const struct forgejo_purpose forgejo_purposes[] = {
    {"at-update-release", "forgejo-release:at-update",
     "\"C:\\Program Files\\at-home\\at-update\\current\\at-update.exe\" --task-run"},
    {"treadmill-wake", "forgejo-release:nas-wake", "sudo /usr/syno/sbin/synonet --wake E8:FF:1E:D8:9B:FB eth0"},
};

struct auth_forgejo {
    const struct auth_forgejo_config *config;
    const struct auth_sshca *ssh_ca;
    auth_fetch_fn *fetch;
    void *fetch_ctx;
    struct auth_trust *trust; // the issuer's job tokens; nullptr without a config
    auth_clock_fn *now;
    void *now_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
};

// ---- the rules

// One or more of [A-Za-z0-9._-]: an owner's or a repository's name.
static bool forgejo_name_ok(str s) {
    if (s.len == 0) {
        return false;
    }
    for (size_t i = 0; i < s.len; i++) {
        char ch = s.ptr[i];
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' ||
                  ch == '_' || ch == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

// repository as owner/name, each part a name: one '/', nothing empty, nothing else.
static bool forgejo_split(str repository, str *owner, str *name) {
    size_t slash = str_find(repository, STR("/"));
    if (slash == repository.len) {
        return false;
    }
    *owner = str_slice(repository, 0, slash);
    *name = str_slice(repository, slash + 1, SIZE_MAX);
    return forgejo_name_ok(*owner) && forgejo_name_ok(*name);
}

// A pull request's job runs code nobody has merged, so its events (pull_request,
// pull_request_target and the rest of the family) are refused whatever the rules say.
static bool forgejo_pull_request(str event) {
    static const char prefix[] = "pull_request";
    if (event.len < sizeof prefix - 1) {
        return false;
    }
    for (size_t i = 0; i < sizeof prefix - 1; i++) {
        char ch = event.ptr[i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = (char)(ch - 'A' + 'a');
        }
        if (ch != prefix[i]) {
            return false;
        }
    }
    return true;
}

// Which of a rule's lists: refs, events, workflows.
enum : size_t { FORGEJO_REFS, FORGEJO_EVENTS, FORGEJO_WORKFLOWS };

static bool forgejo_in(const struct buf *items, size_t count, str value) {
    for (size_t i = 0; i < count; i++) {
        if (str_eq(buf_str(&items[i]), value)) {
            return true;
        }
    }
    return false;
}

static bool forgejo_listed(const struct auth_forgejo_rule *r, size_t which, str value) {
    switch (which) {
    case FORGEJO_REFS:
        return forgejo_in(r->refs.items, r->refs.len, value);
    case FORGEJO_EVENTS:
        return forgejo_in(r->events.items, r->events.len, value);
    default:
        return forgejo_in(r->workflows.items, r->workflows.len, value);
    }
}

static bool forgejo_repository_taken(const struct auth_forgejo_rule *r, str repository) {
    str owner = {};
    str name = {};
    if (!forgejo_split(repository, &owner, &name)) {
        return false;
    }
    if (r->repositories.some && forgejo_in(r->repositories.value.items, r->repositories.value.len, repository)) {
        return true;
    }
    return r->owners.some && forgejo_in(r->owners.value.items, r->owners.value.len, owner);
}

const char *auth_forgejo_refusal(const struct auth_forgejo_config *c, const struct auth_forgejo_claims *claims) {
    if (forgejo_pull_request(claims->event_name)) {
        return "a pull request's job never gets a certificate";
    }
    for (size_t i = 0; i < c->rules.len; i++) {
        const struct auth_forgejo_rule *r = &c->rules.items[i];
        if (forgejo_repository_taken(r, claims->repository) && forgejo_listed(r, FORGEJO_REFS, claims->ref) &&
            forgejo_listed(r, FORGEJO_EVENTS, claims->event_name) &&
            forgejo_listed(r, FORGEJO_WORKFLOWS, claims->workflow)) {
            return nullptr;
        }
    }
    return "no rule accepts this job";
}

// Whether a list holds at least one value and none of them is blank.
static bool forgejo_values_ok(const struct buf *items, size_t count) {
    if (count == 0) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        bool blank = true;
        for (size_t k = 0; k < items[i].len; k++) {
            blank = blank && (items[i].ptr[k] == ' ' || items[i].ptr[k] == '\t');
        }
        if (blank) {
            return false;
        }
    }
    return true;
}

const char *auth_forgejo_config_problem(const struct auth_forgejo_config *c) {
    str issuer = buf_str(&c->issuer);
    if (!str_starts_with(issuer, STR("https://")) || str_ends_with(issuer, STR("/"))) {
        return "forgejo_actions.issuer isn't an https URL without a trailing '/'";
    }
    if (c->audience.len == 0) {
        return "forgejo_actions.audience is empty";
    }
    for (size_t i = 0; i < c->rules.len; i++) {
        const struct auth_forgejo_rule *r = &c->rules.items[i];
        size_t owners = r->owners.some ? r->owners.value.len : 0;
        size_t repositories = r->repositories.some ? r->repositories.value.len : 0;
        if (owners + repositories == 0) {
            return "forgejo_actions has a rule naming no owners or repositories";
        }
        for (size_t k = 0; k < owners; k++) {
            if (!forgejo_name_ok(buf_str(&r->owners.value.items[k]))) {
                return "forgejo_actions has a rule whose owner isn't one or more of [A-Za-z0-9._-]";
            }
        }
        for (size_t k = 0; k < repositories; k++) {
            str owner = {};
            str name = {};
            if (!forgejo_split(buf_str(&r->repositories.value.items[k]), &owner, &name)) {
                return "forgejo_actions has a rule whose repository isn't owner/name";
            }
        }
        if (!forgejo_values_ok(r->refs.items, r->refs.len) || !forgejo_values_ok(r->events.items, r->events.len) ||
            !forgejo_values_ok(r->workflows.items, r->workflows.len)) {
            return "forgejo_actions has a rule without refs, events or workflows, or with a blank one";
        }
        for (size_t k = 0; k < r->events.len; k++) {
            if (forgejo_pull_request(buf_str(&r->events.items[k]))) {
                return "forgejo_actions has a rule allowing a pull request event, which can never be allowed";
            }
        }
    }
    return nullptr;
}

// ---- the issuer's keys

// The issuer's discovery document at url names its keys (an https jwks_uri); out gets their set
// with its RSA keys alone.
STATUS static enum status forgejo_keys(void *ctx, str url, struct buf *out, struct error *err) {
    const struct auth_forgejo *f = ctx;
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    struct buf text;
    buf_init(&text, alloc_heap());
    enum status st = f->fetch(f->fetch_ctx, url, &text, err);
    yyjson_doc *doc = nullptr;
    str keys_url = {};
    if (st == status_ok) {
        doc = yyjson_read_opts((char *)text.ptr, text.len, YYJSON_READ_NOFLAG, &alc, nullptr);
        yyjson_val *u = doc != nullptr ? yyjson_obj_get(yyjson_doc_get_root(doc), "jwks_uri") : nullptr;
        keys_url = yyjson_is_str(u) ? (str){yyjson_get_str(u), yyjson_get_len(u)} : (str){};
        if (!str_starts_with(keys_url, STR("https://"))) {
            error_set(err, "OIDC discovery document has no https jwks_uri: %.*s", (int)url.len, url.ptr);
            st = status_failed;
        }
    }
    struct buf keys;
    buf_init(&keys, alloc_heap());
    if (st == status_ok) {
        st = f->fetch(f->fetch_ctx, keys_url, &keys, err);
    }
    yyjson_doc *set = nullptr;
    if (st == status_ok) {
        set = yyjson_read_opts((char *)keys.ptr, keys.len, YYJSON_READ_NOFLAG, &alc, nullptr);
        yyjson_val *list = set != nullptr ? yyjson_obj_get(yyjson_doc_get_root(set), "keys") : nullptr;
        if (!yyjson_is_arr(list)) {
            error_set(err, "the key set isn't JSON with a keys array");
            st = status_failed;
        } else {
            buf_put(out, STR("{\"keys\":["));
            bool first = true;
            yyjson_arr_iter it;
            yyjson_arr_iter_init(list, &it);
            yyjson_val *key = nullptr;
            while ((key = yyjson_arr_iter_next(&it)) != nullptr) {
                yyjson_val *kty = yyjson_obj_get(key, "kty");
                if (!yyjson_is_str(kty) || strcmp(yyjson_get_str(kty), "RSA") != 0) {
                    continue;
                }
                size_t len = 0;
                char *one = yyjson_val_write_opts(key, YYJSON_WRITE_NOFLAG, &alc, &len, nullptr);
                if (one != nullptr) {
                    if (!first) {
                        buf_put_byte(out, ',');
                    }
                    first = false;
                    buf_put(out, (str){one, len});
                    alc.free(alc.ctx, one);
                }
            }
            buf_put(out, STR("]}"));
        }
    }
    yyjson_doc_free(set);
    yyjson_doc_free(doc);
    buf_drop(&keys);
    buf_drop(&text);
    return st;
}

static int64_t forgejo_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

static int64_t forgejo_clock(void *ctx) {
    const struct auth_forgejo *f = ctx;
    return f->now(f->now_ctx);
}

struct auth_forgejo *auth_forgejo_new(const struct auth_forgejo_options *o) {
    struct auth_forgejo *f = ALLOC(alloc_heap(), struct auth_forgejo, 1);
    *f = (struct auth_forgejo){.config = o->config,
                               .ssh_ca = o->ssh_ca,
                               .fetch = o->fetch,
                               .fetch_ctx = o->fetch_ctx,
                               .now = forgejo_system_now,
                               .log = o->log,
                               .log_ctx = o->log_ctx};
    if (f->config != nullptr) {
        f->trust = auth_trust_new(forgejo_keys, f);
        struct buf discovery;
        buf_init(&discovery, alloc_heap());
        buf_put(&discovery, buf_str(&f->config->issuer));
        buf_put(&discovery, STR("/.well-known/openid-configuration"));
        auth_trust_issuer(f->trust, buf_str(&f->config->issuer), buf_str(&f->config->audience), buf_str(&discovery));
        buf_drop(&discovery);
        auth_trust_set_clock(f->trust, forgejo_clock, f);
        // TypeScript's jwtVerify set no clockTolerance: jose's 0, and no iat age.
        auth_trust_set_jose_time(f->trust, 0);
    }
    return f;
}

void auth_forgejo_free(struct auth_forgejo *f) {
    if (f == nullptr) {
        return;
    }
    auth_trust_free(f->trust);
    ALLOC_DROP(alloc_heap(), f, 1);
}

void auth_forgejo_set_clock(struct auth_forgejo *f, auth_clock_fn *now, void *ctx) {
    f->now = now;
    f->now_ctx = ctx;
}

// ---- one call

enum : size_t { FORGEJO_CLAIMS = 6 };

struct forgejo_call {
    struct auth_forgejo *f;
    struct auth_server_answer *out;
    uint16_t status;
    const char *reason;
    struct error err;
    struct auth_forgejo_claims claims; // what the token said, once it was checked: held's text
    struct buf held[FORGEJO_CLAIMS];
};

STATUS static enum status forgejo_refuse(struct forgejo_call *c, uint16_t status, const char *reason) {
    c->status = status;
    c->reason = reason;
    return status_failed;
}

// The log line of an answer: its own fields, then the token's claims it has.
static void forgejo_log(struct forgejo_call *c, enum logline_level level, const char *msg,
                        const struct logline_field *own, size_t count) {
    struct logline_field fields[12];
    size_t n = 0;
    for (size_t i = 0; i < count; i++) {
        fields[n++] = own[i];
    }
    const struct logline_field claims[] = {
        {STR("repository"), c->claims.repository}, {STR("ref"), c->claims.ref},
        {STR("workflow"), c->claims.workflow},     {STR("workflow_ref"), c->claims.workflow_ref},
        {STR("event_name"), c->claims.event_name}, {STR("run_id"), c->claims.run_id},
    };
    for (size_t i = 0; i < sizeof claims / sizeof claims[0]; i++) {
        if (claims[i].value.len > 0) {
            fields[n++] = claims[i];
        }
    }
    c->f->log(c->f->log_ctx, level, str_from(msg), fields, n);
}

// The claims the rules read, from the payload of a token already checked: a string as it is, a
// whole number (as Forgejo may write run_id) as its digits, and anything else (an array, an
// object, true) as not there. The token library's flattened claims can't tell "x" from ["x"], and
// TypeScript's claimText refuses the second, so the payload is read again here.
static void forgejo_read_claims(struct forgejo_call *c, str jwt) {
    static const char *const names[FORGEJO_CLAIMS] = {"repository", "ref",        "workflow",
                                                      "workflow_ref", "event_name", "run_id"};
    size_t first = str_find(jwt, STR("."));
    str rest = str_slice(jwt, first + 1, SIZE_MAX);
    str payload = str_slice(rest, 0, str_find(rest, STR(".")));
    struct buf json;
    buf_init(&json, alloc_heap());
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = base64_decode(&json, base64_url_raw, payload)
                          ? yyjson_read_opts((char *)json.ptr, json.len, YYJSON_READ_NOFLAG, &alc, nullptr)
                          : nullptr;
    yyjson_val *root = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    str *fields[FORGEJO_CLAIMS] = {&c->claims.repository, &c->claims.ref,        &c->claims.workflow,
                                   &c->claims.workflow_ref, &c->claims.event_name, &c->claims.run_id};
    for (size_t i = 0; i < FORGEJO_CLAIMS; i++) {
        yyjson_val *v = yyjson_is_obj(root) ? yyjson_obj_get(root, names[i]) : nullptr;
        constexpr int64_t safe = (INT64_C(1) << 53) - 1; // JavaScript's Number.isSafeInteger
        if (yyjson_is_str(v)) {
            buf_put(&c->held[i], (str){yyjson_get_str(v), yyjson_get_len(v)});
        } else if (yyjson_is_uint(v) && yyjson_get_uint(v) <= (uint64_t)safe) {
            buf_format(&c->held[i], "%llu", (unsigned long long)yyjson_get_uint(v));
        } else if (yyjson_is_sint(v) && yyjson_get_sint(v) >= -safe) {
            buf_format(&c->held[i], "%lld", (long long)yyjson_get_sint(v));
        }
        *fields[i] = buf_str(&c->held[i]);
    }
    yyjson_doc_free(doc);
    buf_drop(&json);
}

// The job's token, checked, and its claims read into c->claims.
STATUS static enum status forgejo_token(struct forgejo_call *c, str authorization, struct auth_token *token) {
    str jwt = str_slice(authorization, strlen("Bearer "), SIZE_MAX);
    while (jwt.len > 0 && jwt.ptr[jwt.len - 1] == ' ') {
        jwt = str_slice(jwt, 0, jwt.len - 1);
    }
    while (jwt.len > 0 && jwt.ptr[0] == ' ') {
        jwt = str_slice(jwt, 1, SIZE_MAX);
    }
    struct error why;
    enum auth_trust_refusal refusal = auth_trust_refused_token;
    if (auth_trust_check_why(c->f->trust, jwt, token, &refusal, &why) != status_ok) {
        // Forgejo's keys not read is Forgejo's outage, not the job's bad token: a 503, which the
        // job can wait out, rather than a 401 telling it its credential is wrong.
        if (refusal == auth_trust_keys_unread) {
            error_set(&c->err, "%s", why.text);
            return forgejo_refuse(c, 503, "error_issuer_unreachable");
        }
        error_set(&c->err, "job token refused: %s", why.text);
        return forgejo_refuse(c, 401, "denied_token");
    }
    forgejo_read_claims(c, jwt);
    return status_ok;
}

// The run id names the run in each host's sshd log; a rule took the repository, so it's the only
// text still unchecked: one to 64 of [A-Za-z0-9_-].
static bool forgejo_run_id_ok(str id) {
    if (id.len == 0 || id.len > 64) {
        return false;
    }
    for (size_t i = 0; i < id.len; i++) {
        char ch = id.ptr[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' ||
              ch == '-')) {
            return false;
        }
    }
    return true;
}

STATUS static enum status forgejo_exchange(struct forgejo_call *c, const struct auth_server_request *req,
                                           struct auth_token *token) {
    if (!str_starts_with(req->authorization, STR("Bearer "))) {
        error_set(&c->err, "missing bearer token");
        return forgejo_refuse(c, 401, "denied_token");
    }
    // The body first: a caller's own mistake is its 400 before anything is fetched.
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)req->body.ptr, req->body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *body = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    enum status st = status_ok;
    const struct forgejo_purpose *purpose = nullptr;
    uint8_t key[32];
    if (!yyjson_is_obj(body)) {
        error_set(&c->err, "request body must be a JSON object");
        st = forgejo_refuse(c, 400, "denied_public_key");
    } else {
        yyjson_val *p = yyjson_obj_get(body, "purpose");
        for (size_t i = 0; yyjson_is_str(p) && i < sizeof forgejo_purposes / sizeof forgejo_purposes[0]; i++) {
            if (yyjson_equals_str(p, forgejo_purposes[i].name)) {
                purpose = &forgejo_purposes[i];
            }
        }
        yyjson_val *k = yyjson_obj_get(body, "public_key");
        str rest = {};
        if (purpose == nullptr) {
            error_set(&c->err, "purpose must be one of: at-update-release, treadmill-wake");
            st = forgejo_refuse(c, 400, "denied_purpose");
        } else if (!yyjson_is_str(k)) {
            error_set(&c->err, "public_key required");
            st = forgejo_refuse(c, 400, "denied_public_key");
        } else if (auth_parse_authorized_key((str){yyjson_get_str(k), yyjson_get_len(k)}, key, &rest) !=
                   auth_key_ed25519) {
            error_set(&c->err, "public_key must be an ssh-ed25519 public key");
            st = forgejo_refuse(c, 400, "denied_public_key");
        }
    }
    yyjson_doc_free(doc);
    if (st == status_ok && c->f->config == nullptr) {
        error_set(&c->err, "release certificates aren't set up here: the config has no forgejo_actions");
        st = forgejo_refuse(c, 503, "error_rules");
    }
    if (st == status_ok) {
        st = forgejo_token(c, req->authorization, token);
    }
    const char *refused = st == status_ok ? auth_forgejo_refusal(c->f->config, &c->claims) : nullptr;
    if (refused != nullptr) {
        error_set(&c->err, "%s", refused);
        st = forgejo_refuse(c, 403, "denied_claims");
    }
    if (st == status_ok && !forgejo_run_id_ok(c->claims.run_id)) {
        error_set(&c->err, "job token has no usable run_id");
        st = forgejo_refuse(c, 403, "denied_claims");
    }
    if (st == status_ok && c->f->ssh_ca == nullptr) {
        error_set(&c->err, "SSH CA private key not configured");
        st = forgejo_refuse(c, 503, "error_ca_unconfigured");
    }
    if (st != status_ok) {
        return st;
    }

    struct buf key_id;
    buf_init(&key_id, alloc_heap());
    buf_format(&key_id, "forgejo:%.*s:%.*s", (int)c->claims.repository.len, c->claims.repository.ptr,
               (int)c->claims.run_id.len, c->claims.run_id.ptr);
    int64_t now = c->f->now(c->f->now_ctx);
    const struct auth_sshca_request r = {.user_key = key,
                                         .key_id = buf_str(&key_id),
                                         .principal = str_from(purpose->principal),
                                         .valid_after = now - FORGEJO_SKEW_S,
                                         .valid_before = now + FORGEJO_TTL_S,
                                         .force_command = str_from(purpose->force_command)};
    struct buf cert;
    buf_init(&cert, alloc_heap());
    struct error why;
    if (auth_sshca_sign(c->f->ssh_ca, &r, &cert, &why) != status_ok) {
        error_set(&c->err, "sign SSH cert failed: %s", why.text);
        st = forgejo_refuse(c, 500, "error_sign");
    } else {
        struct buf valid_before;
        buf_init(&valid_before, alloc_heap());
        buf_format(&valid_before, "%lld", (long long)r.valid_before);
        const struct logline_field fields[] = {{STR("purpose"), str_from(purpose->name)},
                                               {STR("key_id"), buf_str(&key_id)},
                                               {STR("principal"), r.principal},
                                               {STR("valid_before"), buf_str(&valid_before)}};
        forgejo_log(c, logline_level_info, "forgejo ssh certificate issued", fields, sizeof fields / sizeof fields[0]);
        buf_drop(&valid_before);
        struct buf principals;
        buf_init(&principals, alloc_heap());
        auth_json_strings(&principals, &r.principal, 1);
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "certificate", buf_str(&cert));
        auth_json_i64(&j, "valid_before", r.valid_before);
        auth_json_str(&j, "key_id", buf_str(&key_id));
        auth_json_raw(&j, "principals", buf_str(&principals));
        auth_json_str(&j, "force_command", r.force_command);
        auth_json_end(&j);
        buf_drop(&principals);
    }
    buf_drop(&cert);
    buf_drop(&key_id);
    return st;
}

void auth_forgejo_answer(struct auth_forgejo *f, const struct auth_server_request *req, struct auth_server_answer *out) {
    struct forgejo_call c = {.f = f, .out = out};
    for (size_t i = 0; i < FORGEJO_CLAIMS; i++) {
        buf_init(&c.held[i], alloc_heap());
    }
    error_set(&c.err, "internal error");
    out->status = 200;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    if (forgejo_exchange(&c, req, &token) != status_ok) {
        out->status = c.status;
        buf_clear(&out->body);
        struct buf status;
        buf_init(&status, alloc_heap());
        buf_format(&status, "%u", (unsigned)c.status);
        const struct logline_field fields[] = {{STR("reason"), str_from(c.reason)},
                                               {STR("status"), buf_str(&status)},
                                               {STR("error"), str_from(c.err.text)}};
        forgejo_log(&c, c.status >= 500 ? logline_level_error : logline_level_warn, "forgejo ssh certificate refused",
                    fields, sizeof fields / sizeof fields[0]);
        buf_drop(&status);
        struct auth_json j;
        auth_json_begin(&j, &out->body);
        auth_json_str(&j, "error", str_from(c.err.text));
        auth_json_str(&j, "reason", str_from(c.reason));
        auth_json_end(&j);
    }
    auth_token_drop(&token);
    for (size_t i = 0; i < FORGEJO_CLAIMS; i++) {
        buf_drop(&c.held[i]);
    }
}
