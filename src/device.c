// A home machine's own credential (ORD-1174, piece 4; auth-service src/device-helpers.ts and
// machine-helpers.ts): POST /api/auth/device/enroll and POST /api/auth/device/token.
//
// A signed-in person enrolls a machine once: its name and the public half of an EC P-256 key,
// which never leaves the machine. The machine then asks for tokens with an assertion signed by that
// key (ES256; the header's kid and iss and sub its device id, aud this server's token URL, at most
// five minutes long, its jti used once). Each token is for the machine's own account,
// device:<owner>/<name>, made on first use with the role "service" and kept: an administrator can
// disable it, and its grants (apps) stay across re-enrolling.
//
// The audiences served here are machine (the platform's own token, 15 minutes), source (ix/source's
// git, 10), tailscale (Tailscale's federation, 5, when the config names its audience) and ssh (an
// OpenSSH certificate from auth's CA, 10, for a login the machine's grants name; its fields bound to
// the assertion by request_hash). At home, home (a home service's ES256 token, for the role the body
// names, as OpenBao signs it: its audience, claims and life are ix/auth-client's authclient_home_role)
// and home-ssh (the home cluster's certificate from auth's CA, for the role's one principal, a week)
// are what OpenBao signed before; their role, and home-ssh's public_key, are bound by request_hash. azure and home-cluster-break-glass are refused until piece 7
// brings their grants, before the assertion is spent.
//
// Refusals are JSON, { error, reason }, with the TypeScript service's reasons and statuses, so the
// machine's client tells "not registered" from "revoked".
//
// POST /api/admin/machines/grants is here too: an administrator, signed in personally in the last
// 10 minutes, replaces a machine account's apps, each SSH grant one the certificate route would
// issue against them. Its own refusals are { error } alone, as TypeScript's were.
#include <string.h>

#include <netclient.h>
#include <psa/crypto.h>
#include <authclient.h>
#include <house_pcs.h>
#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"
#include "device_internal.h"

enum : int64_t {
    DEVICE_ASSERTION_MAX_S = 5 * 60,   // exp - iat, at most
    DEVICE_SKEW_S = 30,                // a device's clock, either way
    DEVICE_ENROLL_SIGN_IN_S = 10 * 60, // enroll needs a sign-in this recent
    DEVICE_JSON_DEPTH = 32,            // a grants body nests no deeper
};
enum : size_t { DEVICE_ID_BYTES = 16 };

// The audiences a device may ask for, and each token's life; served false is one refused until
// its piece comes.
struct device_audience {
    const char *name;
    int64_t ttl_s;
    bool served;
};

static const struct device_audience device_audiences[] = {
    {"machine", 15 * 60, true},
    {"ssh", 10 * 60, true},
    {"azure", 10 * 60, false},
    {"home-cluster-break-glass", 10 * 60, false},
    {"tailscale", 5 * 60, true},
    {"source", 10 * 60, true},
    // A home service's token (its role's life, ix/auth-client's authclient_home_role), and the home cluster's SSH
    // certificate (its role's): what OpenBao signs until each service trusts ix.
    {"home", 5 * 60, true},
    {"home-ssh", 168 * 60 * 60, true},
};

// The audiences an agent's device (agent-*) may ask for.
static const char *const device_agent_audiences[] = {"machine", "ssh", "source"};


static int64_t device_system_now(void *ctx) {
    (void)ctx;
    return platform_unix_ms() / 1000;
}

struct auth_devices *auth_devices_new(const struct auth_devices_options *o) {
    struct auth_devices *d = ALLOC(alloc_heap(), struct auth_devices, 1);
    *d = (struct auth_devices){.store = o->store,
                               .signer = o->signer,
                               .users = o->users,
                               .peers = o->peers,
                               .sessions = o->sessions,
                               .ssh_ca = o->ssh_ca,
                               .home = o->home,
                               .now = device_system_now,
                               .log = o->log,
                               .log_ctx = o->log_ctx};
    buf_init(&d->public_url, alloc_heap());
    buf_put(&d->public_url, o->public_url.len > 0 ? o->public_url : auth_signer_issuer(o->signer));
    buf_init(&d->token_url, alloc_heap());
    buf_put(&d->token_url, buf_str(&d->public_url));
    buf_put(&d->token_url, STR("/api/auth/device/token"));
    buf_init(&d->adopt_url, alloc_heap());
    buf_put(&d->adopt_url, buf_str(&d->public_url));
    buf_put(&d->adopt_url, STR("/api/auth/device/adopt"));
    buf_init(&d->tailscale_audience, alloc_heap());
    buf_put(&d->tailscale_audience, o->tailscale_audience);
    buf_init(&d->decide_url, alloc_heap());
    buf_put(&d->decide_url, buf_str(&d->public_url));
    buf_put(&d->decide_url, STR("/api/approvals/decide"));
    buf_init(&d->give_url, alloc_heap());
    buf_put(&d->give_url, buf_str(&d->public_url));
    buf_put(&d->give_url, STR("/api/approvals/give"));
    buf_init(&d->approvers, alloc_heap());
    for (size_t i = 0; i < o->approver_count; i++) {
        buf_put(&d->approvers, str_from(o->approvers[i].id));
        buf_put_byte(&d->approvers, '\0');
        buf_put(&d->approvers, str_from(o->approvers[i].name));
        buf_put_byte(&d->approvers, '\0');
    }
    platform_mutex_init(&d->lock);
    platform_mutex_init(&d->decided_lock);
    platform_cond_init(&d->decided);
    return d;
}

void auth_devices_free(struct auth_devices *d) {
    if (d == nullptr) {
        return;
    }
    for (size_t i = 0; i < d->len; i++) {
        buf_drop(&d->jtis[i].jti);
    }
    if (d->cap > 0) {
        ALLOC_DROP(alloc_heap(), d->jtis, d->cap);
    }
    platform_cond_finish(&d->decided);
    platform_mutex_finish(&d->decided_lock);
    platform_mutex_finish(&d->lock);
    buf_drop(&d->approvers);
    buf_drop(&d->give_url);
    buf_drop(&d->decide_url);
    buf_drop(&d->tailscale_audience);
    buf_drop(&d->adopt_url);
    buf_drop(&d->token_url);
    buf_drop(&d->public_url);
    ALLOC_DROP(alloc_heap(), d, 1);
}

void auth_devices_set_clock(struct auth_devices *d, auth_clock_fn *now, void *ctx) {
    d->now = now;
    d->now_ctx = ctx;
}

// Records jti until exp (and the skew after); false when it is recorded already.
//
// The record is this process's memory alone, so auth runs as exactly one replica: a second would
// take an assertion the first has already spent. A restart forgets what was spent, so an assertion
// could be used again after one, until it expires; what bounds that is the lifetime
// auth_device_check_assertion refuses past (exp - iat at most DEVICE_ASSERTION_MAX_S, iat no later than
// now + DEVICE_SKEW_S, exp no earlier than now - DEVICE_SKEW_S), so nothing it takes is good for
// more than five and a half minutes after it's checked.
bool auth_device_claim_jti(struct auth_devices *d, str jti, int64_t exp, int64_t now) {
    platform_mutex_lock(&d->lock);
    size_t kept = 0;
    bool seen = false;
    for (size_t i = 0; i < d->len; i++) {
        if (d->jtis[i].exp + DEVICE_SKEW_S < now) {
            buf_drop(&d->jtis[i].jti);
            continue;
        }
        seen = seen || str_eq(buf_str(&d->jtis[i].jti), jti);
        d->jtis[kept++] = d->jtis[i];
    }
    d->len = kept;
    if (!seen) {
        if (d->len == d->cap) {
            size_t cap = d->cap == 0 ? 16 : d->cap * 2;
            d->jtis = d->cap == 0 ? ALLOC(alloc_heap(), struct auth_device_jti, cap)
                                  : ALLOC_RESIZE(alloc_heap(), d->jtis, d->cap, cap);
            d->cap = cap;
        }
        struct auth_device_jti *j = &d->jtis[d->len++];
        buf_init(&j->jti, alloc_heap());
        buf_put(&j->jti, jti);
        j->exp = exp;
    }
    platform_mutex_unlock(&d->lock);
    return !seen;
}

// ---- one call


STATUS enum status auth_device_refuse(struct auth_device_call *c, uint16_t status, const char *reason) {
    c->status = status;
    c->reason = reason;
    return status_failed;
}

// A failure of the server's own (the store, the signer): its words go to the log, not the caller.
STATUS enum status auth_device_internal(struct auth_device_call *c) {
    return auth_device_refuse(c, 500, "internal");
}

void auth_device_log(struct auth_device_call *c, enum logline_level level, const char *msg, const char *extra_name,
                str extra) {
    struct logline_field fields[6];
    size_t n = 0;
    fields[n++] = (struct logline_field){STR("action"), str_from(c->action)};
    if (c->audience.len > 0) {
        fields[n++] = (struct logline_field){STR("audience"), buf_str(&c->audience)};
    }
    if (c->device.len > 0) {
        fields[n++] = (struct logline_field){STR("device"), buf_str(&c->device)};
    }
    if (c->subject.len > 0) {
        fields[n++] = (struct logline_field){STR("subject"), buf_str(&c->subject)};
    }
    if (extra_name != nullptr) {
        fields[n++] = (struct logline_field){str_from(extra_name), extra};
    }
    c->d->log(c->d->log_ctx, level, str_from(msg), fields, n);
}

void auth_device_answer_refusal(struct auth_device_call *c) {
    c->out->status = c->status;
    c->out->content_type = STR("application/json");
    buf_clear(&c->out->body);
    struct auth_json j;
    auth_json_begin(&j, &c->out->body);
    if (c->status == 500) {
        auth_device_log(c, logline_level_error, c->failed != nullptr ? c->failed : "device request failed", "error",
                   str_from(c->err.text));
        auth_json_str(&j, "error", STR("internal error"));
    } else if (c->reason == nullptr) {
        auth_device_log(c, logline_level_warn, "machine grants refused", "error",
                   str_from(c->detail.text[0] != '\0' ? c->detail.text : c->err.text));
        auth_json_str(&j, "error", str_from(c->err.text));
        auth_json_end(&j);
        return;
    } else {
        auth_device_log(c, logline_level_warn, c->refused != nullptr ? c->refused : "device request refused", "reason",
                   str_from(c->reason));
        auth_json_str(&j, "error", str_from(c->err.text));
    }
    auth_json_str(&j, "reason", str_from(c->reason));
    auth_json_end(&j);
}

str auth_device_json_str(yyjson_val *v) {
    return yyjson_is_str(v) ? (str){yyjson_get_str(v), yyjson_get_len(v)} : (str){};
}

// The request's body as a JSON object, in *doc (freed by the caller).
STATUS enum status auth_device_body(struct auth_device_call *c, yyjson_doc **doc) {
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    *doc = yyjson_read_opts((char *)c->req->body.ptr, c->req->body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    if (!yyjson_is_obj(*doc != nullptr ? yyjson_doc_get_root(*doc) : nullptr)) {
        error_set(&c->err, "the body must be a JSON object");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    return status_ok;
}

// A claim of a checked token as a whole number, false when it isn't one.
static bool device_claim_i64(const struct auth_token *t, const char *name, int64_t *out) {
    str v = {};
    if (!auth_token_claim(t, str_from(name), &v) || v.len == 0 || v.len > 18) {
        return false;
    }
    bool negative = v.ptr[0] == '-';
    int64_t n = 0;
    for (size_t i = negative ? 1 : 0; i < v.len; i++) {
        if (v.ptr[i] < '0' || v.ptr[i] > '9') {
            return false;
        }
        n = n * 10 + (v.ptr[i] - '0');
    }
    *out = negative ? -n : n;
    return true;
}

// ---- the records

// A person's account that may have machines: there, and approved (admin or user).
STATUS enum status auth_device_approved_user(struct auth_device_call *c, str id, struct auth_rec_user *u) {
    uint64_t version = 0;
    bool found = false;
    if (auth_store_get(c->d->store, auth_record_user, id, u, &version, &found, &c->err) != status_ok) {
        return auth_device_internal(c);
    }
    if (!found || (!str_eq(u->role, STR("admin")) && !str_eq(u->role, STR("user")))) {
        error_set(&c->err, "the account this device belongs to isn't approved");
        return auth_device_refuse(c, 403, "account_not_approved");
    }
    return status_ok;
}

// A machine's account: its subject, the one key across re-keying, and the email made of it.

STATUS enum status auth_device_identity_of(struct auth_device_call *c, str owner, str name,
                                         struct auth_device_identity *m) {
    buf_init(&m->id, alloc_heap());
    buf_init(&m->email, alloc_heap());
    buf_init(&m->name, alloc_heap());
    buf_format(&m->id, "device:%.*s/%.*s", (int)owner.len, owner.ptr, (int)name.len, name.ptr);
    buf_format(&m->name, "Machine: %.*s", (int)name.len, name.ptr);
    uint8_t digest[32];
    size_t digest_len = 0;
    if (netclient_crypto_start(&c->err) != status_ok ||
        psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)m->id.ptr, m->id.len, digest, sizeof digest, &digest_len) !=
            PSA_SUCCESS) {
        error_set(&c->err, "the machine's email couldn't be hashed");
        return auth_device_internal(c);
    }
    for (size_t i = 0; i < digest_len; i++) {
        buf_format(&m->email, "%02x", digest[i]);
    }
    buf_put(&m->email, STR("@service.machine.romaine.life"));
    return status_ok;
}

void auth_device_identity_drop(struct auth_device_identity *m) {
    buf_drop(&m->name);
    buf_drop(&m->email);
    buf_drop(&m->id);
}

// The machine account a new one is: role service, owned by owner, with no SSH grants.
void auth_device_machine_record(const struct auth_device_identity *m, str owner, int64_t now, struct buf *apps,
                           struct auth_rec_user *u) {
    buf_put(apps, STR("{\"fzt\":{\"owner_sub\":"));
    auth_json_string(apps, owner);
    buf_put(apps, STR("},\"ssh\":[]}"));
    *u = (struct auth_rec_user){.email = buf_str(&m->email),
                                .name = buf_str(&m->name),
                                .email_verified = true,
                                .role = STR("service"),
                                .apps = buf_str(apps),
                                .created_ms = now * 1000,
                                .updated_ms = now * 1000};
}

// A change, with *stale when a record changed since it was read (the caller reads again).
STATUS enum status auth_device_change(struct auth_device_call *c, const struct auth_store_put *puts, uint32_t count,
                                 bool *stale) {
    enum house_result result = HOUSE_DONE;
    struct buf why;
    buf_init(&why, alloc_heap());
    enum status st = auth_store_change(c->d->store, puts, count, &result, &why, &c->err);
    *stale = st == status_ok && result == HOUSE_STALE;
    if (st == status_ok && result == HOUSE_REFUSED) {
        error_set(&c->err, "the store refused the change: %.*s", (int)why.len, why.ptr);
        st = status_failed;
    }
    buf_drop(&why);
    return st == status_ok ? status_ok : auth_device_internal(c);
}

// ---- enroll

struct device_same_name {
    str user;
    str name;
    struct buf keys; // each live device's key, then a NUL
};

static bool device_find_same_name(void *ctx, str key, uint64_t version, const void *msg) {
    (void)version;
    struct device_same_name *f = ctx;
    const struct auth_rec_device *dev = msg;
    if (str_eq(dev->user, f->user) && str_eq(dev->name, f->name) && dev->revoked_ms == 0) {
        buf_put(&f->keys, key);
        buf_put_byte(&f->keys, '\0');
    }
    return true;
}

static const char device_name_chars[] = "abcdefghijklmnopqrstuvwxyz0123456789-";

// A machine's name: what it's called at home (nelsonpc, treadmill, nas).
static bool device_name_ok(str name) {
    if (name.len == 0 || name.len > 63 || name.ptr[0] == '-') {
        return false;
    }
    for (size_t i = 0; i < name.len; i++) {
        if (memchr(device_name_chars, name.ptr[i], sizeof device_name_chars - 1) == nullptr) {
            return false;
        }
    }
    return true;
}

// The claims of a token the trust has checked, as it was signed (freed by the caller; nullptr when
// they aren't a JSON object): what TypeScript's checks read, where the flattened claims can't tell
// "admin" from ["admin"].
static yyjson_doc *device_signed_claims(str jwt) {
    size_t first = str_find(jwt, STR("."));
    str rest = first < jwt.len ? str_slice(jwt, first + 1, SIZE_MAX) : STR("");
    struct buf json;
    buf_init(&json, alloc_heap());
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = auth_base64url_strict(str_slice(rest, 0, str_find(rest, STR("."))), &json)
                          ? yyjson_read_opts((char *)json.ptr, json.len, YYJSON_READ_NOFLAG, &alc, nullptr)
                          : nullptr;
    buf_drop(&json);
    if (doc != nullptr && !yyjson_is_obj(yyjson_doc_get_root(doc))) {
        yyjson_doc_free(doc);
        doc = nullptr;
    }
    return doc;
}

// The enroll token's refusal, as checkEnrollToken words it, or nullptr; claims as signed.
static const char *device_enroll_token_refusal(yyjson_val *claims, int64_t now) {
    str role = auth_device_json_str(yyjson_obj_get(claims, "role"));
    if (!str_eq(role, STR("admin")) && !str_eq(role, STR("user"))) {
        return "a signed-in user's token is required";
    }
    if (yyjson_is_str(yyjson_obj_get(claims, "device"))) {
        return "a device's token can't register a device";
    }
    if (str_eq(auth_device_json_str(yyjson_obj_get(claims, "purpose")), STR("bot"))) {
        return "a bot token can't register a device";
    }
    // typeof iat === "number" ? iat : 0, compared as JavaScript's numbers.
    yyjson_val *iat = yyjson_obj_get(claims, "iat");
    if ((double)now - (yyjson_is_num(iat) ? yyjson_get_num(iat) : 0.0) > (double)DEVICE_ENROLL_SIGN_IN_S) {
        return "sign in again: registering a device needs a sign-in from the last 10 minutes";
    }
    return nullptr;
}

// The enroll body's key: an EC P-256 public key, written as the device record keeps it.
STATUS enum status auth_device_enroll_key(struct auth_device_call *c, yyjson_val *jwk, struct buf *out) {
    if (!yyjson_is_obj(jwk)) {
        error_set(&c->err, "public_key_jwk is required");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    if (yyjson_obj_get(jwk, "d") != nullptr) {
        error_set(&c->err, "public_key_jwk must not contain a private key");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    yyjson_val *x = yyjson_obj_get(jwk, "x");
    yyjson_val *y = yyjson_obj_get(jwk, "y");
    if (!str_eq(auth_device_json_str(yyjson_obj_get(jwk, "kty")), STR("EC")) ||
        !str_eq(auth_device_json_str(yyjson_obj_get(jwk, "crv")), STR("P-256")) || !yyjson_is_str(x) ||
        !yyjson_is_str(y)) {
        error_set(&c->err, "public_key_jwk must be an EC P-256 public key");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    struct auth_json j;
    auth_json_begin(&j, out);
    auth_json_str(&j, "kty", STR("EC"));
    auth_json_str(&j, "crv", STR("P-256"));
    auth_json_str(&j, "x", auth_device_json_str(x));
    auth_json_str(&j, "y", auth_device_json_str(y));
    auth_json_end(&j);
    return status_ok;
}

// The enroll's records, in one change: each live device of the owner's with this name revoked,
// the new one, the machine's account when it has none yet, and extra (when not nullptr).
STATUS enum status auth_device_enroll_try(struct auth_device_call *c, str owner, str name, str id, str jwk,
                                     const struct auth_device_identity *m, const struct auth_store_put *extra,
                                     bool *stale) {
    *stale = false;
    {
        struct device_same_name same = {.user = owner, .name = name};
        buf_init(&same.keys, alloc_heap());
        if (auth_store_each(c->d->store, auth_record_device, STR(""), device_find_same_name, &same, &c->err) !=
            status_ok) {
            buf_drop(&same.keys);
            return auth_device_internal(c);
        }
        size_t live = 0;
        for (size_t i = 0; i < same.keys.len; i++) {
            live += same.keys.ptr[i] == '\0';
        }
        struct auth_rec_device *old = live > 0 ? ALLOC(alloc_heap(), struct auth_rec_device, live) : nullptr;
        struct auth_store_put *puts = ALLOC(alloc_heap(), struct auth_store_put, live + 3);
        uint32_t n = 0;
        enum status st = status_ok;
        str keys = buf_str(&same.keys);
        for (size_t i = 0; i < live && st == status_ok; i++) {
            size_t end = str_find(keys, STR("\0"));
            str key = str_slice(keys, 0, end);
            keys = str_slice(keys, end + 1, SIZE_MAX);
            old[i] = (struct auth_rec_device){};
            uint64_t version = 0;
            bool found = false;
            st = auth_store_get(c->d->store, auth_record_device, key, &old[i], &version, &found, &c->err);
            old[i].revoked_ms = c->now * 1000;
            if (st == status_ok && found) {
                puts[n++] = (struct auth_store_put){
                    .record = auth_record_device, .key = key, .version = version, .msg = &old[i]};
            }
        }
        struct auth_rec_device fresh = {
            .user = owner, .name = name, .public_key_jwk = jwk, .created_ms = c->now * 1000};
        puts[n++] = (struct auth_store_put){.record = auth_record_device, .key = id, .msg = &fresh};
        struct auth_rec_user existing = {};
        uint64_t machine_version = 0;
        bool machine_found = false;
        if (st == status_ok) {
            st = auth_store_get(c->d->store, auth_record_user, buf_str(&m->id), &existing, &machine_version,
                                &machine_found, &c->err);
        }
        struct buf apps;
        buf_init(&apps, alloc_heap());
        struct auth_rec_user machine;
        auth_device_machine_record(m, owner, c->now, &apps, &machine);
        if (!machine_found) {
            puts[n++] = (struct auth_store_put){.record = auth_record_user, .key = buf_str(&m->id), .msg = &machine};
        }
        if (extra != nullptr) {
            puts[n++] = *extra;
        }
        if (st != status_ok) {
            st = auth_device_internal(c);
        } else {
            st = auth_device_change(c, puts, n, stale);
        }
        buf_drop(&apps);
        lang_clear(alloc_heap(), &auth_rec_user_desc, &existing);
        for (size_t i = 0; i < live; i++) {
            lang_clear(alloc_heap(), &auth_rec_device_desc, &old[i]);
        }
        if (live > 0) {
            ALLOC_DROP(alloc_heap(), old, live);
        }
        ALLOC_DROP(alloc_heap(), puts, live + 3);
        buf_drop(&same.keys);
        return st;
    }
}

STATUS static enum status device_enroll_write(struct auth_device_call *c, str owner, str name, str id, str jwk,
                                              const struct auth_device_identity *m) {
    for (size_t attempt = 0; attempt < AUTH_DEVICE_TRIES; attempt++) {
        bool stale = false;
        enum status st = auth_device_enroll_try(c, owner, name, id, jwk, m, nullptr, &stale);
        if (st != status_ok || !stale) {
            return st;
        }
    }
    error_set(&c->err, "the device's records kept changing under the enroll");
    return auth_device_internal(c);
}

STATUS static enum status device_enroll(struct auth_device_call *c) {
    str header = c->req->authorization;
    if (!str_starts_with(header, STR("Bearer "))) {
        error_set(&c->err, "a signed-in user's bearer token is required");
        return auth_device_refuse(c, 401, "invalid_request");
    }
    str bearer = str_slice(header, 7, SIZE_MAX);
    while (bearer.len > 0 && bearer.ptr[bearer.len - 1] == ' ') {
        bearer = str_slice(bearer, 0, bearer.len - 1);
    }
    while (bearer.len > 0 && bearer.ptr[0] == ' ') {
        bearer = str_slice(bearer, 1, SIZE_MAX);
    }
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct error why;
    enum status st = status_ok;
    if (auth_trust_check(c->d->users, bearer, &token, &why) != status_ok) {
        error_set(&c->err, "token rejected: %s", why.text);
        st = auth_device_refuse(c, 401, "invalid_request");
    }
    yyjson_doc *signed_claims = st == status_ok ? device_signed_claims(bearer) : nullptr;
    const char *refusal =
        st == status_ok ? device_enroll_token_refusal(yyjson_doc_get_root(signed_claims), c->now) : nullptr;
    yyjson_doc_free(signed_claims);
    if (refusal != nullptr) {
        error_set(&c->err, "%s", refusal);
        st = auth_device_refuse(c, 403, "invalid_request");
    }
    str sub = {};
    (void)auth_token_claim(&token, STR("sub"), &sub);
    yyjson_doc *doc = nullptr;
    if (st == status_ok) {
        st = auth_device_body(c, &doc);
    }
    yyjson_val *body = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    str name = auth_device_json_str(yyjson_obj_get(body, "name"));
    if (st == status_ok && (!yyjson_is_str(yyjson_obj_get(body, "name")) || !device_name_ok(name))) {
        error_set(&c->err, "name must be lowercase letters, digits and dashes");
        st = auth_device_refuse(c, 400, "invalid_request");
    }
    struct buf jwk;
    buf_init(&jwk, alloc_heap());
    if (st == status_ok) {
        buf_put(&c->device, name);
        st = auth_device_enroll_key(c, yyjson_obj_get(body, "public_key_jwk"), &jwk);
    }
    if (st == status_ok && str_starts_with(name, STR("agent-"))) {
        error_set(&c->err,
                  "an agent device is enrolled only on an administrator's approval: romaine-auth agent-device request");
        st = auth_device_refuse(c, 403, "invalid_request");
    }
    struct auth_rec_user owner = {};
    if (st == status_ok) {
        st = auth_device_approved_user(c, sub, &owner);
    }
    struct buf id;
    buf_init(&id, alloc_heap());
    uint8_t random[DEVICE_ID_BYTES];
    if (st == status_ok && auth_random(random, sizeof random, &c->err) != status_ok) {
        st = auth_device_internal(c);
    }
    struct auth_device_identity m = {};
    if (st == status_ok) {
        buf_put(&id, STR("dev_"));
        auth_base64_put(&id, (str){(const char *)random, sizeof random}, true);
        st = auth_device_identity_of(c, sub, name, &m);
    }
    if (st == status_ok) {
        buf_put(&c->subject, buf_str(&m.id));
        st = device_enroll_write(c, sub, name, buf_str(&id), buf_str(&jwk), &m);
    }
    if (st == status_ok) {
        auth_device_log(c, logline_level_info, "device enrolled", "id", buf_str(&id));
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "device_id", buf_str(&id));
        auth_json_str(&j, "name", name);
        auth_json_str(&j, "token_url", buf_str(&c->d->token_url));
        auth_json_str(&j, "machine_subject", buf_str(&m.id));
        auth_json_end(&j);
    }
    if (m.id.a != nullptr) {
        auth_device_identity_drop(&m);
    }
    buf_drop(&id);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &owner);
    buf_drop(&jwk);
    yyjson_doc_free(doc);
    auth_token_drop(&token);
    return st;
}

// ---- token

// What a device's assertion is checked with: its one key, under its id.
STATUS static enum status device_keys(void *ctx, str url, struct buf *out, struct error *err) {
    (void)url;
    (void)err;
    buf_put(out, *(const str *)ctx);
    return status_ok;
}

static int64_t device_clock(void *ctx) {
    const struct auth_devices *d = ctx;
    return d->now(d->now_ctx);
}

// The hash an assertion for an SSH certificate carries as request_hash: the SHA-256, in hex, of
// the body's audience, public_key, role, session, target and user (those it has) as Go marshals a map,
// written by the machine's client's own code (ix/auth-client), so the two can't come apart.
STATUS static enum status device_request_hash(struct auth_device_call *c, yyjson_val *body, struct buf *out) {
    static const char *const keys[] = {"audience", "public_key", "role", "session", "target", "user"};
    struct authclient_fields fields = {};
    enum status st = status_ok;
    for (size_t i = 0; i < sizeof keys / sizeof keys[0] && st == status_ok; i++) {
        yyjson_val *v = yyjson_obj_get(body, keys[i]);
        if (v != nullptr && !yyjson_is_str(v)) {
            error_set(&c->err, "%s must be a string", keys[i]);
            st = auth_device_refuse(c, 400, "invalid_request");
        } else if (v != nullptr) {
            authclient_fields_set(&fields, str_from(keys[i]), auth_device_json_str(v));
        }
    }
    struct buf json;
    buf_init(&json, alloc_heap());
    uint8_t digest[32];
    size_t len = 0;
    if (st == status_ok) {
        authclient_fields_json(&fields, &json);
        if (netclient_crypto_start(&c->err) != status_ok ||
            psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)json.ptr, json.len, digest, sizeof digest, &len) !=
            PSA_SUCCESS) {
            error_set(&c->err, "the request couldn't be hashed");
            st = auth_device_internal(c);
        }
    }
    for (size_t i = 0; st == status_ok && i < len; i++) {
        buf_format(out, "%02x", digest[i]);
    }
    buf_drop(&json);
    authclient_fields_drop(&fields);
    return st;
}

STATUS static enum status device_assertion_by_key(struct auth_device_call *c, str a, str kid, str jwk, str audience,
                                                  str request_hash);

// The device the assertion is from, checked: registered, not revoked, its key's signature, iss and
// sub its id, aud the URL given (the token URL, or an approval route's), at most five minutes
// long, its request_hash the request's when request_hash isn't empty, and its jti new.
STATUS enum status auth_device_check_assertion(struct auth_device_call *c, yyjson_val *assertion, str audience,
                                          str request_hash, struct auth_rec_device *dev, struct buf *dev_id) {
    str a = auth_device_json_str(assertion);
    size_t dots = 0;
    for (size_t i = 0; i < a.len; i++) {
        dots += a.ptr[i] == '.';
    }
    if (!yyjson_is_str(assertion) || dots != 2) {
        error_set(&c->err, "assertion must be a signed JWT");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    struct buf header;
    buf_init(&header, alloc_heap());
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *hdoc = nullptr;
    if (auth_base64url_strict(str_slice(a, 0, str_find(a, STR("."))), &header)) {
        hdoc = yyjson_read_opts(header.ptr, header.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    }
    buf_drop(&header);
    yyjson_val *h = hdoc != nullptr ? yyjson_doc_get_root(hdoc) : nullptr;
    enum status st = status_ok;
    if (!yyjson_is_obj(h)) {
        error_set(&c->err, "assertion header is unreadable");
        st = auth_device_refuse(c, 401, "invalid_assertion");
    } else if (!str_eq(auth_device_json_str(yyjson_obj_get(h, "alg")), STR("ES256"))) {
        error_set(&c->err, "assertion must be signed ES256");
        st = auth_device_refuse(c, 401, "invalid_assertion");
    } else if (auth_device_json_str(yyjson_obj_get(h, "kid")).len == 0) {
        error_set(&c->err, "assertion header has no kid");
        st = auth_device_refuse(c, 401, "invalid_assertion");
    } else {
        buf_put(dev_id, auth_device_json_str(yyjson_obj_get(h, "kid")));
    }
    yyjson_doc_free(hdoc);
    if (st != status_ok) {
        return st;
    }
    uint64_t version = 0;
    bool found = false;
    if (auth_store_get(c->d->store, auth_record_device, buf_str(dev_id), dev, &version, &found, &c->err) !=
        status_ok) {
        return auth_device_internal(c);
    }
    if (!found) {
        error_set(&c->err, "this device isn't registered");
        return auth_device_refuse(c, 401, "device_not_registered");
    }
    if (dev->revoked_ms != 0) {
        error_set(&c->err, "this device's registration was revoked");
        return auth_device_refuse(c, 401, "device_revoked");
    }
    buf_put(&c->device, dev->name);
    return device_assertion_by_key(c, a, buf_str(dev_id), dev->public_key_jwk, audience, request_hash);
}

// An assertion a's check by one key, jwk (an EC P-256 JWK as JSON), under kid, which is also its
// iss and sub: its signature, audience, lifetime, request_hash when one is asked for, and its jti,
// spent here.
STATUS static enum status device_assertion_by_key(struct auth_device_call *c, str a, str kid, str jwk, str audience,
                                                  str request_hash) {
    enum status st = status_ok;
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    // The key as a key set of one, under kid, for the token library's check.
    yyjson_doc *kdoc = yyjson_read_opts((char *)jwk.ptr, jwk.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *k = kdoc != nullptr ? yyjson_doc_get_root(kdoc) : nullptr;
    struct buf jwks;
    buf_init(&jwks, alloc_heap());
    buf_put(&jwks, STR("{\"keys\":["));
    struct auth_json j;
    auth_json_begin(&j, &jwks);
    auth_json_str(&j, "kty", STR("EC"));
    auth_json_str(&j, "crv", STR("P-256"));
    auth_json_str(&j, "x", auth_device_json_str(yyjson_obj_get(k, "x")));
    auth_json_str(&j, "y", auth_device_json_str(yyjson_obj_get(k, "y")));
    auth_json_str(&j, "kid", kid);
    auth_json_end(&j);
    buf_put(&jwks, STR("]}"));
    yyjson_doc_free(kdoc);
    str keys = buf_str(&jwks);
    struct auth_trust *trust = auth_trust_new(device_keys, &keys);
    auth_trust_set_clock(trust, device_clock, c->d);
    auth_trust_issuer(trust, kid, audience, STR("device"));
    struct auth_token t;
    auth_token_init(&t, alloc_heap());
    struct error why;
    if (auth_trust_check(trust, a, &t, &why) != status_ok) {
        error_set(&c->err, "assertion rejected: %s", why.text);
        st = auth_device_refuse(c, 401, "invalid_assertion");
    }
    str sub = {};
    str jti = {};
    int64_t iat = 0;
    int64_t exp = 0;
    int64_t nbf = 0;
    if (st == status_ok && (!auth_token_claim(&t, STR("sub"), &sub) || !str_eq(sub, kid))) {
        error_set(&c->err, "assertion rejected: its sub isn't the device");
        st = auth_device_refuse(c, 401, "invalid_assertion");
    }
    str probe = {};
    if (st == status_ok && (!auth_token_claim(&t, STR("jti"), &jti) || !auth_token_claim(&t, STR("iat"), &probe) ||
                            !auth_token_claim(&t, STR("exp"), &probe))) {
        error_set(&c->err, "assertion rejected: it needs iat, exp and jti");
        st = auth_device_refuse(c, 401, "invalid_assertion");
    }
    str bound = {};
    if (st == status_ok && request_hash.len > 0 && !auth_token_claim(&t, STR("request_hash"), &bound)) {
        error_set(&c->err, "assertion rejected: it needs request_hash");
        st = auth_device_refuse(c, 401, "invalid_assertion");
    }
    // The token library allows a minute's skew; a device gets half that.
    if (st == status_ok && device_claim_i64(&t, "exp", &exp) && c->now > exp + DEVICE_SKEW_S) {
        error_set(&c->err, "assertion rejected: it has expired");
        st = auth_device_refuse(c, 401, "invalid_assertion");
    }
    if (st == status_ok && device_claim_i64(&t, "nbf", &nbf) && nbf > c->now + DEVICE_SKEW_S) {
        error_set(&c->err, "assertion rejected: it isn't valid yet");
        st = auth_device_refuse(c, 401, "invalid_assertion");
    }
    if (st == status_ok && (!device_claim_i64(&t, "iat", &iat) || !device_claim_i64(&t, "exp", &exp) || exp <= iat ||
                            iat > c->now + DEVICE_SKEW_S || exp - iat > DEVICE_ASSERTION_MAX_S)) {
        error_set(&c->err, "assertion lifetime exceeds %llds", (long long)DEVICE_ASSERTION_MAX_S);
        st = auth_device_refuse(c, 401, "invalid_assertion");
    }
    if (st == status_ok && request_hash.len > 0 && !str_eq(bound, request_hash)) {
        error_set(&c->err, "assertion does not authorize this request");
        st = auth_device_refuse(c, 401, "invalid_assertion");
    }
    if (st == status_ok && (jti.len == 0 || !auth_device_claim_jti(c->d, jti, exp, c->now))) {
        error_set(&c->err, "assertion was already used");
        st = auth_device_refuse(c, 401, "assertion_replayed");
    }
    auth_token_drop(&t);
    auth_trust_free(trust);
    buf_drop(&jwks);
    return st;
}

// ---- the cloud's vouch for a device owner (AUT-21 Ruling 7)
//
// How long home acts on the cloud's last vouch for an owner (auth.owner-vouch). The PCs re-vouch on
// every converge run (about every 40 minutes, and at boot); past this it lapses, and home answers
// owner_unvouched, which the client takes as home unable to answer and asks the cloud.
#define DEVICE_OWNER_VOUCH_MS (60LL * 60 * 1000)

// The machine exchange's check of a device's owner: an approved person here (admin or user), as
// enroll needs; or, with no record of them here, the cloud's vouch, while fresh. A record here with
// another role (disabled) refuses whatever the vouch says: home's own disable is never undone by the
// cloud. No record and no fresh vouch is no refusal: home doesn't know, and says so (409
// owner_unvouched), so the client asks the cloud, which refuses a disabled owner itself.
STATUS static enum status device_owner_approved(struct auth_device_call *c, str owner) {
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    if (auth_store_get(c->d->store, auth_record_user, owner, &u, &version, &found, &c->err) != status_ok) {
        return auth_device_internal(c);
    }
    bool approved = found && (str_eq(u.role, STR("admin")) || str_eq(u.role, STR("user")));
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    if (approved) {
        return status_ok;
    }
    if (found) {
        error_set(&c->err, "the account this device belongs to isn't approved");
        return auth_device_refuse(c, 403, "account_not_approved");
    }
    struct auth_rec_owner_vouch v = {};
    if (auth_store_get(c->d->store, auth_record_owner_vouch, owner, &v, &version, &found, &c->err) != status_ok) {
        return auth_device_internal(c);
    }
    if (found && c->now * 1000 - v.vouched_ms < DEVICE_OWNER_VOUCH_MS) {
        return status_ok;
    }
    error_set(&c->err, found ? "the cloud's vouch for this device's owner has lapsed"
                             : "this device's owner is not known here");
    return auth_device_refuse(c, 409, "owner_unvouched");
}

// Records the cloud's vouch for owner, as of the vouching machine token jwt's iat (now if it has
// none): only ever moved later.
STATUS static enum status device_owner_vouch(struct auth_device_call *c, str owner, str jwt) {
    yyjson_doc *claims = device_signed_claims(jwt);
    yyjson_val *iat = claims != nullptr ? yyjson_obj_get(yyjson_doc_get_root(claims), "iat") : nullptr;
    int64_t at = yyjson_is_int(iat) ? yyjson_get_sint(iat) * 1000 : c->now * 1000;
    yyjson_doc_free(claims);
    if (at > c->now * 1000) {
        at = c->now * 1000;
    }
    enum status st = status_ok;
    for (size_t attempt = 0; attempt < AUTH_DEVICE_TRIES; attempt++) {
        struct auth_rec_owner_vouch v = {};
        uint64_t version = 0;
        bool found = false;
        if (auth_store_get(c->d->store, auth_record_owner_vouch, owner, &v, &version, &found, &c->err) != status_ok) {
            return auth_device_internal(c);
        }
        if (found && v.vouched_ms >= at) {
            return status_ok;
        }
        struct auth_rec_owner_vouch fresh = {.vouched_ms = at};
        struct auth_store_put put = {.record = auth_record_owner_vouch, .key = owner, .version = version, .msg = &fresh};
        bool stale = false;
        st = auth_device_change(c, &put, 1, &stale);
        if (st != status_ok) {
            return c->status != 0 ? st : auth_device_internal(c);
        }
        if (!stale) {
            return status_ok;
        }
    }
    error_set(&c->err, "the owner's vouch kept changing under the write");
    return auth_device_internal(c);
}

// The machine's account, made on its first token and read on every one, so a demotion or a
// disabled account holds at the next. Its apps, the grants, into apps.
STATUS static enum status device_machine(struct auth_device_call *c, const struct auth_device_identity *m, str owner,
                                         struct buf *apps) {
    for (size_t attempt = 0; attempt < AUTH_DEVICE_TRIES; attempt++) {
        struct auth_rec_user u = {};
        uint64_t version = 0;
        bool found = false;
        if (auth_store_get(c->d->store, auth_record_user, buf_str(&m->id), &u, &version, &found, &c->err) !=
            status_ok) {
            return auth_device_internal(c);
        }
        if (found) {
            enum status st = status_ok;
            if (!str_eq(u.role, STR("service"))) {
                error_set(&c->err, "the machine account is disabled");
                st = auth_device_refuse(c, 403, "account_not_approved");
            } else if (!auth_json_canonical(u.apps, apps) || apps->len == 0 || apps->ptr[0] != '{') {
                error_set(&c->err, "invalid machine grants");
                st = auth_device_internal(c);
            }
            lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
            return st;
        }
        struct buf fresh_apps;
        buf_init(&fresh_apps, alloc_heap());
        struct auth_rec_user fresh;
        auth_device_machine_record(m, owner, c->now, &fresh_apps, &fresh);
        struct auth_store_put put = {.record = auth_record_user, .key = buf_str(&m->id), .msg = &fresh};
        bool stale = false;
        enum status st = auth_device_change(c, &put, 1, &stale);
        buf_drop(&fresh_apps);
        if (st != status_ok) {
            return st;
        }
    }
    error_set(&c->err, "the machine's account kept changing");
    return auth_device_internal(c);
}

// When the device was last used: now.
STATUS static enum status device_touch(struct auth_device_call *c, str id) {
    for (size_t attempt = 0; attempt < AUTH_DEVICE_TRIES; attempt++) {
        struct auth_rec_device dev = {};
        uint64_t version = 0;
        bool found = false;
        if (auth_store_get(c->d->store, auth_record_device, id, &dev, &version, &found, &c->err) != status_ok) {
            return auth_device_internal(c);
        }
        dev.last_used_ms = c->now * 1000;
        struct auth_store_put put = {.record = auth_record_device, .key = id, .version = version, .msg = &dev};
        bool stale = false;
        enum status st = found ? auth_device_change(c, &put, 1, &stale) : status_ok;
        lang_clear(alloc_heap(), &auth_rec_device_desc, &dev);
        if (st != status_ok || !stale) {
            return st;
        }
    }
    error_set(&c->err, "the device's record kept changing");
    return auth_device_internal(c);
}

static void device_token_answer(struct auth_device_call *c, str token, int64_t exp, str subject, str audience) {
    struct auth_json j;
    auth_json_begin(&j, &c->out->body);
    auth_json_str(&j, "token", token);
    auth_json_i64(&j, "expires_at", exp);
    auth_json_str(&j, "subject", subject);
    if (audience.len > 0) {
        auth_json_str(&j, "audience", audience);
    }
    auth_json_end(&j);
}

// The token the audience asks for, for the machine m of owner, from its device name.
STATUS static enum status device_mint(struct auth_device_call *c, const struct device_audience *target,
                                      const struct auth_device_identity *m, str owner, str name, str apps) {
    struct buf token;
    buf_init(&token, alloc_heap());
    int64_t exp = 0;
    enum status st = status_ok;
    str audience = str_from(target->name);
    str subject = buf_str(&m->id);
    struct buf tailnet;
    buf_init(&tailnet, alloc_heap());
    if (str_eq(audience, STR("machine"))) {
        const struct auth_pair claims[] = {
            {STR("email"), buf_str(&m->email)},      {STR("name"), buf_str(&m->name)},
            {STR("role"), STR("service")},          {STR("actor_email"), buf_str(&m->email)},
            {STR("purpose"), STR("machine")},       {STR("device"), name},
        };
        const struct auth_pair json[] = {{STR("apps"), apps}};
        st = auth_signer_sign_json(c->d->signer, subject, auth_signer_issuer(c->d->signer), target->ttl_s, claims,
                                   sizeof claims / sizeof claims[0], json, 1, &token, &exp, &c->err);
        audience = STR("");
    } else if (str_eq(audience, STR("source"))) {
        const struct auth_pair claims[] = {
            {STR("purpose"), STR("machine")}, {STR("device"), name}, {STR("owner_sub"), owner}};
        st = auth_signer_sign_json(c->d->signer, subject, audience, target->ttl_s, claims,
                                   sizeof claims / sizeof claims[0], nullptr, 0, &token, &exp, &c->err);
    } else {
        // tailscale: the tailnet's trust credential matches machine:* and gives its tags.
        audience = buf_str(&c->d->tailscale_audience);
        if (audience.len == 0) {
            error_set(&c->err, "Tailscale federation isn't configured on this server");
            st = auth_device_refuse(c, 403, "audience_not_allowed");
        } else {
            buf_format(&tailnet, "machine:%.*s", (int)name.len, name.ptr);
            subject = buf_str(&tailnet);
            st = auth_signer_sign_json(c->d->signer, subject, audience, target->ttl_s, nullptr, 0, nullptr, 0, &token,
                                       &exp, &c->err);
        }
    }
    if (st == status_ok) {
        auth_device_log(c, logline_level_info, "device token minted", nullptr, STR(""));
        device_token_answer(c, buf_str(&token), exp, subject, audience);
    } else if (c->status == 0) {
        st = auth_device_internal(c);
    }
    buf_drop(&tailnet);
    buf_drop(&token);
    return st;
}

// The one OS login an agent device's certificates are for, and no other device's: the agents'
// domain account as Win32-OpenSSH names it (auth-service src/agent-device.ts).
static const str device_agent_login = STR(AUTH_AGENT_SSH_LOGIN);

static bool device_chars_ok(str s, size_t max, const char *first, const char *rest) {
    if (s.len == 0 || s.len > max || memchr(first, s.ptr[0], strlen(first)) == nullptr) {
        return false;
    }
    for (size_t i = 1; i < s.len; i++) {
        if (memchr(rest, s.ptr[i], strlen(rest)) == nullptr) {
            return false;
        }
    }
    return true;
}

static const char device_lower[] = "abcdefghijklmnopqrstuvwxyz0123456789";
static const char device_any[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

// The login the machine subject (its device name) asks a certificate for, or an administrator
// grants it, as its principal (<subject>@<target>/<user>):
// a host and an account its grants (apps.ssh) name, the agents' account for an agent's device
// alone.
STATUS static enum status device_ssh_principal(struct auth_device_call *c, str subject, str name,
                                               str target, str user, str apps, struct buf *out) {
    if (!device_chars_ok(target, 253, device_lower, "abcdefghijklmnopqrstuvwxyz0123456789.-") ||
        !(str_eq(user, device_agent_login) ||
          device_chars_ok(user, 64, device_any,
                          "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@-"))) {
        error_set(&c->err, "invalid SSH target or user");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    bool agent = str_starts_with(name, STR("agent-"));
    if (agent && !str_eq(user, device_agent_login)) {
        error_set(&c->err, "an agent device logs in only as romaine\\claude");
        return auth_device_refuse(c, 403, "access_denied");
    }
    if (!agent && str_eq(user, device_agent_login)) {
        error_set(&c->err, "only an agent device logs in as romaine\\claude");
        return auth_device_refuse(c, 403, "access_denied");
    }
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)apps.ptr, apps.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *grants = doc != nullptr ? yyjson_obj_get(yyjson_doc_get_root(doc), "ssh") : nullptr;
    bool granted = false;
    yyjson_arr_iter it = yyjson_arr_iter_with(yyjson_is_arr(grants) ? grants : nullptr);
    yyjson_val *g;
    while (yyjson_is_arr(grants) && (g = yyjson_arr_iter_next(&it)) != nullptr) {
        granted = granted || (str_eq(auth_device_json_str(yyjson_obj_get(g, "target")), target) &&
                              str_eq(auth_device_json_str(yyjson_obj_get(g, "user")), user));
    }
    yyjson_doc_free(doc);
    if (!granted) {
        error_set(&c->err, "this machine has no grant for that SSH account");
        return auth_device_refuse(c, 403, "access_denied");
    }
    buf_format(out, "%.*s@%.*s/%.*s", (int)subject.len, subject.ptr, (int)target.len, target.ptr, (int)user.len,
               user.ptr);
    return status_ok;
}

// An SSH certificate for the key the body names, for the login its target and user name.
STATUS static enum status device_ssh(struct auth_device_call *c, const struct device_audience *target, yyjson_val *body,
                                     const struct auth_device_identity *m, str name, str dev_id, str apps) {
    struct buf principal;
    buf_init(&principal, alloc_heap());
    enum status st = device_ssh_principal(c, buf_str(&m->id), name,
                                          auth_device_json_str(yyjson_obj_get(body, "target")),
                                          auth_device_json_str(yyjson_obj_get(body, "user")), apps, &principal);
    uint8_t key[32];
    str rest = {};
    if (st == status_ok &&
        auth_parse_authorized_key(auth_device_json_str(yyjson_obj_get(body, "public_key")), key, &rest) !=
            auth_key_ed25519) {
        error_set(&c->err, "an ed25519 SSH public key is required");
        st = auth_device_refuse(c, 400, "invalid_request");
    }
    if (st == status_ok && c->d->ssh_ca == nullptr) {
        error_set(&c->err, "SSH CA private key not configured");
        st = auth_device_internal(c);
    }
    struct buf key_id;
    buf_init(&key_id, alloc_heap());
    buf_format(&key_id, "%.*s/%.*s", (int)m->id.len, m->id.ptr, (int)dev_id.len, dev_id.ptr);
    struct buf cert;
    buf_init(&cert, alloc_heap());
    int64_t valid_before = c->now + target->ttl_s;
    if (st == status_ok) {
        const struct auth_sshca_request r = {.user_key = key,
                                             .key_id = buf_str(&key_id),
                                             .principal = buf_str(&principal),
                                             .valid_after = c->now - DEVICE_SKEW_S,
                                             .valid_before = valid_before,
                                             .permit_pty = true};
        st = auth_sshca_sign(c->d->ssh_ca, &r, &cert, &c->err) == status_ok ? status_ok : auth_device_internal(c);
    }
    if (st == status_ok) {
        auth_device_log(c, logline_level_info, "device ssh certificate issued", "principal", buf_str(&principal));
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "certificate", buf_str(&cert));
        auth_json_i64(&j, "expires_at", valid_before);
        auth_json_str(&j, "subject", buf_str(&m->id));
        auth_json_str(&j, "principal", buf_str(&principal));
        auth_json_end(&j);
    }
    buf_drop(&cert);
    buf_drop(&key_id);
    buf_drop(&principal);
    return st;
}

// A home PC: any device but an agent's; a build PC: one ix/house's house_pcs.h says builds.
static bool device_home_may(const struct authclient_home_role *r, str name) {
    if (str_starts_with(name, STR("agent-"))) {
        return false;
    }
    if (r->who == authclient_home_who_build_pcs) {
        const struct house_pc *pc = house_pc_named(name);
        return pc != nullptr && pc->build;
    }
    return true;
}

// A home service's token for the role the body names (ix/auth-client's authclient_home_role), signed with the home
// token key, as OpenBao signed it: its audience, life and claims.
STATUS static enum status device_home(struct auth_device_call *c, yyjson_val *body, const struct auth_device_identity *m,
                                      str owner, str name) {
    str role = auth_device_json_str(yyjson_obj_get(body, "role"));
    const struct authclient_home_role *r = authclient_home_role_of(role);
    if (r == nullptr) {
        error_set(&c->err, "%.*s isn't a home service ix signs for", (int)role.len, role.ptr);
        return auth_device_refuse(c, 400, "audience_not_allowed");
    }
    if (!device_home_may(r, name)) {
        error_set(&c->err, "%.*s may not have a %s token", (int)name.len, name.ptr, r->role);
        return auth_device_refuse(c, 403, "audience_not_allowed");
    }
    if (c->d->home == nullptr) {
        error_set(&c->err, "the home token key isn't configured");
        return auth_device_internal(c);
    }
    struct buf job, fzt;
    buf_init(&job, alloc_heap());
    buf_init(&fzt, alloc_heap());
    buf_format(&job, "anvil:%.*s:ref:refs/heads/anvil/world", (int)name.len, name.ptr);
    buf_put(&fzt, STR("{\"fzt\":{\"owner_sub\":"));
    auth_json_string(&fzt, owner);
    buf_put(&fzt, STR("}}"));
    struct auth_pair claims[2];
    struct auth_pair json[1];
    size_t n = 0, nj = 0;
    switch (r->claims) {
    case authclient_home_claims_none:
        break;
    case authclient_home_claims_device:
        claims[n++] = (struct auth_pair){STR("device"), name};
        break;
    case authclient_home_claims_fzt:
        claims[n++] = (struct auth_pair){STR("device"), name};
        json[nj++] = (struct auth_pair){STR("apps"), buf_str(&fzt)};
        break;
    case authclient_home_claims_pc:
        claims[n++] = (struct auth_pair){STR("pc"), name};
        break;
    case authclient_home_claims_pc_job:
        claims[n++] = (struct auth_pair){STR("pc"), name};
        claims[n++] = (struct auth_pair){STR("job"), buf_str(&job)};
        break;
    }
    struct buf token;
    buf_init(&token, alloc_heap());
    int64_t exp = 0;
    enum status st = auth_hometoken_sign(c->d->home, buf_str(&m->id), str_from(r->audience), c->now, r->ttl_s, claims,
                                         n, json, nj, &token, &exp, &c->err);
    if (st == status_ok) {
        auth_device_log(c, logline_level_info, "home token signed", "role", role);
        device_token_answer(c, buf_str(&token), exp, buf_str(&m->id), str_from(r->audience));
    } else {
        st = auth_device_internal(c);
    }
    buf_drop(&token);
    buf_drop(&fzt);
    buf_drop(&job);
    return st;
}

// The home cluster's SSH certificate for the key the body names, for the role's one principal and life, with
// permit-pty and permit-port-forwarding, the device in its key id: OpenBao's ssh/sign/<role>, from auth's own CA.
STATUS static enum status device_home_ssh(struct auth_device_call *c, yyjson_val *body,
                                          const struct auth_device_identity *m, str name, str dev_id) {
    str role = auth_device_json_str(yyjson_obj_get(body, "role"));
    const struct authclient_ssh_role *r = authclient_ssh_role_of(role);
    if (r == nullptr) {
        error_set(&c->err, "%.*s isn't an SSH role ix signs for", (int)role.len, role.ptr);
        return auth_device_refuse(c, 400, "audience_not_allowed");
    }
    if (str_starts_with(name, STR("agent-"))) {
        error_set(&c->err, "an agent device has no %s certificate", r->role);
        return auth_device_refuse(c, 403, "audience_not_allowed");
    }
    uint8_t key[32];
    str rest = {};
    if (auth_parse_authorized_key(auth_device_json_str(yyjson_obj_get(body, "public_key")), key, &rest) !=
        auth_key_ed25519) {
        error_set(&c->err, "an ed25519 SSH public key is required");
        return auth_device_refuse(c, 400, "invalid_request");
    }
    if (c->d->ssh_ca == nullptr) {
        error_set(&c->err, "SSH CA private key not configured");
        return auth_device_internal(c);
    }
    struct buf key_id, cert;
    buf_init(&key_id, alloc_heap());
    buf_init(&cert, alloc_heap());
    buf_format(&key_id, "%.*s/%.*s", (int)m->id.len, m->id.ptr, (int)dev_id.len, dev_id.ptr);
    int64_t valid_before = c->now + r->ttl_s;
    const struct auth_sshca_request q = {.user_key = key,
                                         .key_id = buf_str(&key_id),
                                         .principal = str_from(r->principal),
                                         .valid_after = c->now - DEVICE_SKEW_S,
                                         .valid_before = valid_before,
                                         .permit_pty = true,
                                         .permit_port_forwarding = true};
    enum status st = auth_sshca_sign(c->d->ssh_ca, &q, &cert, &c->err) == status_ok ? status_ok : auth_device_internal(c);
    if (st == status_ok) {
        auth_device_log(c, logline_level_info, "home ssh certificate issued", "principal", str_from(r->principal));
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "certificate", buf_str(&cert));
        auth_json_i64(&j, "expires_at", valid_before);
        auth_json_str(&j, "subject", buf_str(&m->id));
        auth_json_str(&j, "principal", str_from(r->principal));
        auth_json_end(&j);
    }
    buf_drop(&cert);
    buf_drop(&key_id);
    return st;
}

STATUS static enum status device_token(struct auth_device_call *c) {
    yyjson_doc *doc = nullptr;
    enum status st = auth_device_body(c, &doc);
    yyjson_val *body = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    yyjson_val *raw = yyjson_obj_get(body, "audience");
    const struct device_audience *target = nullptr;
    if (st == status_ok) {
        str aud = auth_device_json_str(raw);
        buf_put(&c->audience, aud);
        bool none = raw == nullptr || yyjson_is_null(raw) || (yyjson_is_str(raw) && aud.len == 0);
        for (size_t i = 0; !none && yyjson_is_str(raw) && i < sizeof device_audiences / sizeof device_audiences[0];
             i++) {
            if (str_eq(aud, str_from(device_audiences[i].name))) {
                target = &device_audiences[i];
            }
        }
        if (none) {
            error_set(&c->err, "update the machine client: an explicit machine audience is required");
            st = auth_device_refuse(c, 400, "invalid_request");
        } else if (target == nullptr) {
            struct buf shown;
            buf_init(&shown, alloc_heap());
            if (yyjson_is_str(raw)) {
                auth_json_string(&shown, aud);
            } else {
                buf_put(&shown, STR("(not a string)"));
            }
            error_set(&c->err, "audience %.*s isn't one a device can ask for", (int)shown.len, shown.ptr);
            buf_drop(&shown);
            st = auth_device_refuse(c, 400, "audience_not_allowed");
        } else if (!target->served) {
            error_set(&c->err, "this server doesn't issue %s tokens yet", target->name);
            st = auth_device_refuse(c, 400, "audience_not_allowed");
        }
    }
    // An SSH certificate's fields are bound to the assertion (and break-glass's session, in piece 7).
    struct buf request_hash;
    buf_init(&request_hash, alloc_heap());
    if (st == status_ok && (str_eq(str_from(target->name), STR("ssh")) || str_starts_with(str_from(target->name), STR("home")))) {
        st = device_request_hash(c, body, &request_hash);
    }
    struct auth_rec_device dev = {};
    struct buf dev_id;
    buf_init(&dev_id, alloc_heap());
    if (st == status_ok) {
        st = auth_device_check_assertion(c, yyjson_obj_get(body, "assertion"), buf_str(&c->d->token_url),
                                    buf_str(&request_hash), &dev, &dev_id);
    }
    if (st == status_ok && str_starts_with(dev.name, STR("agent-"))) {
        bool allowed = false;
        for (size_t i = 0; i < sizeof device_agent_audiences / sizeof device_agent_audiences[0]; i++) {
            allowed = allowed || str_eq(str_from(target->name), str_from(device_agent_audiences[i]));
        }
        if (!allowed) {
            error_set(&c->err, "an agent device can't ask for a %s token", target->name);
            st = auth_device_refuse(c, 403, "audience_not_allowed");
        }
    }
    // The owner approved here, or vouched for by the cloud while fresh (AUT-21 Ruling 7).
    if (st == status_ok) {
        st = device_owner_approved(c, dev.user);
    }
    struct auth_device_identity m = {};
    if (st == status_ok) {
        st = auth_device_identity_of(c, dev.user, dev.name, &m);
    }
    struct buf apps;
    buf_init(&apps, alloc_heap());
    if (st == status_ok) {
        buf_put(&c->subject, buf_str(&m.id));
        st = device_machine(c, &m, dev.user, &apps);
    }
    if (st == status_ok) {
        st = device_touch(c, buf_str(&dev_id));
    }
    if (st == status_ok) {
        str aud = str_from(target->name);
        st = str_eq(aud, STR("ssh"))        ? device_ssh(c, target, body, &m, dev.name, buf_str(&dev_id), buf_str(&apps))
             : str_eq(aud, STR("home"))     ? device_home(c, body, &m, dev.user, dev.name)
             : str_eq(aud, STR("home-ssh")) ? device_home_ssh(c, body, &m, dev.name, buf_str(&dev_id))
                                            : device_mint(c, target, &m, dev.user, dev.name, buf_str(&apps));
    }
    buf_drop(&apps);
    if (m.id.a != nullptr) {
        auth_device_identity_drop(&m);
    }
    buf_drop(&dev_id);
    buf_drop(&request_hash);
    lang_clear(alloc_heap(), &auth_rec_device_desc, &dev);
    yyjson_doc_free(doc);
    return st;
}

// The machine token jwt from the other instance, vouched for "device-adopt" into token, and the
// device it names: owner and name, the subject's middle and its device claim. The owner is the
// subject's middle, device:<owner>/<name>: the machine token carries no owner_sub (auth-service
// machineTokenInput; only its source token does). An agent device is refused: it is enrolled on an
// administrator's approval, never adopted.
STATUS static enum status device_vouched_machine(struct auth_device_call *c, str jwt, struct auth_token *token,
                                                 str *owner, str *name) {
    struct error why;
    if (auth_peers_vouch(c->d->peers, jwt, STR("device-adopt"), token, &why) != status_ok) {
        error_set(&c->err, "token rejected: %s", why.text);
        return auth_device_refuse(c, 401, "invalid_token");
    }
    str sub = {};
    if (!auth_token_claim(token, STR("sub"), &sub) || !auth_token_claim(token, STR("device"), name) ||
        !device_name_ok(*name)) {
        error_set(&c->err, "the token names no device");
        return auth_device_refuse(c, 403, "invalid_token");
    }
    str tail = str_slice(sub, sub.len > name->len ? sub.len - name->len - 1 : 0, SIZE_MAX);
    bool shaped = str_starts_with(sub, STR("device:")) && sub.len > 7 + 1 + name->len && tail.ptr[0] == '/' &&
                  str_eq(str_slice(tail, 1, SIZE_MAX), *name);
    *owner = shaped ? str_slice(sub, 7, sub.len - 7 - 1 - name->len) : (str){};
    if (owner->len == 0 || str_find(*owner, STR("/")) != owner->len) {
        error_set(&c->err, "the token's subject isn't its device's");
        return auth_device_refuse(c, 403, "invalid_token");
    }
    if (str_starts_with(*name, STR("agent-"))) {
        error_set(&c->err, "an agent device isn't adopted: it is enrolled on an administrator's approval");
        return auth_device_refuse(c, 403, "invalid_request");
    }
    return status_ok;
}

// Written after the grants route, below: the machine subject's SSH grants made the ones in the
// vouched machine token jwt (AUT-21 Ruling 5), its apps appended to apps.
STATUS static enum status device_grants_mirror(struct auth_device_call *c, str subject, str owner, str jwt,
                                               struct buf *apps);

// ---- adopt: POST /api/auth/device/adopt (AUT-21 10c)
//
// A PC the other instance (auth.romaine.life) already knows takes a device record here with no
// person: its machine token from there, which the trust file must let vouch for "device-adopt", and
// an assertion signed by the key it registers here. The name and owner are the token's (its device
// claim, and its sub device:<owner>/<name>; a token for nelsonpc adopts only nelsonpc); the key is the assertion's, which
// proves the PC holds it. The assertion's kid, iss and sub are the token's sub (device:<owner>/<name>),
// its aud this route's URL. It writes one device record and the machine's account (as enroll does,
// revoking a live device of the owner's with that name), and the cloud's vouch for its owner (AUT-21
// Ruling 7), which lets the device have machine tokens while fresh; its grants are the cloud's. An agent device isn't adopted.
//
// Interim: the PCs hold two registrations until the cloud's C cutover (AUT-21 #22447), which
// removes this route along with the cloud one.
STATUS static enum status device_adopt(struct auth_device_call *c) {
    yyjson_doc *doc = nullptr;
    enum status st = auth_device_body(c, &doc);
    yyjson_val *body = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    yyjson_val *token_val = body != nullptr ? yyjson_obj_get(body, "token") : nullptr;
    yyjson_val *assertion = body != nullptr ? yyjson_obj_get(body, "assertion") : nullptr;
    if (st == status_ok && (!yyjson_is_str(token_val) || !yyjson_is_str(assertion))) {
        error_set(&c->err, "token and assertion must be strings");
        st = auth_device_refuse(c, 400, "invalid_request");
    }
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    str owner = {};
    str name = {};
    str sub = {};
    if (st == status_ok) {
        st = device_vouched_machine(c, auth_device_json_str(token_val), &token, &owner, &name);
    }
    if (st == status_ok) {
        (void)auth_token_claim(&token, STR("sub"), &sub);
    }
    struct buf jwk;
    buf_init(&jwk, alloc_heap());
    if (st == status_ok) {
        buf_put(&c->device, name);
        st = auth_device_enroll_key(c, yyjson_obj_get(body, "public_key_jwk"), &jwk);
    }
    if (st == status_ok) {
        st = device_assertion_by_key(c, auth_device_json_str(assertion), sub, buf_str(&jwk),
                                     buf_str(&c->d->adopt_url), STR(""));
    }
    struct buf id;
    buf_init(&id, alloc_heap());
    uint8_t random[DEVICE_ID_BYTES];
    if (st == status_ok && auth_random(random, sizeof random, &c->err) != status_ok) {
        st = auth_device_internal(c);
    }
    struct auth_device_identity m = {};
    if (st == status_ok) {
        buf_put(&id, STR("dev_"));
        auth_base64_put(&id, (str){(const char *)random, sizeof random}, true);
        st = auth_device_identity_of(c, owner, name, &m);
    }
    if (st == status_ok) {
        buf_put(&c->subject, buf_str(&m.id));
        st = device_enroll_write(c, owner, name, buf_str(&id), buf_str(&jwk), &m);
    }
    // Its SSH grants, the cloud's (AUT-21 Ruling 5); the device step keeps them so (below).
    struct buf apps;
    buf_init(&apps, alloc_heap());
    if (st == status_ok) {
        st = device_grants_mirror(c, buf_str(&m.id), owner, auth_device_json_str(token_val), &apps);
    }
    buf_drop(&apps);
    if (st == status_ok) {
        auth_device_log(c, logline_level_info, "device adopted", "id", buf_str(&id));
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "device_id", buf_str(&id));
        auth_json_str(&j, "name", name);
        auth_json_str(&j, "token_url", buf_str(&c->d->token_url));
        auth_json_str(&j, "machine_subject", buf_str(&m.id));
        auth_json_end(&j);
    }
    if (m.id.a != nullptr) {
        auth_device_identity_drop(&m);
    }
    buf_drop(&id);
    buf_drop(&jwk);
    auth_token_drop(&token);
    yyjson_doc_free(doc);
    return st;
}

// ---- a person's record from the other instance: POST /api/auth/user/adopt (AUT-21 10d)
//
// The owner of a device adopted here (above) takes a user record here with no person deciding:
// their own token from auth.romaine.life, which the trust file must let vouch for "user-adopt" (its
// grants home-users and home-admins: role user, role admin). Only a person approved there: role
// user or admin, no device claim, not a bot's. Only the owner of a live device here: the vouch
// can't bring in anyone else. The record's role is never looser than the cloud's: a new one takes
// the cloud's role; one already here keeps its own unless the cloud's is lower (an admin there now
// a user is a user here), and a role here that isn't user or admin (disabled) stays as it is.
//
// Interim, as adopt: removed with the cloud's C cutover (AUT-21 #22447), when sign-in at home
// stands on its own.

struct device_owned {
    str user;
    bool found;
};

static bool device_find_owned(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    struct device_owned *f = ctx;
    const struct auth_rec_device *dev = msg;
    f->found = f->found || (str_eq(dev->user, f->user) && dev->revoked_ms == 0);
    return !f->found;
}

// A role's rank, for "never looser": admin over user over anything else.
static int device_role_rank(str role) {
    return str_eq(role, STR("admin")) ? 2 : str_eq(role, STR("user")) ? 1 : 0;
}

STATUS static enum status device_user_adopt(struct auth_device_call *c) {
    yyjson_doc *doc = nullptr;
    enum status st = auth_device_body(c, &doc);
    yyjson_val *body = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    yyjson_val *token_val = body != nullptr ? yyjson_obj_get(body, "token") : nullptr;
    if (st == status_ok && !yyjson_is_str(token_val)) {
        error_set(&c->err, "token must be a string");
        st = auth_device_refuse(c, 400, "invalid_request");
    }
    str jwt = auth_device_json_str(token_val);
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    struct error why;
    if (st == status_ok && auth_peers_vouch(c->d->peers, jwt, STR("user-adopt"), &token, &why) != status_ok) {
        error_set(&c->err, "token rejected: %s", why.text);
        st = auth_device_refuse(c, 401, "invalid_token");
    }
    // The claims as signed: a person's role, approved there, and no device's or bot's token.
    yyjson_doc *signed_claims = st == status_ok ? device_signed_claims(jwt) : nullptr;
    yyjson_val *claims = signed_claims != nullptr ? yyjson_doc_get_root(signed_claims) : nullptr;
    str role = auth_device_json_str(yyjson_obj_get(claims, "role"));
    str sub = auth_device_json_str(yyjson_obj_get(claims, "sub"));
    if (st == status_ok &&
        (device_role_rank(role) == 0 || yyjson_obj_get(claims, "device") != nullptr ||
         yyjson_obj_get(claims, "actorEmail") != nullptr ||
         str_eq(auth_device_json_str(yyjson_obj_get(claims, "purpose")), STR("bot")) || sub.len == 0)) {
        error_set(&c->err, "an approved person's own token is required");
        st = auth_device_refuse(c, 403, "invalid_token");
    }
    if (st == status_ok) {
        buf_put(&c->subject, sub);
        struct device_owned owned = {.user = sub};
        if (auth_store_each(c->d->store, auth_record_device, STR(""), device_find_owned, &owned, &c->err) !=
            status_ok) {
            st = auth_device_internal(c);
        } else if (!owned.found) {
            error_set(&c->err, "no device adopted here is this person's");
            st = auth_device_refuse(c, 403, "no_device");
        }
    }
    struct buf kept_role;
    buf_init(&kept_role, alloc_heap());
    for (size_t attempt = 0; st == status_ok && attempt <= AUTH_DEVICE_TRIES; attempt++) {
        if (attempt == AUTH_DEVICE_TRIES) {
            error_set(&c->err, "the person's record kept changing under the adopt");
            st = auth_device_internal(c);
            break;
        }
        struct auth_rec_user u = {};
        uint64_t version = 0;
        bool found = false;
        if (auth_store_get(c->d->store, auth_record_user, sub, &u, &version, &found, &c->err) != status_ok) {
            st = auth_device_internal(c);
            break;
        }
        struct auth_rec_user fresh = {.email = auth_device_json_str(yyjson_obj_get(claims, "email")),
                                      .name = auth_device_json_str(yyjson_obj_get(claims, "name")),
                                      .role = role,
                                      .apps = STR("{}"),
                                      .created_ms = c->now * 1000,
                                      .updated_ms = c->now * 1000};
        struct auth_rec_user lowered = u;
        bool change = !found;
        if (found && device_role_rank(u.role) > device_role_rank(role)) {
            lowered.role = role;
            lowered.updated_ms = c->now * 1000;
            change = true;
        }
        buf_clear(&kept_role);
        buf_put(&kept_role, !found ? role : lowered.role);
        bool stale = false;
        if (change) {
            struct auth_store_put put = {
                .record = auth_record_user, .key = sub, .version = version, .msg = found ? &lowered : &fresh};
            st = auth_device_change(c, &put, 1, &stale);
            if (st != status_ok) {
                st = c->status != 0 ? st : auth_device_internal(c);
            }
        }
        lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
        if (!stale) {
            break;
        }
    }
    if (st == status_ok) {
        auth_device_log(c, logline_level_info, "user adopted", "role", buf_str(&kept_role));
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "subject", sub);
        auth_json_str(&j, "role", buf_str(&kept_role));
        auth_json_end(&j);
    }
    buf_drop(&kept_role);
    yyjson_doc_free(signed_claims);
    auth_token_drop(&token);
    yyjson_doc_free(doc);
    return st;
}

// ---- grants: POST /api/admin/machines/grants

static const char device_admin_sign_in[] = "recent personal administrator sign-in required";
static const char device_grants_refused[] = "machine grants request refused";
static const str device_machine_domain = STR("@service.machine.romaine.life");

// The grants route's own refusal, { error: words } alone, as TypeScript answered it.
STATUS static enum status device_grants_refuse(struct auth_device_call *c, uint16_t status, const char *words) {
    error_set(&c->err, "%s", words);
    return auth_device_refuse(c, status, nullptr);
}

// Whether no object in v, down to depth DEVICE_JSON_DEPTH, names a member twice. JSON.parse kept
// a name's last value and yyjson finds its first, so a body naming one twice would be read here as
// TypeScript never read it: it is refused.
static bool device_json_unique(yyjson_val *v, size_t depth) {
    if (depth > (size_t)DEVICE_JSON_DEPTH) {
        return false;
    }
    size_t idx = 0;
    size_t max = 0;
    if (yyjson_is_arr(v)) {
        yyjson_val *item = nullptr;
        yyjson_arr_foreach(v, idx, max, item) {
            if (!device_json_unique(item, depth + 1)) {
                return false;
            }
        }
        return true;
    }
    if (!yyjson_is_obj(v)) {
        return true;
    }
    yyjson_val *key = nullptr;
    yyjson_val *value = nullptr;
    yyjson_obj_foreach(v, idx, max, key, value) {
        size_t later = 0;
        size_t later_max = 0;
        yyjson_val *other = nullptr;
        yyjson_val *other_value = nullptr;
        yyjson_obj_foreach(v, later, later_max, other, other_value) {
            (void)other_value;
            if (later > idx && str_eq(auth_device_json_str(other), auth_device_json_str(key))) {
                return false;
            }
        }
        if (!device_json_unique(value, depth + 1)) {
            return false;
        }
    }
    return true;
}

// TypeScript's check of apps.ssh: absent, or an array whose every grant is an object with a string
// target and a string user.
static bool device_grants_shaped(yyjson_val *ssh) {
    if (ssh == nullptr) {
        return true;
    }
    if (!yyjson_is_arr(ssh)) {
        return false;
    }
    size_t idx = 0;
    size_t max = 0;
    yyjson_val *g = nullptr;
    yyjson_arr_foreach(ssh, idx, max, g) {
        if (!yyjson_is_obj(g) || !yyjson_is_str(yyjson_obj_get(g, "target")) ||
            !yyjson_is_str(yyjson_obj_get(g, "user"))) {
            return false;
        }
    }
    return true;
}

// The bearer: the server's own token, an administrator's, from a personal sign-in in the last 10
// minutes (checkEnrollToken); its subject, the sponsor, into *sponsor, which must still be an
// approved administrator.
STATUS static enum status device_grants_sponsor(struct auth_device_call *c, struct auth_rec_user *sponsor) {
    str header = c->req->authorization;
    if (!str_starts_with(header, STR("Bearer "))) {
        // No credential: RFC 6750's challenge without an error code (a 401 carries one, RFC 7235).
        c->out->www_authenticate = STR("Bearer");
        return device_grants_refuse(c, 401, device_admin_sign_in);
    }
    str bearer = str_slice(header, 7, SIZE_MAX);
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    enum status st = status_ok;
    if (auth_trust_check(c->d->users, bearer, &token, &c->detail) != status_ok) {
        // A credential that's wrong is a 401 with RFC 6750's challenge. TypeScript's catch-all
        // answered it 400, as everything it didn't name; its client treats the two alike.
        c->out->www_authenticate = STR("Bearer error=\"invalid_token\"");
        st = device_grants_refuse(c, 401, device_grants_refused);
    }
    auth_token_drop(&token);
    yyjson_doc *signed_claims = st == status_ok ? device_signed_claims(bearer) : nullptr;
    yyjson_val *claims = yyjson_doc_get_root(signed_claims);
    if (st == status_ok && (!str_eq(auth_device_json_str(yyjson_obj_get(claims, "role")), STR("admin")) ||
                            device_enroll_token_refusal(claims, c->now) != nullptr)) {
        st = device_grants_refuse(c, 403, device_admin_sign_in);
    }
    // String(claims.sub): a sub that isn't a string names no account here.
    str sub = auth_device_json_str(yyjson_obj_get(claims, "sub"));
    if (st == status_ok) {
        st = auth_device_approved_user(c, sub, sponsor);
    }
    if (st == status_ok && !str_eq(sponsor->role, STR("admin"))) {
        st = device_grants_refuse(c, 403, "administrator required");
    }
    yyjson_doc_free(signed_claims);
    return st;
}

// The machine's account, subject, with its version: there, and a machine's (its email in
// @service.machine.romaine.life).
STATUS static enum status device_grants_machine(struct auth_device_call *c, str subject, struct auth_rec_user *u,
                                                uint64_t *version) {
    bool found = false;
    if (auth_store_get(c->d->store, auth_record_user, subject, u, version, &found, &c->err) != status_ok) {
        return auth_device_internal(c);
    }
    if (!found || !str_ends_with(u->email, device_machine_domain)) {
        return device_grants_refuse(c, 404, "unknown machine account");
    }
    return status_ok;
}

// apps, written as the account keeps them, once its SSH grants are each one the machine may hold:
// a login the certificate route would issue against these grants (machineSshPrincipal).
STATUS static enum status device_grants_apps(struct auth_device_call *c, str subject, yyjson_val *apps,
                                             struct buf *out) {
    if (!yyjson_is_obj(apps)) {
        return device_grants_refuse(c, 400, "apps must be an object");
    }
    yyjson_val *ssh = yyjson_obj_get(apps, "ssh");
    if (!device_grants_shaped(ssh)) {
        return device_grants_refuse(c, 400, "invalid SSH grants");
    }
    auth_json_write_value(out, apps);
    // subjectDeviceName: after the subject's last '/'.
    size_t slash = subject.len;
    for (size_t i = 0; i < subject.len; i++) {
        if (subject.ptr[i] == '/') {
            slash = i;
        }
    }
    str name = slash < subject.len ? str_slice(subject, slash + 1, SIZE_MAX) : subject;
    struct buf principal;
    buf_init(&principal, alloc_heap());
    enum status st = status_ok;
    size_t idx = 0;
    size_t max = 0;
    yyjson_val *g = nullptr;
    yyjson_arr_foreach(ssh, idx, max, g) {
        buf_clear(&principal);
        if (st == status_ok) {
            st = device_ssh_principal(c, subject, name, auth_device_json_str(yyjson_obj_get(g, "target")),
                                      auth_device_json_str(yyjson_obj_get(g, "user")), buf_str(out), &principal);
        }
    }
    buf_drop(&principal);
    return st;
}

// The machine's account, subject, read at version into machine, given apps and written; read again
// when it changed since. machine holds what was last read, which the caller clears.
STATUS static enum status device_grants_write(struct auth_device_call *c, str subject, str apps,
                                              struct auth_rec_user *machine, uint64_t version) {
    enum status st = status_ok;
    for (size_t attempt = 0; st == status_ok; attempt++) {
        // The record owns what it read; apps is lent for the write and the record's own put back.
        str kept = machine->apps;
        machine->apps = apps;
        machine->updated_ms = c->now * 1000;
        struct auth_store_put put = {.record = auth_record_user, .key = subject, .version = version, .msg = machine};
        bool stale = false;
        st = auth_device_change(c, &put, 1, &stale);
        machine->apps = kept;
        if (st != status_ok || !stale) {
            break;
        }
        lang_clear(alloc_heap(), &auth_rec_user_desc, machine);
        *machine = (struct auth_rec_user){};
        if (attempt + 1 == AUTH_DEVICE_TRIES) {
            error_set(&c->err, "the machine's account kept changing");
            st = auth_device_internal(c);
        } else {
            st = device_grants_machine(c, subject, machine, &version);
        }
    }
    return st;
}

// An administrator sets a machine's grants: its apps, replaced whole. ix/auth's own client sends it
// (romaine-auth machine grants, auth_set_machine_grants).
STATUS static enum status device_grants(struct auth_device_call *c) {
    struct auth_rec_user sponsor = {};
    enum status st = device_grants_sponsor(c, &sponsor);
    // readJsonObject: an empty body is {}, anything else must be a JSON object.
    yyjson_doc *doc = nullptr;
    str text = c->req->body;
    while (text.len > 0 && (text.ptr[0] == ' ' || text.ptr[0] == '\t' || text.ptr[0] == '\r' || text.ptr[0] == '\n')) {
        text = str_slice(text, 1, SIZE_MAX);
    }
    if (st == status_ok && text.len > 0) {
        yyjson_alc alc;
        auth_yyjson_alc(&alc);
        doc = yyjson_read_opts((char *)text.ptr, text.len, YYJSON_READ_NUMBER_AS_RAW, &alc, nullptr);
        yyjson_val *root = yyjson_doc_get_root(doc);
        if (!yyjson_is_obj(root)) {
            error_set(&c->detail, "the body isn't a JSON object");
            st = device_grants_refuse(c, 400, device_grants_refused);
        } else if (!device_json_unique(root, 0)) {
            error_set(&c->detail, "the body names a member twice, or nests deeper than %d", (int)DEVICE_JSON_DEPTH);
            st = device_grants_refuse(c, 400, device_grants_refused);
        }
    }
    yyjson_val *body = yyjson_doc_get_root(doc);
    // String(body.subject ?? ""): a subject that isn't a string names no machine here.
    str subject = auth_device_json_str(yyjson_obj_get(body, "subject"));
    struct buf apps;
    buf_init(&apps, alloc_heap());
    struct auth_rec_user machine = {};
    uint64_t version = 0;
    if (st == status_ok) {
        buf_put(&c->subject, subject);
        st = device_grants_machine(c, subject, &machine, &version);
    }
    if (st == status_ok) {
        st = device_grants_apps(c, subject, yyjson_obj_get(body, "apps"), &apps);
    }
    if (st == status_ok) {
        st = device_grants_write(c, subject, buf_str(&apps), &machine, version);
    }
    if (st == status_ok) {
        auth_device_log(c, logline_level_info, "machine grants updated", "administrator", sponsor.email);
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "subject", subject);
        auth_json_raw(&j, "apps", buf_str(&apps));
        auth_json_end(&j);
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &machine);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &sponsor);
    buf_drop(&apps);
    yyjson_doc_free(doc);
    return st;
}

// ---- the cloud's grants, mirrored: POST /api/auth/device/grants (AUT-21 10e, Ruling 5)
//
// An adopted machine's SSH grants (apps.ssh) are the cloud's, never its own, and no administrator
// sets them here: adopt copies them from the machine token it vouches for, and every converge run
// sends that token here again, which writes them over this machine's, removals included. The body
// is {token}: the cloud's word, vouched for "device-adopt", naming a machine adopted here. It needs
// no assertion: replayed, it only writes what the cloud says. The grants are read from the token's
// own payload, the text whose signature the vouch checked (the vouch's claims are flattened).
// Interim, as adopt: removed with the cloud's C cutover (AUT-21 #22447).

// The vouched token jwt's SSH grants, its apps.ssh, as JSON appended to out: [] when it names none.
STATUS static enum status device_cloud_ssh(struct auth_device_call *c, str jwt, struct buf *out) {
    size_t dot = str_find(jwt, STR("."));
    str rest = dot < jwt.len ? str_slice(jwt, dot + 1, SIZE_MAX) : STR("");
    str payload = str_slice(rest, 0, str_find(rest, STR(".")));
    struct buf json;
    buf_init(&json, alloc_heap());
    yyjson_doc *doc = nullptr;
    if (auth_base64_decode(payload, true, &json)) {
        yyjson_alc alc;
        auth_yyjson_alc(&alc);
        doc = yyjson_read_opts((char *)json.ptr, json.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    }
    yyjson_val *root = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    yyjson_val *apps = yyjson_is_obj(root) ? yyjson_obj_get(root, "apps") : nullptr;
    yyjson_val *ssh = yyjson_is_obj(apps) ? yyjson_obj_get(apps, "ssh") : nullptr;
    enum status st = status_ok;
    if (!yyjson_is_obj(root) || (apps != nullptr && !yyjson_is_obj(apps)) || (ssh != nullptr && !yyjson_is_arr(ssh))) {
        error_set(&c->err, "the token's apps aren't an object with an ssh list");
        st = auth_device_refuse(c, 403, "invalid_token");
    } else if (ssh == nullptr) {
        buf_put(out, STR("[]"));
    } else {
        auth_json_write_value(out, ssh);
    }
    yyjson_doc_free(doc);
    buf_drop(&json);
    return st;
}

STATUS static enum status device_grants_mirror(struct auth_device_call *c, str subject, str owner, str jwt,
                                               struct buf *apps) {
    // The account's apps as a new one's (auth_device_machine_record), its ssh the cloud's.
    struct buf whole;
    buf_init(&whole, alloc_heap());
    buf_put(&whole, STR("{\"fzt\":{\"owner_sub\":"));
    auth_json_string(&whole, owner);
    buf_put(&whole, STR("},\"ssh\":"));
    enum status st = device_cloud_ssh(c, jwt, &whole);
    buf_put_byte(&whole, '}');
    yyjson_doc *doc = nullptr;
    if (st == status_ok) {
        yyjson_alc alc;
        auth_yyjson_alc(&alc);
        doc = yyjson_read_opts((char *)whole.ptr, whole.len, YYJSON_READ_NOFLAG, &alc, nullptr);
        // Checked as an administrator's would be: each grant one the certificate route would issue.
        st = device_grants_apps(c, subject, yyjson_doc_get_root(doc), apps);
    }
    struct auth_rec_user machine = {};
    uint64_t version = 0;
    if (st == status_ok) {
        st = device_grants_machine(c, subject, &machine, &version);
    }
    if (st == status_ok && !str_eq(machine.apps, buf_str(apps))) {
        st = device_grants_write(c, subject, buf_str(apps), &machine, version);
        if (st == status_ok) {
            auth_device_log(c, logline_level_info, "machine grants mirrored", "subject", subject);
        }
    }
    // The cloud minted this machine token only for an approved owner: its vouch, kept for the
    // machine exchange (AUT-21 Ruling 7). Only for a machine adopted here (device_grants_machine).
    if (st == status_ok) {
        st = device_owner_vouch(c, owner, jwt);
    }
    lang_clear(alloc_heap(), &auth_rec_user_desc, &machine);
    yyjson_doc_free(doc);
    buf_drop(&whole);
    return st;
}

STATUS static enum status device_grants_from_cloud(struct auth_device_call *c) {
    yyjson_doc *doc = nullptr;
    enum status st = auth_device_body(c, &doc);
    yyjson_val *body = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    yyjson_val *token_val = body != nullptr ? yyjson_obj_get(body, "token") : nullptr;
    if (st == status_ok && !yyjson_is_str(token_val)) {
        error_set(&c->err, "token must be a string");
        st = auth_device_refuse(c, 400, "invalid_request");
    }
    struct auth_token token;
    auth_token_init(&token, alloc_heap());
    str owner = {};
    str name = {};
    if (st == status_ok) {
        st = device_vouched_machine(c, auth_device_json_str(token_val), &token, &owner, &name);
    }
    struct auth_device_identity m = {};
    if (st == status_ok) {
        buf_put(&c->device, name);
        st = auth_device_identity_of(c, owner, name, &m);
    }
    struct buf apps;
    buf_init(&apps, alloc_heap());
    if (st == status_ok) {
        buf_put(&c->subject, buf_str(&m.id));
        st = device_grants_mirror(c, buf_str(&m.id), owner, auth_device_json_str(token_val), &apps);
    }
    if (st == status_ok) {
        struct auth_json j;
        auth_json_begin(&j, &c->out->body);
        auth_json_str(&j, "subject", buf_str(&m.id));
        auth_json_raw(&j, "apps", buf_str(&apps));
        auth_json_end(&j);
    }
    if (m.id.a != nullptr) {
        auth_device_identity_drop(&m);
    }
    buf_drop(&apps);
    auth_token_drop(&token);
    yyjson_doc_free(doc);
    return st;
}

void auth_devices_answer(struct auth_devices *d, enum auth_device_route route, const struct auth_server_request *req,
                         struct auth_server_answer *out) {
    static const char *const actions[] = {[auth_device_enroll] = "enroll",
                                          [auth_device_token] = "token",
                                          [auth_device_grants] = "grants",
                                          [auth_device_adopt] = "adopt",
                                          [auth_device_user_adopt] = "user_adopt",
                                          [auth_device_grants_mirror] = "grants_mirror",
                                          [auth_device_azure_request] = "request",
                                          [auth_device_azure_status] = "status",
                                          [auth_device_break_glass_request] = "request",
                                          [auth_device_break_glass_status] = "status",
                                          [auth_device_break_glass_active] = "active",
                                          [auth_device_agent_request] = "agent_request",
                                          [auth_device_agent_status] = "agent_status",
                                          [auth_device_decide] = "decide",
                                          [auth_device_give] = "give",
                                          [auth_device_azure_page] = "page",
                                          [auth_device_break_glass_page] = "page",
                                          [auth_device_agent_page] = "agent_page"};
    struct auth_device_call c = {.d = d, .req = req, .out = out, .now = d->now(d->now_ctx), .action = actions[route]};
    buf_init(&c.audience, alloc_heap());
    buf_init(&c.device, alloc_heap());
    buf_init(&c.subject, alloc_heap());
    error_set(&c.err, "internal error");
    out->status = 200;
    out->content_type = STR("application/json");
    buf_clear(&out->body);
    enum status st = route == auth_device_enroll   ? device_enroll(&c)
                     : route == auth_device_token  ? device_token(&c)
                     : route == auth_device_adopt  ? device_adopt(&c)
                     : route == auth_device_user_adopt ? device_user_adopt(&c)
                     : route == auth_device_grants_mirror ? device_grants_from_cloud(&c)
                     : route == auth_device_grants ? device_grants(&c)
                                                   : auth_device_approval(&c, route);
    if (st != status_ok) {
        if (c.status == 0) {
            c.status = 500;
            c.reason = "internal";
        }
        auth_device_answer_refusal(&c);
    }
    buf_drop(&c.subject);
    buf_drop(&c.device);
    buf_drop(&c.audience);
}
