// Grants decided by an administrator (the Rust's client/approvals.rs, break_glass.rs,
// agent_device.rs and their cmd halves): a request filed with this machine's token and followed to
// its decision, a decision or a give signed with this PC's device key (AGT-74), a Claude session's
// break-glass grant and the home cluster's token it opens (AHT-209, ATC-293), and the agents' own
// account enrolled as a device of its own (SES-314).
#include <platform.h>

#include "auth_internal.h"

// The device-token exchange's audience for the cluster token.
#define BREAK_GLASS_AUDIENCE "home-cluster-break-glass"
// Every agent device's name starts so.
#define AGENT_DEVICE_PREFIX "agent-"

static bool grants_is_kind(str kind) {
    return str_eq(kind, STR(AUTH_KIND_BREAK_GLASS)) || str_eq(kind, STR(AUTH_KIND_AZURE_ACCESS)) ||
           str_eq(kind, STR(AUTH_KIND_AGENT_DEVICE));
}

static void grants_time(struct buf *out, int64_t t) {
    buf_clear(out);
    auth_format_unix(out, t);
}

// --- The pieces a window presents a request with (cmd/approvals.rs) ------------------------------------

void auth_print_pending(str kind, str id, str approve_url, int64_t request_expires_at, str reason, int64_t minutes,
                        str scope) {
    struct buf out;
    buf_init(&out, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &out);
    auth_json_str(&j, "kind", kind);
    auth_json_str(&j, "id", id);
    auth_json_str(&j, "approveUrl", approve_url);
    auth_json_i64(&j, "requestExpiresAt", request_expires_at);
    auth_json_str(&j, "reason", reason);
    auth_json_i64(&j, "minutes", minutes);
    if (scope.len > 0) {
        auth_json_str(&j, "scope", scope);
    }
    auth_json_end(&j);
    auth_println(buf_str(&out));
    buf_drop(&out);
}

void auth_request_reason(str echoed, str sent, struct buf *out) {
    if (echoed.len > 0) {
        buf_put(out, echoed);
        return;
    }
    struct decl_strs words = {0};
    auth_fields(sent, &words, alloc_heap());
    auth_join(out, words.items, words.len, STR(" "));
    decl_strs_drop(&words);
}

// Go's splitID: a leading ID taken off the arguments, so `wait ID --json` and `wait --json ID` both
// parse. *skip is how many arguments it took.
static str grants_split_id(const str *args, size_t count, size_t *skip) {
    if (count > 0 && !str_starts_with(args[0], STR("-"))) {
        *skip = 1;
        return args[0];
    }
    *skip = 0;
    return STR("");
}

struct wait_flags {
    bool json;
};

static const struct decl_arg wait_args[] = {
    AUTH_FLAG_BOOL("json", "print one line: {kind, id, status, decidedBy, grantExpiresAt, requestExpiresAt}",
                   struct wait_flags, json),
};
static const struct decl_command wait_commands[] = {
    AUTH_COMMAND(AUTH_KIND_BREAK_GLASS " wait", wait_args),
    AUTH_COMMAND(AUTH_KIND_AZURE_ACCESS " wait", wait_args),
    AUTH_COMMAND(AUTH_KIND_AGENT_DEVICE " wait", wait_args),
};

enum status auth_run_wait(str kind, const str *args, size_t count, auth_wait_fn *wait, struct error *err) {
    const struct decl_command *command = &wait_commands[0];
    const char *what = "Break-glass";
    if (str_eq(kind, STR(AUTH_KIND_AZURE_ACCESS))) {
        command = &wait_commands[1];
        what = "Azure access";
    } else if (str_eq(kind, STR(AUTH_KIND_AGENT_DEVICE))) {
        command = &wait_commands[2];
        what = "Agent device";
    }
    struct wait_flags f = {0};
    size_t skip = 0;
    str id = grants_split_id(args, count, &skip);
    size_t rest = 0;
    if (auth_flags(command, &args[skip], count - skip, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    size_t left = count - skip - rest;
    if (id.len == 0 && left == 1) {
        id = args[skip + rest];
    } else if (left != 0 || id.len == 0) {
        error_set(err, "%.*s wait ID [--json]", (int)kind.len, kind.ptr);
        return status_failed;
    }
    struct auth_decided d;
    buf_init(&d.id, alloc_heap());
    buf_init(&d.status, alloc_heap());
    buf_init(&d.decided_by, alloc_heap());
    d.grant_expires_at = 0;
    d.request_expires_at = 0;
    enum status st = wait(id, &d, err);
    if (st == status_ok && f.json) {
        struct buf out;
        buf_init(&out, alloc_heap());
        struct auth_json j;
        auth_json_begin(&j, &out);
        auth_json_str(&j, "kind", kind);
        auth_json_str(&j, "id", buf_str(&d.id));
        auth_json_str(&j, "status", buf_str(&d.status));
        auth_json_str(&j, "decidedBy", buf_str(&d.decided_by));
        auth_json_i64(&j, "grantExpiresAt", d.grant_expires_at);
        auth_json_i64(&j, "requestExpiresAt", d.request_expires_at);
        auth_json_end(&j);
        auth_println(buf_str(&out));
        buf_drop(&out);
    } else if (st == status_ok) {
        str status = buf_str(&d.status);
        struct buf until;
        buf_init(&until, alloc_heap());
        if (str_eq(status, STR("approved")) && d.grant_expires_at == 0) {
            auth_printlnf("%s %.*s approved by %.*s.", what, (int)d.id.len, d.id.ptr, (int)d.decided_by.len,
                          d.decided_by.ptr);
        } else if (str_eq(status, STR("approved"))) {
            grants_time(&until, d.grant_expires_at);
            auth_printlnf("%s %.*s approved by %.*s until %.*s.", what, (int)d.id.len, d.id.ptr,
                          (int)d.decided_by.len, d.decided_by.ptr, (int)until.len, until.ptr);
        } else if (str_eq(status, STR("denied")) || str_eq(status, STR("revoked"))) {
            auth_printlnf("%s %.*s %.*s by %.*s.", what, (int)d.id.len, d.id.ptr, (int)status.len, status.ptr,
                          (int)d.decided_by.len, d.decided_by.ptr);
        } else {
            auth_printlnf("%s %.*s %.*s.", what, (int)d.id.len, d.id.ptr, (int)status.len, status.ptr);
        }
        buf_drop(&until);
    }
    buf_drop(&d.id);
    buf_drop(&d.status);
    buf_drop(&d.decided_by);
    return st;
}

// --- Decisions and gives, signed with the device key (client/approvals.rs) ----------------------------

// The registration and the machine key a decision or give is signed with, the key's failure in the
// Go's words.
STATUS static enum status grants_signer(struct authclient_registration *reg, struct authclient_key **key, struct error *err) {
    struct authclient_error e;
    if (authclient_read_registration(reg, &e) != status_ok) {
        return auth_from_client(&e, err);
    }
    if (authclient_open_key(false, key, &e) != status_ok) {
        str text = authclient_error_text(&e);
        error_set(err, "machine sign-in: the machine key is unavailable or locked: %.*s", (int)text.len, text.ptr);
        authclient_registration_drop(reg);
        return status_failed;
    }
    return status_ok;
}

// An assertion for the fields addressed to url, appended to out.
STATUS static enum status grants_sign(str url, const struct authclient_fields *fields, struct buf *out, struct error *err) {
    struct authclient_registration reg;
    struct authclient_key *key = nullptr;
    if (grants_signer(&reg, &key, err) != status_ok) {
        return status_failed;
    }
    struct authclient_error e;
    enum status st = authclient_sign_assertion(&reg, key, url, fields, out, &e);
    authclient_key_close(key);
    authclient_registration_drop(&reg);
    return st == status_ok ? status_ok : auth_from_client(&e, err);
}

// Go's Decide: approves or denies the pending request id of kind.
enum status auth_decide(str kind, str id, str decision, struct auth_decision *out, struct error *err) {
    if (!grants_is_kind(kind)) {
        error_set(err, "kind must be " AUTH_KIND_BREAK_GLASS ", " AUTH_KIND_AZURE_ACCESS " or " AUTH_KIND_AGENT_DEVICE);
        return status_failed;
    }
    if (!str_eq(decision, STR("approve")) && !str_eq(decision, STR("deny"))) {
        error_set(err, "decision must be approve or deny");
        return status_failed;
    }
    if (id.len == 0) {
        error_set(err, "a request id is required");
        return status_failed;
    }
    str url = STR(AUTHCLIENT_BASE_URL "/api/approvals/decide");
    struct authclient_fields fields = {0};
    authclient_fields_set(&fields, STR("decision"), decision);
    authclient_fields_set(&fields, STR("id"), id);
    authclient_fields_set(&fields, STR("kind"), kind);
    struct buf assertion;
    buf_init(&assertion, alloc_heap());
    enum status st = grants_sign(url, &fields, &assertion, err);
    if (st == status_ok) {
        authclient_fields_set(&fields, STR("assertion"), buf_str(&assertion));
        struct buf body;
        buf_init(&body, alloc_heap());
        authclient_fields_json(&fields, &body);
        str b = buf_str(&body);
        st = auth_call(STR("POST"), url, STR(""), &b, &auth_decision_decl, false, out, err);
        buf_drop(&body);
    }
    buf_drop(&assertion);
    authclient_fields_drop(&fields);
    return st;
}

struct decide_flags {
    str kind;
};

static const struct decl_arg decide_args[] = {
    AUTH_FLAG_STR("kind", "break-glass, azure-access or agent-device (required)", struct decide_flags, kind),
};
static const struct decl_command decide_commands[] = {
    AUTH_COMMAND("approve", decide_args),
    AUTH_COMMAND("deny", decide_args),
};

enum status auth_cmd_decide(str decision, const str *args, size_t count, struct error *err) {
    const struct decl_command *command = &decide_commands[str_eq(decision, STR("deny")) ? 1 : 0];
    struct decide_flags f = {0};
    size_t skip = 0;
    str id = grants_split_id(args, count, &skip);
    size_t rest = 0;
    if (auth_flags(command, &args[skip], count - skip, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    size_t left = count - skip - rest;
    if (id.len == 0 && left == 1) {
        id = args[skip + rest];
    } else if (left != 0) {
        id = STR("");
    }
    if (id.len == 0 || !grants_is_kind(f.kind)) {
        error_set(err, "%.*s --kind break-glass|azure-access|agent-device ID", (int)decision.len, decision.ptr);
        return status_failed;
    }
    struct auth_decision d = {0};
    enum status st = auth_decide(f.kind, id, decision, &d, err);
    if (st == status_ok) {
        str status = buf_str(&d.status);
        if (str_eq(status, STR("approved")) && d.grant_expires_at == 0) {
            auth_printlnf("Approved %.*s %.*s as %.*s.", (int)d.kind.len, d.kind.ptr, (int)d.id.len, d.id.ptr,
                          (int)d.decided_by.len, d.decided_by.ptr);
        } else if (str_eq(status, STR("approved"))) {
            struct buf until;
            buf_init(&until, alloc_heap());
            auth_format_unix(&until, d.grant_expires_at);
            auth_printlnf("Approved %.*s %.*s as %.*s, until %.*s.", (int)d.kind.len, d.kind.ptr, (int)d.id.len,
                          d.id.ptr, (int)d.decided_by.len, d.decided_by.ptr, (int)until.len, until.ptr);
            buf_drop(&until);
        } else if (str_eq(status, STR("denied"))) {
            auth_printlnf("Denied %.*s %.*s as %.*s.", (int)d.kind.len, d.kind.ptr, (int)d.id.len, d.id.ptr,
                          (int)d.decided_by.len, d.decided_by.ptr);
        } else {
            error_set(err, "auth answered an unexpected status: %.*s", (int)status.len, status.ptr);
            st = status_failed;
        }
    }
    decl_drop(&auth_decision_decl, &d);
    return st;
}

// --- Break-glass (client/break_glass.rs, cmd/break_glass.rs) ------------------------------------------

#define BREAK_GLASS_USAGE                                                                                              \
    "use break-glass request --reason TEXT --session ID --scope TEXT [--minutes N] [--no-wait] (ask for a scoped "   \
    "grant and wait for the decision; --scope is the scope asked for, \"<group>\" or \"<group> <target>\", since "    \
    "full break-glass is Nelson's to give; --no-wait prints one JSON line {kind, id, approveUrl, requestExpiresAt, "  \
    "reason, minutes, scope} and returns), break-glass wait ID [--json] (follow a request to its decision), or "      \
    "break-glass status --session ID [--json] [--azure] [--all] (exit 0 with the session's active grant, 1 with "    \
    "none; --azure counts an Azure grant naming the session; --all prints every grant it holds, scoped ones "         \
    "included, --json as one array)"

static str grants_requests_url(str kind) {
    if (str_eq(kind, STR(AUTH_KIND_AGENT_DEVICE))) {
        return STR(AUTHCLIENT_BASE_URL "/api/agent-devices/requests");
    }
    return STR(AUTHCLIENT_BASE_URL "/api/break-glass/requests");
}

STATUS static enum status bg_wait(str id, struct auth_bg_request *out, struct error *err) {
    return auth_wait_decided(grants_requests_url(STR(AUTH_KIND_BREAK_GLASS)), id, &auth_bg_request_decl, out,
                             offsetof(struct auth_bg_request, status), err);
}

STATUS static enum status bg_wait_decided(str id, struct auth_decided *d, struct error *err) {
    struct auth_bg_request r = {0};
    enum status st = bg_wait(id, &r, err);
    if (st == status_ok) {
        buf_put(&d->id, buf_str(&r.id));
        buf_put(&d->status, buf_str(&r.status));
        buf_put(&d->decided_by, buf_str(&r.decided_by));
        d->grant_expires_at = r.grant_expires_at;
        d->request_expires_at = r.request_expires_at;
    }
    decl_drop(&auth_bg_request_decl, &r);
    return st;
}

struct bg_request_flags {
    str reason;
    str session;
    int64_t minutes;
    str scope;
    bool no_wait;
};

static const struct decl_arg bg_request_args[] = {
    AUTH_FLAG_STR("reason", "what the grant is for, shown to the approver (required)", struct bg_request_flags,
                  reason),
    AUTH_FLAG_STR("session", "the Claude session id the grant is for (required)", struct bg_request_flags, session),
    AUTH_FLAG_INT("minutes", "60", "how long the grant lasts, 15 to 480", struct bg_request_flags, minutes),
    AUTH_FLAG_STR("scope",
                  "the scope asked for, \"<group>\" or \"<group> <target>\" (\"ssh upstairspc\", \"cluster\"); "
                  "required, since full break-glass is Nelson's to give (ATC-293)",
                  struct bg_request_flags, scope),
    AUTH_FLAG_BOOL("no-wait", "file the request, print it as one JSON line and return (AGT-74)",
                   struct bg_request_flags, no_wait),
};
static const struct decl_command bg_request_command = AUTH_COMMAND("break-glass request", bg_request_args);

STATUS static enum status bg_cmd_request(const str *args, size_t count, struct error *err) {
    struct bg_request_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&bg_request_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (auth_trim_space(f.reason).len == 0 || auth_trim_space(f.session).len == 0 || rest != count) {
        error_set(err, "break-glass request requires --reason TEXT and --session ID");
        return status_failed;
    }
    struct buf token;
    buf_init(&token, alloc_heap());
    if (auth_machine_token(&token, err) != status_ok) {
        buf_drop(&token);
        return status_failed;
    }
    str scope = auth_trim_space(f.scope);
    struct buf body;
    buf_init(&body, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &body);
    auth_json_i64(&j, "minutes", f.minutes);
    auth_json_str(&j, "reason", f.reason);
    if (scope.len > 0) {
        auth_json_str(&j, "scope", scope);
    }
    auth_json_str(&j, "session", f.session);
    auth_json_end(&j);
    str b = buf_str(&body);
    struct auth_bg_request req = {0};
    enum status st = auth_call(STR("POST"), grants_requests_url(STR(AUTH_KIND_BREAK_GLASS)), buf_str(&token), &b,
                               &auth_bg_request_decl, false, &req, err);
    buf_drop(&body);
    buf_drop(&token);
    if (st != status_ok) {
        return status_failed;
    }
    if (f.no_wait) {
        struct buf reason;
        buf_init(&reason, alloc_heap());
        auth_request_reason(buf_str(&req.reason), f.reason, &reason);
        auth_print_pending(STR(AUTH_KIND_BREAK_GLASS), buf_str(&req.id), buf_str(&req.approve_url),
                           req.request_expires_at, buf_str(&reason), req.minutes, buf_str(&req.scope));
        buf_drop(&reason);
        decl_drop(&auth_bg_request_decl, &req);
        return status_ok;
    }
    str what = req.scope.len == 0 ? STR("break-glass") : buf_str(&req.scope);
    struct buf when;
    buf_init(&when, alloc_heap());
    grants_time(&when, req.request_expires_at);
    auth_eprintf("Requested %.*s for %lld minutes. Approve it at %.*s (the request lapses at %.*s).\n", (int)what.len,
                 what.ptr, (long long)req.minutes, (int)req.approve_url.len, req.approve_url.ptr, (int)when.len,
                 when.ptr);
    auth_eprint(STR("Waiting for the decision...\n"));
    struct auth_bg_request decided = {0};
    st = bg_wait(buf_str(&req.id), &decided, err);
    if (st == status_ok && !str_eq(buf_str(&decided.status), STR("approved"))) {
        error_set(err, "the request was %.*s", (int)decided.status.len, decided.status.ptr);
        st = status_failed;
    }
    if (st == status_ok) {
        grants_time(&when, decided.grant_expires_at);
        auth_eprintf("Approved by %.*s until %.*s.\n", (int)decided.decided_by.len, decided.decided_by.ptr,
                     (int)when.len, when.ptr);
    }
    buf_drop(&when);
    decl_drop(&auth_bg_request_decl, &decided);
    decl_drop(&auth_bg_request_decl, &req);
    return st;
}

// A list(record(auth_grant)), as decl reads one.
struct grants_list {
    struct allocator *a;
    struct auth_grant *items;
    size_t len;
    size_t cap;
};

static void grants_list_drop(struct grants_list *l) {
    for (size_t i = 0; i < l->len; i++) {
        decl_drop(&auth_grant_decl, &l->items[i]);
    }
    if (l->items != nullptr) {
        ALLOC_DROP(l->a, l->items, l->cap);
    }
    *l = (struct grants_list){0};
}

// Go's SessionGrants: every active grant the session holds, as auth lists them (ActiveBreakGlass,
// a grant with no kind being break-glass), kept in out.
STATUS static enum status grants_session(str session, bool azure, struct grants_list *out, struct error *err) {
    struct buf token;
    buf_init(&token, alloc_heap());
    if (auth_machine_token(&token, err) != status_ok) {
        buf_drop(&token);
        return status_failed;
    }
    str url = azure ? STR(AUTHCLIENT_BASE_URL "/api/break-glass/active?include=azure")
                    : STR(AUTHCLIENT_BASE_URL "/api/break-glass/active");
    struct grants_list all = {0};
    enum status st = auth_call(STR("GET"), url, buf_str(&token), nullptr, &auth_grant_decl, true, &all, err);
    buf_drop(&token);
    if (st != status_ok) {
        return status_failed;
    }
    *out = (struct grants_list){0};
    for (size_t i = 0; i < all.len; i++) {
        struct auth_grant *g = &all.items[i];
        if (g->kind.len == 0) {
            buf_put(&g->kind, STR("break-glass"));
        }
        if (str_eq(buf_str(&g->session), session)) {
            *DECL_PUSH(*out, alloc_heap()) = *g;
            *g = (struct auth_grant){0};
        }
    }
    grants_list_drop(&all);
    return status_ok;
}

static void grants_write_grant(struct buf *out, const struct auth_grant *g) {
    struct auth_json j;
    auth_json_begin(&j, out);
    auth_json_str(&j, "id", buf_str(&g->id));
    auth_json_str(&j, "kind", buf_str(&g->kind));
    auth_json_str(&j, "session", buf_str(&g->session));
    auth_json_i64(&j, "grantExpiresAt", g->grant_expires_at);
    if (g->scope.len > 0) {
        auth_json_str(&j, "scope", buf_str(&g->scope));
    }
    auth_json_end(&j);
}

static void grants_print_line(str what, const struct auth_grant *g) {
    struct buf until;
    buf_init(&until, alloc_heap());
    auth_format_unix(&until, g->grant_expires_at);
    auth_printlnf("%.*s %.*s for session %.*s until %.*s.", (int)what.len, what.ptr, (int)g->id.len, g->id.ptr,
                  (int)g->session.len, g->session.ptr, (int)until.len, until.ptr);
    buf_drop(&until);
}

struct bg_status_flags {
    str session;
    bool json;
    bool azure;
    bool all;
};

static const struct decl_arg bg_status_args[] = {
    AUTH_FLAG_STR("session", "the Claude session id (required)", struct bg_status_flags, session),
    AUTH_FLAG_BOOL("json", "print the grant as JSON: {id, kind, session, grantExpiresAt}, with --all an array of them",
                   struct bg_status_flags, json),
    AUTH_FLAG_BOOL("azure", "count an Azure grant naming the session, kind \"azure\" (AHT-225)", struct bg_status_flags,
                   azure),
    AUTH_FLAG_BOOL("all",
                   "every grant the session holds, scoped ones (kind \"scoped\", with scope) included (ATC-293)",
                   struct bg_status_flags, all),
};
static const struct decl_command bg_status_command = AUTH_COMMAND("break-glass status", bg_status_args);

// Go's printGrants: every grant the session holds, as one JSON array or a line each.
STATUS static enum status bg_print_grants(str session, const struct grants_list *grants, bool json, struct error *err) {
    if (grants->len == 0) {
        error_set(err, "session %.*s has no active grant", (int)session.len, session.ptr);
        return status_failed;
    }
    if (json) {
        struct buf out;
        buf_init(&out, alloc_heap());
        buf_put_byte(&out, '[');
        for (size_t i = 0; i < grants->len; i++) {
            if (i > 0) {
                buf_put_byte(&out, ',');
            }
            grants_write_grant(&out, &grants->items[i]);
        }
        buf_put_byte(&out, ']');
        auth_println(buf_str(&out));
        buf_drop(&out);
        return status_ok;
    }
    for (size_t i = 0; i < grants->len; i++) {
        const struct auth_grant *g = &grants->items[i];
        str kind = buf_str(&g->kind);
        struct buf what;
        buf_init(&what, alloc_heap());
        if (str_eq(kind, STR("break-glass"))) {
            buf_put(&what, STR("Break-glass grant"));
        } else if (str_eq(kind, STR("azure"))) {
            buf_put(&what, STR("Azure grant"));
        } else if (str_eq(kind, STR("scoped"))) {
            buf_format(&what, "Grant for %.*s", (int)g->scope.len, g->scope.ptr);
        }
        if (what.len == 0) {
            buf_format(&what, "%.*s grant", (int)kind.len, kind.ptr);
        }
        grants_print_line(buf_str(&what), g);
        buf_drop(&what);
    }
    return status_ok;
}

STATUS static enum status bg_cmd_status(const str *args, size_t count, struct error *err) {
    struct bg_status_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&bg_status_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    str session = auth_trim_space(f.session);
    if (session.len == 0 || rest != count) {
        error_set(err, "break-glass status requires --session ID");
        return status_failed;
    }
    struct grants_list grants = {0};
    if (grants_session(session, f.azure, &grants, err) != status_ok) {
        return status_failed;
    }
    enum status st = status_ok;
    if (f.all) {
        st = bg_print_grants(f.session, &grants, f.json, err);
        grants_list_drop(&grants);
        return st;
    }
    // Go's SessionBreakGlass: never a scoped grant; break-glass before Azure, then the longest-lasting.
    const struct auth_grant *found = nullptr;
    for (size_t i = 0; i < grants.len; i++) {
        const struct auth_grant *g = &grants.items[i];
        bool full = str_eq(buf_str(&g->kind), STR("break-glass"));
        if (!full && !str_eq(buf_str(&g->kind), STR("azure"))) {
            continue;
        }
        if (found == nullptr) {
            found = g;
            continue;
        }
        bool found_full = str_eq(buf_str(&found->kind), STR("break-glass"));
        if (full != found_full ? full : g->grant_expires_at > found->grant_expires_at) {
            found = g;
        }
    }
    if (found == nullptr) {
        error_set(err, "session %.*s has no active break-glass grant", (int)f.session.len, f.session.ptr);
        st = status_failed;
    } else if (f.json) {
        struct buf out;
        buf_init(&out, alloc_heap());
        grants_write_grant(&out, found);
        auth_println(buf_str(&out));
        buf_drop(&out);
    } else {
        grants_print_line(str_eq(buf_str(&found->kind), STR("azure")) ? STR("Azure grant") : STR("Break-glass grant"),
                          found);
    }
    grants_list_drop(&grants);
    return st;
}

enum status auth_cmd_break_glass(const str *args, size_t count, struct error *err) {
    if (count == 0) {
        error_set(err, BREAK_GLASS_USAGE);
        return status_failed;
    }
    if (str_eq(args[0], STR("request"))) {
        return bg_cmd_request(&args[1], count - 1, err);
    }
    if (str_eq(args[0], STR("wait"))) {
        return auth_run_wait(STR(AUTH_KIND_BREAK_GLASS), &args[1], count - 1, bg_wait_decided, err);
    }
    if (str_eq(args[0], STR("status"))) {
        return bg_cmd_status(&args[1], count - 1, err);
    }
    error_set(err, BREAK_GLASS_USAGE);
    return status_failed;
}

// --- give --------------------------------------------------------------------------------------------

struct give_flags {
    str kind;
    str session;
    int64_t minutes;
};

static const struct decl_arg give_args[] = {
    AUTH_FLAG_STR("kind", "break-glass (required)", struct give_flags, kind),
    AUTH_FLAG_STR("session", "the Claude session id given it (required)", struct give_flags, session),
    AUTH_FLAG_INT("minutes", "0", "how long the grant lasts, 15 to 480 (required)", struct give_flags, minutes),
};
static const struct decl_command give_command = AUTH_COMMAND("give", give_args);

// Go's Give: the session given full break-glass for minutes, signed with this PC's device key.
enum status auth_give(str kind, str session, int64_t minutes, struct auth_given *out, struct error *err) {
    if (!str_eq(kind, STR(AUTH_KIND_BREAK_GLASS))) {
        error_set(err, "kind must be " AUTH_KIND_BREAK_GLASS);
        return status_failed;
    }
    if (session.len == 0) {
        error_set(err, "a session id is required");
        return status_failed;
    }
    str url = STR(AUTHCLIENT_BASE_URL "/api/approvals/give");
    struct buf number;
    buf_init(&number, alloc_heap());
    buf_format(&number, "%lld", (long long)minutes);
    struct authclient_fields fields = {0};
    authclient_fields_set(&fields, STR("kind"), kind);
    authclient_fields_set(&fields, STR("minutes"), buf_str(&number));
    authclient_fields_set(&fields, STR("session"), session);
    buf_drop(&number);
    struct buf assertion;
    buf_init(&assertion, alloc_heap());
    enum status st = grants_sign(url, &fields, &assertion, err);
    authclient_fields_drop(&fields);
    if (st == status_ok) {
        struct buf body;
        buf_init(&body, alloc_heap());
        struct auth_json j;
        auth_json_begin(&j, &body);
        auth_json_str(&j, "assertion", buf_str(&assertion));
        auth_json_str(&j, "kind", kind);
        auth_json_i64(&j, "minutes", minutes);
        auth_json_str(&j, "session", session);
        auth_json_end(&j);
        str b = buf_str(&body);
        st = auth_call(STR("POST"), url, STR(""), &b, &auth_given_decl, false, out, err);
        buf_drop(&body);
    }
    buf_drop(&assertion);
    if (st == status_ok && (!str_eq(buf_str(&out->status), STR("approved")) || out->id.len == 0)) {
        struct buf quoted;
        buf_init(&quoted, alloc_heap());
        auth_go_quote(&quoted, buf_str(&out->status));
        error_set(err, "auth answered the give with status %.*s", (int)quoted.len, quoted.ptr);
        buf_drop(&quoted);
        st = status_failed;
    }
    return st;
}

enum status auth_cmd_give(const str *args, size_t count, struct error *err) {
    struct give_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&give_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    str session = auth_trim_space(f.session);
    if (!str_eq(f.kind, STR(AUTH_KIND_BREAK_GLASS)) || session.len == 0 || f.minutes == 0 || rest != count) {
        error_set(err, "give --kind break-glass --session ID --minutes N");
        return status_failed;
    }
    struct auth_given g = {0};
    enum status st = auth_give(f.kind, session, f.minutes, &g, err);
    if (st == status_ok) {
        struct buf out;
        buf_init(&out, alloc_heap());
        struct auth_json j;
        auth_json_begin(&j, &out);
        auth_json_str(&j, "kind", buf_str(&g.kind));
        auth_json_str(&j, "id", buf_str(&g.id));
        auth_json_str(&j, "status", buf_str(&g.status));
        auth_json_str(&j, "session", buf_str(&g.session));
        auth_json_i64(&j, "grantExpiresAt", g.grant_expires_at);
        auth_json_end(&j);
        auth_println(buf_str(&out));
        buf_drop(&out);
    }
    decl_drop(&auth_given_decl, &g);
    return st;
}

// --- cluster token -----------------------------------------------------------------------------------

void auth_cluster_session(str flagged, str from_env, struct buf *out) {
    str s = auth_trim_space(flagged);
    buf_put(out, s.len > 0 ? s : auth_trim_space(from_env));
}

void auth_exec_credential(const struct auth_cluster_token *t, struct buf *out) {
    struct buf expiry;
    buf_init(&expiry, alloc_heap());
    auth_rfc3339(&expiry, t->expires_at);
    struct buf status;
    buf_init(&status, alloc_heap());
    struct auth_json s;
    auth_json_begin(&s, &status);
    auth_json_str(&s, "expirationTimestamp", buf_str(&expiry));
    auth_json_str(&s, "token", buf_str(&t->token));
    auth_json_end(&s);
    struct auth_json j;
    auth_json_begin(&j, out);
    auth_json_str(&j, "apiVersion", STR("client.authentication.k8s.io/v1"));
    auth_json_str(&j, "kind", STR("ExecCredential"));
    auth_json_raw(&j, "status", buf_str(&status));
    auth_json_end(&j);
    buf_drop(&status);
    buf_drop(&expiry);
}

struct cluster_flags {
    str session;
};

static const struct decl_arg cluster_args[] = {
    AUTH_FLAG_STR("session", "the Claude session the token is for (default: CLAUDE_CODE_SESSION_ID)",
                  struct cluster_flags, session),
};
static const struct decl_command cluster_command = AUTH_COMMAND("cluster token", cluster_args);

STATUS static enum status cluster_usage(struct error *err) {
    error_set(err, "cluster token [--session ID] (an ExecCredential for a kubeconfig exec plugin, while the Claude "
                   "session, CLAUDE_CODE_SESSION_ID by default, holds a full or cluster grant)");
    return status_failed;
}

enum status auth_cmd_cluster(const str *args, size_t count, struct error *err) {
    if (count == 0 || !str_eq(args[0], STR("token"))) {
        return cluster_usage(err);
    }
    struct cluster_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&cluster_command, &args[1], count - 1, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (rest != count - 1) {
        return cluster_usage(err);
    }
    struct buf env;
    buf_init(&env, alloc_heap());
    (void)platform_env(platform_env_claude_session, &env);
    struct buf session;
    buf_init(&session, alloc_heap());
    auth_cluster_session(f.session, buf_str(&env), &session);
    buf_drop(&env);
    if (session.len == 0) {
        buf_drop(&session);
        error_set(err, "the cluster token is for a Claude session: run it from one (CLAUDE_CODE_SESSION_ID) or pass "
                       "--session ID");
        return status_failed;
    }
    struct authclient_fields fields = {0};
    authclient_fields_set(&fields, STR("audience"), STR(BREAK_GLASS_AUDIENCE));
    authclient_fields_set(&fields, STR("session"), buf_str(&session));
    buf_drop(&session);
    struct auth_cluster_token t = {0};
    enum status st = auth_exchange_into(&fields, &auth_cluster_token_decl, &t, err);
    authclient_fields_drop(&fields);
    if (st == status_ok && (t.token.len == 0 || t.expires_at == 0)) {
        error_set(err, "auth returned an incomplete cluster token");
        st = status_failed;
    }
    if (st == status_ok) {
        struct buf out;
        buf_init(&out, alloc_heap());
        auth_exec_credential(&t, &out);
        auth_println(buf_str(&out));
        buf_drop(&out);
    }
    decl_drop(&auth_cluster_token_decl, &t);
    return st;
}

// --- Agent devices (client/agent_device.rs, cmd/agent_device.rs) ----------------------------------------

#define AGENT_DEVICE_USAGE                                                                                             \
    "use agent-device key [--out FILE] (as the agents' account: its own TPM key's public half, as JSON), "            \
    "agent-device request --public-key FILE [--out FILE] [--no-wait] (as the PC's own account: ask for the PC's "    \
    "agent device and wait for the decision, then write the registration; --no-wait prints one JSON line {kind, "   \
    "id, approveUrl, requestExpiresAt, reason, minutes} and returns, for the window to present), agent-device wait " \
    "ID [--json] (follow a request to its decision), agent-device registration ID [--out FILE] (an approved "        \
    "request's registration), or agent-device adopt --registration FILE (as the agents' account: check the "         \
    "registration is its key's and save it)"

STATUS static enum status agent_wait(str id, struct auth_agent_request *out, struct error *err) {
    return auth_wait_decided(grants_requests_url(STR(AUTH_KIND_AGENT_DEVICE)), id, &auth_agent_request_decl, out,
                             offsetof(struct auth_agent_request, status), err);
}

STATUS static enum status agent_wait_decided(str id, struct auth_decided *d, struct error *err) {
    struct auth_agent_request r = {0};
    enum status st = agent_wait(id, &r, err);
    if (st == status_ok) {
        buf_put(&d->id, buf_str(&r.id));
        buf_put(&d->status, buf_str(&r.status));
        buf_put(&d->decided_by, buf_str(&r.decided_by));
        d->request_expires_at = r.request_expires_at;
    }
    decl_drop(&auth_agent_request_decl, &r);
    return st;
}

// Go's writeJSON: json as one line on standard output, or written to path for the other account.
STATUS static enum status agent_write_json(str path, str json, struct error *err) {
    if (path.len == 0) {
        auth_println(json);
        return status_ok;
    }
    struct buf data;
    buf_init(&data, alloc_heap());
    buf_put(&data, json);
    buf_put_byte(&data, '\n');
    enum status st = platform_file_write(path, buf_str(&data), err);
    buf_drop(&data);
    return st;
}

// Go's readJSONFile, its text kept in data.
STATUS static enum status agent_read_file(str path, struct buf *data, struct error *err) {
    return platform_file_read(path, data, err);
}

STATUS static enum status agent_not_json(str path, const struct error *why, struct error *err) {
    error_set(err, "%.*s isn't JSON: %s", (int)path.len, path.ptr, why->text);
    return status_failed;
}

// Go's registration's JSON, from an answer's.
static void agent_registration_json(const struct auth_registration *r, struct buf *out) {
    struct authclient_registration reg;
    auth_registration_to_client(r, &reg);
    authclient_registration_json(&reg, out);
    authclient_registration_drop(&reg);
}

// Go's AgentPublicKey: this account's device key, made if it has none, and its public half.
STATUS static enum status agent_cmd_key(str out, struct error *err) {
    struct authclient_registration reg;
    struct authclient_error e;
    if (authclient_read_registration(&reg, &e) == status_ok) {
        bool agent = str_starts_with(buf_str(&reg.name), STR(AGENT_DEVICE_PREFIX));
        if (!agent) {
            error_set(err, "this account is enrolled as %.*s; run this as the agents' account", (int)reg.name.len,
                      reg.name.ptr);
        }
        authclient_registration_drop(&reg);
        if (!agent) {
            return status_failed;
        }
    }
    struct authclient_key *key = nullptr;
    if (authclient_open_key(true, &key, &e) != status_ok) {
        return auth_from_client(&e, err);
    }
    authclient_key_close(key);
    struct authclient_fields jwk = {0};
    if (authclient_public_jwk(&jwk, &e) != status_ok) {
        authclient_fields_drop(&jwk);
        return auth_from_client(&e, err);
    }
    struct buf json;
    buf_init(&json, alloc_heap());
    authclient_fields_json(&jwk, &json);
    authclient_fields_drop(&jwk);
    enum status st = agent_write_json(out, buf_str(&json), err);
    buf_drop(&json);
    return st;
}

struct agent_out_flags {
    str out;
};

static const struct decl_arg agent_key_args[] = {
    AUTH_FLAG_STR("out", "write the public key here instead of standard output", struct agent_out_flags, out),
};
static const struct decl_command agent_key_command = AUTH_COMMAND("agent-device key", agent_key_args);

static const struct decl_arg agent_registration_args[] = {
    AUTH_FLAG_STR("out", "write the registration here instead of standard output", struct agent_out_flags, out),
};
static const struct decl_command agent_registration_command =
    AUTH_COMMAND("agent-device registration", agent_registration_args);

struct agent_request_flags {
    str public_key;
    str out;
    bool no_wait;
};

static const struct decl_arg agent_request_args[] = {
    AUTH_FLAG_STR("public-key", "the agents' account's public key, from agent-device key (required)",
                  struct agent_request_flags, public_key),
    AUTH_FLAG_STR("out", "write the registration here instead of standard output", struct agent_request_flags, out),
    AUTH_FLAG_BOOL("no-wait", "file the request, print it as one JSON line and return (AGT-74)",
                   struct agent_request_flags, no_wait),
};
static const struct decl_command agent_request_command = AUTH_COMMAND("agent-device request", agent_request_args);

struct agent_adopt_flags {
    str registration;
};

static const struct decl_arg agent_adopt_args[] = {
    AUTH_FLAG_STR("registration", "the registration agent-device request wrote (required)", struct agent_adopt_flags,
                  registration),
};
static const struct decl_command agent_adopt_command = AUTH_COMMAND("agent-device adopt", agent_adopt_args);

// The approved request's registration written out, or the decision as the error.
STATUS static enum status agent_write_decided(const struct auth_agent_request *decided, str out, bool announce,
                                       struct error *err) {
    if (!decided->registration.some || !str_eq(buf_str(&decided->status), STR("approved"))) {
        error_set(err, "the request was %.*s", (int)decided->status.len, decided->status.ptr);
        return status_failed;
    }
    const struct auth_registration *reg = &decided->registration.value;
    if (announce) {
        auth_eprintf("Approved by %.*s: %.*s is %.*s.\n", (int)decided->decided_by.len, decided->decided_by.ptr,
                     (int)decided->name.len, decided->name.ptr, (int)reg->device_id.len, reg->device_id.ptr);
    }
    struct buf json;
    buf_init(&json, alloc_heap());
    agent_registration_json(reg, &json);
    enum status st = agent_write_json(out, buf_str(&json), err);
    buf_drop(&json);
    return st;
}

STATUS static enum status agent_cmd_request(const str *args, size_t count, struct error *err) {
    struct agent_request_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&agent_request_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (f.public_key.len == 0 || rest != count || (f.no_wait && f.out.len > 0)) {
        error_set(err, "agent-device request requires --public-key FILE, and takes --out or --no-wait");
        return status_failed;
    }
    struct buf data;
    buf_init(&data, alloc_heap());
    struct authclient_fields jwk = {0};
    enum status st = agent_read_file(f.public_key, &data, err);
    if (st == status_ok) {
        struct error why;
        if (auth_json_string_map(buf_str(&data), &jwk, &why) != status_ok) {
            st = agent_not_json(f.public_key, &why, err);
        }
    }
    buf_drop(&data);
    if (st != status_ok) {
        authclient_fields_drop(&jwk);
        return status_failed;
    }
    // Go's RequestAgentDevice.
    str kty = STR("");
    str crv = STR("");
    str x = STR("");
    str y = STR("");
    str d = STR("");
    (void)authclient_fields_get(&jwk, STR("kty"), &kty);
    (void)authclient_fields_get(&jwk, STR("crv"), &crv);
    (void)authclient_fields_get(&jwk, STR("x"), &x);
    (void)authclient_fields_get(&jwk, STR("y"), &y);
    (void)authclient_fields_get(&jwk, STR("d"), &d);
    if (!str_eq(kty, STR("EC")) || !str_eq(crv, STR("P-256")) || x.len == 0 || y.len == 0 || d.len != 0) {
        authclient_fields_drop(&jwk);
        error_set(err, "the agent's key must be an EC P-256 public key");
        return status_failed;
    }
    struct buf token;
    buf_init(&token, alloc_heap());
    if (auth_machine_token(&token, err) != status_ok) {
        buf_drop(&token);
        authclient_fields_drop(&jwk);
        return status_failed;
    }
    struct buf key_json;
    buf_init(&key_json, alloc_heap());
    authclient_fields_json(&jwk, &key_json);
    authclient_fields_drop(&jwk);
    struct buf body;
    buf_init(&body, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &body);
    auth_json_raw(&j, "public_key_jwk", buf_str(&key_json));
    auth_json_end(&j);
    buf_drop(&key_json);
    str b = buf_str(&body);
    struct auth_agent_request req = {0};
    st = auth_call(STR("POST"), grants_requests_url(STR(AUTH_KIND_AGENT_DEVICE)), buf_str(&token), &b,
                   &auth_agent_request_decl, false, &req, err);
    buf_drop(&body);
    buf_drop(&token);
    if (st != status_ok) {
        return status_failed;
    }
    if (f.no_wait) {
        struct buf reason;
        buf_init(&reason, alloc_heap());
        buf_format(&reason, "enroll %.*s: the Claude agents' own account on %.*s, with its own key", (int)req.name.len,
                   req.name.ptr, (int)req.pc.len, req.pc.ptr);
        auth_print_pending(STR(AUTH_KIND_AGENT_DEVICE), buf_str(&req.id), buf_str(&req.approve_url),
                           req.request_expires_at, buf_str(&reason), 0, STR(""));
        buf_drop(&reason);
        decl_drop(&auth_agent_request_decl, &req);
        return status_ok;
    }
    struct buf lapses;
    buf_init(&lapses, alloc_heap());
    auth_format_unix(&lapses, req.request_expires_at);
    auth_eprintf("Requested %.*s for %.*s. Approve it at %.*s (the request lapses at %.*s).\n", (int)req.name.len,
                 req.name.ptr, (int)req.pc.len, req.pc.ptr, (int)req.approve_url.len, req.approve_url.ptr,
                 (int)lapses.len, lapses.ptr);
    buf_drop(&lapses);
    auth_eprint(STR("Waiting for the decision...\n"));
    struct auth_agent_request decided = {0};
    st = agent_wait(buf_str(&req.id), &decided, err);
    if (st == status_ok) {
        st = agent_write_decided(&decided, f.out, true, err);
    }
    decl_drop(&auth_agent_request_decl, &decided);
    decl_drop(&auth_agent_request_decl, &req);
    return st;
}

STATUS static enum status agent_cmd_registration(const str *args, size_t count, struct error *err) {
    struct agent_out_flags f = {0};
    size_t skip = 0;
    str id = grants_split_id(args, count, &skip);
    size_t rest = 0;
    if (auth_flags(&agent_registration_command, &args[skip], count - skip, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    size_t left = count - skip - rest;
    if (id.len == 0 && left == 1) {
        id = args[skip + rest];
    } else if (left != 0 || id.len == 0) {
        error_set(err, "agent-device registration ID [--out FILE]");
        return status_failed;
    }
    struct auth_agent_request decided = {0};
    enum status st = agent_wait(id, &decided, err);
    if (st == status_ok) {
        st = agent_write_decided(&decided, f.out, false, err);
    }
    decl_drop(&auth_agent_request_decl, &decided);
    return st;
}

// Go's AdoptAgentDevice: an approved agent device's registration saved as this account's, once a
// machine token exchanged with this account's own key proves it is for it.
STATUS static enum status agent_adopt(const struct auth_registration *r, struct error *err) {
    str name = buf_str(&r->name);
    str subject = buf_str(&r->subject);
    struct buf tail;
    buf_init(&tail, alloc_heap());
    buf_put_byte(&tail, '/');
    buf_put(&tail, name);
    bool agent = r->device_id.len > 0 && str_eq(buf_str(&r->token_url), STR(AUTHCLIENT_TOKEN_URL)) &&
                 str_starts_with(name, STR(AGENT_DEVICE_PREFIX)) && str_starts_with(subject, STR("device:")) &&
                 str_ends_with(subject, buf_str(&tail));
    buf_drop(&tail);
    if (!agent) {
        error_set(err, "not an agent device's registration");
        return status_failed;
    }
    struct authclient_registration have;
    struct authclient_error e;
    if (authclient_read_registration(&have, &e) == status_ok) {
        bool other = !str_eq(buf_str(&have.name), name);
        if (other) {
            error_set(err, "this account is enrolled as %.*s, not %.*s", (int)have.name.len, have.name.ptr,
                      (int)name.len, name.ptr);
        }
        authclient_registration_drop(&have);
        if (other) {
            return status_failed;
        }
    }
    struct authclient_registration reg;
    auth_registration_to_client(r, &reg);
    struct authclient_fields none = {0};
    struct auth_creds result = {0};
    struct error why;
    enum status st = auth_exchange_with(&reg, &none, &auth_creds_decl, &result, &why);
    if (st != status_ok) {
        error_set(err, "the registration isn't this account's key: %s", why.text);
    }
    if (st == status_ok) {
        struct authclient_claims c;
        struct error cerr;
        bool ours = authclient_parse_claims(buf_str(&result.token), &c, &cerr) == status_ok;
        if (ours) {
            ours = authclient_claims_is_machine(&c) && str_eq(buf_str(&c.device), name) &&
                   str_eq(buf_str(&c.sub), subject);
            authclient_claims_drop(&c);
        }
        if (!ours) {
            error_set(err, "auth returned a token for another device");
            st = status_failed;
        }
    }
    decl_drop(&auth_creds_decl, &result);
    if (st == status_ok) {
        struct buf path;
        struct buf json;
        buf_init(&path, alloc_heap());
        buf_init(&json, alloc_heap());
        authclient_registration_path(&path);
        authclient_registration_json(&reg, &json);
        if (authclient_save(buf_str(&path), buf_str(&json), &e) != status_ok) {
            st = auth_from_client(&e, err);
        }
        buf_drop(&path);
        buf_drop(&json);
    }
    authclient_registration_drop(&reg);
    if (st == status_ok) {
        // A cached machine token from an earlier registration is another key's.
        struct buf dir;
        struct buf cached;
        buf_init(&dir, alloc_heap());
        buf_init(&cached, alloc_heap());
        authclient_config_dir(&dir);
        platform_path_join(&cached, buf_str(&dir), STR(AUTHCLIENT_MACHINE_TOKEN_FILE));
        if (platform_file_exists(buf_str(&cached))) {
            st = platform_file_remove(buf_str(&cached), err);
        }
        buf_drop(&dir);
        buf_drop(&cached);
    }
    if (st == status_ok) {
        // git signs in to source with the agent device's tokens (git_credential.c).
        st = auth_git_credential_register(err);
    }
    return st;
}

STATUS static enum status agent_cmd_adopt(const str *args, size_t count, struct error *err) {
    struct agent_adopt_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&agent_adopt_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (f.registration.len == 0 || rest != count) {
        error_set(err, "agent-device adopt requires --registration FILE");
        return status_failed;
    }
    struct buf data;
    buf_init(&data, alloc_heap());
    struct auth_registration reg = {0};
    enum status st = agent_read_file(f.registration, &data, err);
    if (st == status_ok) {
        struct error why;
        if (auth_json_read(&auth_registration_decl, buf_str(&data), &reg, &why) != status_ok) {
            st = agent_not_json(f.registration, &why, err);
        }
    }
    buf_drop(&data);
    if (st == status_ok) {
        st = agent_adopt(&reg, err);
    }
    if (st == status_ok) {
        auth_printlnf("This account is %.*s (%.*s).", (int)reg.name.len, reg.name.ptr, (int)reg.subject.len,
                      reg.subject.ptr);
    }
    decl_drop(&auth_registration_decl, &reg);
    return st;
}

enum status auth_cmd_agent_device(const str *all, size_t count, struct error *err) {
    if (count == 0) {
        error_set(err, AGENT_DEVICE_USAGE);
        return status_failed;
    }
    str sub = all[0];
    const str *args = &all[1];
    count--;
    if (str_eq(sub, STR("key"))) {
        struct agent_out_flags f = {0};
        size_t rest = 0;
        if (auth_flags(&agent_key_command, args, count, &f, &rest, err) != status_ok) {
            return status_failed;
        }
        if (rest != count) {
            error_set(err, AGENT_DEVICE_USAGE);
            return status_failed;
        }
        return agent_cmd_key(f.out, err);
    }
    if (str_eq(sub, STR("request"))) {
        return agent_cmd_request(args, count, err);
    }
    if (str_eq(sub, STR("wait"))) {
        return auth_run_wait(STR(AUTH_KIND_AGENT_DEVICE), args, count, agent_wait_decided, err);
    }
    if (str_eq(sub, STR("registration"))) {
        return agent_cmd_registration(args, count, err);
    }
    if (str_eq(sub, STR("adopt"))) {
        return agent_cmd_adopt(args, count, err);
    }
    error_set(err, AGENT_DEVICE_USAGE);
    return status_failed;
}
