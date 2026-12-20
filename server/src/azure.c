// Azure access on approval (the Rust's client/azure.rs and cmd/azure.rs, AUT-9): a machine asks
// auth.romaine.life for Azure access, an administrator approves it, and while the grant lasts the
// machine's device-token exchange with audience "azure" returns a federation token that `az login
// --service-principal --federated-token` turns into Azure access as the azure-access managed
// identity. Its calls to auth (auth_call, auth_wait_decided) are every grant's.
#include <platform.h>

#include "auth_internal.h"

#include "auth_doors.h"

// How long each status request asks auth to hold it open for a decision.
#define AZURE_WAIT_SECONDS 10

enum status auth_read_up_to(struct netclient_response *res, size_t n, struct buf *out, struct error *err) {
    char chunk[16384];
    while (n > 0) {
        size_t got = 0;
        struct netclient_error nerr;
        if (netclient_response_read(res, chunk, n < sizeof chunk ? n : sizeof chunk, &got, &nerr) != status_ok) {
            str detail = netclient_error_detail(&nerr);
            error_set(err, "%.*s", (int)detail.len, detail.ptr);
            return status_failed;
        }
        if (got == 0) {
            break;
        }
        buf_put(out, (str){chunk, got});
        n -= got;
    }
    return status_ok;
}

enum status auth_machine_token(struct buf *token, struct error *err) {
    struct buf dir;
    buf_init(&dir, alloc_heap());
    authclient_config_dir(&dir);
    struct authclient_error e;
    enum status st = authclient_read_machine_token(buf_str(&dir), token, &e);
    buf_drop(&dir);
    return st == status_ok ? status_ok : auth_from_client(&e, err);
}

enum status auth_out_send(struct netclient_client *c, const struct netclient_request *req,
                          struct netclient_response **out, struct netclient_error *err) {
    struct decl_door_test test;
    if (decl_door_stand_in(req->url, &test)) {
        return auth_door_auth(&test, c, req, out, err);
    }
    typedef enum status door_fn(const struct decl_door_test *, struct netclient_client *,
                                const struct netclient_request *, struct netclient_response **,
                                struct netclient_error *);
    static const struct {
        const char *far;
        door_fn *send;
    } doors[] = {
        {auth_door_auth_far, auth_door_auth},
        {auth_door_microsoft_far, auth_door_microsoft},
        {auth_door_google_token_far, auth_door_google_token},
        {auth_door_google_keys_far, auth_door_google_keys},
        {auth_door_forgejo_far, auth_door_forgejo},
        {auth_door_tank_far, auth_door_tank},
        {auth_door_keyvault_far, auth_door_keyvault},
        {auth_door_tailscale_far, auth_door_tailscale},
        {auth_door_tailscaled_far, auth_door_tailscaled},
    };
    for (size_t i = 0; i < sizeof doors / sizeof doors[0]; i++) {
        str rest;
        if (decl_door_fits(str_from(doors[i].far), req->url, &rest)) {
            return doors[i].send(nullptr, c, req, out, err);
        }
    }
    *err = (struct netclient_error){.fault = netclient_fault_other};
    error_set(&err->text, "%.*s: ix/auth reaches only the far ends its doors.h names", (int)req->url.len,
              req->url.ptr);
    return status_failed;
}

enum status auth_call(str method, str url, str bearer, const str *body, const struct decl_type *type, bool list,
                      void *value, struct error *err) {
    struct buf authorization;
    buf_init(&authorization, alloc_heap());
    struct netclient_header headers[2];
    size_t count = 0;
    if (body != nullptr) {
        headers[count++] = (struct netclient_header){STR("Content-Type"), STR("application/json")};
    }
    if (bearer.len > 0) {
        buf_put(&authorization, STR("Bearer "));
        buf_put(&authorization, bearer);
        headers[count++] = (struct netclient_header){STR("Authorization"), buf_str(&authorization)};
    }
    struct netclient_request req = {
        .method = method,
        .url = url,
        .headers = headers,
        .header_count = count,
        .has_body = body != nullptr,
        .body = body != nullptr ? *body : STR(""),
        .cancel = auth_cancel(),
    };
    struct netclient_response *res = nullptr;
    struct netclient_error nerr;
    enum status st = auth_out_send(auth_request_client(), &req, &res, &nerr);
    buf_drop(&authorization);
    if (st != status_ok) {
        if (auth_ended(auth_cancel(), err)) {
            return status_failed;
        }
        str detail = netclient_error_detail(&nerr);
        error_set(err, "machine sign-in: cannot reach auth.romaine.life: %.*s", (int)detail.len, detail.ptr);
        return status_failed;
    }
    struct buf data;
    buf_init(&data, alloc_heap());
    struct error read_err;
    uint16_t code = netclient_response_status(res);
    if (code != 200) {
        (void)auth_read_up_to(res, 16384, &data, &read_err);
        struct auth_refusal refusal = {0};
        struct error ignored;
        if (auth_json_read(&auth_refusal_decl, buf_str(&data), &refusal, &ignored) != status_ok) {
            refusal = (struct auth_refusal){0};
        }
        str line = netclient_response_status_line(res);
        str why = refusal.error.len > 0 ? buf_str(&refusal.error) : line;
        error_set(err, "auth refused (HTTP %u, %.*s): %.*s", (unsigned)code, (int)refusal.reason.len,
                  refusal.reason.ptr, (int)why.len, why.ptr);
        decl_drop(&auth_refusal_decl, &refusal);
        netclient_response_free(res);
        buf_drop(&data);
        return status_failed;
    }
    bool read_failed = auth_read_up_to(res, (size_t)1 << 20, &data, &read_err) != status_ok;
    netclient_response_free(res);
    if (list) {
        st = decl_json_read_list(type, buf_str(&data), value, alloc_heap(), err);
    } else {
        st = auth_json_read(type, buf_str(&data), value, err);
    }
    if (st != status_ok && read_failed) {
        error_set(err, "%s", read_err.text);
    }
    buf_drop(&data);
    return st;
}

enum status auth_wait_decided(str base, str id, const struct decl_type *type, void *value, size_t status_at,
                              struct error *err) {
    for (;;) {
        struct buf token;
        buf_init(&token, alloc_heap());
        if (auth_machine_token(&token, err) != status_ok) {
            buf_drop(&token);
            return status_failed;
        }
        struct buf url;
        buf_init(&url, alloc_heap());
        buf_put(&url, base);
        buf_put_byte(&url, '/');
        auth_path_escape(&url, id);
        buf_format(&url, "?wait=%d", AZURE_WAIT_SECONDS);
        enum status st = auth_call(STR("GET"), buf_str(&url), buf_str(&token), nullptr, type, false, value, err);
        buf_drop(&url);
        buf_drop(&token);
        if (st != status_ok) {
            return status_failed;
        }
        const struct buf *status = (const struct buf *)&((const char *)value)[status_at];
        if (!str_eq(buf_str(status), STR("pending"))) {
            return status_ok;
        }
        decl_drop(type, value);
        if (auth_ended(auth_cancel(), err)) {
            return status_failed;
        }
    }
}

// --- Azure's calls --------------------------------------------------------------------------------

// Go's RequestAzureAccess: a request filed with this machine's token.
STATUS static enum status azure_request(str reason, str session, int64_t minutes, struct auth_azure_request *out,
                                 struct error *err) {
    struct buf token;
    buf_init(&token, alloc_heap());
    if (auth_machine_token(&token, err) != status_ok) {
        buf_drop(&token);
        return status_failed;
    }
    struct buf body;
    buf_init(&body, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &body);
    auth_json_i64(&j, "minutes", minutes);
    auth_json_str(&j, "reason", reason);
    if (session.len > 0) {
        auth_json_str(&j, "session", session);
    }
    auth_json_end(&j);
    str b = buf_str(&body);
    enum status st = auth_call(STR("POST"), STR(AUTHCLIENT_BASE_URL "/api/azure-access/requests"), buf_str(&token), &b,
                               &auth_azure_request_decl, false, out, err);
    buf_drop(&body);
    buf_drop(&token);
    return st;
}

STATUS static enum status azure_wait(str id, struct auth_azure_request *out, struct error *err) {
    return auth_wait_decided(STR(AUTHCLIENT_BASE_URL "/api/azure-access/requests"), id, &auth_azure_request_decl, out,
                             offsetof(struct auth_azure_request, status), err);
}

// Go's GetAzureToken: a federation token; auth refuses without an approved grant.
STATUS static enum status azure_token(struct auth_azure_token *out, struct error *err) {
    struct authclient_fields fields = {0};
    authclient_fields_set(&fields, STR("audience"), STR("azure"));
    enum status st = auth_exchange_into(&fields, &auth_azure_token_decl, out, err);
    authclient_fields_drop(&fields);
    if (st != status_ok) {
        return status_failed;
    }
    if (out->token.len == 0 || out->client_id.len == 0 || out->tenant_id.len == 0) {
        error_set(err, "auth returned an incomplete Azure token");
        return status_failed;
    }
    return status_ok;
}

// The Azure CLI signed in as the azure-access identity with the token, through the outsider door,
// its output on standard error.
STATUS static enum status auth_azure_login(str az, const struct auth_azure_token *t, struct error *err) {
    str args[] = {
        STR("login"),
        STR("--service-principal"),
        STR("--username"),
        buf_str(&t->client_id),
        STR("--tenant"),
        buf_str(&t->tenant_id),
        STR("--federated-token"),
        buf_str(&t->token),
        STR("--allow-no-subscriptions"),
        STR("--output"),
        STR("none"),
    };
    struct platform_spawn spawn = {
        .run = platform_run_outsider,
        .outsider = az,
        .args = args,
        .arg_count = sizeof args / sizeof args[0],
    };
    return auth_outsider_run(&spawn, auth_cancel(), auth_output_stderr, nullptr, err);
}

// Go's azureLogin: the Azure CLI signed in with a fresh federation token.
STATUS static enum status azure_sign_in(struct error *err) {
    struct auth_azure_token t = {0};
    if (azure_token(&t, err) != status_ok) {
        decl_drop(&auth_azure_token_decl, &t);
        return status_failed;
    }
    struct buf az;
    buf_init(&az, alloc_heap());
    struct error run_err;
    enum status st = auth_os_look_path(STR("az"), &az, &run_err);
    if (st == status_ok) {
        st = auth_azure_login(buf_str(&az), &t, &run_err);
    }
    buf_drop(&az);
    if (st != status_ok) {
        error_set(err, "az login: %s", run_err.text);
    } else {
        struct buf until;
        buf_init(&until, alloc_heap());
        auth_format_unix(&until, t.grant_expires_at);
        auth_eprintf("Azure CLI signed in as the azure-access identity. Its access token lasts about an hour; run "
                     "romaine-auth azure login again for more, until the grant ends at %.*s.\n",
                     (int)until.len, until.ptr);
        buf_drop(&until);
    }
    decl_drop(&auth_azure_token_decl, &t);
    return st;
}

// --- The command -------------------------------------------------------------------------------------

#define AZURE_USAGE                                                                                                    \
    "use azure request --reason TEXT [--session ID] [--minutes N] [--no-wait] (ask for Azure access, wait for "      \
    "approval, then sign in; --no-wait prints one JSON line {kind, id, approveUrl, requestExpiresAt, reason, "        \
    "minutes} and returns, and azure login signs in once it is approved), azure wait ID [--json] (follow a request " \
    "to its decision), or azure login (sign in while a grant lasts)"

struct azure_flags {
    str reason;
    str session;
    int64_t minutes;
    bool no_wait;
};

static const struct decl_arg azure_args[] = {
    AUTH_FLAG_STR("reason", "what the access is for, shown to the approver (required)", struct azure_flags, reason),
    AUTH_FLAG_STR("session",
                  "the Claude session the access is for: owner-guard lets it run az and kubectl while the grant lasts "
                  "(AHT-225)",
                  struct azure_flags, session),
    AUTH_FLAG_INT("minutes", "60", "how long the access lasts, 15 to 480", struct azure_flags, minutes),
    AUTH_FLAG_BOOL("no-wait", "file the request, print it as one JSON line and return, without signing in (AGT-74)",
                   struct azure_flags, no_wait),
};
static const struct decl_command azure_command = AUTH_COMMAND("azure request", azure_args);

STATUS static enum status azure_wait_decided(str id, struct auth_decided *d, struct error *err) {
    struct auth_azure_request r = {0};
    enum status st = azure_wait(id, &r, err);
    if (st == status_ok) {
        buf_put(&d->id, buf_str(&r.id));
        buf_put(&d->status, buf_str(&r.status));
        buf_put(&d->decided_by, buf_str(&r.decided_by));
        d->grant_expires_at = r.grant_expires_at;
        d->request_expires_at = r.request_expires_at;
    }
    decl_drop(&auth_azure_request_decl, &r);
    return st;
}

STATUS static enum status azure_cmd_request(const str *args, size_t count, struct error *err) {
    struct azure_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&azure_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (auth_trim_space(f.reason).len == 0 || rest != count) {
        error_set(err, "azure request requires --reason TEXT");
        return status_failed;
    }
    struct auth_azure_request req = {0};
    if (azure_request(f.reason, auth_trim_space(f.session), f.minutes, &req, err) != status_ok) {
        decl_drop(&auth_azure_request_decl, &req);
        return status_failed;
    }
    enum status st = status_ok;
    if (f.no_wait) {
        struct buf reason;
        buf_init(&reason, alloc_heap());
        auth_request_reason(buf_str(&req.reason), f.reason, &reason);
        auth_print_pending(STR(AUTH_KIND_AZURE_ACCESS), buf_str(&req.id), buf_str(&req.approve_url),
                           req.request_expires_at, buf_str(&reason), req.minutes, STR(""));
        buf_drop(&reason);
        decl_drop(&auth_azure_request_decl, &req);
        return status_ok;
    }
    struct buf lapses;
    buf_init(&lapses, alloc_heap());
    auth_format_unix(&lapses, req.request_expires_at);
    auth_eprintf("Requested Azure access for %lld minutes. Approve it at %.*s (the request lapses at %.*s).\n",
                 (long long)req.minutes, (int)req.approve_url.len, req.approve_url.ptr, (int)lapses.len, lapses.ptr);
    buf_drop(&lapses);
    auth_eprint(STR("Waiting for the decision...\n"));
    struct auth_azure_request decided = {0};
    st = azure_wait(buf_str(&req.id), &decided, err);
    if (st == status_ok && !str_eq(buf_str(&decided.status), STR("approved"))) {
        error_set(err, "the request was %.*s", (int)decided.status.len, decided.status.ptr);
        st = status_failed;
    }
    if (st == status_ok) {
        struct buf until;
        buf_init(&until, alloc_heap());
        auth_format_unix(&until, decided.grant_expires_at);
        auth_eprintf("Approved by %.*s until %.*s.\n", (int)decided.decided_by.len, decided.decided_by.ptr,
                     (int)until.len, until.ptr);
        buf_drop(&until);
        st = azure_sign_in(err);
    }
    decl_drop(&auth_azure_request_decl, &decided);
    decl_drop(&auth_azure_request_decl, &req);
    return st;
}

enum status auth_cmd_azure(const str *args, size_t count, struct error *err) {
    if (count == 0) {
        error_set(err, AZURE_USAGE);
        return status_failed;
    }
    if (str_eq(args[0], STR("request"))) {
        return azure_cmd_request(&args[1], count - 1, err);
    }
    if (str_eq(args[0], STR("wait"))) {
        return auth_run_wait(STR(AUTH_KIND_AZURE_ACCESS), &args[1], count - 1, azure_wait_decided, err);
    }
    if (str_eq(args[0], STR("login"))) {
        if (count != 1) {
            error_set(err, "azure login takes no arguments");
            return status_failed;
        }
        return azure_sign_in(err);
    }
    error_set(err, AZURE_USAGE);
    return status_failed;
}
