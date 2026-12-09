// Tailnet join with no browser and no stored key (the Rust's client/tailnet.rs, AUT-10): the
// machine proves itself to auth.romaine.life with its own key, auth answers with a federation
// token Tailscale's trust credential accepts, Tailscale trades it for a short-lived API token, and
// that mints a one-use, pre-approved auth key for the machine's own tags.
#include <string.h>

#include <platform.h>

#include "auth_internal.h"

#define TAILSCALE_API "https://api.tailscale.com/api/v2"
#define TAILSCALE_AUDIENCE "api.tailscale.com/"

// Go's tailscaleHTTP: follows redirects, as the default client it replaced did.
static struct netclient_client *tailnet_http(void) {
    static struct netclient_client *client;
    if (client == nullptr) {
        client = netclient_client_new(&(struct netclient_options){0});
    }
    return client;
}

// Go's tailscaleCall: a 2xx answer read into value (one of auth_ts_answer's fields).
STATUS static enum status tailnet_call(str path, str bearer, str content_type, str body, struct auth_ts_answer *value,
                                struct error *err) {
    struct buf url;
    struct buf authorization;
    buf_init(&url, alloc_heap());
    buf_init(&authorization, alloc_heap());
    buf_put(&url, STR(TAILSCALE_API));
    buf_put(&url, path);
    struct netclient_header headers[2] = {{STR("Content-Type"), content_type}};
    size_t count = 1;
    if (bearer.len > 0) {
        buf_put(&authorization, STR("Bearer "));
        buf_put(&authorization, bearer);
        headers[count++] = (struct netclient_header){STR("Authorization"), buf_str(&authorization)};
    }
    struct netclient_request req = {
        .method = STR("POST"),
        .url = buf_str(&url),
        .headers = headers,
        .header_count = count,
        .has_body = true,
        .body = body,
        .cancel = auth_cancel(),
    };
    struct netclient_response *res = nullptr;
    struct netclient_error nerr;
    enum status st = netclient_send(tailnet_http(), &req, &res, &nerr);
    buf_drop(&url);
    buf_drop(&authorization);
    if (st != status_ok) {
        str detail = netclient_error_detail(&nerr);
        error_set(err, "%.*s", (int)detail.len, detail.ptr);
        return status_failed;
    }
    struct buf data;
    buf_init(&data, alloc_heap());
    struct error read_err;
    if (netclient_response_status(res) / 100 != 2) {
        (void)auth_read_up_to(res, 500, &data, &read_err);
        struct buf text;
        buf_init(&text, alloc_heap());
        auth_lossy_utf8(buf_str(&data), &text);
        str line = netclient_response_status_line(res);
        str msg = auth_trim_space(buf_str(&text));
        error_set(err, "POST %.*s: %.*s %.*s", (int)path.len, path.ptr, (int)line.len, line.ptr, (int)msg.len,
                  msg.ptr);
        buf_drop(&text);
        st = status_failed;
    } else {
        bool read_failed = auth_read_up_to(res, SIZE_MAX, &data, &read_err) != status_ok;
        st = auth_json_read(&auth_ts_answer_decl, buf_str(&data), value, err);
        if (st != status_ok && read_failed) {
            error_set(err, "%s", read_err.text);
        }
    }
    netclient_response_free(res);
    buf_drop(&data);
    return st;
}

// Go's TailnetAuthKey: the federation token traded at Tailscale for a one-use, pre-approved,
// non-ephemeral auth key carrying tags, valid five minutes, appended to key.
STATUS static enum status tailnet_auth_key(const struct auth_ts_token *t, const str *tags, size_t count, struct buf *key,
                                    struct error *err) {
    if (count == 0) {
        error_set(err, "the machine advertises no tags; a key-joined node must carry one");
        return status_failed;
    }
    str audience = buf_str(&t->audience);
    str client_id = str_starts_with(audience, STR(TAILSCALE_AUDIENCE))
                        ? str_slice(audience, STR(TAILSCALE_AUDIENCE).len, audience.len - STR(TAILSCALE_AUDIENCE).len)
                        : audience;
    struct buf form;
    buf_init(&form, alloc_heap());
    buf_put(&form, STR("client_id="));
    auth_query_escape(&form, client_id);
    buf_put(&form, STR("&jwt="));
    auth_query_escape(&form, buf_str(&t->token));
    struct auth_ts_answer tok = {0};
    struct error why;
    enum status st = tailnet_call(STR("/oauth/token-exchange"), STR(""), STR("application/x-www-form-urlencoded"),
                                  buf_str(&form), &tok, &why);
    buf_drop(&form);
    if (st != status_ok) {
        error_set(err, "Tailscale refused auth's token for %.*s: %s", (int)t->subject.len, t->subject.ptr, why.text);
        decl_drop(&auth_ts_answer_decl, &tok);
        return status_failed;
    }
    // The key's request, its keys in the order written (serde_json's preserve_order).
    str subject = buf_str(&t->subject);
    if (str_starts_with(subject, STR("machine:"))) {
        subject = str_slice(subject, 8, subject.len - 8);
    }
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_put(&body, STR("{\"capabilities\":{\"devices\":{\"create\":{\"reusable\":false,\"ephemeral\":false,"
                       "\"preauthorized\":true,\"tags\":"));
    auth_json_strings(&body, tags, count);
    buf_put(&body, STR("}}},\"expirySeconds\":300,\"description\":"));
    struct buf description;
    buf_init(&description, alloc_heap());
    buf_put(&description, STR("rejoin "));
    buf_put(&description, subject);
    auth_json_string(&body, buf_str(&description));
    buf_drop(&description);
    buf_put_byte(&body, '}');
    struct auth_ts_answer minted = {0};
    st = tailnet_call(STR("/tailnet/-/keys"), buf_str(&tok.access_token), STR("application/json"), buf_str(&body),
                      &minted, &why);
    buf_drop(&body);
    decl_drop(&auth_ts_answer_decl, &tok);
    if (st != status_ok) {
        struct buf joined;
        buf_init(&joined, alloc_heap());
        auth_join(&joined, tags, count, STR(","));
        error_set(err, "Tailscale wouldn't mint a key for %.*s with %.*s: %s", (int)t->subject.len, t->subject.ptr,
                  (int)joined.len, joined.ptr, why.text);
        buf_drop(&joined);
    } else if (minted.key.len == 0) {
        error_set(err, "Tailscale returned no key");
        st = status_failed;
    } else {
        buf_put(key, buf_str(&minted.key));
    }
    decl_drop(&auth_ts_answer_decl, &minted);
    return st;
}

// The tailscale CLI through the outsider door, its combined output appended to out.
STATUS static enum status auth_tailscale(str tailscale, const str *args, size_t count, struct buf *out,
                                         struct error *err) {
    struct platform_spawn spawn = {
        .run = platform_run_outsider,
        .outsider = tailscale,
        .args = args,
        .arg_count = count,
        .hidden = true,
    };
    return auth_outsider_run(&spawn, auth_cancel(), auth_output_captured, out, err);
}

// Go's TailscaleCommand and its caller's words: "<what>: <failure>: <output>".
STATUS static enum status tailnet_run(const char *what, const str *args, size_t count, struct buf *out,
                                   struct error *err) {
    struct buf path;
    buf_init(&path, alloc_heap());
    struct error run_err;
    enum status st = auth_os_look_path(STR("tailscale"), &path, &run_err);
    if (st == status_ok) {
        st = auth_tailscale(buf_str(&path), args, count, out, &run_err);
    }
    buf_drop(&path);
    if (st != status_ok) {
        struct buf text;
        buf_init(&text, alloc_heap());
        auth_lossy_utf8(buf_str(out), &text);
        str trimmed = auth_trim_space(buf_str(&text));
        error_set(err, "%s: %s: %.*s", what, run_err.text, (int)trimmed.len, trimmed.ptr);
        buf_drop(&text);
    }
    return st;
}

// Go's ReadTailnetState: the node's state and the prefs `tailscale up` must restate, in state.
STATUS static enum status tailnet_state(struct auth_ts_answer *state, struct error *err) {
    struct buf out;
    buf_init(&out, alloc_heap());
    static const str status_args[] = {STR("status"), STR("--json")};
    enum status st = tailnet_run("tailscale status", status_args, 2, &out, err);
    struct auth_ts_answer status = {0};
    if (st == status_ok) {
        struct error why;
        if (auth_json_read(&auth_ts_answer_decl, buf_str(&out), &status, &why) != status_ok) {
            error_set(err, "tailscale status: %s", why.text);
            st = status_failed;
        }
    }
    if (st == status_ok) {
        buf_clear(&out);
        static const str prefs_args[] = {STR("debug"), STR("prefs")};
        st = tailnet_run("tailscale debug prefs", prefs_args, 2, &out, err);
    }
    if (st == status_ok) {
        struct error why;
        if (auth_json_read(&auth_ts_answer_decl, buf_str(&out), state, &why) != status_ok) {
            error_set(err, "tailscale debug prefs: %s", why.text);
            st = status_failed;
        } else {
            buf_clear(&state->backend_state);
            buf_put(&state->backend_state, buf_str(&status.backend_state));
        }
    }
    decl_drop(&auth_ts_answer_decl, &status);
    buf_drop(&out);
    return st;
}

// Writes key to a new temporary file named tailnet-key-*, its name in name.
STATUS static enum status tailnet_key_file(str key, struct buf *name, struct error *err) {
    struct buf dir;
    buf_init(&dir, alloc_heap());
    platform_temp_dir(&dir);
    enum status st = status_failed;
    for (int i = 0; i < 10000; i++) {
        uint32_t r = 0;
        if (platform_random(&r, sizeof r, err) != status_ok) {
            break;
        }
        struct buf base;
        buf_init(&base, alloc_heap());
        buf_format(&base, "tailnet-key-%u", (unsigned)r);
        buf_clear(name);
        platform_path_join(name, buf_str(&dir), buf_str(&base));
        buf_drop(&base);
        if (platform_file_exists(buf_str(name))) {
            continue;
        }
        struct platform_file file;
        if (platform_file_open(buf_str(name), platform_open_private | platform_open_new, &file, err) != status_ok) {
            break;
        }
        st = platform_file_write_all(file, key, err);
        platform_file_close(&file);
        break;
    }
    buf_drop(&dir);
    return st;
}

enum status auth_join_tailnet(bool force, struct buf *message, struct error *err) {
    struct auth_ts_answer s = {0};
    if (tailnet_state(&s, err) != status_ok) {
        decl_drop(&auth_ts_answer_decl, &s);
        return status_failed;
    }
    if (str_eq(buf_str(&s.backend_state), STR("Running")) && !force) {
        buf_put(message, STR("already on the tailnet"));
        decl_drop(&auth_ts_answer_decl, &s);
        return status_ok;
    }
    // Go's GetTailscaleToken.
    struct authclient_fields fields = {0};
    authclient_fields_set(&fields, STR("audience"), STR("tailscale"));
    struct auth_ts_token t = {0};
    enum status st = auth_exchange_into(&fields, &auth_ts_token_decl, &t, err);
    authclient_fields_drop(&fields);
    if (st == status_ok && (t.token.len == 0 || !str_starts_with(buf_str(&t.audience), STR(TAILSCALE_AUDIENCE)))) {
        error_set(err, "auth returned an incomplete Tailscale token");
        st = status_failed;
    }
    // The tags as strs over the answer's strings.
    struct decl_strs tags = {0};
    if (s.advertise_tags.some) {
        for (size_t i = 0; i < s.advertise_tags.value.len; i++) {
            *DECL_PUSH(tags, alloc_heap()) = buf_str(&s.advertise_tags.value.items[i]);
        }
    }
    struct buf key;
    struct buf name;
    buf_init(&key, alloc_heap());
    buf_init(&name, alloc_heap());
    bool written = false;
    if (st == status_ok) {
        st = tailnet_auth_key(&t, tags.items, tags.len, &key, err);
    }
    // The key goes by file, so it never shows in a process list.
    if (st == status_ok) {
        st = tailnet_key_file(buf_str(&key), &name, err);
        written = name.len > 0;
    }
    if (st == status_ok) {
        struct buf joined;
        struct buf storage[4];
        buf_init(&joined, alloc_heap());
        auth_join(&joined, tags.items, tags.len, STR(","));
        for (size_t i = 0; i < 4; i++) {
            buf_init(&storage[i], alloc_heap());
        }
        buf_format(&storage[0], "--auth-key=file:%.*s", (int)name.len, name.ptr);
        buf_format(&storage[1], "--advertise-tags=%.*s", (int)joined.len, joined.ptr);
        buf_format(&storage[2], "--accept-routes=%s", s.route_all ? "true" : "false");
        buf_format(&storage[3], "--hostname=%.*s", (int)s.hostname.len, s.hostname.ptr);
        str args[8];
        size_t count = 0;
        args[count++] = STR("up");
        args[count++] = buf_str(&storage[0]);
        args[count++] = buf_str(&storage[1]);
        args[count++] = buf_str(&storage[2]);
        args[count++] = STR("--timeout=60s");
        if (force) {
            args[count++] = STR("--force-reauth");
        }
        if (s.force_daemon) {
            args[count++] = STR("--unattended");
        }
        if (s.hostname.len > 0) {
            args[count++] = buf_str(&storage[3]);
        }
        struct buf out;
        buf_init(&out, alloc_heap());
        st = tailnet_run("tailscale up", args, count, &out, err);
        buf_drop(&out);
        if (st == status_ok) {
            buf_format(message, "joined the tailnet as %.*s with %.*s", (int)t.subject.len, t.subject.ptr,
                       (int)joined.len, joined.ptr);
        }
        for (size_t i = 0; i < 4; i++) {
            buf_drop(&storage[i]);
        }
        buf_drop(&joined);
    }
    if (written) {
        struct error ignored;
        (void)platform_file_remove(buf_str(&name), &ignored);
    }
    if (key.len > 0) {
        memset(key.ptr, 0, key.len);
    }
    buf_drop(&key);
    buf_drop(&name);
    decl_strs_drop(&tags);
    decl_drop(&auth_ts_token_decl, &t);
    decl_drop(&auth_ts_answer_decl, &s);
    return st;
}
