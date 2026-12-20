// Tailnet join with no browser and no stored key (the Rust's client/tailnet.rs, AUT-10): the
// machine proves itself to auth.romaine.life with its own key, auth answers with a federation
// token Tailscale's trust credential accepts, Tailscale trades it for a short-lived API token, and
// that mints a one-use, pre-approved auth key for the machine's own tags. The node's state, prefs
// and join are tailscaled's LocalAPI, asked directly (tailscaled.c; ORD-510).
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
    enum status st = auth_out_send(tailnet_http(), &req, &res, &nerr);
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
        utf8_lossy(&text, buf_str(&data), utf8_lossy_go);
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

enum status auth_tailnet_tags(str tag, const str *have, size_t count, struct error *err) {
    if (tag.len == 0) {
        error_set(err, "romaine-auth's settings give no tailnet tag; the world's romaine-auth joins with one");
        return status_failed;
    }
    if (count == 0 || (count == 1 && str_eq(have[0], tag))) {
        return status_ok;
    }
    struct buf joined;
    buf_init(&joined, alloc_heap());
    auth_join(&joined, have, count, STR(","));
    error_set(err, "the node advertises %.*s, but the world's settings join it as %.*s; it is left as it is",
              (int)joined.len, joined.ptr, (int)tag.len, tag.ptr);
    buf_drop(&joined);
    return status_failed;
}

// Go's TailnetAuthKey: the federation token traded at Tailscale for a one-use, pre-approved,
// non-ephemeral auth key carrying tags, valid five minutes, appended to key.
STATUS static enum status tailnet_auth_key(const struct auth_ts_token *t, const str *tags, size_t count, struct buf *key,
                                    struct error *err) {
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

enum status auth_join_tailnet(str tag, bool force, struct buf *message, struct error *err) {
    str socket = auth_os_windows() ? STR(AUTH_TAILSCALED_PIPE) : STR(AUTH_TAILSCALED_SOCKET);
    struct auth_ts_answer s = {0};
    struct buf prefs;
    buf_init(&prefs, alloc_heap());
    if (auth_tailscaled_state(socket, auth_cancel(), &s, &prefs, err) != status_ok) {
        buf_drop(&prefs);
        decl_drop(&auth_ts_answer_decl, &s);
        return status_failed;
    }
    if (str_eq(buf_str(&s.backend_state), STR("Running")) && !force) {
        buf_put(message, STR("already on the tailnet"));
        buf_drop(&prefs);
        decl_drop(&auth_ts_answer_decl, &s);
        return status_ok;
    }
    // The node's tags against the world's one, before auth or Tailscale is asked anything.
    {
        struct decl_strs have = {0};
        if (s.advertise_tags.some) {
            for (size_t i = 0; i < s.advertise_tags.value.len; i++) {
                *DECL_PUSH(have, alloc_heap()) = buf_str(&s.advertise_tags.value.items[i]);
            }
        }
        enum status ok = auth_tailnet_tags(tag, have.items, have.len, err);
        decl_strs_drop(&have);
        if (ok != status_ok) {
            buf_drop(&prefs);
            decl_drop(&auth_ts_answer_decl, &s);
            return status_failed;
        }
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
    // The key carries the world's tag, and the node is restated to advertise it.
    struct buf key;
    buf_init(&key, alloc_heap());
    if (st == status_ok) {
        st = tailnet_auth_key(&t, &tag, 1, &key, err);
    }
    // The key goes in the LocalAPI's request, never in a process list or a file.
    if (st == status_ok) {
        st = auth_tailscaled_up(socket, auth_cancel(), buf_str(&prefs), buf_str(&key), tag, force,
                                s.have_node_key, err);
    }
    if (st == status_ok) {
        buf_format(message, "joined the tailnet as %.*s with %.*s", (int)t.subject.len, t.subject.ptr, (int)tag.len,
                   tag.ptr);
    }
    if (key.len > 0) {
        memset(key.ptr, 0, key.len);
    }
    buf_drop(&key);
    buf_drop(&prefs);
    decl_drop(&auth_ts_token_decl, &t);
    decl_drop(&auth_ts_answer_decl, &s);
    return st;
}
