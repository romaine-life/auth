// tailscaled's LocalAPI (ORD-510, ORD-486 row 19): what `tailscale status --json`, `tailscale debug
// prefs` and `tailscale up` ask of the daemon, asked directly with netclient, in place of the CLI at
// the outsider door. `up` is the CLI's own sequence (cmd/tailscale/cli/up.go): the IPN bus watched
// first, the prefs checked, Start with the auth key and the prefs, an interactive login when there
// is no node key, re-authentication was asked for or the daemon says it needs one, and the bus read
// until the node is Running, a backend error, or 60 seconds. The socket is the daemon's Unix socket,
// or on Windows its named pipe, which netclient opens through platform_local_socket_connect.
#include <string.h>
#include <yyjson.h>

#include "auth_internal.h"

// The Host the LocalAPI accepts (apitype.LocalAPIHost); the socket carries it.
#define LOCALAPI "http://local-tailscaled.sock/localapi/v0"
// ipn.NotifyInitialState | ipn.NotifyNoPrivateKeys.
#define WATCH_MASK "18"
// ipn.State's Running and NeedsLogin.
enum : int64_t { IPN_NEEDS_LOGIN = 2, IPN_RUNNING = 6 };
// `tailscale up --timeout=60s`.
enum : uint64_t { UP_WITHIN_MS = 60'000 };

// A client for the daemon's socket: one try, as the CLI's, so a stopped daemon fails at once.
static struct netclient_client *localapi_client(str socket) {
    return netclient_client_new(&(struct netclient_options){
        .unix_socket = socket, .no_retry = true, .redirects = netclient_redirects_never});
}

// The LocalAPI's refusal in its client's words (client/local): {"error": ...} or the body, as
// "Access denied: ..." for a 403 and "<status>: ..." otherwise.
static void localapi_refusal(struct netclient_response *res, struct error *err) {
    struct buf data;
    buf_init(&data, alloc_heap());
    struct error ignored;
    (void)auth_read_up_to(res, 4096, &data, &ignored);
    struct buf msg;
    buf_init(&msg, alloc_heap());
    yyjson_doc *doc = yyjson_read(data.ptr, data.len, 0);
    yyjson_val *e = yyjson_obj_get(yyjson_doc_get_root(doc), "error");
    if (yyjson_is_str(e)) {
        buf_put(&msg, (str){yyjson_get_str(e), yyjson_get_len(e)});
    } else {
        utf8_lossy(&msg, auth_trim_space(buf_str(&data)), utf8_lossy_go);
    }
    yyjson_doc_free(doc);
    if (netclient_response_status(res) == 403) {
        error_set(err, "Access denied: %.*s", (int)msg.len, msg.ptr);
    } else {
        str line = netclient_response_status_line(res);
        error_set(err, "%.*s: %.*s", (int)line.len, line.ptr, (int)msg.len, msg.ptr);
    }
    buf_drop(&msg);
    buf_drop(&data);
}

// Sends a request to the LocalAPI; a 2xx answer is *res, for the caller to read and free.
STATUS static enum status localapi_send(struct netclient_client *c, str method, const char *path, const str *body,
                                        struct netclient_cancel *cancel, struct netclient_response **res,
                                        struct error *err) {
    struct buf url;
    buf_init(&url, alloc_heap());
    buf_put(&url, STR(LOCALAPI));
    buf_put(&url, str_from(path));
    struct netclient_header headers[] = {{STR("Content-Type"), STR("application/json")}};
    struct netclient_request req = {
        .method = method,
        .url = buf_str(&url),
        .headers = headers,
        .header_count = body != nullptr ? 1 : 0,
        .has_body = body != nullptr,
        .body = body != nullptr ? *body : STR(""),
        .cancel = cancel,
    };
    struct netclient_error nerr;
    enum status st = auth_out_send(c, &req, res, &nerr);
    buf_drop(&url);
    if (st != status_ok) {
        if (nerr.fault == netclient_fault_dial) {
            error_set(err, "failed to connect to local tailscaled; it doesn't appear to be running");
        } else {
            str detail = netclient_error_detail(&nerr);
            error_set(err, "%.*s", (int)detail.len, detail.ptr);
        }
        return status_failed;
    }
    if (netclient_response_status(*res) / 100 != 2) {
        localapi_refusal(*res, err);
        netclient_response_free(*res);
        *res = nullptr;
        return status_failed;
    }
    return status_ok;
}

// A call whose answer is read whole into out (nullptr: read and left).
STATUS static enum status localapi_call(struct netclient_client *c, struct netclient_cancel *cancel, str method,
                                        const char *path, const str *body, struct buf *out, struct error *err) {
    struct netclient_response *res = nullptr;
    if (localapi_send(c, method, path, body, cancel, &res, err) != status_ok) {
        return status_failed;
    }
    struct buf data;
    buf_init(&data, alloc_heap());
    enum status st = auth_read_up_to(res, (size_t)16 << 20, &data, err);
    netclient_response_free(res);
    if (st == status_ok && out != nullptr) {
        buf_put(out, buf_str(&data));
    }
    buf_drop(&data);
    return st;
}

enum status auth_tailscaled_state(str socket, struct netclient_cancel *cancel, struct auth_ts_answer *state,
                                  struct buf *prefs, struct error *err) {
    struct netclient_client *c = localapi_client(socket);
    struct buf out;
    buf_init(&out, alloc_heap());
    struct auth_ts_answer status = {0};
    struct error why;
    enum status st = localapi_call(c, cancel, STR("GET"), "/status?peers=false", nullptr, &out, &why);
    if (st != status_ok) {
        error_set(err, "tailscale status: %s", why.text);
    } else if (auth_json_read(&auth_ts_answer_decl, buf_str(&out), &status, &why) != status_ok) {
        error_set(err, "tailscale status: %s", why.text);
        st = status_failed;
    }
    if (st == status_ok) {
        buf_clear(&out);
        st = localapi_call(c, cancel, STR("GET"), "/prefs", nullptr, &out, &why);
        if (st != status_ok) {
            error_set(err, "tailscale debug prefs: %s", why.text);
        }
    }
    if (st == status_ok) {
        if (auth_json_read(&auth_ts_answer_decl, buf_str(&out), state, &why) != status_ok) {
            error_set(err, "tailscale debug prefs: %s", why.text);
            st = status_failed;
        } else {
            // The status's own, swapped in: the prefs have none, so theirs was never made.
            struct buf t = state->backend_state;
            state->backend_state = status.backend_state;
            status.backend_state = t;
            state->have_node_key = status.have_node_key;
            buf_put(prefs, buf_str(&out));
        }
    }
    decl_drop(&auth_ts_answer_decl, &status);
    buf_drop(&out);
    netclient_client_free(c);
    return st;
}

// The prefs `tailscale up` sends: the node's own, restated as the CLI restated them from its
// flags, advertising tag alone (`--advertise-tags`, the world's tag, ORD-1179), wanting to run and
// not logged out; their Persist ("Config") is the daemon's to keep.
STATUS static enum status up_prefs(str prefs, str tag, struct buf *out, struct error *err) {
    static const str drop[] = {STR("Config"), STR("AdvertiseTags"), STR("WantRunning"), STR("LoggedOut")};
    size_t members = 0;
    if (auth_json_object_open(prefs, drop, sizeof drop / sizeof drop[0], out, &members, err) != status_ok) {
        return status_failed;
    }
    buf_put(out, members > 0 ? STR(",") : STR(""));
    buf_put(out, STR("\"AdvertiseTags\":"));
    auth_json_strings(out, &tag, 1);
    buf_put(out, STR(",\"WantRunning\":true,\"LoggedOut\":false}"));
    return status_ok;
}

// What one line of the IPN bus says: its state (-1 for none) and a backend error.
STATUS static enum status bus_line(str line, int64_t *state, struct buf *error_message, struct error *err) {
    *state = -1;
    yyjson_read_err e;
    yyjson_doc *doc = yyjson_read_opts((char *)line.ptr, line.len, YYJSON_READ_NOFLAG, nullptr, &e);
    if (doc == nullptr) {
        error_set(err, "%s at byte %zu", e.msg, e.pos);
        return status_failed;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *s = yyjson_obj_get(root, "State");
    if (yyjson_is_int(s)) {
        *state = yyjson_get_sint(s);
    }
    yyjson_val *m = yyjson_obj_get(root, "ErrMessage");
    if (yyjson_is_str(m)) {
        buf_put(error_message, (str){yyjson_get_str(m), yyjson_get_len(m)});
    }
    yyjson_doc_free(doc);
    return status_ok;
}

// Reads the bus until Running. login is the interactive login, started at most once.
STATUS static enum status up_wait(struct netclient_client *c, struct netclient_cancel *cancel,
                                  struct netclient_response *bus, bool skip_first_running, bool *logged_in,
                                  struct error *err) {
    struct buf pending;
    buf_init(&pending, alloc_heap());
    enum status st = status_failed;
    bool first = true;
    bool done = false;
    while (!done) {
        size_t nl = str_find(buf_str(&pending), STR("\n"));
        if (nl == pending.len) {
            char chunk[4096];
            size_t got = 0;
            struct netclient_error nerr;
            if (netclient_response_read(bus, chunk, sizeof chunk, &got, &nerr) != status_ok) {
                if (nerr.fault == netclient_fault_ended && !auth_ended(cancel, err)) {
                    error_set(err, "timeout waiting for Tailscale service to enter a Running state; check health "
                                   "with \"tailscale status\"");
                } else if (nerr.fault != netclient_fault_ended) {
                    str detail = netclient_error_detail(&nerr);
                    error_set(err, "%.*s", (int)detail.len, detail.ptr);
                }
                break;
            }
            if (got == 0) {
                error_set(err, "the IPN bus ended before the node was Running");
                break;
            }
            buf_put(&pending, (str){chunk, got});
            continue;
        }
        str line = auth_trim_space(str_slice(buf_str(&pending), 0, nl));
        int64_t state = -1;
        struct buf message;
        buf_init(&message, alloc_heap());
        enum status read = line.len > 0 ? bus_line(line, &state, &message, err) : status_ok;
        if (read != status_ok) {
            done = true;
        } else if (message.len > 0) {
            error_set(err, "backend error: %.*s", (int)message.len, message.ptr);
            done = true;
        } else if (state == IPN_NEEDS_LOGIN && !*logged_in) {
            *logged_in = true;
            if (localapi_call(c, cancel, STR("POST"), "/login-interactive", nullptr, nullptr, err) != status_ok) {
                done = true;
            }
        } else if (state == IPN_RUNNING && !(first && skip_first_running)) {
            st = status_ok;
            done = true;
        }
        if (state >= 0) {
            first = false;
        }
        buf_drop(&message);
        struct buf rest;
        buf_init(&rest, alloc_heap());
        buf_put(&rest, str_slice(buf_str(&pending), nl + 1, pending.len - nl - 1));
        buf_drop(&pending);
        pending = rest;
    }
    buf_drop(&pending);
    return st;
}

enum status auth_tailscaled_up(str socket, struct netclient_cancel *cancel, str prefs, str key, str tag, bool force,
                               bool have_node_key, struct error *err) {
    struct netclient_client *c = localapi_client(socket);
    struct buf body, options;
    buf_init(&body, alloc_heap());
    buf_init(&options, alloc_heap());
    struct error why;
    // Watched before Start, or its notices could be missed (up.go).
    struct netclient_cancel *within = netclient_cancel_child_with_timeout(cancel, UP_WITHIN_MS);
    struct netclient_response *bus = nullptr;
    enum status st = up_prefs(prefs, tag, &body, &why);
    if (st == status_ok) {
        st = localapi_send(c, STR("GET"), "/watch-ipn-bus?mask=" WATCH_MASK, nullptr, within, &bus, &why);
    }
    if (st == status_ok) {
        str b = buf_str(&body);
        struct buf check;
        buf_init(&check, alloc_heap());
        st = localapi_call(c, cancel, STR("POST"), "/check-prefs", &b, &check, &why);
        struct auth_ts_answer checked = {0};
        if (st == status_ok && check.len > 0 && auth_json_read(&auth_ts_answer_decl, buf_str(&check), &checked, &why) ==
                                                    status_ok && checked.error.len > 0) {
            error_set(&why, "%.*s", (int)checked.error.len, checked.error.ptr);
            st = status_failed;
        }
        decl_drop(&auth_ts_answer_decl, &checked);
        buf_drop(&check);
    }
    if (st == status_ok) {
        buf_put(&options, STR("{\"AuthKey\":"));
        auth_json_string(&options, key);
        buf_put(&options, STR(",\"UpdatePrefs\":"));
        buf_put(&options, buf_str(&body));
        buf_put_byte(&options, '}');
        str o = buf_str(&options);
        st = localapi_call(c, cancel, STR("POST"), "/start", &o, nullptr, &why);
    }
    bool logged_in = false;
    if (st == status_ok && (force || !have_node_key)) {
        logged_in = true;
        st = localapi_call(c, cancel, STR("POST"), "/login-interactive", nullptr, nullptr, &why);
    }
    if (st == status_ok) {
        st = up_wait(c, cancel, bus, force, &logged_in, &why);
    }
    if (st != status_ok) {
        error_set(err, "tailscale up: %s", why.text);
    }
    if (bus != nullptr) {
        netclient_response_free(bus);
    }
    netclient_cancel_unref(within);
    if (options.len > 0) {
        memset(options.ptr, 0, options.len);
    }
    buf_drop(&options);
    buf_drop(&body);
    netclient_client_free(c);
    return st;
}
