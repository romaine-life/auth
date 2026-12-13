// git's credential helper for the world's git service, source, at https://ix.romaine.life (ORD-1173).
// git asks it on each fetch or push, and it answers `get` with a fresh machine token for audience
// "source" as Basic's password. A token for source alone can't be replayed at a service that trusts
// another audience, and it lasts minutes, so nothing is saved: `store` and `erase` do nothing, and
// git's config lists this helper alone for that host, so no other helper keeps it either.
#include <platform.h>

#include "auth_internal.h"

#define GIT_CREDENTIAL_HOST "ix.romaine.life"
#define GIT_CREDENTIAL_AUDIENCE "source"

// git writes a few short lines; a request this long isn't git's.
#define GIT_CREDENTIAL_INPUT_LIMIT ((size_t)64 << 10)

bool auth_git_credential_for_world(str input) {
    str protocol = {0};
    str host = {0};
    while (input.len > 0) {
        size_t end = str_find(input, STR("\n"));
        str line = str_slice(input, 0, end);
        input = end < input.len ? str_slice(input, end + 1, input.len - end - 1) : (str){0};
        if (line.len > 0 && line.ptr[line.len - 1] == '\r') {
            line.len--;
        }
        if (line.len == 0) {
            break;
        }
        size_t eq = str_find(line, STR("="));
        if (eq == line.len) {
            continue;
        }
        str key = str_slice(line, 0, eq);
        str value = str_slice(line, eq + 1, line.len - eq - 1);
        if (str_eq(key, STR("protocol"))) {
            protocol = value;
        } else if (str_eq(key, STR("host"))) {
            host = value;
        }
    }
    return str_eq(protocol, STR("https")) && auth_equal_fold_ascii(host, STR(GIT_CREDENTIAL_HOST));
}

void auth_git_credential_answer(str token, struct buf *out) {
    buf_put(out, STR("username=x-access-token\npassword="));
    buf_put(out, token);
    buf_put_byte(out, '\n');
}

// git's request, read to its end, so git's write never finds the pipe closed.
STATUS static enum status git_credential_input(struct buf *out, struct error *err) {
    char chunk[4096];
    for (;;) {
        size_t got = 0;
        if (platform_tty_read_stdin(chunk, sizeof chunk, &got, err) != status_ok) {
            return status_failed;
        }
        if (got == 0) {
            return status_ok;
        }
        if (out->len + got > GIT_CREDENTIAL_INPUT_LIMIT) {
            error_set(err, "git-credential's request is longer than git's");
            return status_failed;
        }
        buf_put(out, (str){chunk, got});
    }
}

STATUS enum status auth_cmd_git_credential(const str *args, size_t count, struct error *err) {
    bool get = count == 1 && str_eq(args[0], STR("get"));
    if (!get && !(count == 1 && (str_eq(args[0], STR("store")) || str_eq(args[0], STR("erase"))))) {
        error_set(err, "git-credential get|store|erase: git runs it as a credential helper");
        return status_failed;
    }
    // A token goes to git's pipe only, never to a terminal (`token` never prints one either).
    if (get && platform_tty_stdout_is_terminal()) {
        error_set(err, "git-credential answers git, not a terminal: credentials are never printed");
        return status_failed;
    }
    struct buf input;
    buf_init(&input, alloc_heap());
    enum status st = git_credential_input(&input, err);
    bool want = st == status_ok && get && auth_git_credential_for_world(buf_str(&input));
    buf_drop(&input);
    if (!want) {
        return st;
    }
    struct authclient_fields fields = {0};
    authclient_fields_set(&fields, STR("audience"), STR(GIT_CREDENTIAL_AUDIENCE));
    struct authclient_credentials result;
    struct authclient_error e;
    st = authclient_exchange(auth_cancel(), &fields, &result, &e);
    authclient_fields_drop(&fields);
    if (st != status_ok) {
        return auth_from_client(&e, err);
    }
    if (result.token.len == 0) {
        error_set(err, "auth returned no token for source");
        st = status_failed;
    } else {
        struct buf answer;
        buf_init(&answer, alloc_heap());
        auth_git_credential_answer(buf_str(&result.token), &answer);
        st = platform_stdout_write(buf_str(&answer), err);
        buf_drop(&answer);
    }
    authclient_credentials_drop(&result);
    return st;
}
