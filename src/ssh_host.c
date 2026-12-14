// ssh-host (the Rust's client/ssh_host.rs, ssh_user.rs and ssh_system.rs): this host's sshd trusting
// auth's SSH CA for the explicit machine principals of an OS login, or with --user-scope the
// calling Unix account's own authorized_keys. The work is ix/auth-client's ssh-host calls (AUT-21);
// this is the command over them.
#include <platform.h>

#include "auth_internal.h"

struct host_flags {
    str user;
    str principals;
    bool user_scope;
    bool check;
    bool installed;
    bool remove;
    str host;
};

static const struct decl_arg host_args[] = {
    AUTH_FLAG_STR("user", "local OS login", struct host_flags, user),
    AUTH_FLAG_STR("principals", "file listing explicit authorized machine principals", struct host_flags, principals),
    AUTH_FLAG_BOOL("user-scope", "install trust in the current Unix account's authorized_keys", struct host_flags,
                   user_scope),
    AUTH_FLAG_BOOL("check", "change nothing: print current, or each part of the host trust that differs",
                   struct host_flags, check),
    AUTH_FLAG_BOOL("installed", "change nothing: print each OS login with installed machine trust, or none",
                   struct host_flags, installed),
    AUTH_FLAG_BOOL("remove",
                   "remove the login's machine trust; the last login's removal also removes the CA key and "
                   "sshd_config block",
                   struct host_flags, remove),
    AUTH_FLAG_STR("host", "another name callers reach this host by, accepted in principals beside its own",
                  struct host_flags, host),
};
static const struct decl_command host_command = AUTH_COMMAND("ssh-host", host_args);

STATUS static enum status host_usage(struct error *err) {
    error_set(err, "ssh-host --user USER --principals FILE [--host NAME] [--check | --user-scope], ssh-host --user "
                   "USER --remove, or ssh-host --installed");
    return status_failed;
}

// out's text on stdout: none, or for --check current, when the call appended nothing.
static void host_print(const struct buf *out, str empty) {
    auth_println(out->len == 0 ? empty : buf_str(out));
}

enum status auth_cmd_ssh_host(const str *args, size_t count, struct error *err) {
    struct host_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&host_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    struct authclient_error e;
    struct buf out;
    buf_init(&out, alloc_heap());
    enum status st = status_ok;
    if (f.installed) {
        if (f.user.len > 0 || f.principals.len > 0 || f.check || f.user_scope || f.remove || f.host.len > 0) {
            buf_drop(&out);
            return host_usage(err);
        }
        st = authclient_ssh_host_installed(&out, &e);
        if (st == status_ok) {
            host_print(&out, STR("none"));
        }
    } else if (f.remove) {
        if (f.user.len == 0 || f.principals.len > 0 || f.check || f.user_scope || f.host.len > 0) {
            buf_drop(&out);
            return host_usage(err);
        }
        st = authclient_ssh_host_remove(auth_cancel(), f.user, &e);
    } else {
        if (f.principals.len == 0 || f.user.len == 0 || (f.check && f.user_scope) ||
            (f.host.len > 0 && f.user_scope)) {
            buf_drop(&out);
            return host_usage(err);
        }
        struct buf data;
        buf_init(&data, alloc_heap());
        if (platform_file_read(f.principals, &data, err) != status_ok) {
            buf_drop(&data);
            buf_drop(&out);
            return status_failed;
        }
        if (f.check) {
            st = authclient_ssh_host_check(auth_cancel(), f.user, buf_str(&data), f.host, &out, &e);
            if (st == status_ok) {
                host_print(&out, STR("current"));
            }
        } else if (f.user_scope) {
            st = authclient_ssh_account_trust(auth_cancel(), f.user, buf_str(&data), &e);
        } else {
            st = authclient_ssh_host_install(auth_cancel(), f.user, buf_str(&data), f.host, &e);
        }
        buf_drop(&data);
    }
    buf_drop(&out);
    return st == status_ok ? status_ok : auth_from_client(&e, err);
}
